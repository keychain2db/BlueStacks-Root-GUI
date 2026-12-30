"""Verify replacement launchers before handing any bytes to Android.

The KISS digest pins the complete F-Droid artifact, including its manifest and
signer. Other local APKs need Android SDK Build Tools and explicit one-file
trust. Neither profiles nor a remote response can extend this trust policy.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from constants import DEBLOAT_MAX_APK_BYTES
from payload_fetch import fetch_verified, sha256_file

from .model import CATALOG

PACKAGE_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z][a-zA-Z0-9_]*)+")
_MAX_APK = DEBLOAT_MAX_APK_BYTES
_URL = "https://f-droid.org/repo/fr.neamar.kiss_233.apk"


@dataclass(frozen=True)
class Apk:
    package: str
    version: str
    min_sdk: int
    digest: str
    signer: str
    abis: tuple[str, ...] = ()


# F-Droid entry.jar -> index-v2.json -> fr.neamar.kiss, version code 233.
# Signed index and APK content checked against the published certificates.
KISS = Apk("fr.neamar.kiss", "3.30.3", 21,
           "3c1ff15dcabea55e00b30f21c3ca17e541bc6974c65454bc4702d31acb5056ac",
           "ec038e5b12c9fb8df23b5ecc1f71dd251bc503b30cec8d58a00cfae2c31abf1b")


def _tools() -> tuple[Path, Path, Path]:
    """Resolve aapt and apksigner from the same installed SDK revision."""
    sdk = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if sdk:
        base = Path(sdk)
    elif os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", "")) / "Android" / "Sdk"
    else:
        base = Path.home() / "Library" / "Android" / "sdk"
    java_home = os.environ.get("JAVA_HOME")
    executable = "java.exe" if os.name == "nt" else "java"
    java = Path(java_home) / "bin" / executable if java_home else Path(shutil.which(executable) or "")
    if base.is_absolute() and java.is_absolute() and java.is_file() and java.parent != Path.cwd():
        versions = [p for p in (base / "build-tools").glob("*")
                    if re.fullmatch(r"\d+\.\d+\.\d+", p.name)]
        for version in sorted(versions, key=lambda p: tuple(map(int, p.name.split("."))), reverse=True):
            aapt = version / ("aapt.exe" if os.name == "nt" else "aapt")
            signer = version / "lib" / "apksigner.jar"
            if aapt.is_file() and signer.is_file():
                return aapt, java, signer
    raise RuntimeError("Local launcher verification requires Android SDK Build Tools and Java. "
                       "The pinned KISS APK can be verified without them.")


def _run(*args) -> str:
    try:
        result = subprocess.run([os.fspath(arg) for arg in args], capture_output=True,
                                text=True, encoding="utf-8", errors="replace", timeout=45,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("Android SDK tools could not verify the local APK.") from exc
    if result.returncode:
        raise RuntimeError("The APK failed Android manifest or signing checks.")
    return result.stdout


def _home_filter(tree: str) -> bool:
    # aapt indents XML children. Match a single activity filter that can
    # receive implicit Home intents. A service or receiver cannot be a Home.
    stack = []
    intentions = set()
    for line in tree.splitlines():
        indent = len(line) - len(line.lstrip())
        text = line.strip()
        if text.startswith("E: "):
            while stack and stack[-1][0] >= indent:
                stack.pop()
            element = text[3:].split(" ", 1)[0]
            stack.append((indent, element, not stack or stack[-1][2]))
            if element == "intent-filter":
                intentions.clear()
            continue
        if not stack or indent <= stack[-1][0] or not stack[-1][2]:
            continue
        depth, element, _ = stack[-1]
        if element in ("application", "activity", "activity-alias") and text.startswith(
                ("A: android:enabled(", "A: android:exported(")):
            # Do not guess the value of a resource reference.
            if not re.search(r'=(?:\(type 0x12\)0x(?:f{8}|1)|"true")(?:\s|$)', text, re.I):
                stack[-1] = (depth, element, False)
            continue
        if (len(stack) != 5 or stack[0][1] != "manifest" or stack[1][1] != "application"
                or stack[2][1] not in ("activity", "activity-alias") or stack[3][1] != "intent-filter"):
            continue
        attribute = re.match(r'A: android:name\([^)]+\)="([^"]+)"', text)
        if attribute:
            intentions.add((element, attribute[1]))
            if {("action", "android.intent.action.MAIN"), ("category", "android.intent.category.HOME"),
                    ("category", "android.intent.category.DEFAULT")} <= intentions:
                return True
    return False


def protected_package(package: str) -> bool:
    return package in CATALOG or package.startswith((
        "android.", "com.android.", "com.google.", "com.bluestacks.", "com.uncube.", "gg.now.",
    ))


def _local(path: Path, digest: str, sdk: int) -> Apk:
    aapt, java, signer = _tools()
    verified = _run(java, "-jar", signer, "verify", "--print-certs",
                    "--min-sdk-version", str(sdk), "--max-sdk-version", str(sdk), path)
    fingerprints = re.findall(r"^Signer #\d+ certificate SHA-256 digest: ([0-9a-fA-F]{64})\s*$",
                              verified, re.MULTILINE)
    if len(fingerprints) != 1:
        raise RuntimeError("Cannot identify a single verified launcher signer.")
    info = _run(aapt, "dump", "badging", path)
    identity = re.search(r"^package: name='([^']+)' versionCode='(\d+)'", info, re.MULTILINE)
    minimum = re.search(r"^sdkVersion:'(\d+)'", info, re.MULTILINE)
    maximum = re.search(r"^maxSdkVersion:'(\d+)'", info, re.MULTILINE)
    native = re.search(r"^native-code:(.*)$", info, re.MULTILINE)
    if not identity or not PACKAGE_ID.fullmatch(identity[1]) or not minimum:
        raise RuntimeError("Cannot establish the APK identity and Android requirements.")
    if maximum and sdk > int(maximum[1]):
        raise RuntimeError("This launcher requires an older Android version.")
    package = identity[1]
    if protected_package(package):
        raise RuntimeError("Choose a launcher outside the protected and cleanup packages.")
    if package == KISS.package and fingerprints[0].lower() != KISS.signer:
        raise RuntimeError("This KISS signer conflicts with the verified F-Droid signer.")
    if not _home_filter(_run(aapt, "dump", "xmltree", path, "AndroidManifest.xml")):
        raise RuntimeError("The selected APK does not declare a Home activity.")
    return Apk(package, identity[2], int(minimum[1]), digest, fingerprints[0].lower(),
               tuple(re.findall(r"'([^']+)'", native[1])) if native else ())


def inspect_apk(path: Path, sdk: int, abis: tuple[str, ...]) -> Apk:
    if (not path.is_absolute() or not path.is_file() or path.is_symlink()
            or path.suffix.lower() != ".apk" or not 0 < path.stat().st_size <= _MAX_APK):
        raise ValueError("Choose a regular local APK file up to 256 MiB.")
    digest = sha256_file(str(path))
    info = KISS if digest == KISS.digest else _local(path, digest, sdk)
    if sdk < info.min_sdk or (info.abis and set(abis).isdisjoint(info.abis)):
        raise RuntimeError("This launcher is incompatible with the Android version or CPU.")
    if sha256_file(str(path)) != info.digest:
        raise RuntimeError("The launcher changed during verification.")
    return info


def download_kiss(destination: Path) -> None:
    """Acquire only the pinned distribution. Refuse overwrites and verify the final copy."""
    if not destination.is_absolute() or destination.suffix.lower() != ".apk":
        raise ValueError("Choose a new .apk file.")
    with tempfile.TemporaryDirectory(dir=destination.parent) as directory:
        source = Path(directory) / "kiss.apk"
        fetch_verified(_URL, str(source), KISS.digest, label="KISS Launcher")
        if sha256_file(str(source)) != KISS.digest:
            raise RuntimeError("KISS download verification failed.")
        # Create exclusively so even a late path change cannot overwrite an existing file.
        with destination.open("xb") as output, source.open("rb") as stream:
            shutil.copyfileobj(stream, output)
        if sha256_file(str(destination)) != KISS.digest:
            raise RuntimeError("KISS verification failed after saving the download.")


@contextmanager
def verified_copy(source: Path, expected: str):
    """Pin exact reviewed bytes through installation, independent of the source path."""
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "launcher.apk"
        if not source.is_file() or source.is_symlink() or source.stat().st_size > _MAX_APK:
            raise RuntimeError("The reviewed local APK is no longer available.")
        shutil.copyfile(source, path)
        if sha256_file(str(path)) != expected:
            raise RuntimeError("The local APK changed. Review it again.")
        yield path
