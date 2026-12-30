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
from payload_fetch import sha256_file

from . import fdroid
from .model import CATALOG

PACKAGE_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z][a-zA-Z0-9_]*)+")
_MAX_APK = DEBLOAT_MAX_APK_BYTES


class ApkToolsUnavailableError(RuntimeError):
    """Android SDK tools are required to inspect an arbitrary local APK."""


@dataclass(frozen=True)
class Apk:
    package: str
    version: str
    min_sdk: int
    digest: str
    signer: str
    abis: tuple[str, ...] = ()
    max_sdk: int | None = None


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
    raise ApkToolsUnavailableError(
        "Local APK inspection requires Android SDK Build Tools and Java. "
        "A saved KISS APK can be matched to the signed F-Droid index when online."
    )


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
    if package == KISS.package and fingerprints[0].lower() != KISS.signer:
        raise RuntimeError("This KISS signer conflicts with the verified F-Droid signer.")
    # Newer F-Droid KISS versions are not all compiled into the static legacy
    # digest. A saved local copy remains reviewable after restart only when
    # Android's signing verifier confirms the pinned F-Droid certificate.
    if protected_package(package) and package != KISS.package:
        raise RuntimeError("Choose a launcher outside the protected and cleanup packages.")
    if not _home_filter(_run(aapt, "dump", "xmltree", path, "AndroidManifest.xml")):
        raise RuntimeError("The selected APK does not declare a Home activity.")
    return Apk(package, identity[2], int(minimum[1]), digest, fingerprints[0].lower(),
               tuple(re.findall(r"'([^']+)'", native[1])) if native else (),
               int(maximum[1]) if maximum else None)


def inspect_apk(path: Path, sdk: int, abis: tuple[str, ...]) -> Apk:
    if (not path.is_absolute() or not path.is_file() or path.is_symlink()
            or path.suffix.lower() != ".apk" or not 0 < path.stat().st_size <= _MAX_APK):
        raise ValueError("Choose a regular local APK file up to 256 MiB.")
    digest = sha256_file(str(path))
    if digest == KISS.digest:
        info = KISS
    else:
        try:
            info = _local(path, digest, sdk)
        except ApkToolsUnavailableError as tools_error:
            try:
                release = fdroid.release_by_digest(digest, KISS.signer)
            except fdroid.DownloadError as network_error:
                raise ApkToolsUnavailableError(
                    "This local APK cannot be matched to signed F-Droid KISS metadata offline. "
                    "Reconnect and retry, or install Android SDK Build Tools and Java to inspect "
                    "an arbitrary local APK."
                ) from network_error
            if release is None:
                raise tools_error
            info = _release_info(release)
    if (sdk < info.min_sdk or (info.max_sdk is not None and sdk > info.max_sdk)
            or (info.abis and set(abis).isdisjoint(info.abis))):
        raise RuntimeError("This launcher is incompatible with the Android version or CPU.")
    if sha256_file(str(path)) != info.digest:
        raise RuntimeError("The launcher changed during verification.")
    return info


def _release_info(release: fdroid.Release) -> Apk:
    return Apk(release.package, release.version, release.min_sdk, release.digest,
               release.signer, release.abis, release.max_sdk)


def latest_kiss(sdk: int, abis: tuple[str, ...], progress=None,
                cancelled=None) -> Apk:
    """Resolve the newest compatible stable KISS from freshly verified F-Droid metadata."""
    release = fdroid.latest_kiss(sdk, abis, KISS.signer,
                                 progress=progress, cancelled=cancelled)
    return _release_info(release)


def download_kiss(destination: Path, info: Apk | None = None, progress=None,
                  cancelled=None) -> Apk:
    """Download a reviewed signed KISS release without overwriting a user file."""
    if not destination.is_absolute() or destination.suffix.lower() != ".apk":
        raise ValueError("Choose a new .apk file.")
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    if info is None:
        release = fdroid.latest_stable_kiss(KISS.signer,
                                            progress=progress, cancelled=cancelled)
        info = _release_info(release)
    elif not isinstance(info, Apk) or info.package != KISS.package:
        raise ValueError("Choose a KISS release returned by latest_kiss().")
    else:
        release = fdroid.release_for_info(info, KISS.signer,
                                          progress=progress, cancelled=cancelled)
    with tempfile.TemporaryDirectory(dir=destination.parent) as directory:
        source = Path(directory) / "kiss.apk"
        fdroid.download_release(release, source, progress=progress, cancelled=cancelled)
        created = False
        identity = None
        try:
            with destination.open("xb") as output, source.open("rb") as stream:
                created = True
                identity = (os.fstat(output.fileno()).st_dev, os.fstat(output.fileno()).st_ino)
                while chunk := stream.read(1 << 20):
                    fdroid._check_cancelled(cancelled)
                    output.write(chunk)
                output.flush()
                os.fsync(output.fileno())
            if (destination.stat().st_size != release.size
                    or sha256_file(str(destination)) != release.digest):
                raise fdroid.SignatureError("KISS did not match signed metadata after saving.")
        except BaseException:
            if created and identity is not None:
                try:
                    current = destination.stat()
                    if (current.st_dev, current.st_ino) == identity:
                        destination.unlink()
                except OSError:
                    pass
            raise
    return info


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
