#!/usr/bin/env python3
"""Verify an extracted Apple Silicon app; network checks require --live-kiss."""
from __future__ import annotations

import argparse
import json
import os
import platform
import plistlib
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path


_BUNDLE_ID = "com.robthepcguy.bluestacksrootgui"
_START_MARKER = "Initializing BlueStacks paths and instances..."
_FATAL_MARKER = "Fatal error during startup"
_SYSTEM_ROOTS = ("/System/", "/usr/lib/")
_KISS_PACKAGE = "fr.neamar.kiss"
_KISS_SIGNER = "ec038e5b12c9fb8df23b5ecc1f71dd251bc503b30cec8d58a00cfae2c31abf1b"
_KISS_RECEIPT = "bsrootgui-live-kiss-receipt.json"
_KISS_RECEIPT_LIMIT = 512
_KISS_APK_LIMIT = 256 * 1024 * 1024
_KISS_CHECK_TIMEOUT = 420
_KISS_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z")
_KISS_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_KISS_FAILURES = {
    10: "packaged TLS trust",
    11: "frozen runtime",
    12: "signed metadata or identity",
    13: "Android compatibility",
    14: "network download or signed-byte verification",
    15: "private receipt creation",
}


class VerifyError(RuntimeError):
    pass


def _run(args: list[str], label: str, timeout: float = 15) -> str:
    try:
        result = subprocess.run(
            args, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=timeout, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise VerifyError(f"{label} could not complete.") from exc
    if result.returncode:
        raise VerifyError(f"{label} failed.")
    return result.stdout


def _inside(root: Path, path: Path) -> Path:
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(root)
    except (OSError, ValueError) as exc:
        raise VerifyError("A required bundle file is missing or escapes the app.") from exc
    return resolved


def _has_air_install() -> bool:
    project = Path(__file__).resolve().parents[1]
    source = project / "macos_locator.py"
    project_text = str(project)
    previous = sys.modules.pop("macos_locator", None)
    sys.path.insert(0, project_text)
    try:
        import macos_locator
        if Path(macos_locator.__file__).resolve() != source.resolve():
            raise VerifyError("Could not verify that the host has no BlueStacks installation.")
        return macos_locator.find_app_path() is not None
    except Exception as exc:
        raise VerifyError("Could not verify that the host has no BlueStacks installation.") from exc
    finally:
        sys.modules.pop("macos_locator", None)
        if previous is not None:
            sys.modules["macos_locator"] = previous
        sys.path.remove(project_text)


def _pyz_modules(executable: Path) -> set[str]:
    try:
        from PyInstaller.archive.readers import pkg_archive_contents
        return set(pkg_archive_contents(str(executable)))
    except Exception as exc:
        raise VerifyError("The app does not contain a readable PyInstaller module archive.") from exc


def _native_checks(root: Path, executable: Path, frameworks: Path) -> None:
    python_bins = list(frameworks.rglob("Python")) + list(frameworks.rglob("libpython*.dylib"))
    ssl_bins = list(frameworks.rglob("_ssl*"))
    python_bins = sorted({_inside(root, p) for p in python_bins if p.is_file()})
    ssl_bins = sorted({_inside(root, p) for p in ssl_bins if p.is_file() and p.suffix == ".so"})
    if not python_bins or not ssl_bins:
        raise VerifyError("The bundled Python runtime or _ssl extension is missing.")
    tools = [frameworks / "tools" / "e2fsprogs-macos" / name for name in ("debugfs", "e2fsck")]
    native = [("main executable", executable)]
    native += [("Python runtime", p) for p in python_bins]
    native += [("_ssl extension", p) for p in ssl_bins]
    native += [(name, _inside(root, path)) for name, path in zip(("debugfs", "e2fsck"), tools)]
    for label, path in native:
        _run(["/usr/bin/lipo", str(path), "-verify_arch", "arm64"], f"{label} architecture")
        dependencies = _run(["/usr/bin/otool", "-L", str(path)], f"{label} dependency check")
        for line in dependencies.splitlines()[1:]:
            dependency = line.strip().split(" (", 1)[0]
            if dependency.startswith("/") and not dependency.startswith(_SYSTEM_ROOTS):
                raise VerifyError(f"{label} has an external absolute library dependency.")
        load_commands = _run(["/usr/bin/otool", "-l", str(path)], f"{label} load-command check")
        lines = load_commands.splitlines()
        for index, line in enumerate(lines):
            if line.strip() != "cmd LC_RPATH":
                continue
            rpath = next((entry.strip()[5:].split(" (offset", 1)[0]
                          for entry in lines[index + 1:index + 5]
                          if entry.strip().startswith("path ")), None)
            if rpath is None:
                raise VerifyError(f"{label} has an unreadable runtime search path.")
            if rpath.startswith("/") and not rpath.startswith(_SYSTEM_ROOTS):
                raise VerifyError(f"{label} has an external absolute runtime search path.")
    for name, path in zip(("debugfs", "e2fsck"), tools):
        _run([str(path), "-V"], f"bundled {name} check")


def _verify_packaged_tls(executable: Path) -> None:
    try:
        with tempfile.TemporaryDirectory(prefix="bsrootgui-tls-check-") as temporary:
            base = Path(temporary)
            home, tmp = base / "home", base / "tmp"
            home.mkdir()
            tmp.mkdir()
            env = {
                "HOME": str(home), "TMPDIR": str(tmp), "TMP": str(tmp), "TEMP": str(tmp),
                "QT_QPA_PLATFORM": "offscreen", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            }
            result = subprocess.run(
                [str(executable), "--verify-packaged-tls"], cwd=str(base), env=env,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=15, check=False,
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise VerifyError("The packaged TLS diagnostic could not complete.") from exc
    if result.returncode:
        raise VerifyError("The packaged TLS diagnostic failed.")


def _read_kiss_receipt(path: Path, root: Path) -> dict:
    try:
        if path.is_symlink() or path.resolve(strict=True).parent != root:
            raise VerifyError("The packaged KISS receipt path is unsafe.")
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > _KISS_RECEIPT_LIMIT:
            raise VerifyError("The packaged KISS receipt is not a bounded regular file.")
        with path.open("rb") as source:
            raw = source.read(_KISS_RECEIPT_LIMIT + 1)
        if len(raw) > _KISS_RECEIPT_LIMIT:
            raise VerifyError("The packaged KISS receipt exceeds its size limit.")
        receipt = json.loads(raw.decode("utf-8"))
    except VerifyError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise VerifyError("The packaged KISS receipt is missing or malformed.") from exc

    if (type(receipt) is not dict
            or set(receipt) != {"schema", "package", "version", "digest", "signer", "bytes"}
            or type(receipt.get("schema")) is not int or receipt["schema"] != 1
            or receipt.get("package") != _KISS_PACKAGE
            or not isinstance(receipt.get("version"), str)
            or not _KISS_VERSION.fullmatch(receipt["version"])
            or not isinstance(receipt.get("digest"), str)
            or not _KISS_DIGEST.fullmatch(receipt["digest"])
            or receipt.get("signer") != _KISS_SIGNER
            or type(receipt.get("bytes")) is not int
            or not 0 < receipt["bytes"] <= _KISS_APK_LIMIT):
        raise VerifyError("The packaged KISS receipt failed identity or size validation.")
    return receipt


def _verify_packaged_kiss(executable: Path) -> dict:
    try:
        with tempfile.TemporaryDirectory(prefix="bsrootgui-live-kiss-") as temporary:
            base = Path(temporary).resolve(strict=True)
            home, tmp = base / "home", base / "tmp"
            home.mkdir(mode=0o700)
            tmp.mkdir(mode=0o700)
            tmp = tmp.resolve(strict=True)
            if stat.S_IMODE(tmp.stat().st_mode) & 0o077:
                raise VerifyError("The packaged KISS checker temp directory is not private.")
            env = {
                "HOME": str(home), "TMPDIR": str(tmp), "TMP": str(tmp), "TEMP": str(tmp),
                "QT_QPA_PLATFORM": "offscreen", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            }
            result = subprocess.run(
                [str(executable), "--verify-packaged-kiss"], cwd=str(tmp), env=env,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=_KISS_CHECK_TIMEOUT, check=False,
            )
            if result.returncode:
                reason = _KISS_FAILURES.get(result.returncode, "runtime failure")
                raise VerifyError(f"Packaged live KISS verification failed: {reason}.")
            return _read_kiss_receipt(tmp / _KISS_RECEIPT, tmp)
    except VerifyError:
        raise
    except subprocess.TimeoutExpired as exc:
        raise VerifyError("Packaged live KISS verification timed out.") from exc
    except OSError as exc:
        raise VerifyError("Packaged live KISS verification could not complete.") from exc


def _read_log(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _launch_smoke(executable: Path) -> None:
    try:
        with tempfile.TemporaryDirectory(prefix="bsrootgui-smoke-") as temporary:
            base = Path(temporary)
            home, tmp = base / "home", base / "tmp"
            home.mkdir()
            tmp.mkdir()
            env = {
                "HOME": str(home), "TMPDIR": str(tmp), "TMP": str(tmp), "TEMP": str(tmp),
                "QT_QPA_PLATFORM": "offscreen", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
                "QT_QPA_FONTDIR": "/System/Library/Fonts/Supplemental",
            }
            app_log, child_log = tmp / "BlueStacksRootGUI.log", base / "startup.log"
            process = None
            try:
                with child_log.open("wb") as output:
                    process = subprocess.Popen(
                        [str(executable)], cwd=str(base), env=env, stdin=subprocess.DEVNULL,
                        stdout=output, stderr=subprocess.STDOUT,
                    )
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        raise VerifyError("The app exited before its startup marker.")
                    log = _read_log(app_log) + _read_log(child_log)
                    if _FATAL_MARKER in log:
                        raise VerifyError("The app logged a fatal startup error.")
                    if _START_MARKER in log:
                        break
                    time.sleep(0.1)
                else:
                    raise VerifyError("The app did not reach its startup marker in time.")
                healthy_until = time.monotonic() + 2
                while time.monotonic() < healthy_until:
                    if process.poll() is not None:
                        raise VerifyError("The app exited immediately after startup.")
                    log = _read_log(app_log) + _read_log(child_log)
                    if _FATAL_MARKER in log:
                        raise VerifyError("The app logged a fatal startup error.")
                    time.sleep(0.1)
            except OSError as exc:
                raise VerifyError("The app could not be launched offscreen.") from exc
            finally:
                if process is not None and process.poll() is None:
                    try:
                        process.terminate()
                    except OSError:
                        pass
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        try:
                            process.kill()
                        except OSError:
                            pass
                        try:
                            process.wait(timeout=2)
                        except subprocess.TimeoutExpired as exc:
                            raise VerifyError("The app smoke-test process could not be stopped.") from exc
    except OSError as exc:
        raise VerifyError("The private smoke-test temporary directory failed.") from exc


def verify(app_path: str, *, live_kiss: bool = False) -> dict | None:
    if platform.system() != "Darwin" or platform.machine().lower() != "arm64":
        raise VerifyError("Run this checker with native Apple Silicon macOS Python.")
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        raise VerifyError("Run this checker as a regular user, not root.")
    if _has_air_install():
        raise VerifyError("Refusing to launch the smoke test on a host with BlueStacks installed.")
    try:
        root = Path(app_path).resolve(strict=True)
    except OSError as exc:
        raise VerifyError("The app bundle path is unavailable.") from exc
    if root.suffix != ".app" or not root.is_dir():
        raise VerifyError("The argument must be an extracted .app bundle.")
    try:
        info = plistlib.loads(_inside(root, root / "Contents" / "Info.plist").read_bytes())
    except (OSError, plistlib.InvalidFileException, ValueError) as exc:
        raise VerifyError("The app Info.plist is missing or invalid.") from exc
    name = info.get("CFBundleExecutable") if isinstance(info, dict) else None
    if (not isinstance(info, dict) or info.get("CFBundleIdentifier") != _BUNDLE_ID
            or name != "BlueStacksRootGUI" or Path(name).name != name):
        raise VerifyError("The app bundle identifier or executable name is invalid.")
    executable = _inside(root, root / "Contents" / "MacOS" / name)
    frameworks = _inside(root, root / "Contents" / "Frameworks")
    _run(["/usr/bin/codesign", "--verify", "--strict", "--deep", str(root)], "code signature check", 30)
    modules = _pyz_modules(executable)
    missing = {"ssl", "urllib.request", "debloat.fdroid", "pgpy", "cryptography"} - modules
    if missing:
        raise VerifyError("The frozen Python archive is missing required TLS or F-Droid modules.")
    _native_checks(root, executable, frameworks)
    _verify_packaged_tls(executable)
    _launch_smoke(executable)
    if live_kiss:
        return _verify_packaged_kiss(executable)
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("app", help="path to the extracted BlueStacksRootGUI.app")
    parser.add_argument(
        "--live-kiss", action="store_true",
        help="download and verify the latest signed KISS release for Android 33 arm64",
    )
    args = parser.parse_args()
    try:
        receipt = verify(args.app, live_kiss=args.live_kiss)
    except VerifyError as exc:
        print(f"macOS app verification failed: {exc}", file=sys.stderr)
        return 1
    if args.live_kiss and receipt is None:
        print("macOS app verification failed: live KISS receipt was not returned.", file=sys.stderr)
        return 1
    print("macOS app verification passed.")
    if receipt is not None:
        print(
            "Packaged automatic KISS download verified: "
            f"{receipt['package']} {receipt['version']}, {receipt['bytes']} bytes, "
            f"APK SHA-256 {receipt['digest']}, signer SHA-256 {receipt['signer']}."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
