"""A single BlueStacks ADB transport. Never fall back to another connected device."""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import shlex
import socket
import subprocess
import tempfile
from pathlib import Path
from typing import Callable

import adb_handler

from .apk import PACKAGE_ID, protected_package
from payload_fetch import sha256_file

_COMPONENT = re.compile(
    r"(?<![A-Za-z0-9_.])([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*)/"
    r"([A-Za-z0-9_.$]+)"
)
_REMOTE_APK = re.compile(r"/[A-Za-z0-9._~=+/-]+\.apk\Z")


class ConnectionRequired(RuntimeError):
    """Explicit preparation is required before a read-only preview can continue."""


class AccessRequired(RuntimeError):
    """Waiting longer for boot will not fix refused root or read-only storage."""


class Device:
    def __init__(self, adb: Path, port: int, binding: Callable[[], str]):
        if not 1024 <= port <= 65535:
            raise ValueError("Invalid BlueStacks ADB port.")
        self.adb = str(adb)
        self.serial = f"127.0.0.1:{port}"
        self.binding = binding
        self.owner = binding()
        if not self.owner:
            raise RuntimeError("Cannot verify the running player and its ADB port.")
        self.sdk = 0
        self.boot = ""
        self.root_available = False
        self._direct = False

    def _run(self, args: list[str], timeout: int = 60, *, connect: bool = False,
             payload: bytes | None = None) -> str:
        if self.binding() != self.owner:
            raise RuntimeError("The selected player or its ADB port changed. Preview again.")
        cmd = [self.adb, "-H", "127.0.0.1", "-P", "5037"]
        if not connect:
            cmd.extend(("-s", self.serial))
        try:
            if payload is None:
                result = adb_handler._run(cmd + args, timeout=timeout)
                output = result.stdout
            else:
                # Binary input keeps shell programs LF-only on Windows.
                result = subprocess.run(cmd + args, input=payload, capture_output=True,
                                        timeout=timeout, creationflags=adb_handler._NO_WINDOW)
                output = result.stdout.decode("utf-8", errors="replace")
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError("BlueStacks ADB is unavailable or timed out.") from exc
        if args[0] == "install":
            # HD-Adb 1.0.36 can write the package-manager result to stderr.
            # Bound diagnostics to recognized Android codes. Never print paths
            # or trust a transfer-progress line as proof of installation.
            output += "\n" + (result.stderr or "")
            failure = re.search(r"\bINSTALL_(?:FAILED|PARSE_FAILED)_[A-Z0-9_]+\b", output)
            if failure:
                code = failure.group()
                advice = {
                    "INSTALL_FAILED_INSUFFICIENT_STORAGE": "Free space on the player and retry.",
                    "INSTALL_FAILED_USER_RESTRICTED": "Check the Android install prompt or policy.",
                    "INSTALL_FAILED_ALREADY_EXISTS": "The app is already present. Preview again.",
                    "INSTALL_FAILED_NO_MATCHING_ABIS": "Select a compatible launcher for this CPU.",
                    "INSTALL_FAILED_OLDER_SDK": "Select a launcher that supports this Android version.",
                    "INSTALL_FAILED_UPDATE_INCOMPATIBLE": "Keep the installed app and review its signer.",
                }.get(code, "Review the launcher and the Android installation prompt.")
                raise RuntimeError(f"Android rejected the installation ({code}). {advice}")
            if result.returncode or re.search(r"(?im)^\s*(?:failure|error)\b", output):
                raise RuntimeError("Android rejected the installation. Check storage and install permissions.")
        if result.returncode:
            raise RuntimeError("The selected ADB transport did not complete the operation.")
        return output.replace("\r\n", "\n").strip()

    def connect(self) -> None:
        """The sole connect path. A caller must already have approved preparation."""
        self._run(["connect", self.serial], connect=True)
        if self._run(["get-state"]) != "device":
            raise RuntimeError("Allow ADB access on this instance and retry.")

    def connected(self) -> bool:
        # Avoid triggering ADB's automatic server startup in a dry run.
        try:
            with socket.create_connection(("127.0.0.1", 5037), timeout=1):
                pass
        except OSError:
            return False
        try:
            return self._run(["get-state"]) == "device"
        except RuntimeError:
            return False

    def _shell(self, script: str, root: bool) -> str:
        marker = "__cleanup_" + secrets.token_hex(12)
        guard = ""
        if self.boot:
            guard = ('[ "$(cat /proc/sys/kernel/random/boot_id)" = '
                     + shlex.quote(self.boot) + ' ] || exit 125\n')
        # Older adb versions can return zero even when a remote command failed.
        # Require a fresh completion line written *after* the remote script exits.
        wrapped = (guard + "(\n" + script + "\n)\nrc=$?\n"
                   + "printf '\\n" + marker + ":%s\\n' \"$rc\"")
        elevated = root and not self._direct
        command = ("su -c " if elevated else "sh -c ") + shlex.quote(wrapped)
        if len(command.encode("utf-8")) <= 2048:
            output = self._run(["shell", command], timeout=180)
        else:
            # The guest inventory can exceed both ADB service-string and Windows
            # command-line limits. Stream it without creating a file on the guest.
            # Define the function before invoking it so truncation during transfer
            # cannot accidentally execute a partially received program.
            program = "run_reviewed() {\n" + wrapped + "\n}\nrun_reviewed\n"
            interpreter = "su -c 'sh -s'" if elevated else "sh -s"
            output = self._run(["shell", "-T", interpreter], timeout=180,
                               payload=program.encode("utf-8"))
        lines = output.splitlines()
        if not lines or lines[-1] != marker + ":0":
            raise RuntimeError("Android could not verify the operation. Check access and device state.")
        return "\n".join(lines[:-1]).strip()

    def shell(self, script: str) -> str:
        """Run an internal read or package-manager request as the ADB shell user."""
        return self._shell(script, False)

    def root(self, script: str) -> str:
        """Use only root access already granted on this emulator."""
        if not self.boot or not self.sdk or not self.root_available:
            raise RuntimeError("Verify Android and root access before cleanup.")
        return self._shell(script, True)

    def probe(self, *, require_root: bool = True) -> str:
        """Verify this transport and boot, with optional elevated cleanup checks."""
        if not self.connected():
            raise ConnectionRequired("Connect the selected instance to its bundled ADB.")
        if self.shell("getprop sys.boot_completed") != "1":
            raise RuntimeError("Wait for Android to finish starting and preview again.")
        sdk = self.shell("getprop ro.build.version.sdk")
        if not re.fullmatch(r"[1-9][0-9]{0,2}", sdk):
            raise RuntimeError("Cannot determine this Android API level.")
        boot = self.shell("cat /proc/sys/kernel/random/boot_id")
        if not re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", boot):
            raise RuntimeError("Cannot verify this Android boot session.")
        self._direct = self.shell("id -u") == "0"
        self.sdk, self.boot = int(sdk), boot
        self.root_available = False
        if not require_root:
            return hashlib.sha256(f"{self.owner}:{self.serial}:{sdk}:{boot}".encode()).hexdigest()
        try:
            uid = self._shell("id -u", True)
        except RuntimeError as exc:
            raise AccessRequired("Cannot verify root access. Check the root prompt on this instance.") from exc
        if uid != "0":
            raise AccessRequired("Verified Android root access is required.")
        if self._shell("test -w /data && echo writable || echo locked", True) != "writable":
            raise AccessRequired("Android app storage is read-only.")
        self.root_available = True
        return hashlib.sha256(f"{self.owner}:{self.serial}:{sdk}:{boot}".encode()).hexdigest()

    def _verify_package_actions(self) -> None:
        """Bind normal package-manager work to user 0 and the reviewed boot."""
        if not self.boot or not self.sdk:
            raise RuntimeError("Verify Android before changing launcher packages.")
        if not self.connected():
            raise ConnectionRequired("The selected Android transport is no longer connected.")
        if self.shell("cat /proc/sys/kernel/random/boot_id") != self.boot:
            raise RuntimeError("Android restarted after preview. Review it again.")
        if self.shell("am get-current-user") != "0":
            raise RuntimeError("Launcher package changes require Android user 0.")

    def install(self, path: Path, expected_digest: str) -> None:
        if (not self.boot or not path.is_absolute() or not path.is_file() or path.is_symlink()
                or not isinstance(expected_digest, str)
                or not re.fullmatch(r"[0-9a-f]{64}", expected_digest)
                or sha256_file(str(path)) != expected_digest):
            raise RuntimeError("Verify the device and launcher file before installing.")
        self._verify_package_actions()
        if sha256_file(str(path)) != expected_digest:
            raise RuntimeError("The reviewed launcher bytes changed before installation.")
        # Omit ADB's replace flag. If this package appeared after preview,
        # Android must reject the install instead of replacing it.
        result = self._run(["install", "--user", "0", os.fspath(path)], timeout=180)
        if not any(line.strip() == "Success" for line in result.splitlines()):
            raise RuntimeError("Android did not confirm installation. Check the installed apps and preview again.")

    def _installed_package_digest(self, package: str) -> str:
        listed = self.shell(f"pm list packages --user 0 {package}")
        if listed.splitlines() != [f"package:{package}"]:
            raise RuntimeError("The new launcher package is no longer unambiguous.")
        paths = []
        for line in self.shell(f"pm path --user 0 {package}").splitlines():
            if not line.startswith("package:"):
                raise RuntimeError("Android returned an ambiguous launcher APK path.")
            path = line[len("package:"):]
            if (not _REMOTE_APK.fullmatch(path) or any(part == ".." for part in path.split("/"))):
                raise RuntimeError("Android returned an unsafe launcher APK path.")
            paths.append(path)
        if len(paths) != 1 or not paths[0].endswith("/base.apk"):
            raise RuntimeError("The new launcher APK cannot be identified unambiguously.")
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "launcher.apk"
            self._run(["pull", paths[0], os.fspath(destination)], timeout=60)
            if not destination.is_file() or destination.is_symlink():
                raise RuntimeError("Android did not return the installed launcher APK.")
            return sha256_file(str(destination))

    @staticmethod
    def _component_packages(output: str) -> tuple[str, ...]:
        return tuple(dict.fromkeys(match.group(1) for match in _COMPONENT.finditer(output)))

    def _verify_safe_home(self, package: str, removing: str) -> None:
        if (not isinstance(package, str) or not PACKAGE_ID.fullmatch(package)
                or package == removing):
            raise RuntimeError("A working non-replacement Home is required before rollback.")
        if self.shell("am get-current-user") != "0":
            raise RuntimeError("Rollback requires Android user 0.")
        args = "-a android.intent.action.MAIN -c android.intent.category.HOME"
        resolved = self.shell(f"cmd package resolve-activity --brief --user 0 {args}")
        handlers = self.shell(f"cmd package query-activities --brief --user 0 {args}")
        if (set(self._component_packages(resolved)) != {package}
                or package not in self._component_packages(handlers)):
            raise RuntimeError("A working non-replacement default Home is not verified before rollback.")
        output = self.shell("dumpsys activity activities")
        resumed = [line for line in output.splitlines()
                   if re.search(r"(?:mResumedActivity|topResumedActivity|ResumedActivity)\s*[:=]",
                                line, re.IGNORECASE)]
        if len(resumed) != 1 or set(self._component_packages(resumed[0])) != {package}:
            raise RuntimeError("A working non-replacement Home is not in the foreground before rollback.")

    def uninstall_new(self, package: str, *, expected_digest: str, safe_home: str) -> str:
        """Remove only the exact reviewed app while another Home is working."""
        if not PACKAGE_ID.fullmatch(package) or protected_package(package):
            raise ValueError("Cannot remove a protected or invalid package.")
        if not isinstance(expected_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_digest):
            raise ValueError("Rollback needs a valid reviewed APK digest.")
        self._verify_package_actions()
        if self._installed_package_digest(package) != expected_digest:
            raise RuntimeError("The launcher APK changed before rollback. It was left installed.")
        # Recheck boot, user and Home after the host-side pull/hash,
        # immediately before the scoped package-manager request.
        self._verify_package_actions()
        self._verify_safe_home(safe_home, package)
        return self.shell(f"pm uninstall --user 0 {package}")

    def power_off(self) -> None:
        # A real shutdown usually drops the transport before a completion line.
        # The platform must also independently verify that the player exited.
        try:
            self.root("reboot -p")
        except RuntimeError:
            if self.connected():
                raise
