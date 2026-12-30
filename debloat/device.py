"""A single BlueStacks ADB transport. Never fall back to another connected device."""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import shlex
import socket
import subprocess
from pathlib import Path
from typing import Callable

import adb_handler

from .apk import PACKAGE_ID, protected_package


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
        if not self.boot or not self.sdk:
            raise RuntimeError("Verify Android and root access before cleanup.")
        return self._shell(script, True)

    def probe(self) -> str:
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
        try:
            uid = self._shell("id -u", True)
        except RuntimeError as exc:
            raise AccessRequired("Cannot verify root access. Check the root prompt on this instance.") from exc
        if uid != "0":
            raise AccessRequired("Verified Android root access is required.")
        if self._shell("test -w /data && echo writable || echo locked", True) != "writable":
            raise AccessRequired("Android app storage is read-only.")
        self.sdk, self.boot = int(sdk), boot
        return hashlib.sha256(f"{self.owner}:{self.serial}:{sdk}:{boot}".encode()).hexdigest()

    def install(self, path: Path) -> None:
        if not self.boot or not path.is_absolute() or not path.is_file() or path.is_symlink():
            raise RuntimeError("Verify the device and launcher file before installing.")
        self.root("true")
        # Android can default to replacement and installation for all users.
        # Fail closed if this Android version cannot honor the explicit scope.
        result = self._run(["install", "-R", "--user", "0", os.fspath(path)], timeout=180)
        if "Success" not in result.splitlines():
            raise RuntimeError("Android did not accept the launcher installation.")

    def uninstall_new(self, package: str) -> str:
        """Rollback only. The Home manager also verifies the new APK digest and user scope."""
        if not PACKAGE_ID.fullmatch(package) or protected_package(package):
            raise ValueError("Cannot remove a protected or invalid package.")
        self.root("true")
        return self._run(["uninstall", "--user", "0", package], timeout=180)

    def power_off(self) -> None:
        # A real shutdown usually drops the transport before a completion line.
        # The platform must also independently verify that the player exited.
        try:
            self.root("reboot -p")
        except RuntimeError:
            if self.connected():
                raise
