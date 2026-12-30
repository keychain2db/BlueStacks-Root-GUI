"""Verify and switch Android Home apps before removing a BlueStacks launcher."""
from __future__ import annotations

import os
import re
import tempfile
import time
from pathlib import Path

from constants import DEBLOAT_HOME_TIMEOUT_S

from . import apk
from .journal import Step
from .model import CATALOG

_HOME_ACTION = "android.intent.action.MAIN"
_HOME_CATEGORY = "android.intent.category.HOME"
_HOME_SETTINGS = "android.settings.HOME_SETTINGS"
_CONSENT_TIMEOUT = DEBLOAT_HOME_TIMEOUT_S
_QUALIFIED_KISS: set[tuple[str, int, tuple[str, ...], str]] = set()
_INSTALLED_BY_US: set[tuple[str, str, str, str]] = set()
_RELEASE = re.compile(r"(?:Windows|Air) [0-9]+(?:\.[0-9]+){1,3}\Z")
_COMPONENT = re.compile(
    r"(?<![A-Za-z0-9_.])([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*)/"
    r"([A-Za-z0-9_.$]+)"
)
_REMOTE_APK = re.compile(r"/[A-Za-z0-9._~=+/-]+\.apk\Z")
_USER = re.compile(r"UserInfo\{(0|[1-9][0-9]{0,9}):[^{}\r\n]*:[0-9a-fA-F]+\}(?:\s+running)?")


class HomeManager:
    """Plan, confirm and recover Home changes using only Android's normal UI."""

    def __init__(self, device, release: str = ""):
        self.device = device
        self.release = release.strip() if isinstance(release, str) else ""
        self._active: Step | None = None

    def _shell(self, command: str) -> str:
        return self.device.shell(command)

    @staticmethod
    def _package_id(value: str) -> bool:
        return bool(apk.PACKAGE_ID.fullmatch(value))

    def _abis(self) -> tuple[str, ...]:
        value = self._shell("getprop ro.product.cpu.abilist")
        if not value:
            value = self._shell("getprop ro.product.cpu.abi")
        values = tuple(sorted({part.strip() for part in value.split(",")
                               if re.fullmatch(r"[A-Za-z0-9_-]+", part.strip())}))
        if not values:
            raise RuntimeError("Cannot verify the Android CPU architecture.")
        return values

    @staticmethod
    def _components(output: str) -> tuple[tuple[str, str], ...]:
        found = []
        for match in _COMPONENT.finditer(output):
            package, activity = match.groups()
            if apk.PACKAGE_ID.fullmatch(package):
                found.append((package, package + "/" + activity))
        return tuple(dict.fromkeys(found))

    def _handlers(self) -> tuple[str, ...]:
        output = self._shell(
            "cmd package query-activities --brief --user 0 "
            "-a android.intent.action.MAIN -c android.intent.category.HOME"
        )
        components = self._components(output)
        if not components:
            raise RuntimeError("Cannot identify the enabled Home apps for Android user 0.")
        return tuple(sorted({package for package, _ in components}))

    def _default(self) -> tuple[str, str]:
        output = self._shell(
            "cmd package resolve-activity --brief --user 0 "
            "-a android.intent.action.MAIN -c android.intent.category.HOME"
        )
        components = self._components(output)
        if len(components) != 1:
            raise RuntimeError("Cannot identify one current default Home app for Android user 0.")
        package, component = components[0]
        if package in ("android", "com.android.internal.app"):
            raise RuntimeError("Android has no verified default Home app. Choose one in Home Settings first.")
        return package, component

    def _observe(self) -> dict:
        if self._shell("am get-current-user") != "0":
            raise RuntimeError("Cleanup is supported only for Android user 0.")
        sdk = getattr(self.device, "sdk", 0)
        if type(sdk) is not int or sdk < 1:
            raise RuntimeError("Verify the Android version before changing Home.")
        abis = self._abis()
        handlers = self._handlers()
        default, component = self._default()
        if default not in handlers:
            raise RuntimeError("The current default is not an enabled Home app.")
        return {"user": 0, "sdk": sdk, "abis": abis, "handlers": handlers,
                "default": default, "component": component}

    def _paths(self, package: str) -> tuple[str, ...]:
        if not self._package_id(package):
            raise ValueError("Invalid Home package identity.")
        listed = self._shell(f"pm list packages --user 0 {package}")
        packages = []
        for line in listed.splitlines():
            line = line.strip()
            if not line:
                continue
            if not line.startswith("package:"):
                raise RuntimeError("Android returned an ambiguous installed-package listing.")
            packages.append(line[len("package:"):])
        if not packages:
            return ()
        if packages != [package]:
            raise RuntimeError("Android returned an ambiguous installed-package listing.")
        output = self._shell(f"pm path --user 0 {package}")
        paths = []
        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue
            if not line.startswith("package:"):
                raise RuntimeError("Android returned an ambiguous installed-package path.")
            path = line[len("package:"):]
            if (not _REMOTE_APK.fullmatch(path)
                    or any(part == ".." for part in path.split("/"))):
                raise RuntimeError("Android returned an unsafe installed-package path.")
            paths.append(path)
        if not paths:
            raise RuntimeError("Android lists the launcher but did not return its APK path.")
        return tuple(paths)

    def _installed(self, package: str) -> bool:
        return bool(self._paths(package))

    def _require_new_package(self, package: str) -> None:
        if self._users() != (0,):
            raise RuntimeError("Installing a launcher requires an instance with only Android user 0.")
        if self._installed(package):
            raise RuntimeError("This launcher is already installed. It will be preserved.")
        # Include uninstalled-for-user records and retained data. Installing a
        # package with the same ID could revive a different, unreviewed identity.
        if self._shell(f"pm list packages -u --user 0 {package}").strip():
            raise RuntimeError("Android retains a package record for this launcher. Choose another Home app.")

    def _installed_digest(self, package: str) -> str:
        paths = self._paths(package)
        if len(paths) != 1 or not paths[0].endswith("/base.apk"):
            raise RuntimeError("The installed launcher APK cannot be identified unambiguously.")
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "installed.apk"
            self.device._run(["pull", paths[0], os.fspath(destination)], timeout=60)
            if not destination.is_file() or destination.is_symlink():
                raise RuntimeError("Android did not return the installed launcher APK.")
            return apk.sha256_file(str(destination))

    def _release_key(self) -> str:
        return self.release if _RELEASE.fullmatch(self.release) else ""

    def _qualification_key(self, sdk: int, abis: tuple[str, ...]):
        release = self._release_key()
        if not release:
            return None
        return (release, sdk, abis, apk.KISS.digest)

    def _qualified(self, sdk: int, abis: tuple[str, ...]) -> bool:
        key = self._qualification_key(sdk, abis)
        return key is not None and key in _QUALIFIED_KISS

    def _install_key(self, package: str, digest: str) -> tuple[str, str, str, str] | None:
        owner = getattr(self.device, "owner", "")
        serial = getattr(self.device, "serial", "")
        if not owner or not serial:
            return None
        return (owner, serial, package, digest)

    def _maybe_qualify_kiss(self, package: str, sdk: int, abis: tuple[str, ...]) -> None:
        if package != apk.KISS.package:
            return
        key = self._qualification_key(sdk, abis)
        if key is None:
            return
        try:
            if self._installed_digest(package) == apk.KISS.digest:
                _QUALIFIED_KISS.add(key)
        except (OSError, RuntimeError, ValueError):
            # Qualification is an optional optimization. A working manually
            # approved Home can proceed without enabling future auto-downloads.
            return

    def plan(self, removing: tuple[str, ...], local_apk: str) -> Step:
        """Freeze the exact cleanup selection and the reviewed replacement source."""
        if type(removing) is not tuple or not removing:
            raise ValueError("Home cleanup needs an immutable, distinct package selection.")
        if (not all(isinstance(name, str) for name in removing)
                or len(set(removing)) != len(removing)):
            raise ValueError("Home cleanup needs an immutable, distinct package selection.")
        if any(name not in CATALOG or not CATALOG[name].home for name in removing):
            raise ValueError("The Home cleanup selection contains an unknown package.")
        if not isinstance(local_apk, str):
            raise ValueError("The reviewed launcher path must be a local file name.")

        observed = self._observe()
        current = observed["default"]
        alternatives = tuple(name for name in observed["handlers"] if name not in removing)
        if current not in removing:
            replacement = current
            source = "existing"
        elif len(alternatives) == 1:
            replacement = alternatives[0]
            source = "existing"
        elif len(alternatives) > 1 and not local_apk:
            raise RuntimeError(
                "Several installed Home apps are available. Choose one in Android Home Settings, then preview again."
            )
        elif local_apk:
            path = Path(local_apk)
            info = apk.inspect_apk(path, observed["sdk"], observed["abis"])
            replacement = info.package
            self._require_new_package(replacement)
            source = "local"
        elif self._qualified(observed["sdk"], observed["abis"]):
            info = apk.KISS
            replacement = info.package
            self._require_new_package(replacement)
            source = "kiss"
        else:
            raise RuntimeError(
                "No installed Home app is available. Select 'Get KISS' and review the local APK first."
            )

        if source == "existing" and not self._paths(replacement):
            raise RuntimeError("The selected installed Home package is unavailable.")
        state = {
            "version": 1,
            "user": 0,
            "removing": removing,
            "handlers": observed["handlers"],
            "default": current,
            "component": observed["component"],
            "sdk": observed["sdk"],
            "abis": observed["abis"],
            "release": self._release_key(),
            "source": source,
            "package": replacement,
            "digest": info.digest if source in ("local", "kiss") else "",
            "signer": info.signer if source in ("local", "kiss") else "",
            "version_name": info.version if source in ("local", "kiss") else "",
        }
        if source == "existing":
            detail = (
                f"Use installed Home {replacement}. Keep {current} until Android confirms "
                "the selected Home opens in the foreground."
            )
        else:
            origin = "reviewed local APK" if source == "local" else "qualified F-Droid KISS APK"
            detail = (
                f"Install {info.package} {info.version} from the {origin}.\n"
                f"Signer SHA-256 {info.signer}\nAPK SHA-256 {info.digest}\n"
                "Select it in Android Home Settings. "
                "Recovery may require guest confirmation again."
            )
        return Step.create("home", replacement, state, detail)

    def _same_preview(self, state: dict) -> dict:
        current = self._observe()
        if (current["user"] != state["user"] or current["sdk"] != state["sdk"]
                or current["abis"] != tuple(state["abis"])
                or current["handlers"] != tuple(state["handlers"])
                or current["default"] != state["default"]
                or current["component"] != state["component"]
                or self._release_key() != state["release"]):
            raise RuntimeError("The Android Home state changed after preview. Review it again.")
        return current

    def _foreground(self) -> str:
        output = self._shell("dumpsys activity activities")
        resumed_lines = [line for line in output.splitlines()
                         if re.search(r"(?:mResumedActivity|topResumedActivity|ResumedActivity)\s*[:=]",
                                      line, re.IGNORECASE)]
        if len(resumed_lines) != 1:
            raise RuntimeError("Cannot verify which Home app is in the foreground.")
        components = self._components(resumed_lines[0])
        if len(components) != 1:
            raise RuntimeError("Cannot verify which Home app is in the foreground.")
        return components[0][0]

    def _open_settings(self) -> None:
        # Android owns the user choice and consent. Never assign a preferred
        # activity or role from adb.
        self._shell("am start -a android.settings.HOME_SETTINGS")

    def _open_home(self) -> None:
        # Resolve the normal HOME intent so Android applies the user's choice.
        self._shell("am start -a android.intent.action.MAIN -c android.intent.category.HOME")

    def _wait_for_home(self, package: str, *, timeout: int | None = None) -> None:
        if timeout is None:
            timeout = _CONSENT_TIMEOUT
        deadline = time.monotonic() + timeout
        opened = False
        while True:
            current = self._observe()
            if current["default"] == package and package in current["handlers"]:
                if not opened:
                    self._open_home()
                    opened = True
                if self._foreground() == package:
                    self._maybe_qualify_kiss(package, current["sdk"], current["abis"])
                    return
            if time.monotonic() >= deadline:
                raise RuntimeError(
                    "Android did not confirm the requested Home in the foreground. "
                    "The prior Home remains installed; recovery may require guest confirmation again."
                )
            time.sleep(1)

    def _validate_step(self, step: Step) -> dict:
        if step.kind != "home":
            raise ValueError("This is not a Home recovery step.")
        state = step.snapshot()
        required = ("version", "user", "removing", "handlers", "default", "component",
                    "sdk", "abis", "release", "source", "package", "digest", "signer",
                    "version_name")
        if (set(state) != set(required) or type(state["version"]) is not int
                or state["version"] != 1 or type(state["user"]) is not int or state["user"] != 0
                or state["source"] not in ("existing", "local", "kiss")
                or not self._package_id(state["package"]) or step.target != state["package"]
                or not isinstance(state["removing"], list)
                or not state["removing"]
                or not all(isinstance(name, str) for name in state["removing"])
                or len(set(state["removing"])) != len(state["removing"])
                or not isinstance(state["handlers"], list) or not state["handlers"]
                or not all(self._package_id(name) for name in state["handlers"])
                or len(set(state["handlers"])) != len(state["handlers"])
                or not isinstance(state["default"], str)
                or not self._package_id(state["default"])
                or state["default"] not in state["handlers"]
                or not isinstance(state["component"], str)
                or type(state["sdk"]) is not int or state["sdk"] < 1
                or not isinstance(state["abis"], list) or not state["abis"]
                or not all(isinstance(abi, str) and re.fullmatch(r"[A-Za-z0-9_-]+", abi)
                           for abi in state["abis"])
                or not isinstance(state["release"], str)
                or (state["release"] and not _RELEASE.fullmatch(state["release"]))
                or not all(isinstance(state[name], str)
                           for name in ("digest", "signer", "version_name"))
                or any(name not in CATALOG or not CATALOG[name].home
                       for name in state["removing"])):
            raise ValueError("Invalid Home recovery record.")
        if (source := state["source"]) in ("local", "kiss"):
            if (not re.fullmatch(r"[0-9a-f]{64}", state["digest"])
                    or not re.fullmatch(r"[0-9a-f]{64}", state["signer"])
                    or not state["version_name"]):
                raise ValueError("Invalid launcher identity in Home recovery record.")
            if source == "kiss" and (
                    state["package"] != apk.KISS.package
                    or state["digest"] != apk.KISS.digest
                    or state["signer"] != apk.KISS.signer):
                raise ValueError("Invalid pinned KISS identity in Home recovery record.")
        elif any(state[name] for name in ("digest", "signer", "version_name")):
            raise ValueError("Installed Home records must not claim reviewed APK bytes.")
        elif state["package"] not in state["handlers"]:
            raise ValueError("The installed Home is missing from its reviewed handlers.")
        return state

    def apply(self, step: Step, local_apk: str = "") -> None:
        """Install only reviewed bytes, then wait for a user-selected working Home."""
        state = self._validate_step(step)
        observed = self._same_preview(state)
        package, source = state["package"], state["source"]
        if source == "existing":
            if package not in observed["handlers"] or not self._paths(package):
                raise RuntimeError("The selected installed Home is no longer available.")
        elif source == "local":
            if not isinstance(local_apk, str) or not local_apk:
                raise RuntimeError("The reviewed local launcher file is no longer available.")
            path = Path(local_apk)
            info = apk.inspect_apk(path, observed["sdk"], observed["abis"])
            if (info.package, info.digest, info.signer, info.version) != (
                    package, state["digest"], state["signer"], state["version_name"]):
                raise RuntimeError("The local launcher changed. Review it again.")
            with apk.verified_copy(path, state["digest"]) as staged:
                self._same_preview(state)
                self._require_new_package(package)
                self.device.install(staged)
        else:
            key = self._qualification_key(observed["sdk"], observed["abis"])
            if key is None or key not in _QUALIFIED_KISS:
                raise RuntimeError("Automatic KISS installation is not qualified for this BlueStacks release.")
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "kiss.apk"
                apk.download_kiss(path)
                info = apk.inspect_apk(path, observed["sdk"], observed["abis"])
                if info != apk.KISS:
                    raise RuntimeError("The downloaded KISS launcher does not match the pinned release.")
                with apk.verified_copy(path, state["digest"]) as staged:
                    self._same_preview(state)
                    self._require_new_package(package)
                    self.device.install(staged)

        if source in ("local", "kiss"):
            after_install = self._observe()
            if (after_install["default"] != state["default"]
                    or package not in after_install["handlers"]
                    or self._installed_digest(package) != state["digest"]):
                raise RuntimeError(
                    "The installed launcher did not match the reviewed Home package. "
                    "The original default is preserved and recovery may require guest confirmation again."
                )
            install_key = self._install_key(package, state["digest"])
            if install_key is not None:
                _INSTALLED_BY_US.add(install_key)
        if state["default"] != package:
            self._open_settings()
        self._wait_for_home(package)
        self._active = step

    def guard(self, package_name: str) -> None:
        """Recheck the selected replacement immediately before each Home removal."""
        if not self._active:
            raise RuntimeError("Verify the replacement Home before changing the original.")
        state = self._validate_step(self._active)
        if package_name not in state["removing"]:
            raise RuntimeError("The Home cleanup selection changed.")
        current = self._observe()
        if (current["default"] != state["package"] or current["default"] in state["removing"]
                or current["default"] not in current["handlers"]
                or self._foreground() != current["default"]):
            raise RuntimeError("A non-target Home is not verified in the foreground; cleanup stopped.")
        self._maybe_qualify_kiss(current["default"], current["sdk"], current["abis"])

    def _users(self) -> tuple[int, ...]:
        # A partial second row must never be mistaken for a single-user device.
        rows = [line.strip() for line in self._shell("pm list users").splitlines() if line.strip()]
        ambiguous = "Android user scope is ambiguous. No launcher will be installed or removed."
        if len(rows) < 2 or rows[0] != "Users:":
            raise RuntimeError(ambiguous)
        users = set()
        for row in rows[1:]:
            match = _USER.fullmatch(row)
            if not match or int(match[1]) in users:
                raise RuntimeError(ambiguous)
            users.add(int(match[1]))
        return tuple(sorted(users))

    def _remove_new_launcher(self, state: dict) -> None:
        if state["source"] not in ("local", "kiss"):
            return
        install_key = self._install_key(state["package"], state["digest"])
        if not self._installed(state["package"]):
            if install_key is not None:
                _INSTALLED_BY_US.discard(install_key)
            return
        if install_key is None or install_key not in _INSTALLED_BY_US:
            raise RuntimeError(
                "The exact launcher is installed, but this process cannot prove it added the app. "
                "It was left installed for review."
            )
        current = self._observe()
        if current["default"] == state["package"]:
            raise RuntimeError("The replacement is still the default; it was left installed for recovery.")
        if self._installed_digest(state["package"]) != state["digest"]:
            raise RuntimeError("The installed launcher digest is ambiguous; it was left installed.")
        if self._users() != (0,):
            raise RuntimeError("Other Android users may share this launcher; it was left installed.")
        result = self.device.uninstall_new(state["package"])
        if "Success" not in result.splitlines() or self._installed(state["package"]):
            raise RuntimeError("The newly installed launcher could not be safely removed.")
        _INSTALLED_BY_US.discard(install_key)

    def restore(self, step: Step) -> None:
        """Idempotently restore the prior working Home and remove only exact new bytes."""
        state = self._validate_step(step)
        current = self._observe()
        original = state["default"]
        if current["default"] != original:
            if original not in current["handlers"] or not self._paths(original):
                raise RuntimeError("The prior Home is unavailable; keep the new Home and recover Android first.")
            self._open_settings()
        self._wait_for_home(original)
        self._remove_new_launcher(state)
        if self._active == step:
            self._active = None
