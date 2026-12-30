"""Verify and switch Android Home apps before removing a BlueStacks launcher."""
from __future__ import annotations

import os
import re
import tempfile
import time
from pathlib import Path

from constants import DEBLOAT_HOME_TIMEOUT_S

from . import apk, launcher3
from .journal import Step
from .model import CATALOG, LAUNCHER3

_HOME_ACTION = "android.intent.action.MAIN"
_HOME_CATEGORY = "android.intent.category.HOME"
_HOME_SETTINGS = "android.settings.HOME_SETTINGS"
_CONSENT_TIMEOUT = DEBLOAT_HOME_TIMEOUT_S
_INSTALLED_BY_US: set[tuple[str, str, str, str]] = set()
_RELEASE = re.compile(r"(?:Windows|Air) [0-9]+(?:\.[0-9]+){1,3}\Z")
_COMPONENT = re.compile(
    r"(?<![A-Za-z0-9_.])([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*)/"
    r"([A-Za-z0-9_.$]+)"
)
_REMOTE_APK = re.compile(r"/[A-Za-z0-9._~=+/-]+\.apk\Z")
_USER = re.compile(r"UserInfo\{(0|[1-9][0-9]{0,9}):[^{}\r\n]*:[0-9a-fA-F]+\}(?:\s+running)?")


class _ForegroundPending(RuntimeError):
    """The activity switch is still in progress."""


class RetainedLauncher(RuntimeError):
    """The prior Home works again. A separate app must remain installed."""


class HomeManager:
    """Plan, confirm and recover Home changes with Android's supported interfaces."""

    def __init__(self, device, release: str = "", *, progress=None, cancelled=None):
        self.device = device
        self.release = release.strip() if isinstance(release, str) else ""
        self.progress = progress if callable(progress) else None
        self.cancelled = cancelled if callable(cancelled) else None
        self._active: Step | None = None

    def _report(self, message: str) -> None:
        if self.progress is not None:
            self.progress(message)

    def _check_cancelled(self) -> None:
        if self.cancelled is not None and self.cancelled():
            raise RuntimeError("Home setup was canceled. No unreviewed launcher was installed.")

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

    @staticmethod
    def _eligible(package: str, component: str) -> bool:
        # Android exposes Settings' direct-boot FallbackHome in the same
        # query as real launchers. It cannot serve as a replacement Home.
        return (package not in {"android", "com.android.settings", "com.android.internal.app"}
                and not component.rsplit("/", 1)[-1].endswith(".FallbackHome"))

    def _handlers(self) -> tuple[str, ...]:
        output = self._shell(
            "cmd package query-activities --brief --user 0 "
            "-a android.intent.action.MAIN -c android.intent.category.HOME"
        )
        components = [(name, component) for name, component in self._components(output)
                      if self._eligible(name, component)]
        if not components:
            raise RuntimeError("Cannot identify the enabled Home apps for Android user 0.")
        return tuple(sorted({package for package, _ in components}))

    def _handler_components(self) -> dict[str, str]:
        output = self._shell(
            "cmd package query-activities --brief --user 0 "
            "-a android.intent.action.MAIN -c android.intent.category.HOME"
        )
        components = self._components(output)
        result = {}
        for package, component in components:
            if not self._eligible(package, component):
                continue
            if package in result and result[package] != component:
                raise RuntimeError("An installed Home app exposes ambiguous default activities.")
            result[package] = component
        return result

    def _default(self, *, allow_chooser: bool = False) -> tuple[str, str]:
        output = self._shell(
            "cmd package resolve-activity --brief --user 0 "
            "-a android.intent.action.MAIN -c android.intent.category.HOME"
        )
        # Installing a second handler can temporarily replace an implicit
        # default with the framework chooser. Never treat it as a launcher.
        raw = [match.group(0) for match in _COMPONENT.finditer(output)]
        if (allow_chooser and len(raw) == 1 and raw[0] in {
                "android/com.android.internal.app.ResolverActivity", "android/.ResolverActivity",
                "com.android.internal.app/.ResolverActivity"}):
            return "", ""
        components = self._components(output)
        if len(raw) != 1 or len(components) != 1:
            raise RuntimeError("Cannot identify one current default Home app for Android user 0.")
        package, component = components[0]
        if not self._eligible(package, component):
            raise RuntimeError("Android has no verified default Home app. Choose one in Home Settings first.")
        return package, component

    def _observe(self, *, allow_chooser: bool = False) -> dict:
        if self._shell("am get-current-user") != "0":
            raise RuntimeError("Cleanup is supported only for Android user 0.")
        sdk = getattr(self.device, "sdk", 0)
        if type(sdk) is not int or sdk < 1:
            raise RuntimeError("Verify the Android version before changing Home.")
        abis = self._abis()
        handlers = self._handlers()
        default, component = self._default(allow_chooser=allow_chooser)
        if default not in handlers and not (allow_chooser and not default):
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

    def _install_key(self, package: str, digest: str) -> tuple[str, str, str, str] | None:
        owner = getattr(self.device, "owner", "")
        serial = getattr(self.device, "serial", "")
        if not owner or not serial:
            return None
        return (owner, serial, package, digest)

    @staticmethod
    def _is_stock_home(package: str) -> bool:
        return (package.startswith(("com.bluestacks.", "com.uncube.", "gg.now.", "com.android.launcher"))
                or (package in CATALOG and CATALOG[package].home))

    @staticmethod
    def _same_apk(left, right) -> bool:
        return left == right

    def plan(self, removing: tuple[str, ...], local_apk: str, auto_kiss: bool = False,
             *, disable_launcher3: bool = False) -> Step | None:
        """Freeze the exact cleanup selection and the reviewed replacement source."""
        if type(auto_kiss) is not bool:
            raise ValueError("Automatic KISS selection must be an explicit boolean choice.")
        if type(removing) is not tuple or (not removing and not auto_kiss and not local_apk):
            raise ValueError("Home cleanup needs an immutable selection or explicit automatic Home setup.")
        if (not all(isinstance(name, str) for name in removing)
                or len(set(removing)) != len(removing)):
            raise ValueError("Home cleanup needs an immutable, distinct package selection.")
        if any(name not in CATALOG or not CATALOG[name].home for name in removing):
            raise ValueError("The Home cleanup selection contains an unknown package.")
        if not isinstance(local_apk, str):
            raise ValueError("The reviewed launcher path must be a local file name.")

        if type(disable_launcher3) is not bool or (disable_launcher3 and (
                LAUNCHER3 in removing or not (auto_kiss or local_apk))):
            raise ValueError("Choose either a reversible Launcher 3 change or physical removal.")
        observed = self._observe()
        current = observed["default"]
        stock = None
        if disable_launcher3 and current == LAUNCHER3:
            stock = launcher3.preview(self)
            removing = (*removing, LAUNCHER3)
        alternatives = tuple(name for name in observed["handlers"] if name not in removing)
        components = self._handler_components()
        info = None
        auto_setup = not removing

        if auto_setup and not self._is_stock_home(current):
            # A working third-party default already satisfies this request.
            try:
                if self._foreground() == current:
                    return None
            except RuntimeError:
                pass

        if current not in removing and not ((auto_kiss or auto_setup) and self._is_stock_home(current)):
            replacement = current
            source = "existing"
        elif local_apk:
            path = Path(local_apk)
            info = apk.inspect_apk(path, observed["sdk"], observed["abis"])
            replacement = info.package
            self._require_new_package(replacement)
            source = "local"
        elif auto_kiss:
            kiss = apk.KISS.package
            if kiss in alternatives:
                replacement, source = kiss, "existing"
            elif self._installed(kiss):
                raise RuntimeError(
                    "KISS is installed but is not an enabled Home app. Choose a Home in Android Home Settings."
                )
            else:
                self._check_cancelled()
                self._report("Checking the latest verified KISS release")
                info = apk.latest_kiss(observed["sdk"], observed["abis"],
                                       progress=self.progress, cancelled=self.cancelled)
                if (info.package != kiss or info.signer != apk.KISS.signer
                        or not re.fullmatch(r"[0-9a-f]{64}", info.digest)
                        or not info.version or info.min_sdk > observed["sdk"]
                        or (info.max_sdk is not None and info.max_sdk < observed["sdk"])
                        or (info.abis and set(info.abis).isdisjoint(observed["abis"]))):
                    raise RuntimeError("The latest KISS metadata is not a compatible verified release.")
                replacement = info.package
                self._require_new_package(replacement)
                source = "kiss"
        elif len(alternatives) == 1:
            replacement = alternatives[0]
            source = "existing"
        elif len(alternatives) > 1:
            raise RuntimeError(
                "Several installed Home apps are available. Choose one in Android Home Settings, then preview again."
            )
        else:
            raise RuntimeError(
                "No installed Home app is available. Select 'Get KISS' and review the local APK first."
            )

        if source == "existing" and not self._paths(replacement):
            raise RuntimeError("The selected installed Home package is unavailable.")
        replacement_component = components.get(replacement, "") if source == "existing" else ""
        if source == "existing" and not replacement_component:
            raise RuntimeError("The selected installed Home has no unambiguous HOME activity.")
        state = {
            "version": 1,
            "user": 0,
            "removing": removing,
            "handlers": observed["handlers"],
            "default": current,
            "component": observed["component"],
            "replacement_component": replacement_component,
            "sdk": observed["sdk"],
            "abis": observed["abis"],
            "release": self._release_key(),
            "source": source,
            "package": replacement,
            "digest": info.digest if source in ("local", "kiss") else "",
            "signer": info.signer if source in ("local", "kiss") else "",
            "version_name": info.version if source in ("local", "kiss") else "",
            "auto_kiss": auto_kiss,
        }
        if source == "existing":
            detail = (
                f"Use installed Home {replacement}. Keep {current} until Android confirms "
                "the selected Home opens in the foreground."
            )
        else:
            origin = "reviewed local APK" if source == "local" else "latest verified F-Droid KISS APK"
            detail = (
                f"Install {info.package} {info.version} from the {origin}.\n"
                f"Signer SHA-256 {info.signer}\nAPK SHA-256 {info.digest}\n"
                "Android will try to set this Home as the user 0 default. If Android declines, "
                "Home Settings will open for manual selection. Recovery may require guest confirmation again."
            )
        if source == "existing":
            detail += " Android will use the supported Home assignment command when allowed, then verify it in the foreground."
        if stock is not None:
            state["launcher3"] = stock
            detail += (
                "\nAfter the new Home opens and stays selected, disable com.uncube.launcher3 "
                "for Android user 0 to keep BlueStacks from resetting Home on restart. "
                "Keep its APK and data. Restore backup will re-enable it and restore the prior Home."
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
        if not resumed_lines:
            raise _ForegroundPending("Android is still switching foreground activities.")
        if len(resumed_lines) != 1:
            raise RuntimeError("Cannot verify which Home app is in the foreground.")
        components = self._components(resumed_lines[0])
        if len(components) != 1:
            raise RuntimeError("Cannot verify which Home app is in the foreground.")
        return components[0][0]

    def _open_settings(self) -> None:
        self._shell("am start --user 0 -a android.settings.HOME_SETTINGS")

    def _open_home(self) -> None:
        self._shell("am start --user 0 -a android.intent.action.MAIN -c android.intent.category.HOME")

    def _assign_home(self, package: str, component: str, expected_current: str) -> None:
        """Use Android's package-manager Home assignment, with native UI fallback."""
        current = self._observe(allow_chooser=not expected_current)["default"]
        if current == package:
            return
        if current != expected_current:
            raise RuntimeError("The default Home changed after preview. Review the new choice again.")
        if self._handler_components().get(package) != component:
            raise RuntimeError("The selected Home activity changed after preview.")
        try:
            self._report("Asking Android to set the user 0 default Home")
            self._shell(f"cmd package set-home-activity --user 0 {component}")
        except RuntimeError:
            # A device policy may reject the supported command. Fall back only
            # while the prior choice remains, so an external change is preserved.
            after = self._observe(allow_chooser=not expected_current)["default"]
            if after == package:
                return
            if after != expected_current:
                raise RuntimeError("The default Home changed during assignment. Review it again.")
            self._open_settings()
            return
        after = self._observe(allow_chooser=not expected_current)["default"]
        if after == package:
            return
        if after != expected_current:
            raise RuntimeError("The default Home changed during assignment. Review it again.")
        self._open_settings()

    def _wait_for_home(self, package: str, *, timeout: int | None = None) -> None:
        if timeout is None:
            timeout = _CONSENT_TIMEOUT
        deadline = time.monotonic() + timeout
        opened = False
        while True:
            current = self._observe(allow_chooser=True)
            if current["default"] == package and package in current["handlers"]:
                if not opened:
                    self._open_home()
                    opened = True
                repeated = self._observe()
                try:
                    if (repeated["default"] == package and package in repeated["handlers"]
                            and self._foreground() == package
                            and self._observe()["default"] == package
                            and self._foreground() == package):
                        return
                except _ForegroundPending:
                    pass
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
        required = {"version", "user", "removing", "handlers", "default", "component",
                    "sdk", "abis", "release", "source", "package", "digest", "signer",
                    "version_name"}
        legacy_keys = required
        current_keys = required | {"replacement_component", "auto_kiss"}
        if "launcher3" in state:
            launcher3.validate(state["launcher3"])
            if (not isinstance(state.get("removing"), list) or LAUNCHER3 not in state["removing"]
                    or state.get("default") != LAUNCHER3
                    or state.get("package") == LAUNCHER3
                    or (state.get("auto_kiss") is not True and state.get("source") != "local")):
                raise ValueError("Invalid reversible Launcher 3 change.")
            current_keys.add("launcher3")
        if (set(state) not in (legacy_keys, current_keys) or type(state["version"]) is not int
                or state["version"] != 1 or type(state["user"]) is not int or state["user"] != 0
                or state["source"] not in ("existing", "local", "kiss")
                or not self._package_id(state["package"]) or step.target != state["package"]
                or not isinstance(state["removing"], list)
                or not all(isinstance(name, str) for name in state["removing"])
                or len(set(state["removing"])) != len(state["removing"])
                or not isinstance(state["handlers"], list) or not state["handlers"]
                or not all(self._package_id(name) for name in state["handlers"])
                or len(set(state["handlers"])) != len(state["handlers"])
                or not isinstance(state["default"], str)
                or not self._package_id(state["default"])
                or state["default"] not in state["handlers"]
                or not isinstance(state["component"], str)
                or len(self._components(state["component"])) != 1
                or self._components(state["component"])[0] != (state["default"], state["component"])
                or state["package"] in state["removing"]
                or type(state["sdk"]) is not int or state["sdk"] < 1
                or not isinstance(state["abis"], list) or not state["abis"]
                or not all(isinstance(abi, str) and re.fullmatch(r"[A-Za-z0-9_-]+", abi)
                           for abi in state["abis"])
                or not isinstance(state["release"], str)
                or (state["release"] and not _RELEASE.fullmatch(state["release"]))
                or not all(isinstance(state[name], str)
                           for name in ("digest", "signer", "version_name"))
                or (set(state) == current_keys and
                    (type(state["auto_kiss"]) is not bool
                     or not isinstance(state["replacement_component"], str)))
                or (not state["removing"] and
                    (set(state) != current_keys or (not state["auto_kiss"] and state["source"] != "local")))
                or any(name not in CATALOG or not CATALOG[name].home
                       for name in state["removing"])):
            raise ValueError("Invalid Home recovery record.")
        replacement_component = state.get("replacement_component", "")
        if replacement_component and (
                len(self._components(replacement_component)) != 1
                or self._components(replacement_component)[0] !=
                (state["package"], replacement_component)):
            raise ValueError("Invalid replacement Home activity in recovery record.")
        if (source := state["source"]) in ("local", "kiss"):
            if (not re.fullmatch(r"[0-9a-f]{64}", state["digest"])
                    or not re.fullmatch(r"[0-9a-f]{64}", state["signer"])
                    or not state["version_name"]):
                raise ValueError("Invalid launcher identity in Home recovery record.")
            if source == "kiss" and (
                    state["package"] != apk.KISS.package
                    or state["signer"] != apk.KISS.signer):
                raise ValueError("Invalid verified KISS identity in Home recovery record.")
        elif any(state[name] for name in ("digest", "signer", "version_name")):
            raise ValueError("Installed Home records must not claim reviewed APK bytes.")
        else:
            if state["package"] not in state["handlers"]:
                raise ValueError("The installed Home is missing from its reviewed handlers.")
            if replacement_component and replacement_component.split("/", 1)[0] != state["package"]:
                raise ValueError("The installed Home component does not match its package.")
        return state

    def apply(self, step: Step, local_apk: str = "") -> None:
        """Install reviewed bytes, set user 0 Home, and verify repeat foreground state."""
        state = self._validate_step(step)
        observed = self._same_preview(state)
        if "launcher3" in state and launcher3.preview(self) != state["launcher3"]:
            raise RuntimeError("The Launcher 3 package changed after preview. Review it again.")
        package, source = state["package"], state["source"]
        replacement_component = state.get("replacement_component", "")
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
                self.device.install(staged, expected_digest=state["digest"])
        else:
            self._check_cancelled()
            self._report("Rechecking the verified KISS release selected in preview")
            info = apk.latest_kiss(observed["sdk"], observed["abis"],
                                   progress=self.progress, cancelled=self.cancelled)
            expected = (package, state["version_name"], state["digest"], state["signer"])
            actual = (info.package, info.version, info.digest, info.signer)
            if (actual != expected or info.min_sdk > observed["sdk"]
                    or (info.max_sdk is not None and info.max_sdk < observed["sdk"])
                    or (info.abis and set(info.abis).isdisjoint(observed["abis"]))):
                raise RuntimeError("The verified KISS release changed after preview. Review it again.")
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "kiss.apk"
                self._check_cancelled()
                self._report("Downloading and verifying the selected KISS release")
                downloaded = apk.download_kiss(path, info=info, progress=self.progress,
                                               cancelled=self.cancelled)
                if not self._same_apk(downloaded, info):
                    raise RuntimeError("The downloaded KISS launcher does not match the previewed release.")
                with apk.verified_copy(path, state["digest"]) as staged:
                    self._same_preview(state)
                    self._require_new_package(package)
                    self._check_cancelled()
                    self._report("Installing the verified KISS APK for Android user 0")
                    self.device.install(staged, expected_digest=state["digest"])

        previous = state["default"]
        if source in ("local", "kiss"):
            installed_digest = self._installed_digest(package)
            install_key = self._install_key(package, state["digest"])
            if installed_digest == state["digest"] and install_key is not None:
                # Remember provenance as soon as exact bytes are proven, even
                # if Android did not expose the app as a Home handler.
                _INSTALLED_BY_US.add(install_key)
            after_install = self._observe(allow_chooser=True)
            previous = after_install["default"]
            if (previous not in ("", state["default"], package)
                    or set(after_install["handlers"]) != set(state["handlers"]) | {package}
                    or installed_digest != state["digest"]):
                raise RuntimeError(
                    "The installed launcher did not match the reviewed Home package. "
                    "The original package was not cleaned up; recovery may require guest confirmation again."
                )
        if not replacement_component:
            replacement_component = self._handler_components().get(package, "")
        if not replacement_component:
            raise RuntimeError(
                "The new launcher installed but does not expose one enabled Home activity. "
                "The original default is preserved."
            )
        self._assign_home(package, replacement_component, previous)
        self._report("Opening Home and verifying the default and foreground app")
        self._wait_for_home(package)
        self._active = step
        if "launcher3" in state:
            try:
                launcher3.disable(self, state["launcher3"])
                self._wait_for_home(package)
                self.guard(LAUNCHER3)
            except Exception:
                self._active = None
                raise

    def guard(self, package_name: str) -> None:
        """Recheck the selected replacement immediately before each Home removal."""
        if not self._active:
            raise RuntimeError("Verify the replacement Home before changing the original.")
        state = self._validate_step(self._active)
        if package_name not in state["removing"]:
            raise RuntimeError("The Home cleanup selection changed.")
        if state["source"] in ("local", "kiss"):
            if self._installed_digest(state["package"]) != state["digest"]:
                raise RuntimeError("The reviewed Home APK changed after verification; cleanup stopped.")
        # The installed APK check can involve a long pull. Reconfirm Home
        # after that transfer and immediately before changing the original.
        current = self._observe()
        if (current["default"] != state["package"] or current["default"] in state["removing"]
                or current["default"] not in current["handlers"]
                or self._foreground() != current["default"]):
            raise RuntimeError("A non-target Home is not verified in the foreground; cleanup stopped.")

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
            raise RetainedLauncher(
                f"The original Home is working again. Kept {state['package']} because "
                "this process cannot prove it added the app. It was left installed for review."
            )
        current = self._observe()
        if current["default"] == state["package"]:
            raise RuntimeError("The replacement is still the default; it was left installed for recovery.")
        if self._installed_digest(state["package"]) != state["digest"]:
            raise RuntimeError("The installed launcher digest is ambiguous; it was left installed.")
        if self._users() != (0,):
            raise RuntimeError("Other Android users may share this launcher; it was left installed.")
        result = self.device.uninstall_new(
            state["package"], expected_digest=state["digest"], safe_home=state["default"]
        )
        if "Success" not in result.splitlines() or self._installed(state["package"]):
            raise RuntimeError("The newly installed launcher could not be safely removed.")
        _INSTALLED_BY_US.discard(install_key)

    def restore(self, step: Step) -> None:
        """Idempotently restore the prior working Home and remove only exact new bytes."""
        state = self._validate_step(step)
        if "launcher3" in state:
            launcher3.restore(self, state["launcher3"])
        current = self._observe(allow_chooser=True)
        original = state["default"]
        replacement = state["package"]
        chooser = (not current["default"] and ("launcher3" in state or state["source"] in ("local", "kiss"))
                   and set(current["handlers"]) == set(state["handlers"]) | {replacement})
        if (current["default"] == replacement or chooser) and replacement != original:
            if original not in current["handlers"] or not self._paths(original):
                raise RuntimeError("The prior Home is unavailable; keep the new Home and recover Android first.")
            self._assign_home(original, state["component"], current["default"])
        elif current["default"] != original:
            raise RuntimeError(
                "The default Home changed after this operation. The current choice and any new launcher "
                "were left untouched. Review Home Settings before recovery."
            )
        self._wait_for_home(original)
        self._remove_new_launcher(state)
        if self._active == step:
            self._active = None
