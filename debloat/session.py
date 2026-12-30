"""Execute reviewed actions against one freshly resolved native installation."""
from __future__ import annotations

import os
import stat
import time
from pathlib import Path

import config_handler
import constants
import instance_handler

from .device import AccessRequired, Device
from .engine import Readiness
from .host import HostFolders
from .journal import Step
from .model import CATALOG
from .platforms import _settings

_START_TIMEOUT = constants.DEBLOAT_START_TIMEOUT_S
_STOP_TIMEOUT = constants.DEBLOAT_STOP_TIMEOUT_S


class CleanupSession:
    def __init__(self, adapter, layout):
        self.adapter = adapter
        self.layout = layout
        self.instance = layout.instance
        self.device = None
        self.launcher = None
        self._device_key = ""

    def _resolve(self):
        current = self.adapter.resolve(self.instance)
        if (current.engine, current.install, current.config) != (
                self.layout.engine, self.layout.install, self.layout.config):
            raise RuntimeError("BlueStacks installation paths changed.")
        return current

    def _device(self, layout):
        if not layout.port:
            raise RuntimeError("No unique instance ADB port. Check BlueStacks Advanced settings.")
        return Device(layout.adb(), layout.port, lambda: self.adapter.binding(layout))

    def _hosts(self):
        return HostFolders(self.layout.engine, self.layout.name, self.adapter.permissions())

    def folder(self, name, restrict):
        return self._hosts().inspect(name, restrict)

    def package(self, package, profile):
        return self._packages().inspect(package, apk=profile.apk, compiled=profile.compiled,
                                        data=profile.data)

    def _packages(self):
        from .guest import GuestPackages
        return GuestPackages(self.device.root, home_guard=self._guard_home)

    def _guard_home(self, package):
        if not self.launcher:
            raise RuntimeError("Verify the replacement Home before changing the original.")
        self.launcher.guard(package)

    def _home_manager(self, progress=None):
        from .launcher import HomeManager
        edition = "Air" if self.adapter.air else "Windows"
        return HomeManager(self.device, release=f"{edition} {self.layout.version}", progress=progress,
                           cancelled=getattr(progress, "cancelled", None))

    def home(self, removing, local_apk, *, auto_kiss=False, disable_launcher3=False, progress=None):
        return self._home_manager(progress).plan(
            removing, local_apk, auto_kiss=auto_kiss, disable_launcher3=disable_launcher3
        )

    def _switches(self, layout):
        """Only supported config toggles. No system disk writes or patch application."""
        values = layout.values
        changes = []
        if values.get(constants.ENABLE_ADB_KEY) == "0":
            changes.append(constants.ENABLE_ADB_KEY)
        if not self.adapter.air and not layout.patch_mode:
            # Manager Root and Native Root must never be enabled together.
            # Also leave an unreadable Manager installation marker untouched.
            import magisk_system
            directory = str(layout.engine / layout.name)
            if os.path.lexists(magisk_system._manifest_path(directory)):
                if (magisk_system.magisk_status(directory) is None
                        or values.get(layout.prefix + constants.ENABLE_ROOT_KEY) != "0"):
                    raise RuntimeError("Resolve this instance's Manager Root status before preparation.")
                return changes
            if values.get(constants.FEATURE_ROOTING_KEY) == "0":
                changes.append(constants.FEATURE_ROOTING_KEY)
            key = layout.prefix + constants.ENABLE_ROOT_KEY
            if values.get(key) == "0":
                changes.append(key)
        return changes

    def _preparation(self, layout, running, details, *, recovery=False):
        switches = self._switches(layout)
        shared = any(key in (constants.ENABLE_ADB_KEY, constants.FEATURE_ROOTING_KEY)
                     for key in switches)
        affected = layout.peers if shared else (self.instance.key,)
        if shared and not layout.complete:
            raise RuntimeError("Cannot identify all instances that share this setting.")
        if switches:
            if running:
                raise RuntimeError("Close this player before temporary ADB or Native Root changes.")
            self._writable_config(layout.config)
        targets = {}
        all_layouts = self.adapter._layouts()
        for key in affected:
            other = all_layouts[key]
            if other.config != layout.config or (switches and self.adapter.process(other)):
                raise RuntimeError(f"Close {key} before changing shared settings.")
            if shared:
                available = self._switches(other)
                if not recovery:
                    switches.extend(k for k in available if k not in switches)
            targets[key] = other.instance.identity
        before = {"targets": targets, "settings": {key: "0" for key in sorted(switches)},
                  "launch": not running, "subject_only": recovery}
        actions = []
        if constants.ENABLE_ADB_KEY in switches:
            actions.append("Temporarily enable ADB for this installation.")
        if any(k != constants.ENABLE_ADB_KEY for k in switches):
            actions.append("Temporarily enable Native Root through the existing BlueStacks settings.")
        if not running:
            names = self.instance.key if recovery else ", ".join(affected)
            actions.append(f"Start {names} and shut it down after the operation.")
        actions.append("Connect the bundled ADB and check access.")
        if not recovery:
            actions.append("Review the files before cleanup.")
        if switches:
            actions.append("Restore the previous settings after completion or cancellation.")
        step = Step.create("prepare", affected[0], before, " ".join(actions))
        return Readiness(details, running, prepare=step, affected=affected)

    @staticmethod
    def _writable_config(path: Path):
        if (not path.stat().st_mode & stat.S_IWUSR or not os.access(path, os.W_OK)
                or os.path.lexists(str(path) + ".tmp")):
            raise RuntimeError("The configuration is locked or busy. Leave it intact and retry later.")

    def check(self, profile):
        layout = self._resolve()
        player = self.adapter.process(layout)
        running = player is not None
        details = (f"BlueStacks {layout.version}", f"System disk R/W mode: {layout.rw} (unchanged)")
        if profile is not None and not profile.guest:
            if not running:
                return Readiness(details + ("Player stopped. Android access is unnecessary.",), False)
            self._device_key = self.adapter.player_id(player)
            return Readiness(details + ("Folder-only cleanup uses the player window. "
                                        "Confirm any quit prompt in BlueStacks.",), True, self._device_key)
        details += (self.adapter.engine_status(layout),)
        layout.adb()
        if not running:
            return self._preparation(layout, False, details, recovery=profile is None)
        self.device = self._device(layout)
        if not self.device.connected():
            return self._preparation(layout, True, details, recovery=profile is None)
        issue = self._probe()
        access = ("ADB verified. Confirm any BlueStacks quit prompt for folder cleanup." if issue
                  else "ADB, root and writable app storage verified.")
        details += (f"Android API {self.device.sdk}. {access}",)
        return Readiness(details, True, self._device_key, package_issue=issue)

    def _probe(self):
        try:
            self._device_key = self.device.probe()
        except AccessRequired:
            # Home installation and verification use Android's own package
            # manager. Only the guest file operations require writable root.
            self._device_key = self.device.probe(require_root=False)
            return ("Guest file cleanup skipped. Verify root and writable app storage "
                    "on this player before removing package files.")
        return ""

    def _startup(self, layout, *, launch):
        if not self.adapter.process(layout):
            if not launch:
                raise RuntimeError("The selected instance stopped. Preview again.")
            instance_handler.launch_instance(str(layout.install), layout.name)
        deadline = time.monotonic() + _START_TIMEOUT
        while True:
            try:
                layout = self.adapter.resolve(layout.instance)
                self.device = self._device(layout)
                if not self.device.connected():
                    self.device.connect()
                self._probe()
                return
            except AccessRequired:
                raise
            except RuntimeError as exc:
                if time.monotonic() >= deadline:
                    raise RuntimeError("The selected player did not become ready. "
                                       "Check Android boot, ADB and Native Root.") from exc
                time.sleep(2)

    def _stop(self, layout):
        player = self.adapter.process(layout)
        if not player:
            return
        if self.device.root_available:
            self.device.power_off()
        else:
            # Keep shutdown scoped to the same running player even when
            # Android correctly denies elevated filesystem privileges.
            if self.device.binding() != self.device.owner:
                raise RuntimeError("The selected player changed before shutdown.")
            self.adapter.close_player(layout, self.adapter.player_id(player))
        self._wait_for_exit(layout)

    def _wait_for_exit(self, layout):
        deadline = time.monotonic() + _STOP_TIMEOUT
        while self.adapter.process(layout):
            if time.monotonic() >= deadline:
                raise RuntimeError("Shutdown was not confirmed. Host cleanup is blocked.")
            time.sleep(1)

    def review_preparation(self, step, affected):
        """Bind a fresh recovery review to any new peers without starting or closing them."""
        primary = self._resolve()
        snapshot = step.snapshot()
        targets = snapshot["targets"]
        if set(targets) != set(affected) or self.instance.key not in targets:
            raise RuntimeError("The recorded preparation does not match its instance list.")
        shared = {constants.ENABLE_ADB_KEY, constants.FEATURE_ROOTING_KEY} & snapshot["settings"].keys()
        scope = primary.peers if shared else (self.instance.key,)
        if not set(affected).issubset(scope) or (shared and not primary.complete):
            raise RuntimeError("Cannot verify all instances that shared the original setting.")
        current = self.adapter._layouts()
        for key, identity in targets.items():
            if key not in current or current[key].instance.identity != identity:
                raise RuntimeError("An instance that shared the setting changed.")
        if set(affected) == set(scope):
            return step, affected
        snapshot["additional_peers"] = {k: current[k].instance.identity for k in scope if k not in targets}
        return Step.create("prepare", step.target, snapshot, step.detail), scope

    def _prepare(self, snapshot, *, restoring):
        targets, settings = snapshot["targets"], snapshot["settings"]
        primary = self._resolve()
        if not targets or self.instance.key not in targets or type(snapshot["launch"]) is not bool:
            raise ValueError("Invalid instance preparation.")
        additional = snapshot.get("additional_peers", {})
        if additional and (not restoring or set(additional).intersection(targets)):
            raise ValueError("Unexpected peers in the preparation record.")
        reviewed = {**targets, **additional}
        shared = bool({constants.ENABLE_ADB_KEY, constants.FEATURE_ROOTING_KEY} & settings.keys())

        def verified_layouts():
            entries = self.adapter._layouts()
            for key, identity in reviewed.items():
                other = entries.get(key)
                if not other or other.instance.identity != identity or other.config != primary.config:
                    raise RuntimeError("The set of affected instances changed.")
            subject = entries[self.instance.key]
            if ((shared and (not subject.complete or set(reviewed) != set(subject.peers)))
                    or (not shared and set(reviewed) != {self.instance.key})):
                raise RuntimeError("The shared setting no longer has the reviewed scope.")
            return entries

        layouts = verified_layouts()
        allowed = {constants.ENABLE_ADB_KEY}
        if not self.adapter.air and not primary.patch_mode:
            allowed.add(constants.FEATURE_ROOTING_KEY)
            allowed.update(layouts[k].prefix + constants.ENABLE_ROOT_KEY for k in targets)
        if not set(settings).issubset(allowed) or any(v != "0" for v in settings.values()):
            raise ValueError("Unrecognized BlueStacks setting in recovery record.")
        if type(snapshot.get("subject_only", False)) is not bool:
            raise ValueError("Invalid preparation scope.")
        if any(self.adapter.process(layouts[key]) for key in additional):
            raise RuntimeError("Close new players before restoring shared settings.")
        players = (self.instance.key,) if snapshot.get("subject_only") else tuple(targets)
        if restoring and snapshot["launch"]:
            for key in players:
                entry = layouts[key]
                player = self.adapter.process(entry)
                if player:
                    # A failed root/boot check must not require working root in
                    # order to close the player and recover the original config.
                    self.adapter.close_player(entry, self.adapter.player_id(player))
                    self._wait_for_exit(entry)
        if settings:
            self._writable_config(primary.config)
            for key, original in settings.items():
                layouts = verified_layouts()
                if any(self.adapter.process(layouts[k]) for k in reviewed):
                    raise RuntimeError("A player is running. Configuration changes are blocked.")
                value = original if restoring else "1"
                before = _settings(primary.config)[0].get(key)
                if before not in ("0", "1") or (not restoring and before != original):
                    raise RuntimeError("A BlueStacks setting changed after preview.")
                if before != value:
                    self._writable_config(primary.config)
                    config_handler.modify_config_file(str(primary.config), key, value)
                if _settings(primary.config)[0].get(key) != value:
                    raise RuntimeError("BlueStacks did not retain the requested setting.")
        if not restoring:
            for key in players:
                self._startup(verified_layouts()[key], launch=snapshot["launch"])

    def apply(self, step: Step, operation: str, *, local_apk: str = "", progress=None) -> str:
        layout = self._resolve()
        state = step.snapshot()
        if step.kind == "prepare":
            self._prepare(state, restoring=False)
        elif step.kind == "shutdown" and self._device_key.startswith("player:"):
            if step.target != self.instance.key or state["device"] != self._device_key:
                raise RuntimeError("The selected player changed before shutdown.")
            self.adapter.close_player(layout, self._device_key)
            self._wait_for_exit(layout)
        elif step.kind == "folder":
            if self.adapter.process(layout):
                raise RuntimeError("The player restarted. Host cleanup stopped.")
            self._hosts().apply(step.target, state["restrict"], state["state"], operation)
        else:
            if not self.device or layout.port != self.layout.port:
                raise RuntimeError("The selected player changed before cleanup.")
            if step.kind == "home":
                self.launcher = self._home_manager(progress)
                self.launcher.apply(step, local_apk)
            elif step.kind == "package":
                packages = self._packages()
                package = CATALOG[step.target]
                packages.apply(package, state, operation)
                warning = packages.verify(package, state, operation)
                if package.home:
                    self._guard_home(package.name)
                return warning
            elif step.kind == "shutdown":
                if state["device"] != self._device_key or step.target != self.instance.key:
                    raise RuntimeError("The active Android device changed.")
                self._stop(layout)
        return ""

    def restore(self, step, operation):
        layout = self._resolve()
        state = step.snapshot()
        if step.kind == "prepare":
            self._prepare(state, restoring=True)
        elif step.kind == "folder":
            if self.adapter.process(layout):
                raise RuntimeError("Close this player to restore promotional folders.")
            self._hosts().restore(step.target, state["state"], operation)
        elif step.kind in ("home", "package"):
            if not self.device:
                self._startup(layout, launch=True)
            if step.kind == "home":
                from .launcher import RetainedLauncher
                try:
                    self._home_manager().restore(step)
                except RetainedLauncher as exc:
                    # The prior default and its foreground activity have been
                    # verified. A preserved app must not lock future recovery.
                    return str(exc)
            else:
                self._packages().restore(CATALOG[step.target], state, operation)
        # Shutdown needs no undo of its own. Guest recovery starts just this player.
