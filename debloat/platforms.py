"""Native inventory and process ownership for BlueStacks 5 and BlueStacks Air."""
from __future__ import annotations

import hashlib
import logging
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

import psutil

import adb_handler
import config_handler
import constants
import instance_handler
import macos_locator
import platform_support
import registry_handler

from .engine import Instance

logger = logging.getLogger(__name__)
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")
_SETTING = re.compile(
    r'^\s*(bst\.(?:feature\.rooting|enable_adb_access|instance\.[^.]+\.(?:'
    r'(?:status\.)?adb_port|enable_root_access)))\s*=\s*(.*?)\s*$')
_INSTANCE = re.compile(r"^\s*bst\.instance\.([^.]+)\.")


def _settings(path: Path) -> tuple[dict[str, str], set[str]]:
    """Read only the switches needed for this workflow, never copy a whole config."""
    values, names, seen = {}, set(), set()
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            match = _INSTANCE.match(line)
            if match:
                names.add(match[1])
            setting = _SETTING.match(line)
            if setting:
                if setting[1] in seen:
                    raise RuntimeError("Duplicate instance settings. Check bluestacks.conf.")
                seen.add(setting[1])
                value = re.fullmatch(r'"([0-9]+)"', setting[2])
                if value:
                    values[setting[1]] = value[1]
    return values, names


def _native(path: Path, *, file=False) -> Path:
    if (not path.is_absolute() or path.is_symlink() or getattr(path, "is_junction", lambda: False)()
            or not (path.is_file() if file else path.is_dir())
            or path.resolve(strict=True) != path):
        raise RuntimeError("The BlueStacks location is missing or redirected.")
    return path


def _identity(directory: Path, config: Path, install: Path) -> str:
    stat = directory.stat()
    data = (str(directory), str(config), str(install), stat.st_dev, stat.st_ino)
    return hashlib.sha256(repr(data).encode("utf-8")).hexdigest()


@dataclass
class Layout:
    instance: Instance
    name: str
    engine: Path
    config: Path
    install: Path
    version: str
    port: int | None
    values: dict[str, str]
    peers: tuple[str, ...]
    complete: bool
    patch_mode: bool
    rw: str

    @property
    def prefix(self) -> str:
        return constants.INSTANCE_PREFIX + self.name

    def adb(self) -> Path:
        path = adb_handler.find_adb([str(self.install)])
        if not path:
            raise RuntimeError("Bundled BlueStacks ADB is unavailable.")
        return _native(Path(path), file=True)


class _BlueStacksAdapter:
    """Resolve installation paths and bind one named instance to its actual player."""

    def _layouts(self) -> dict[str, Layout]:
        result: dict[str, Layout] = {}
        ports: dict[int, set[str]] = {}
        installations = [row for row in registry_handler.get_all_bluestacks_installations()
                         if bool(row.get("air_mode")) == self.air]
        for inst in installations:
            try:
                if any(other is not inst and (
                        other["source"] == inst["source"]
                        or Path(other["data_path"]) == Path(inst["data_path"])
                        or Path(other["config_path"]) == Path(inst["config_path"]))
                        for other in installations):
                    raise RuntimeError("Installations share an identifier or a data path.")
                result.update(self._installation(inst, ports))
            except (KeyError, TypeError, ValueError, OSError, RuntimeError) as exc:
                # An inaccessible edition cannot prevent an independent one from
                # proving its own filesystem and live player ownership.
                logger.warning("Cannot verify BlueStacks installation (%s)", type(exc).__name__)
        # Stopped players often retain the same last-used port. Only the
        # explicitly named player that actually owns the listener can use it.
        # Unknown peers, inaccessible processes and multiple owners fail closed.
        for port, keys in ports.items():
            if len(keys) == 1 and 1024 <= port <= 65535:
                continue
            owners = []
            if 1024 <= port <= 65535 and keys.issubset(result):
                try:
                    for key in keys:
                        player = self.process(result[key])
                        if player and self._listens(player, port):
                            owners.append(key)
                except (RuntimeError, psutil.Error, OSError, subprocess.TimeoutExpired):
                    owners.clear()
            for key in keys.intersection(result):
                if owners != [key]:
                    result[key].port = None
        for entry in result.values():
            entry.complete = entry.complete and all(key in result for key in entry.peers)
        return result

    def _installation(self, inst, ports):
        result = {}
        config = _native(Path(inst["config_path"]), file=True)
        engine = _native(Path(inst["data_path"]))
        if not inst.get("install_path") or engine.name.casefold() != "engine":
            raise RuntimeError("BlueStacks did not identify a unique Engine and player directory.")
        install = _native(Path(inst["install_path"]))
        _native(install / self.player, file=True)
        values, configured = _settings(config)
        names = self._names(inst, engine)
        info = config_handler.get_complete_root_statuses(str(config))
        source = inst["source"]
        peers = tuple(sorted(f"{n} ({source})" for n in names | configured))
        version = ".".join(map(str, inst.get("version") or ())) or "unknown version"
        complete = names == configured
        if len({n.casefold() for n in names}) != len(names):
            raise RuntimeError("Ambiguous instance names in the same installation.")
        for name in sorted(names | configured):
            key = f"{name} ({source})"
            prefix = constants.INSTANCE_PREFIX + name
            port = adb_handler.instance_adb_port(str(config), name)
            if port is None:
                port = int(values.get(prefix + ".adb_port", "0"))
            if port:
                ports.setdefault(port, set()).add(key)
            if not _NAME.fullmatch(name) or name not in names or name not in configured:
                continue
            try:
                directory = _native(engine / name)
                rw = self._rw(directory)
            except (OSError, RuntimeError):
                continue
            if rw == constants.MODE_UNKNOWN:
                continue
            label = info["display_names"].get(name)
            if not label or label == name or label in constants.GENERIC_DISPLAY_NAMES:
                label = key
            else:
                label = f"{label} [{key}]"
            if key in result:
                raise RuntimeError("Two installations report the same instance identifier.")
            instance = Instance(key, label, _identity(directory, config, install))
            result[key] = Layout(instance, name, engine, config, install, version,
                                 port or None, values, peers, complete,
                                 bool(inst.get("patch_mode")), rw)
        return result

    def discover(self) -> dict[str, Instance]:
        return {key: layout.instance for key, layout in self._layouts().items()}

    def resolve(self, instance: Instance) -> Layout:
        layout = self._layouts().get(instance.key)
        if not layout or layout.instance != instance:
            raise RuntimeError("The installation or instance changed. Refresh the preview.")
        return layout

    def open(self, instance: Instance):
        from .session import CleanupSession
        return CleanupSession(self, self.resolve(instance))

    def process(self, layout: Layout):
        """Require the actual installation's executable and an explicit instance argument."""
        found = []
        for process in psutil.process_iter(["name"]):
            if (process.info.get("name") or "").casefold() != self.player.casefold():
                continue
            try:
                if Path(process.exe()).resolve() != layout.install / self.player:
                    continue
                args = process.cmdline()
                owners = [args[i + 1] for i, arg in enumerate(args[:-1]) if arg == "--instance"]
                owners += [arg.split("=", 1)[1] for arg in args if arg.startswith("--instance=")]
                if len(owners) != 1 or not _NAME.fullmatch(owners[0]):
                    raise RuntimeError("A running player cannot be matched to one instance.")
                if owners[0] == layout.name:
                    found.append(process)
            except psutil.NoSuchProcess:
                continue
            except psutil.AccessDenied as exc:
                raise RuntimeError("Cannot verify the running player. Check process access.") from exc
        if len(found) > 1:
            raise RuntimeError("Multiple players claim this instance.")
        return next(iter(found), None)

    @staticmethod
    def player_id(process) -> str:
        try:
            return f"player:{process.pid}:{process.create_time()}"
        except psutil.Error as exc:
            raise RuntimeError("Cannot identify the selected player process.") from exc

    def close_player(self, layout: Layout, expected: str) -> None:
        """Ask only the reviewed player to quit. Never force a process to exit."""
        process = self.process(layout)
        if not process or self.player_id(process) != expected:
            raise RuntimeError("The selected player changed. Preview the shutdown again.")
        try:
            self._request_close(layout, process.pid)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError("Close the selected player and retry the folder operation.") from exc

    def binding(self, layout: Layout) -> str:
        process = self.process(layout)
        if not process or not layout.port:
            raise RuntimeError("Start this instance and check its unique ADB port.")
        try:
            if not self._listens(process, layout.port):
                raise RuntimeError("The selected player does not own this ADB listener.")
            return f"{process.pid}:{process.create_time()}"
        except (psutil.Error, OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError("Cannot verify which player owns the ADB connection.") from exc


class WindowsAdapter(_BlueStacksAdapter):
    """The registry yields a separate Engine directory for each edition."""

    player = "HD-Player.exe"
    air = False

    def _names(self, inst: dict, engine: Path) -> set[str]:
        return {p.name for p in engine.iterdir() if p.is_dir()
                and p.name.casefold() not in ("manager", "userdata")}

    def _rw(self, directory: Path) -> str:
        mode = instance_handler.is_instance_readonly(str(directory))
        if mode is None:
            return constants.MODE_UNKNOWN
        return constants.MODE_READONLY if mode else constants.MODE_READWRITE

    def _listens(self, process, port: int) -> bool:
        return any(c.status == psutil.CONN_LISTEN and c.laddr.port == port
                   and c.laddr.ip in ("127.0.0.1", "0.0.0.0")
                   for c in process.net_connections(kind="tcp"))

    def _request_close(self, layout, pid):
        import win32con
        import win32gui
        import win32process

        windows = []

        def collect(handle, unused):
            if (win32process.GetWindowThreadProcessId(handle)[1] == pid
                    and win32gui.IsWindowVisible(handle)
                    and not win32gui.GetWindow(handle, win32con.GW_OWNER)):
                windows.append(handle)
            return True

        win32gui.EnumWindows(collect, None)
        if len(windows) != 1 or win32process.GetWindowThreadProcessId(windows[0])[1] != pid:
            raise RuntimeError("Cannot identify one player window. Close the selected player first.")
        win32gui.PostMessage(windows[0], win32con.WM_CLOSE, 0, 0)

    def permissions(self):
        from .host import WindowsPermissions
        return WindowsPermissions()

    def engine_status(self, layout: Layout) -> str:
        if not layout.patch_mode:
            return "Engine patch not required for this edition."
        import integrity_patch
        state = integrity_patch.installation_patched(str(layout.install))
        if state is not True:
            raise RuntimeError("Engine readiness is unverified. Review the Dashboard first.")
        return "Existing Engine patch verified."


class MacOSAdapter(_BlueStacksAdapter):
    """Air uses its bundle, shared image and native per-player sockets."""

    player = "BlueStacks"
    air = True

    def _names(self, inst: dict, engine: Path) -> set[str]:
        if Path(macos_locator.engine_dir(inst["user_path"])) != engine:
            raise RuntimeError("Air did not identify its instance directory.")
        return set(macos_locator.list_instance_dirs(inst["user_path"]))

    def _rw(self, directory: Path) -> str:
        return constants.MODE_NOT_APPLICABLE

    def _listens(self, process, port: int) -> bool:
        # macOS disallows system-wide socket inventory for an ordinary account.
        # Query only this user's identified Air process and this exact port.
        result = subprocess.run(
            ["/usr/sbin/lsof", "-nP", "-a", "-p", str(process.pid), "-iTCP:" + str(port),
             "-sTCP:LISTEN", "-Fpn"], capture_output=True, text=True, timeout=5)
        lines = result.stdout.splitlines()
        return (result.returncode == 0 and f"p{process.pid}" in lines
                and any(line in (f"n127.0.0.1:{port}", f"n*:{port}") for line in lines))

    def _request_close(self, layout, pid):
        # Use the process-specific AppKit quit request. A bundle-wide request
        # could close a different Air instance with the same application name.
        script = """
ObjC.import("AppKit")
function run(args) {
    const app = $.NSRunningApplication.runningApplicationWithProcessIdentifier(Number(args[0]))
    if (!app || !app.executableURL || ObjC.unwrap(app.executableURL.path) !== args[1]) {
        return "unavailable"
    }
    return app.terminate ? "requested" : "refused"
}
"""
        result = subprocess.run(
            ["/usr/bin/osascript", "-l", "JavaScript", "-e", script, str(pid),
             str(layout.install / self.player)], capture_output=True, text=True, timeout=10)
        if result.returncode or result.stdout.strip() != "requested":
            raise RuntimeError("Air could not confirm the quit request. Close the selected player first.")

    def permissions(self):
        from .host import MacPermissions
        return MacPermissions()

    def engine_status(self, layout: Layout) -> str:
        return "BlueStacks Air uses a shared read-only image. System R/W is unavailable."


def native_adapter():
    if platform_support.IS_MACOS:
        return MacOSAdapter()
    if platform_support.IS_WINDOWS:
        return WindowsAdapter()
    raise RuntimeError("Debloating requires Windows or macOS with BlueStacks Air.")
