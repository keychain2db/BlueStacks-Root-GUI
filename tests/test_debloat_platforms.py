"""Adapter integration with real config trees, synthetic processes and no emulator."""
from __future__ import annotations

import os
import subprocess
import sys
from types import SimpleNamespace

import pytest

from debloat import platforms
from debloat.platforms import MacOSAdapter, WindowsAdapter


def installation(tmp_path, source, names, *, air=False, first_port=5555):
    root = tmp_path / source
    engine = root / "Engine"
    install = root / "BlueStacks.app" / "Contents" / "MacOS" if air else root / "bin"
    install.mkdir(parents=True)
    (install / ("BlueStacks" if air else "HD-Player.exe")).touch()
    adb = install / ("hd-adb" if air else "HD-Adb.exe")
    adb.touch()
    adb.chmod(0o700)
    config = root / "bluestacks.conf"
    lines = ['bst.enable_adb_access="1"', 'bst.feature.rooting="1"']
    for i, name in enumerate(names):
        directory = engine / name
        directory.mkdir(parents=True)
        (directory / f"{name}.bstk").write_text(
            '<HardDisk location="Data.vhdx" type="Normal"/>', encoding="utf-8")
        lines.extend((f'bst.instance.{name}.enable_root_access="1"',
                      f'bst.instance.{name}.display_name="Player {i}"',
                      f'bst.instance.{name}.status.adb_port="{first_port + i * 10}"'))
    config.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return dict(source=source, data_path=str(engine), install_path=str(install),
                user_path=str(root), config_path=str(config), version=(5, 21), air_mode=air)


@pytest.mark.parametrize("air", [False, True], ids=["Windows", "Air"])
def test_discover_real_directories_and_labels(tmp_path, monkeypatch, air):
    adapter = MacOSAdapter() if air else WindowsAdapter()
    source = "AIR" if air else "NXT"
    inst = installation(tmp_path, source, ("Alpha", "Beta_42"), air=air)
    monkeypatch.setattr(platforms.registry_handler, "get_all_bluestacks_installations", lambda: [inst])
    items = adapter.discover()
    assert set(items) == {f"Alpha ({source})", f"Beta_42 ({source})"}
    first = adapter.resolve(items[f"Alpha ({source})"])
    assert first.instance.label == f"Player 0 [Alpha ({source})]"
    assert first.port == 5555 and first.complete
    assert first.adb().name == ("hd-adb" if air else "HD-Adb.exe")
    assert first.rw == ("N/A" if air else "Normal")
    assert len(first.peers) == 2
    assert "shared" in adapter.engine_status(first) if air else "not required" in adapter.engine_status(first)


def test_multi_installation_duplicate_ports_have_no_fallback(tmp_path, monkeypatch):
    a = installation(tmp_path, "NXT", ("Alpha", "Beta"))
    b = installation(tmp_path, "MSI", ("Alpha",))
    monkeypatch.setattr(platforms.registry_handler, "get_all_bluestacks_installations", lambda: [a, b])
    monkeypatch.setattr(platforms.psutil, "process_iter", lambda *_: [])
    adapter = WindowsAdapter()
    items = adapter.discover()
    assert len(items) == 3
    assert adapter.resolve(items["Alpha (MSI)"]).port is None
    assert adapter.resolve(items["Alpha (NXT)"]).port is None
    assert adapter.resolve(items["Beta (NXT)"]).port == 5565


def test_directory_swap_invalidates_instance_and_unknown_peer_blocks_shared_changes(tmp_path, monkeypatch):
    inst = installation(tmp_path, "NXT", ("Alpha",))
    monkeypatch.setattr(platforms.registry_handler, "get_all_bluestacks_installations", lambda: [inst])
    adapter = WindowsAdapter()
    instance = adapter.discover()["Alpha (NXT)"]
    old = tmp_path / "NXT" / "Engine" / "Alpha"
    old.rename(old.with_name("Other"))
    old.mkdir()
    (old / "Alpha.bstk").write_text('<HardDisk location="Data.vhdx" type="Normal"/>')
    with pytest.raises(RuntimeError, match="changed"):
        adapter.resolve(instance)
    assert not adapter.resolve(adapter.discover()["Alpha (NXT)"]).complete


class Player:
    pid = 123

    def __init__(self, path, args=("--instance", "Alpha"), port=5555):
        self.path = path
        self.args = args
        self.port = port
        self.info = {"name": path.name}

    def cmdline(self):
        return [str(self.path), *self.args]

    def exe(self):
        return str(self.path)

    def create_time(self):
        return 4567

    def net_connections(self, **kwargs):
        return [SimpleNamespace(status="LISTEN", laddr=SimpleNamespace(ip="127.0.0.1", port=self.port))]


def test_stale_duplicate_port_needs_one_explicit_listener_and_rechecks(tmp_path, monkeypatch):
    inst = installation(tmp_path, "NXT", ("Alpha", "Beta"))
    config = tmp_path / "NXT" / "bluestacks.conf"
    config.write_text(config.read_text().replace("5565", "5555"))
    monkeypatch.setattr(platforms.registry_handler, "get_all_bluestacks_installations", lambda: [inst])
    player = tmp_path / "NXT" / "bin" / "HD-Player.exe"
    running = [Player(player)]
    monkeypatch.setattr(platforms.psutil, "process_iter", lambda *_: running)
    adapter = WindowsAdapter()
    items = adapter._layouts()
    assert items["Beta (NXT)"].port is None
    target = items["Alpha (NXT)"]
    assert target.port == 5555 and adapter.binding(target) == "123:4567"
    running.append(Player(player, ("--instance", "Beta")))
    assert all(layout.port is None for layout in adapter._layouts().values())
    running.pop(0)
    with pytest.raises(RuntimeError, match="Start this instance"):
        adapter.binding(target)
    running[0].args = ()
    assert all(layout.port is None for layout in adapter._layouts().values())


@pytest.mark.parametrize("air", [False, True], ids=["Windows", "Air"])
def test_process_identity_and_listener_must_both_match(tmp_path, monkeypatch, air):
    source = "AIR" if air else "NXT"
    inst = installation(tmp_path, source, ("Alpha",), air=air)
    adapter = MacOSAdapter() if air else WindowsAdapter()
    monkeypatch.setattr(platforms.registry_handler, "get_all_bluestacks_installations", lambda: [inst])
    entry = adapter.resolve(adapter.discover()[f"Alpha ({source})"])
    path = entry.install / adapter.player
    players = [Player(path)]
    monkeypatch.setattr(platforms.psutil, "process_iter", lambda *a: iter(players))

    def native_lsof(cmd, **kwargs):
        assert cmd[0] == "/usr/sbin/lsof" and "-iTCP:5555" in cmd
        assert "-p" in cmd and cmd[cmd.index("-p") + 1] == "123"
        return SimpleNamespace(returncode=0, stdout=f"p123\nn127.0.0.1:{players[0].port}\n")

    monkeypatch.setattr(platforms.subprocess, "run", native_lsof)
    assert adapter.binding(entry) == "123:4567"
    players[0].port = 6553
    with pytest.raises(RuntimeError, match="listener"):
        adapter.binding(entry)
    players[0] = Player(path, ("--instance=Other",))
    assert adapter.process(entry) is None
    players[0] = Player(path, ())
    with pytest.raises(RuntimeError, match="cannot be matched"):
        adapter.process(entry)
    players[:] = [Player(path), Player(path)]
    with pytest.raises(RuntimeError, match="Multiple"):
        adapter.process(entry)


def test_one_broken_installation_does_not_block_an_independent_one(tmp_path, monkeypatch):
    good = installation(tmp_path, "NXT", ("Healthy",))
    broken = installation(tmp_path, "MSI", ("Inaccessible",), first_port=6500)
    broken["install_path"] = None
    monkeypatch.setattr(platforms.registry_handler, "get_all_bluestacks_installations",
                        lambda: [broken, good])
    assert set(WindowsAdapter().discover()) == {"Healthy (NXT)"}


@pytest.mark.parametrize("air", [True, False])
def test_close_is_tied_to_one_process_lifetime(air, tmp_path, monkeypatch):
    adapter = MacOSAdapter() if air else WindowsAdapter()
    player = Player(tmp_path / adapter.player)
    monkeypatch.setattr(adapter, "process", lambda layout: player)
    calls = []
    monkeypatch.setattr(adapter, "_request_close", lambda layout, pid: calls.append(pid))
    token = adapter.player_id(player)
    adapter.close_player(None, token)
    player.create_time = lambda: 9000
    with pytest.raises(RuntimeError, match="changed"):
        adapter.close_player(None, token)
    assert calls == [123]


def test_air_close_verifies_the_process_and_uses_the_specific_executable(tmp_path, monkeypatch):
    adapter = MacOSAdapter()
    layout = SimpleNamespace(install=tmp_path / "BlueStacks.app" / "Contents" / "MacOS")
    def request(args, **kwargs):
        assert args[0] == "/usr/bin/osascript"
        assert args[-2:] == ["123", str(layout.install / adapter.player)]
        assert "runningApplicationWithProcessIdentifier" in args[-3]
        assert "forceTerminate" not in args[-3]
        return SimpleNamespace(returncode=0, stdout="unavailable\n")
    monkeypatch.setattr(platforms.subprocess, "run", request)
    with pytest.raises(RuntimeError, match="Close the selected player"):
        adapter._request_close(layout, 123)


def test_windows_close_only_addresses_one_visible_ownerless_window(monkeypatch):
    adapter = WindowsAdapter()
    sent, windows = [], [10, 20, 30, 40]
    gui = SimpleNamespace(EnumWindows=lambda visit, arg: [visit(w, arg) for w in windows],
                          IsWindowVisible=lambda w: w != 20,
                          GetWindow=lambda w, flag: 10 if w == 30 else 0,
                          PostMessage=lambda *args: sent.append(args))
    process = SimpleNamespace(GetWindowThreadProcessId=lambda w: (1, 777 if w == 10 else 123))
    monkeypatch.setitem(sys.modules, "win32con", SimpleNamespace(GW_OWNER=4, WM_CLOSE=16))
    monkeypatch.setitem(sys.modules, "win32gui", gui)
    monkeypatch.setitem(sys.modules, "win32process", process)
    adapter._request_close(None, 123)
    windows.append(50)
    with pytest.raises(RuntimeError, match="one player window"):
        adapter._request_close(None, 123)
    assert sent == [(40, 16, 0, 0)]


@pytest.mark.skipif(sys.platform != "darwin", reason="requires macOS Objective-C bridge")
def test_air_quit_dispatches_once_to_an_in_memory_receiver(monkeypatch):
    """Exercise JXA method dispatch without targeting an application."""
    adapter = MacOSAdapter()
    captured = []
    with monkeypatch.context() as patch:
        def capture(args, **kwargs):
            captured.append(args)
            return SimpleNamespace(returncode=0, stdout="requested\n")

        patch.setattr(platforms.subprocess, "run", capture)
        from pathlib import Path
        adapter._request_close(SimpleNamespace(install=Path("/fixture")), 123)
    script = captured[0][-3]
    lookup = "$.NSRunningApplication.runningApplicationWithProcessIdentifier(Number(args[0]))"
    assert script.count(lookup) == 1
    script = script.replace(lookup, "$.TestBlueStacksQuitReceiver.alloc.init")
    assert "NSRunningApplication" not in script
    # Zero-argument Objective-C methods are invoked by property access in JXA.
    stub = """
ObjC.import("AppKit")
var calls = 0
ObjC.registerSubclass({
    name: "TestBlueStacksQuitReceiver",
    superclass: "NSObject",
    methods: {
        terminate: {types: ["bool", []], implementation: function() { calls++; return true }},
        executableURL: {types: ["id", []], implementation: function() { return $.NSURL.fileURLWithPath("/fixture/BlueStacks") }}
    }
})
"""
    script = script.replace("function run(args)", "function requestQuit(args)")
    script += '\nfunction run(args) { return [requestQuit(args), calls].join(" ") }'
    runner = ["/usr/bin/osascript", "-l", "JavaScript", "-e", stub + script, "123"]
    for path, expected in (("/fixture/Other", "unavailable 0"), ("/fixture/BlueStacks", "requested 1")):
        result = subprocess.run(runner + [path], capture_output=True, text=True, timeout=15, check=True)
        assert result.stdout.strip() == expected


@pytest.mark.skipif(os.name != "nt", reason="requires Windows messages")
def test_windows_close_posts_to_a_private_message_window(monkeypatch):
    """Only our invisible test window can reach the real message sender."""
    from uuid import uuid4
    import win32api
    import win32con
    import win32gui

    received = []

    def procedure(handle, message, wparam, lparam):
        if message == win32con.WM_CLOSE:
            received.append(handle)
            return 0
        return win32gui.DefWindowProc(handle, message, wparam, lparam)

    cls = win32gui.WNDCLASS()
    cls.hInstance = win32api.GetModuleHandle(None)
    cls.lpszClassName = "PrivacyTest" + uuid4().hex
    cls.lpfnWndProc = procedure
    win32gui.RegisterClass(cls)
    handle = None
    try:
        handle = win32gui.CreateWindowEx(0, cls.lpszClassName, "", 0, 0, 0, 0, 0,
                                         win32con.HWND_MESSAGE, 0, cls.hInstance, None)
        monkeypatch.setattr(win32gui, "EnumWindows", lambda visit, arg: visit(handle, arg))
        monkeypatch.setattr(win32gui, "IsWindowVisible", lambda h: h == handle)
        WindowsAdapter()._request_close(None, os.getpid())
        win32gui.PumpWaitingMessages()
        assert received == [handle]
    finally:
        if handle:
            win32gui.DestroyWindow(handle)
        win32gui.UnregisterClass(cls.lpszClassName, cls.hInstance)


def test_installation_paths_must_be_distinct(tmp_path, monkeypatch):
    first = installation(tmp_path, "NXT", ("Alpha",))
    second = {**first, "source": "MSI"}
    monkeypatch.setattr(platforms.registry_handler, "get_all_bluestacks_installations",
                        lambda: [first, second])
    assert not WindowsAdapter().discover()
