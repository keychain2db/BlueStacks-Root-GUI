"""ADB transport contract with no ADB server, socket or emulator required."""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from subprocess import CompletedProcess

import pytest

from debloat import device

BOOT = "01234567-abcd-4123-0123-0123456789ab"


def _fixture(monkeypatch, tmp_path, *, uid="0", api="33"):
    calls = []
    state = {"owner": "player-1", "status": "device"}

    def run(args, timeout):
        calls.append(args)
        if "shell" not in args:
            return CompletedProcess(args, 0, "Success" if "install" in args else state["status"])
        script = args[-1]
        marker = re.search(r"__cleanup_[0-9a-f]+", script)[0]
        result = "ok"
        if "version.sdk" in script:
            result = api
        elif "boot_completed" in script:
            result = "1"
        elif "id -u" in script:
            result = uid if script.startswith("su ") else "2000"
        elif "echo writable" in script:
            result = "writable"
        elif not script.startswith("su ") and "cat /proc" in script:
            result = BOOT
        return CompletedProcess(args, 0, f"{result}\n{marker}:0\n")

    monkeypatch.setattr(device.adb_handler, "_run", run)
    client = device.Device(tmp_path / "adb", 5557, lambda: state["owner"])
    monkeypatch.setattr(client, "connected", lambda: state["status"] == "device")
    return client, state, calls


def test_every_shell_is_bound_to_exact_transport_and_boot(monkeypatch, tmp_path):
    client, state, calls = _fixture(monkeypatch, tmp_path)
    with pytest.raises(RuntimeError, match="Verify Android"):
        client.root("true")
    assert client.probe()
    assert client.sdk == 33
    assert client.root("true") == "ok"
    assert BOOT in calls[-1][-1]
    assert all(args[1:7] == ["-H", "127.0.0.1", "-P", "5037", "-s", "127.0.0.1:5557"]
               for args in calls)
    state["owner"] = "different-player"
    with pytest.raises(RuntimeError, match="changed"):
        client.root("true")


@pytest.mark.parametrize("api", ["21", "25", "28", "32", "35"])
def test_android_api_is_detected(monkeypatch, tmp_path, api):
    client, _, _ = _fixture(monkeypatch, tmp_path, api=api)
    client.probe()
    assert client.sdk == int(api)


def test_no_root_or_unknown_api_blocks_access(monkeypatch, tmp_path):
    client, _, _ = _fixture(monkeypatch, tmp_path, uid="2000")
    with pytest.raises(RuntimeError, match="root"):
        client.probe()
    client, _, _ = _fixture(monkeypatch, tmp_path, api="unknown")
    with pytest.raises(RuntimeError, match="API"):
        client.probe()


def test_disconnect_never_uses_the_only_other_device(monkeypatch, tmp_path):
    client, state, calls = _fixture(monkeypatch, tmp_path)
    state["status"] = "offline"
    with pytest.raises(device.ConnectionRequired):
        client.probe()
    assert not calls
    with pytest.raises(RuntimeError, match="Allow ADB"):
        client.connect()
    assert calls[0][-2:] == ["connect", client.serial]
    assert not any("devices" in args or "kill-server" in args for args in calls)


def test_exit_code_alone_cannot_establish_success(monkeypatch, tmp_path):
    client, _, _ = _fixture(monkeypatch, tmp_path)
    client.probe()
    monkeypatch.setattr(device.adb_handler, "_run", lambda *a, **k: CompletedProcess([], 0, "ok"))
    with pytest.raises(RuntimeError, match="Android could not verify"):
        client.root("true")


def test_install_never_replaces_a_package_or_grants_permissions(monkeypatch, tmp_path):
    client, _, calls = _fixture(monkeypatch, tmp_path)
    client.probe()
    apk = tmp_path / "example launcher.apk"
    apk.write_bytes(b"fixture")
    client.install(apk)
    assert calls[-1][7:] == ["install", "-R", "--user", "0", str(apk)]


def test_rollback_never_uninstalls_a_protected_package_or_uses_changed_player(monkeypatch, tmp_path):
    client, state, calls = _fixture(monkeypatch, tmp_path)
    client.probe()
    for value in ("-k", "com.android.settings", "com.bluestacks.home", "com.google.android.gms",
                  "com.bluestacks.services", "gg.now.core"):
        with pytest.raises(ValueError, match="protected"):
            client.uninstall_new(value)
    client.uninstall_new("org.example.home")
    assert calls[-1][7:] == ["uninstall", "--user", "0", "org.example.home"]
    state["owner"] = "new-player"
    with pytest.raises(RuntimeError, match="changed"):
        client.uninstall_new("org.example.home")


def test_large_guest_inventory_is_streamed_to_the_same_boot(monkeypatch, tmp_path):
    client, state, _ = _fixture(monkeypatch, tmp_path)
    client.probe()
    program = "printf 'fixture\\n'\n" * 3000
    streamed = []

    def stream(args, *, input, **kwargs):
        assert args[1:7] == ["-H", "127.0.0.1", "-P", "5037", "-s", "127.0.0.1:5557"]
        assert args[7:] == ["shell", "-T", "su -c 'sh -s'"]
        assert kwargs["timeout"] == 180 and kwargs["capture_output"]
        assert input.startswith(b"run_reviewed() {\n") and input.endswith(b"\n}\nrun_reviewed\n")
        assert program.encode() in input and BOOT.encode() in input and b"\r" not in input
        streamed.append(input)
        marker = re.search(rb"__cleanup_[0-9a-f]+", input)[0]
        return CompletedProcess(args, 0, b"verified\n" + marker + b":0\n")

    monkeypatch.setattr(device.subprocess, "run", stream)
    assert client.root(program) == "verified"
    state["owner"] = "other"
    with pytest.raises(RuntimeError, match="changed"):
        client.root(program)
    assert len(streamed) == 1


@pytest.mark.skipif(os.name == "nt" or not Path("/bin/sh").is_file(), reason="POSIX shell required")
@pytest.mark.parametrize("transfer", ["full", "truncated", "different-boot", "failed"])
def test_streamed_shell_requires_complete_program_and_success(monkeypatch, tmp_path, transfer):
    client, _, _ = _fixture(monkeypatch, tmp_path)
    client.probe()
    client._direct = True
    # Use the actual stream framing with a synthetic boot ID and a harmless
    # local action. A partial transfer must never run even the first command.
    root = tmp_path.resolve()
    (root / "boot").write_text(BOOT if transfer != "different-boot" else "changed")
    program = "printf 'ran' > result\n" + "# padding\n" * 400
    program += "exit 17" if transfer == "failed" else "printf 'verified\\n'"

    def transport(args, timeout, *, payload):
        assert args == ["shell", "-T", "sh -s"]
        data = payload.replace(b"/proc/sys/kernel/random/boot_id", b"boot")
        if transfer == "truncated":
            data = data[:len(data) // 2]
        run = subprocess.run(["/bin/sh", "-s"], cwd=root, input=data, capture_output=True,
                             timeout=5, env={"PATH": "/usr/bin:/bin"})
        # Old ADB transports cannot reliably report the exit code.
        return run.stdout.decode().strip()

    monkeypatch.setattr(client, "_run", transport)
    if transfer == "full":
        assert client.root(program) == "verified"
    else:
        with pytest.raises(RuntimeError, match="Android could not verify"):
            client.root(program)
    assert (root / "result").exists() == (transfer in ("full", "failed"))


@pytest.mark.parametrize("port", [-1, 0, 443, 65536])
def test_invalid_port(port, tmp_path):
    with pytest.raises(ValueError):
        device.Device(tmp_path / "adb", port, lambda: "player")
