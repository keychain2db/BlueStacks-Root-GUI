"""ADB transport contract with no ADB server, socket or emulator required."""
from __future__ import annotations

import os
import hashlib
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
        elif "am get-current-user" in script:
            result = "0"
        elif "id -u" in script:
            result = uid if script.startswith("su ") else "2000"
        elif "echo writable" in script:
            result = "writable"
        elif "pm uninstall --user 0 " in script:
            result = "Success"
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
    assert client.boot == BOOT and client.sdk == 33
    assert not client.root_available
    with pytest.raises(RuntimeError, match="root access"):
        client.root("true")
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


def test_rootless_probe_allows_only_normal_scoped_package_actions(monkeypatch, tmp_path):
    client, _, calls = _fixture(monkeypatch, tmp_path, uid="2000")
    identity = client.probe(require_root=False)
    assert identity and client.sdk == 33 and client.boot == BOOT
    assert not client.root_available
    assert all("su -c" not in args[-1] for args in calls if "shell" in args)
    with pytest.raises(RuntimeError, match="root access"):
        client.root("true")

    apk = tmp_path / "example launcher.apk"
    content = b"fixture"
    apk.write_bytes(content)
    client.install(apk, hashlib.sha256(content).hexdigest())
    assert calls[-1][7:] == ["install", "--user", "0", str(apk)]
    assert "-R" not in calls[-1]

    with pytest.raises(TypeError):
        client.uninstall_new("org.example.home")
    assert not any("pm uninstall" in args[-1] for args in calls)


def test_strict_install_never_replaces_a_package_or_grants_permissions(monkeypatch, tmp_path):
    client, _, calls = _fixture(monkeypatch, tmp_path)
    client.probe()
    apk = tmp_path / "example launcher.apk"
    content = b"fixture"
    apk.write_bytes(content)
    client.install(apk, hashlib.sha256(content).hexdigest())
    assert calls[-1][7:] == ["install", "--user", "0", str(apk)]


@pytest.mark.parametrize("reply,expected", [
    ("Success\r\n", ""),
    ("Failure [INSTALL_FAILED_INSUFFICIENT_STORAGE]", "Free space"),
    ("Failure [INSTALL_FAILED_ALREADY_EXISTS]", "already present"),
    ("Failure [INSTALL_FAILED_USER_RESTRICTED]", "install prompt"),
    ("123456 bytes transferred", "did not confirm"),
])
def test_bundled_nougat_install_result_on_stderr(monkeypatch, tmp_path, reply, expected):
    client, _, _ = _fixture(monkeypatch, tmp_path, uid="2000", api="25")
    client.probe(require_root=False)
    original = device.adb_handler._run

    def bundled(args, timeout):
        if "install" in args:
            return CompletedProcess(args, 0, "1 file pushed in 0.02s", reply)
        return original(args, timeout)

    monkeypatch.setattr(device.adb_handler, "_run", bundled)
    path = tmp_path / "KISS.apk"
    path.write_bytes(b"reviewed")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if expected:
        with pytest.raises(RuntimeError, match=expected):
            client.install(path, digest)
    else:
        client.install(path, digest)


def test_install_rechecks_reviewed_bytes_after_guest_preflight(monkeypatch, tmp_path):
    client, _, calls = _fixture(monkeypatch, tmp_path)
    client.probe()
    apk = tmp_path / "example launcher.apk"
    content = b"reviewed bytes"
    apk.write_bytes(content)
    client._verify_package_actions = lambda: apk.write_bytes(b"changed bytes")

    with pytest.raises(RuntimeError, match="changed before installation"):
        client.install(apk, hashlib.sha256(content).hexdigest())
    assert not any("install" in args for args in calls)


def test_rollback_never_uninstalls_a_protected_package_or_uses_changed_player(monkeypatch, tmp_path):
    client, state, calls = _fixture(monkeypatch, tmp_path)
    client.probe()
    for value in ("-k", "com.android.settings", "com.bluestacks.home", "com.google.android.gms",
                  "com.bluestacks.services", "gg.now.core"):
        with pytest.raises(ValueError, match="protected"):
            client.uninstall_new(value, expected_digest="a" * 64, safe_home="org.example.safe")
    with pytest.raises(ValueError, match="valid reviewed APK digest"):
        client.uninstall_new("org.example.home", expected_digest=None, safe_home=None)
    state["owner"] = "new-player"
    with pytest.raises(RuntimeError, match="changed"):
        client.uninstall_new("org.example.home", expected_digest="a" * 64, safe_home="org.example.safe")
    assert not any("pm uninstall" in args[-1] for args in calls)


def test_rollback_rechecks_exact_digest_and_working_home_after_transport_preflight(
        monkeypatch, tmp_path):
    client, _, calls = _fixture(monkeypatch, tmp_path)
    client.probe()
    digest = hashlib.sha256(b"new exact launcher").hexdigest()
    safe_home = "org.example.safehome"
    checks = []
    client._verify_package_actions = lambda: checks.append("transport-user-boot")
    client._installed_package_digest = lambda package: checks.append("digest") or digest
    client._verify_safe_home = lambda home, removing: checks.append(("home", home, removing))

    assert "Success" in client.uninstall_new(
        "org.example.home", expected_digest=digest, safe_home=safe_home
    )
    assert checks == ["transport-user-boot", "digest", "transport-user-boot",
                      ("home", safe_home, "org.example.home")]
    assert "pm uninstall --user 0 org.example.home" in calls[-1][-1]

    calls.clear()
    checks.clear()
    client._installed_package_digest = lambda package: checks.append("digest") or "0" * 64
    with pytest.raises(RuntimeError, match="changed before rollback"):
        client.uninstall_new("org.example.home", expected_digest=digest, safe_home=safe_home)
    assert checks == ["transport-user-boot", "digest"]
    assert not any("pm uninstall --user 0" in args[-1] for args in calls)


def test_safe_home_check_requires_user_zero_default_handler_and_foreground(monkeypatch, tmp_path):
    client, _, _ = _fixture(monkeypatch, tmp_path)
    safe = "org.example.safehome"
    component = f"{safe}/{safe}.Home"
    outputs = {
        "am get-current-user": "0",
        "cmd package resolve-activity --brief --user 0 -a android.intent.action.MAIN -c android.intent.category.HOME": component,
        "cmd package query-activities --brief --user 0 -a android.intent.action.MAIN -c android.intent.category.HOME": component,
        "dumpsys activity activities": f"mResumedActivity: ActivityRecord{{1 u0 {component} t1}}",
    }
    monkeypatch.setattr(client, "shell", lambda command: outputs[command])
    client._verify_safe_home(safe, "org.example.newhome")

    outputs["dumpsys activity activities"] = (
        "mResumedActivity: ActivityRecord{1 u0 org.example.newhome/org.example.newhome.Home t1}"
    )
    with pytest.raises(RuntimeError, match="foreground"):
        client._verify_safe_home(safe, "org.example.newhome")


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
