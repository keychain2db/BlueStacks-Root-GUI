"""Home switching, trust, qualification, and recovery with an isolated ADB fixture."""
from __future__ import annotations

import hashlib
from dataclasses import replace
from pathlib import Path

import pytest

from debloat import apk, launcher

OLD = "com.bluestacks.home"
ALT = "org.example.home"
LOCAL = "org.example.localhome"
RELEASE = "Windows 5.22.110.1001"
SIGNER = "24" * 32


class FakeDevice:
    def __init__(self, *, handlers=(OLD,), default=OLD, sdk=33,
                 abis="x86_64,arm64-v8a", users=(0,), choices=()):
        self.sdk = sdk
        self.owner = "fixture-player"
        self.serial = "127.0.0.1:5557"
        self.abi_list = abis
        self.user = 0
        self.handlers = list(handlers)
        self.default = default
        self.foreground = default
        self.users = users
        self.retained = set()
        self.choices = list(choices)
        self.installed = {
            package: {"path": f"/system/app/{package}/base.apk",
                      "bytes": package.encode("ascii")}
            for package in self.handlers
        }
        self.calls = []
        self.next_install_package = ""

    @staticmethod
    def _component(package):
        return f"{package}/{package}.Home"

    def shell(self, command):
        self.calls.append(command)
        if command == "am get-current-user":
            return str(self.user)
        if command == "getprop ro.product.cpu.abilist":
            return self.abi_list
        if command == "getprop ro.product.cpu.abi":
            return self.abi_list.split(",")[0]
        if "query-activities" in command:
            return "\n".join(self._component(package) for package in self.handlers)
        if "resolve-activity" in command:
            return self._component(self.default)
        if command.startswith("pm list packages -u --user 0 "):
            package = command.rsplit(" ", 1)[-1]
            return f"package:{package}" if package in self.retained or package in self.installed else ""
        if command.startswith("pm list packages --user 0 "):
            package = command.rsplit(" ", 1)[-1]
            return f"package:{package}" if package in self.installed else ""
        if command.startswith("pm path --user 0 "):
            package = command.rsplit(" ", 1)[-1]
            item = self.installed.get(package)
            return "" if item is None else "package:" + item["path"]
        if command == "dumpsys activity activities":
            return ("mResumedActivity: ActivityRecord{1 u0 "
                    + self._component(self.foreground) + " t1}")
        if command == "pm list users":
            return "Users:\n" + "\n".join(
                f"  UserInfo{{{number}:Owner:13}} running" for number in self.users
            )
        if command == "am start -a android.settings.HOME_SETTINGS":
            if self.choices:
                selected = self.choices.pop(0)
                if selected not in self.handlers:
                    self.handlers.append(selected)
                self.default = selected
            return "Starting: Intent"
        if command == "am start -a android.intent.action.MAIN -c android.intent.category.HOME":
            self.foreground = self.default
            return "Starting: Intent"
        raise AssertionError(f"unexpected Android command: {command}")

    def install(self, path):
        assert self.next_install_package
        assert self.next_install_package not in self.installed
        self.installed[self.next_install_package] = {
            "path": f"/data/app/{self.next_install_package}/base.apk",
            "bytes": path.read_bytes(),
        }
        self.handlers.append(self.next_install_package)

    def _run(self, args, timeout=60, connect=False):
        if args[0] == "pull":
            remote, local = args[1], args[2]
            for item in self.installed.values():
                if item["path"] == remote:
                    with open(local, "wb") as stream:
                        stream.write(item["bytes"])
                    return "1 file pulled"
            raise RuntimeError("fixture package path disappeared")
        if args[0] == "uninstall":
            package = args[1]
            self.installed.pop(package, None)
            if package in self.handlers:
                self.handlers.remove(package)
            return "Success"
        raise AssertionError(f"unexpected ADB command: {args!r}")

    def uninstall_new(self, package):
        assert package in self.installed
        self.installed.pop(package)
        if package in self.handlers:
            self.handlers.remove(package)
        return "Success"


@pytest.fixture(autouse=True)
def clear_qualifications(monkeypatch):
    launcher._QUALIFIED_KISS.clear()
    launcher._INSTALLED_BY_US.clear()
    monkeypatch.setattr(launcher, "_CONSENT_TIMEOUT", 0)
    yield
    launcher._QUALIFIED_KISS.clear()


def test_plan_freezes_exact_selection_and_local_identity_without_path(tmp_path, monkeypatch):
    device = FakeDevice()
    path = tmp_path / "local launcher.apk"
    content = b"reviewed launcher fixture"
    path.write_bytes(content)
    digest = hashlib.sha256(content).hexdigest()
    info = apk.Apk(LOCAL, "15", 23, digest, SIGNER, ("x86_64",))
    monkeypatch.setattr(apk, "inspect_apk", lambda *args: info)

    step = launcher.HomeManager(device, RELEASE).plan((OLD,), str(path))
    snapshot = step.snapshot()

    assert step.kind == "home"
    assert step.target == LOCAL
    assert snapshot["removing"] == [OLD]
    assert snapshot["source"] == "local"
    assert snapshot["package"] == LOCAL
    assert snapshot["digest"] == digest
    assert snapshot["signer"] == SIGNER
    assert "local launcher.apk" not in step.before
    assert SIGNER in step.detail and digest in step.detail


def test_requires_user_zero_and_a_single_enabled_default(monkeypatch):
    device = FakeDevice()
    device.user = 10
    with pytest.raises(RuntimeError, match="user 0"):
        launcher.HomeManager(device, RELEASE).plan((OLD,), "")

    device.user = 0
    path = Path("local.apk").resolve()
    info = apk.Apk(LOCAL, "15", 23, "a" * 64, SIGNER, ("x86_64",))
    monkeypatch.setattr(apk, "inspect_apk", lambda *args: info)
    device.installed[LOCAL] = {"path": f"/data/app/{LOCAL}/base.apk", "bytes": b"existing"}
    with pytest.raises(RuntimeError, match="already installed"):
        # A local APK cannot replace an installed package, even when disabled.
        launcher.HomeManager(device, RELEASE).plan((OLD,), str(path))


def test_existing_alternative_requires_settings_and_foreground_guard():
    device = FakeDevice(handlers=(OLD, ALT), default=OLD, choices=(ALT,))
    manager = launcher.HomeManager(device, RELEASE)
    step = manager.plan((OLD,), "")
    assert step.snapshot()["source"] == "existing"

    manager.apply(step)
    manager.guard(OLD)
    assert device.default == ALT
    assert device.foreground == ALT
    assert "am start -a android.settings.HOME_SETTINGS" in device.calls
    assert not any("set-home-activity" in call or "role add-role-holder" in call
                   for call in device.calls)

    device.default = OLD
    device.foreground = OLD
    with pytest.raises(RuntimeError, match="foreground"):
        manager.guard(OLD)


def test_multiple_installed_alternatives_are_not_chosen_arbitrarily():
    device = FakeDevice(handlers=(OLD, ALT, LOCAL), default=OLD)
    with pytest.raises(RuntimeError, match="Several installed Home apps"):
        launcher.HomeManager(device, RELEASE).plan((OLD,), "")


def test_restore_uses_home_settings_to_return_to_prior_default():
    device = FakeDevice(handlers=(OLD, ALT), default=OLD, choices=(ALT, OLD))
    manager = launcher.HomeManager(device, RELEASE)
    step = manager.plan((OLD,), "")

    manager.apply(step)
    manager.restore(step)

    assert device.default == OLD
    assert device.foreground == OLD
    assert device.calls.count("am start -a android.settings.HOME_SETTINGS") == 2
    assert manager._active is None


def test_declined_local_switch_restores_old_home_and_removes_only_exact_new_apk(
        tmp_path, monkeypatch):
    device = FakeDevice()
    path = tmp_path / "local launcher.apk"
    content = b"reviewed launcher fixture"
    path.write_bytes(content)
    digest = hashlib.sha256(content).hexdigest()
    info = apk.Apk(LOCAL, "15", 23, digest, SIGNER, ("x86_64",))
    monkeypatch.setattr(apk, "inspect_apk", lambda *args: info)
    monkeypatch.setattr(launcher, "_CONSENT_TIMEOUT", 0)
    monkeypatch.setattr(launcher.time, "sleep", lambda _: None)
    manager = launcher.HomeManager(device, RELEASE)
    step = manager.plan((OLD,), str(path))
    device.next_install_package = LOCAL

    with pytest.raises(RuntimeError, match="did not confirm"):
        manager.apply(step, str(path))
    assert LOCAL in device.installed
    launcher.HomeManager(device, RELEASE).restore(step)

    assert device.default == OLD
    assert device.foreground == OLD
    assert LOCAL not in device.installed
    assert LOCAL not in device.handlers


def test_wrong_installed_digest_blocks_home_settings_and_keeps_original(
        tmp_path, monkeypatch):
    device = FakeDevice()
    path = tmp_path / "local launcher.apk"
    content = b"reviewed launcher fixture"
    path.write_bytes(content)
    digest = hashlib.sha256(content).hexdigest()
    info = apk.Apk(LOCAL, "15", 23, digest, SIGNER, ("x86_64",))
    monkeypatch.setattr(apk, "inspect_apk", lambda *args: info)
    step = launcher.HomeManager(device, RELEASE).plan((OLD,), str(path))
    device.next_install_package = LOCAL
    device.install = lambda staged: device.installed.setdefault(
        LOCAL, {"path": f"/data/app/{LOCAL}/base.apk", "bytes": b"unexpected bytes"}
    )

    with pytest.raises(RuntimeError, match="did not match"):
        launcher.HomeManager(device, RELEASE).apply(step, str(path))
    assert device.default == OLD
    assert "am start -a android.settings.HOME_SETTINGS" not in device.calls


@pytest.mark.parametrize("output", [
    "Users:\n  UserInfo{0:Owner:13} running\n  UserInfo{10:",
    "Users:\n  UserInfo{0:Owner:13} running\n  UserInfo{",
    "Users:\n  UserInfo{:Owner:13}",
    "  UserInfo{0:Owner:13} running",
    "Users:\n  UserInfo{0:Owner:13",
    "Users:\n  UserInfo{0:Owner:13} running\n  UserInfo{0:Owner:13}",
    "Users:\n  UserInfo{0:Owner:13} running\n  UserIn",
    "Users:\n  UserInfo{0:Owner:13} running  UserInfo{10:Work:30}",
    "Users:",
    "",
])
def test_ambiguous_android_user_output_blocks_install(monkeypatch, output):
    device = FakeDevice()
    shell = device.shell
    monkeypatch.setattr(device, "shell", lambda command:
                        output if command == "pm list users" else shell(command))
    with pytest.raises(RuntimeError, match="Android user scope"):
        launcher.HomeManager(device, RELEASE)._require_new_package(LOCAL)
    assert LOCAL not in device.installed and device.default == OLD


def test_complete_owner_record_allows_localized_name_and_hex_flags(monkeypatch):
    device = FakeDevice()
    output = "Users:\r\n\tUserInfo{0:Propriétaire du jeu:c13} running\r\n"
    monkeypatch.setattr(device, "shell", lambda command: output)
    assert launcher.HomeManager(device, RELEASE)._users() == (0,)


def test_install_blocks_retained_package_and_secondary_user_drift(tmp_path, monkeypatch):
    device = FakeDevice()
    path = tmp_path / "home.apk"
    path.write_bytes(b"fixture")
    info = apk.Apk(LOCAL, "15", 23, hashlib.sha256(b"fixture").hexdigest(), SIGNER)
    monkeypatch.setattr(apk, "inspect_apk", lambda *args: info)
    home = launcher.HomeManager(device, RELEASE)
    device.retained.add(LOCAL)
    with pytest.raises(RuntimeError, match="retains"):
        home.plan((OLD,), str(path))
    device.retained.clear()
    step = home.plan((OLD,), str(path))
    device.users = (0, 10)
    with pytest.raises(RuntimeError, match="only Android user 0"):
        home.apply(step, str(path))
    assert LOCAL not in device.installed and device.default == OLD


def test_recovery_leaves_new_bytes_when_other_android_users_make_removal_ambiguous(
        tmp_path, monkeypatch):
    device = FakeDevice()
    path = tmp_path / "local launcher.apk"
    content = b"reviewed launcher fixture"
    path.write_bytes(content)
    digest = hashlib.sha256(content).hexdigest()
    info = apk.Apk(LOCAL, "15", 23, digest, SIGNER, ("x86_64",))
    monkeypatch.setattr(apk, "inspect_apk", lambda *args: info)
    monkeypatch.setattr(launcher, "_CONSENT_TIMEOUT", 0)
    monkeypatch.setattr(launcher.time, "sleep", lambda _: None)
    step = launcher.HomeManager(device, RELEASE).plan((OLD,), str(path))
    device.next_install_package = LOCAL
    with pytest.raises(RuntimeError, match="did not confirm"):
        launcher.HomeManager(device, RELEASE).apply(step, str(path))

    shell = device.shell
    with monkeypatch.context() as patch:
        truncated = "Users:\n  UserInfo{0:Owner:13} running\n  UserInfo{"
        patch.setattr(device, "shell", lambda command:
                      truncated if command == "pm list users" else shell(command))
        with pytest.raises(RuntimeError, match="Android user scope"):
            launcher.HomeManager(device, RELEASE).restore(step)
        assert device.default == OLD and LOCAL in device.installed

    device.users = (0, 10)
    with pytest.raises(RuntimeError, match="Other Android users"):
        launcher.HomeManager(device, RELEASE).restore(step)
    assert device.default == OLD
    assert LOCAL in device.installed


def test_recovery_after_process_restart_does_not_remove_ambiguous_exact_apk(
        tmp_path, monkeypatch):
    device = FakeDevice()
    path = tmp_path / "local launcher.apk"
    content = b"reviewed launcher fixture"
    path.write_bytes(content)
    digest = hashlib.sha256(content).hexdigest()
    info = apk.Apk(LOCAL, "15", 23, digest, SIGNER, ("x86_64",))
    monkeypatch.setattr(apk, "inspect_apk", lambda *args: info)
    step = launcher.HomeManager(device, RELEASE).plan((OLD,), str(path))
    device.next_install_package = LOCAL
    manager = launcher.HomeManager(device, RELEASE)
    with pytest.raises(RuntimeError, match="did not confirm"):
        manager.apply(step, str(path))

    launcher._INSTALLED_BY_US.clear()  # Simulate process loss before recovery.
    with pytest.raises(RuntimeError, match="cannot prove it added"):
        launcher.HomeManager(device, RELEASE).restore(step)
    assert device.default == OLD
    assert LOCAL in device.installed


def test_kiss_automatic_install_is_cold_blocked_then_release_qualified(tmp_path, monkeypatch):
    kiss_bytes = b"pinned KISS fixture"
    digest = hashlib.sha256(kiss_bytes).hexdigest()
    kiss = replace(apk.KISS, digest=digest, abis=("x86_64",))
    monkeypatch.setattr(apk, "KISS", kiss)
    device = FakeDevice()
    cold = launcher.HomeManager(device, RELEASE)
    with pytest.raises(RuntimeError, match="Get KISS"):
        cold.plan((OLD,), "")

    device.handlers = [OLD, kiss.package]
    device.default = kiss.package
    device.foreground = kiss.package
    device.installed[kiss.package] = {
        "path": f"/data/app/{kiss.package}/base.apk", "bytes": kiss_bytes,
    }
    qualification = launcher.HomeManager(device, RELEASE)
    warmup = qualification.plan((OLD,), "")
    qualification.apply(warmup)
    assert (RELEASE, device.sdk, ("arm64-v8a", "x86_64"), digest) in launcher._QUALIFIED_KISS

    different_sdk = FakeDevice(sdk=34)
    with pytest.raises(RuntimeError, match="Get KISS"):
        launcher.HomeManager(different_sdk, RELEASE).plan((OLD,), "")
    different_abi = FakeDevice(abis="x86")
    with pytest.raises(RuntimeError, match="Get KISS"):
        launcher.HomeManager(different_abi, RELEASE).plan((OLD,), "")

    device.default = OLD
    device.foreground = OLD
    device.handlers = [OLD]
    device.installed.pop(kiss.package)
    device.next_install_package = kiss.package

    def download(destination):
        destination.write_bytes(kiss_bytes)

    monkeypatch.setattr(apk, "download_kiss", download)
    monkeypatch.setattr(apk, "inspect_apk", lambda *args: kiss)
    device.choices = [kiss.package]
    automatic = launcher.HomeManager(device, RELEASE)
    step = automatic.plan((OLD,), "")
    assert step.snapshot()["source"] == "kiss"

    automatic.apply(step)
    assert device.default == kiss.package
    assert kiss.package in device.installed

    device.default = OLD
    device.foreground = OLD
    device.handlers = [OLD]
    device.installed.pop(kiss.package)
    changed_release = launcher.HomeManager(device, "Windows 5.22.110.1002")
    with pytest.raises(RuntimeError, match="Get KISS"):
        changed_release.plan((OLD,), "")
