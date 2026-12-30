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
        self.set_home_allowed = True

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
        if command == "am start --user 0 -a android.settings.HOME_SETTINGS":
            if self.choices:
                selected = self.choices.pop(0)
                if selected not in self.handlers:
                    self.handlers.append(selected)
                self.default = selected
            return "Starting: Intent"
        if command == "am start --user 0 -a android.intent.action.MAIN -c android.intent.category.HOME":
            self.foreground = self.default
            return "Starting: Intent"
        if command.startswith("cmd package set-home-activity --user 0 "):
            if not self.set_home_allowed:
                raise RuntimeError("Home assignment requires guest choice")
            component = command.rsplit(" ", 1)[-1]
            package = component.split("/", 1)[0]
            if package not in self.handlers:
                raise RuntimeError("Home activity is not enabled")
            self.default = package
            return "Success"
        raise AssertionError(f"unexpected Android command: {command}")

    def install(self, path, expected_digest=None):
        assert self.next_install_package
        assert self.next_install_package not in self.installed
        if expected_digest:
            assert hashlib.sha256(path.read_bytes()).hexdigest() == expected_digest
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

    def uninstall_new(self, package, *, expected_digest=None, safe_home=None):
        assert package in self.installed
        if expected_digest:
            assert hashlib.sha256(self.installed[package]["bytes"]).hexdigest() == expected_digest
        if safe_home:
            assert self.default == safe_home and self.foreground == safe_home
        self.installed.pop(package)
        if package in self.handlers:
            self.handlers.remove(package)
        return "Success"


@pytest.fixture(autouse=True)
def clear_qualifications(monkeypatch):
    launcher._INSTALLED_BY_US.clear()
    monkeypatch.setattr(launcher, "_CONSENT_TIMEOUT", 0)
    yield
    launcher._INSTALLED_BY_US.clear()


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


@pytest.mark.parametrize("removing", [(), ("com.uncube.launcher3",)])
def test_nougat_settings_fallback_is_never_a_launcher_candidate(removing, monkeypatch):
    old = "com.uncube.launcher3"
    device = FakeDevice(handlers=(old, "com.android.settings"), default=old, sdk=25)
    real_shell = device.shell

    def nougat(command):
        if "query-activities" in command:
            return ("2 activities found:\n"
                    "  Activity #0:\n    priority=0 preferredOrder=0 match=0x108000 specificIndex=-1 isDefault=true\n"
                    "    com.uncube.launcher3/com.bluestacks.launcher.activity.HomeActivity\n"
                    "  Activity #1:\n    priority=-1000 preferredOrder=0 match=0x108000 specificIndex=-1 isDefault=true\n"
                    "    com.android.settings/.FallbackHome")
        if "resolve-activity" in command:
            return "com.uncube.launcher3/com.bluestacks.launcher.activity.HomeActivity"
        return real_shell(command)

    monkeypatch.setattr(device, "shell", nougat)
    monkeypatch.setattr(apk, "latest_kiss", lambda *a, **kw: apk.KISS)
    home = launcher.HomeManager(device, RELEASE)
    step = home.plan(removing, "", auto_kiss=True)
    assert step.snapshot()["handlers"] == [old]
    assert step.snapshot()["source"] == "kiss" and step.target == apk.KISS.package
    assert "com.android.settings" not in home._handler_components()
    if removing:
        with pytest.raises(RuntimeError, match="Get KISS"):
            home.plan(removing, "")


def test_auto_kiss_does_not_promote_an_unselected_nondefault_launcher(monkeypatch):
    device = FakeDevice(handlers=(OLD, ALT), default=OLD)
    monkeypatch.setattr(apk, "latest_kiss", lambda *a, **kw: apk.KISS)
    step = launcher.HomeManager(device).plan((OLD,), "", auto_kiss=True)
    assert step.target == apk.KISS.package and step.snapshot()["source"] == "kiss"


def test_verified_local_apk_can_replace_stock_home_without_file_removal(tmp_path, monkeypatch):
    device = FakeDevice()
    path = tmp_path / "KISS.apk"
    path.write_bytes(b"fixture KISS bytes")
    info = replace(apk.KISS, digest=hashlib.sha256(path.read_bytes()).hexdigest())
    monkeypatch.setattr(apk, "inspect_apk", lambda *args: info)
    monkeypatch.setattr(apk, "latest_kiss", lambda *a, **kw: pytest.fail("unexpected lookup"))
    manager = launcher.HomeManager(device, RELEASE)
    step = manager.plan((), str(path))
    assert step.snapshot()["source"] == "local" and step.snapshot()["removing"] == []
    device.next_install_package = info.package
    manager.apply(step, str(path))
    assert device.default == info.package and OLD in device.installed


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
    device.set_home_allowed = False
    manager = launcher.HomeManager(device, RELEASE)
    step = manager.plan((OLD,), "")
    assert step.snapshot()["source"] == "existing"

    manager.apply(step)
    manager.guard(OLD)
    assert device.default == ALT
    assert device.foreground == ALT
    assert "am start --user 0 -a android.settings.HOME_SETTINGS" in device.calls
    assert any("cmd package set-home-activity --user 0 " in call for call in device.calls)
    assert not any("role add-role-holder" in call for call in device.calls)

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
    device.set_home_allowed = False
    manager = launcher.HomeManager(device, RELEASE)
    step = manager.plan((OLD,), "")

    manager.apply(step)
    manager.restore(step)

    assert device.default == OLD
    assert device.foreground == OLD
    assert device.calls.count("am start --user 0 -a android.settings.HOME_SETTINGS") == 2
    assert manager._active is None


def test_declined_local_switch_restores_old_home_and_removes_only_exact_new_apk(
        tmp_path, monkeypatch):
    device = FakeDevice()
    device.set_home_allowed = False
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
    device.install = lambda staged, expected_digest=None: device.installed.setdefault(
        LOCAL, {"path": f"/data/app/{LOCAL}/base.apk", "bytes": b"unexpected bytes"}
    )

    with pytest.raises(RuntimeError, match="did not match"):
        launcher.HomeManager(device, RELEASE).apply(step, str(path))
    assert device.default == OLD
    assert "am start --user 0 -a android.settings.HOME_SETTINGS" not in device.calls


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
    device.set_home_allowed = False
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
    device.set_home_allowed = False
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


def test_automatic_kiss_uses_latest_reviewed_identity_and_user_zero_home(tmp_path, monkeypatch):
    kiss_bytes = b"latest signed KISS fixture"
    kiss = replace(apk.KISS, version="3.31.0", digest=hashlib.sha256(kiss_bytes).hexdigest())
    latest_calls = []

    def latest(sdk, abis, progress=None, cancelled=None):
        latest_calls.append((sdk, abis))
        return kiss

    def download(destination, info=None, progress=None, cancelled=None):
        destination.write_bytes(kiss_bytes)
        return info

    monkeypatch.setattr(apk, "latest_kiss", latest, raising=False)
    monkeypatch.setattr(apk, "download_kiss", download)
    device = FakeDevice()
    device.next_install_package = kiss.package
    manager = launcher.HomeManager(device, RELEASE)
    step = manager.plan((), "", auto_kiss=True)

    assert step.snapshot()["source"] == "kiss"
    assert step.snapshot()["removing"] == []
    assert step.snapshot()["version_name"] == "3.31.0"
    assert kiss.digest in step.detail and kiss.signer in step.detail
    assert len(latest_calls) == 1

    manager.apply(step)
    assert len(latest_calls) == 2
    assert device.default == kiss.package
    assert device.foreground == kiss.package
    assert kiss.package in device.installed
    assert "cmd package set-home-activity --user 0 " + FakeDevice._component(kiss.package) in device.calls
    assert "am start --user 0 -a android.intent.action.MAIN -c android.intent.category.HOME" in device.calls


def test_restore_switches_back_before_removing_automatic_kiss(monkeypatch):
    kiss_bytes = b"latest signed KISS fixture"
    kiss = replace(apk.KISS, version="3.31.0", digest=hashlib.sha256(kiss_bytes).hexdigest())
    monkeypatch.setattr(apk, "latest_kiss", lambda *a, **k: kiss, raising=False)
    monkeypatch.setattr(apk, "download_kiss", lambda destination, info=None, **k:
                        (destination.write_bytes(kiss_bytes), info)[1])
    device = FakeDevice()
    device.next_install_package = kiss.package
    manager = launcher.HomeManager(device, RELEASE)
    step = manager.plan((), "", auto_kiss=True)
    manager.apply(step)
    assert device.default == kiss.package

    launcher.HomeManager(device, RELEASE).restore(step)
    assert device.default == OLD
    assert device.foreground == OLD
    assert kiss.package not in device.installed


@pytest.mark.parametrize("interrupt", [False, True])
def test_nougat_framework_home_chooser_after_install(monkeypatch, interrupt):
    payload = b"signed Nougat launcher"
    kiss = replace(apk.KISS, digest=hashlib.sha256(payload).hexdigest())
    monkeypatch.setattr(apk, "latest_kiss", lambda *a, **kw: kiss)
    monkeypatch.setattr(apk, "download_kiss", lambda path, **kw: (path.write_bytes(payload), kiss)[1])
    device = FakeDevice(sdk=25)
    device.next_install_package = kiss.package
    manager = launcher.HomeManager(device, RELEASE)
    step = manager.plan((), "", auto_kiss=True)
    shell = device.shell
    chooser = [False]

    def choose(command):
        if "resolve-activity" in command and kiss.package in device.installed and not chooser[0]:
            return "android/com.android.internal.app.ResolverActivity"
        if command.startswith("cmd package set-home-activity"):
            if interrupt and kiss.package in command:
                raise KeyboardInterrupt
            chooser[0] = True
        return shell(command)

    monkeypatch.setattr(device, "shell", choose)
    if interrupt:
        with pytest.raises(KeyboardInterrupt):
            manager.apply(step)
        manager.restore(step)
        assert device.default == OLD and device.foreground == OLD
        assert kiss.package not in device.installed
    else:
        manager.apply(step)
        assert device.default == kiss.package and device.foreground == kiss.package
    assert OLD in device.installed


def test_manual_mode_does_not_fetch_and_verified_third_party_default_is_unchanged(monkeypatch):
    called = []
    monkeypatch.setattr(apk, "latest_kiss", lambda *a, **k: called.append(True), raising=False)
    with pytest.raises(RuntimeError, match="Get KISS"):
        launcher.HomeManager(FakeDevice(), RELEASE).plan((OLD,), "")
    with pytest.raises(ValueError, match="explicit automatic"):
        launcher.HomeManager(FakeDevice(), RELEASE).plan((), "")
    assert launcher.HomeManager(FakeDevice(handlers=(ALT,), default=ALT), RELEASE).plan(
        (), "", auto_kiss=True
    ) is None
    assert not called


def test_installed_kiss_is_reused_without_latest_metadata_or_download(monkeypatch):
    kiss_bytes = b"installed signed KISS fixture"
    kiss = apk.KISS
    device = FakeDevice(handlers=(OLD, kiss.package), default=OLD)
    device.installed[kiss.package] = {
        "path": f"/data/app/{kiss.package}/base.apk", "bytes": kiss_bytes,
    }
    monkeypatch.setattr(apk, "latest_kiss", lambda *a, **k: pytest.fail("unexpected network metadata"),
                        raising=False)
    monkeypatch.setattr(apk, "download_kiss", lambda *a, **k: pytest.fail("unexpected download"))

    manager = launcher.HomeManager(device, RELEASE)
    step = manager.plan((), "", auto_kiss=True)
    assert step.snapshot()["source"] == "existing"
    manager.apply(step)
    assert device.default == kiss.package


def test_latest_metadata_failure_and_apply_drift_preserve_original(tmp_path, monkeypatch):
    with pytest.raises(RuntimeError, match="metadata unavailable"):
        monkeypatch.setattr(apk, "latest_kiss", lambda *a, **k: (_ for _ in ()).throw(
            RuntimeError("metadata unavailable")), raising=False)
        launcher.HomeManager(FakeDevice(), RELEASE).plan((), "", auto_kiss=True)

    first_bytes = b"first KISS bytes"
    second_bytes = b"changed KISS bytes"
    first = replace(apk.KISS, version="3.31.0", digest=hashlib.sha256(first_bytes).hexdigest())
    second = replace(apk.KISS, version="3.32.0", digest=hashlib.sha256(second_bytes).hexdigest())
    infos = iter((first, second))
    monkeypatch.setattr(apk, "latest_kiss", lambda *a, **k: next(infos), raising=False)
    device = FakeDevice()
    manager = launcher.HomeManager(device, RELEASE)
    step = manager.plan((), "", auto_kiss=True)
    with pytest.raises(RuntimeError, match="changed after preview"):
        manager.apply(step)
    assert device.default == OLD
    assert first.package not in device.installed or first.package == OLD


def test_restore_preserves_user_selected_unrelated_home(tmp_path, monkeypatch):
    kiss_bytes = b"latest signed KISS fixture"
    kiss = replace(apk.KISS, version="3.31.0", digest=hashlib.sha256(kiss_bytes).hexdigest())
    monkeypatch.setattr(apk, "latest_kiss", lambda *a, **k: kiss, raising=False)
    monkeypatch.setattr(apk, "download_kiss", lambda destination, info=None, **k:
                        (destination.write_bytes(kiss_bytes), info)[1])
    device = FakeDevice()
    device.next_install_package = kiss.package
    manager = launcher.HomeManager(device, RELEASE)
    step = manager.plan((), "", auto_kiss=True)
    manager.apply(step)
    device.handlers.append(ALT)
    device.installed[ALT] = {"path": f"/data/app/{ALT}/base.apk", "bytes": b"other home"}
    device.default = ALT
    device.foreground = ALT

    with pytest.raises(RuntimeError, match="changed after this operation"):
        launcher.HomeManager(device, RELEASE).restore(step)
    assert device.default == ALT
    assert kiss.package in device.installed


def test_old_home_v1_recovery_step_is_still_accepted():
    device = FakeDevice()
    state = {
        "version": 1,
        "user": 0,
        "removing": [OLD],
        "handlers": [OLD],
        "default": OLD,
        "component": FakeDevice._component(OLD),
        "sdk": 25,
        "abis": ["x86"],
        "release": RELEASE,
        "source": "kiss",
        "package": apk.KISS.package,
        "digest": apk.KISS.digest,
        "signer": apk.KISS.signer,
        "version_name": apk.KISS.version,
    }
    legacy = launcher.Step.create("home", apk.KISS.package, state, "legacy HOME-01")

    launcher.HomeManager(device, RELEASE).restore(legacy)
    assert device.default == OLD
    assert apk.KISS.package not in device.installed


def test_progress_and_cancel_callbacks_reach_auto_kiss_resolution_and_download(monkeypatch):
    kiss_bytes = b"latest signed KISS fixture"
    kiss = replace(apk.KISS, version="3.31.0", digest=hashlib.sha256(kiss_bytes).hexdigest())
    seen = []

    def latest(sdk, abis, progress=None, cancelled=None):
        assert callable(progress) and callable(cancelled)
        progress("verified index")
        seen.append("latest")
        return kiss

    def download(destination, info=None, progress=None, cancelled=None):
        assert callable(progress) and callable(cancelled)
        progress("verified APK")
        seen.append("download")
        destination.write_bytes(kiss_bytes)
        return info

    monkeypatch.setattr(apk, "latest_kiss", latest, raising=False)
    monkeypatch.setattr(apk, "download_kiss", download)
    device = FakeDevice()
    device.next_install_package = kiss.package
    messages = []
    manager = launcher.HomeManager(device, RELEASE, progress=messages.append, cancelled=lambda: False)
    step = manager.plan((), "", auto_kiss=True)
    manager.apply(step)

    assert seen == ["latest", "latest", "download"]
    assert any("verified index" in message for message in messages)
    assert any("verified APK" in message for message in messages)


def test_cancellation_blocks_auto_kiss_before_metadata_or_install(monkeypatch):
    monkeypatch.setattr(apk, "latest_kiss", lambda *a, **k: pytest.fail("unexpected metadata"),
                        raising=False)
    device = FakeDevice()
    with pytest.raises(RuntimeError, match="canceled"):
        launcher.HomeManager(device, RELEASE, cancelled=lambda: True).plan((), "", auto_kiss=True)
    assert device.default == OLD and apk.KISS.package not in device.installed
