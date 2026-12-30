"""The reversible Home fallback mirrors an Android 7 Package Manager session."""
from __future__ import annotations

import pytest

from debloat import apk, launcher
from debloat.journal import Step
from debloat.model import LAUNCHER3
from tests.test_debloat_launcher import ALT, RELEASE, FakeDevice

KISS = apk.KISS.package


class PackageManager(FakeDevice):
    def __init__(self, *, enabled=0):
        super().__init__(handlers=(LAUNCHER3, KISS), default=LAUNCHER3, sdk=25)
        self.installed[LAUNCHER3]["path"] = f"/data/downloads/{LAUNCHER3}/{LAUNCHER3}.apk"
        self.enabled = enabled
        self.changes = []
        self.version = 1074
        self.fail = ""
        self.system = True
        self.no_restore = False
        self.help = "pm disable-user [--user USER_ID]\npm default-state [--user USER_ID]\npm enable [--user USER_ID]"

    def shell(self, command):
        if command == "pm 2>&1 || true":
            return self.help
        if command == f"dumpsys package {LAUNCHER3}":
            flags = "SYSTEM HAS_CODE" if self.system else "HAS_CODE"
            return (f"codePath=/data/downloads/{LAUNCHER3}\nversionCode={self.version} minSdk=24\n"
                    f"flags=[ {flags} ]\nUser 0: installed=true hidden=false suspended=false "
                    f"stopped=false enabled={self.enabled}")
        for verb, state in (("disable-user", 3), ("default-state", 0), ("enable", 1)):
            if command != f"pm {verb} --user 0 {LAUNCHER3}":
                continue
            if state == 3:
                assert self.default == self.foreground == KISS
                assert self.calls.count("dumpsys activity activities") >= 3
                if self.fail == "deny":
                    return "Error: not allowed"
                self.handlers.remove(LAUNCHER3)
            else:
                if self.no_restore:
                    return "Error: refused"
                self.handlers.append(LAUNCHER3)
            self.changes.append(verb)
            self.enabled = state
            if self.fail == "interrupted" and state == 3:
                raise RuntimeError("transport disconnected after command")
            return f"Package {LAUNCHER3} new state: {verb}"
        return super().shell(command)


@pytest.fixture(autouse=True)
def immediate_timeout(monkeypatch):
    monkeypatch.setattr(launcher, "_CONSENT_TIMEOUT", 0)
    monkeypatch.setattr(apk, "latest_kiss", lambda *a, **kw: pytest.fail("unexpected metadata"))
    monkeypatch.setattr(apk, "download_kiss", lambda *a, **kw: pytest.fail("unexpected download"))


def plan(manager):
    return manager.plan((), "", auto_kiss=True, disable_launcher3=True)


@pytest.mark.parametrize("enabled, undo", [(0, "default-state"), (1, "enable")])
def test_persistence_setting_only_after_verified_replacement_and_restart_recovery(enabled, undo):
    device = PackageManager(enabled=enabled)
    manager = launcher.HomeManager(device, RELEASE)
    step = plan(manager)
    assert "disable com.uncube.launcher3" in step.detail
    assert step.snapshot()["launcher3"] == {"enabled": enabled, "version_code": 1074}
    assert not device.changes
    manager.apply(step)
    assert device.changes == ["disable-user"]
    assert device.handlers == [KISS]
    assert LAUNCHER3 in device.installed and device.default == device.foreground == KISS
    # A new process cannot rely on the manager that executed the operation.
    fresh = launcher.HomeManager(device, RELEASE)
    assert plan(fresh) is None
    fresh.restore(step)
    fresh.restore(step)
    assert device.changes == ["disable-user", undo]
    assert device.enabled == enabled
    assert device.default == device.foreground == LAUNCHER3
    assert KISS in device.installed


@pytest.mark.parametrize("failure", ["deny", "interrupted"])
def test_failure_before_or_after_android_changed_enabled_state_is_recoverable(failure):
    device = PackageManager()
    device.fail = failure
    manager = launcher.HomeManager(device, RELEASE)
    step = plan(manager)
    with pytest.raises(RuntimeError, match="disconnected|did not confirm"):
        manager.apply(step)
    assert manager._active is None
    launcher.HomeManager(device, RELEASE).restore(step)
    assert device.enabled == 0
    assert device.default == device.foreground == LAUNCHER3
    assert set(device.handlers) == {LAUNCHER3, KISS}


def test_unresolved_rollback_preserves_verified_replacement():
    device = PackageManager()
    manager = launcher.HomeManager(device, RELEASE)
    step = plan(manager)
    manager.apply(step)
    device.no_restore = True
    with pytest.raises(RuntimeError, match="re-enable"):
        manager.restore(step)
    assert device.default == device.foreground == KISS
    assert set(device.installed) == {LAUNCHER3, KISS}


@pytest.mark.parametrize("change", ["path", "version", "user", "system", "unknown", "undo"])
def test_unknown_or_changed_system_package_never_disabled(change):
    device = PackageManager()
    manager = launcher.HomeManager(device, RELEASE)
    step = plan(manager)
    if change == "path":
        device.installed[LAUNCHER3]["path"] = f"/data/app/{LAUNCHER3}/base.apk"
    elif change == "version":
        device.version += 1
    elif change == "user":
        device.users = (0, 11)
    elif change == "system":
        device.system = False
    elif change == "unknown":
        device.enabled = 2
    else:
        device.help = "pm disable-user [--user USER_ID]"
    with pytest.raises((RuntimeError, ValueError)):
        manager.apply(step)
    assert not device.changes and device.default == LAUNCHER3


def test_foreground_failure_never_disables_stock_or_uninstalls_existing_kiss(monkeypatch):
    device = PackageManager()
    manager = launcher.HomeManager(device, RELEASE)
    step = plan(manager)
    monkeypatch.setattr(manager, "_foreground", lambda: ALT)
    with pytest.raises(RuntimeError, match="foreground"):
        manager.apply(step)
    launcher.HomeManager(device, RELEASE).restore(step)
    assert not device.changes and device.default == LAUNCHER3
    assert KISS in device.installed


def test_transiently_missing_resumed_activity_is_retried(monkeypatch):
    device = PackageManager()
    original = device.shell
    transient = ["Activity switch in progress"]
    monkeypatch.setattr(launcher, "_CONSENT_TIMEOUT", 3)
    monkeypatch.setattr(launcher.time, "sleep", lambda _: None)

    def shell(command):
        if command == "dumpsys activity activities" and transient:
            return transient.pop()
        return original(command)

    device.shell = shell
    manager = launcher.HomeManager(device, RELEASE)
    manager.apply(plan(manager))
    assert device.enabled == 3 and not transient


def test_ordinary_install_or_existing_third_party_home_never_requests_disabling():
    device = PackageManager()
    manager = launcher.HomeManager(device, RELEASE, cancelled=lambda: True)
    step = manager.plan((), "", auto_kiss=True)
    assert "launcher3" not in step.snapshot()
    manager.apply(step)
    assert not device.changes
    device.default = device.foreground = ALT
    device.handlers.append(ALT)
    assert plan(manager) is None
    assert not device.changes


@pytest.mark.parametrize("extra", [
    {"launcher3": {"enabled": True, "version_code": 1074}},
    {"launcher3": {"enabled": 3, "version_code": 1074}},
    {"launcher3": {"enabled": 0, "version_code": 1074, "command": "anything"}},
    {"removing": []}, {"removing": ["com.bluestacks.home"]}, {"default": KISS},
    {"auto_kiss": False}, {"component": f"{LAUNCHER3}/.Home unexpected"},
])
def test_recovery_rejects_unreviewed_settings_before_a_command(extra):
    device = PackageManager()
    manager = launcher.HomeManager(device, RELEASE)
    step = plan(manager)
    changed = Step.create("home", KISS, dict(step.snapshot(), **extra), step.detail)
    with pytest.raises(ValueError):
        manager.restore(changed)
    assert not device.changes
