"""Engine decisions with controlled inventories, failure points and journal restarts."""
from __future__ import annotations

from dataclasses import replace

import pytest

from debloat.engine import Engine, Instance, Readiness
from debloat.journal import Journal, Step
from debloat.model import CATALOG, ESSENTIAL, FOLDERS
from debloat.profiles import Profile


class FakeSession:
    def __init__(self, name, events):
        self.instance = Instance(name, f"{name} player", name + "-disk-id")
        self.events = events
        self.checks = Readiness(("Android 13",), True, name + "-device-id")
        self.packages = {}
        self.folders = {}
        self.fail_check = ""
        self.fail_at = ""
        self.interrupt = False
        self.restore_error = False
        self.registration = ""
        self.changes = set()

    def check(self, profile):
        if self.fail_check:
            raise RuntimeError(self.fail_check)
        return self.checks

    def package(self, package, profile):
        if package.name in self.changes:
            return {"status": "missing", "reason": "already absent"}
        return self.packages.get(package.name, {
            "status": "ready", "paths": [package.directory + "/base.apk"], "reason": "",
        })

    def home(self, removing, local_apk):
        return Step.create("home", "Replacement Home", {"removed": removing},
                           "Verify that the replacement opens.")

    def folder(self, name, restrict):
        return self.folders.get(name, {"exists": True, "empty": False, "restricted": False})

    def apply(self, step, operation):
        self.events.append((self.instance.key, "apply", step.target))
        self.changes.add(step.target)
        if step.target == self.fail_at:
            if self.interrupt:
                raise KeyboardInterrupt
            raise RuntimeError("backup or verification failed")
        return self.registration if step.kind == "package" else ""

    def restore(self, step, operation):
        self.events.append((self.instance.key, "undo", step.target))
        if self.restore_error:
            raise RuntimeError("device offline")
        self.changes.discard(step.target)


class FakePlatform:
    def __init__(self, *keys):
        self.events = []
        self.sessions = {key: FakeSession(key, self.events) for key in keys}

    def discover(self):
        return {k: s.instance for k, s in self.sessions.items()}

    def open(self, instance):
        session = self.sessions[instance.key]
        assert session.instance == instance
        return session


@pytest.fixture
def setup(tmp_path):
    platform = FakePlatform("Work", "Games", "Lab")
    return Engine(platform, Journal(tmp_path / "records")), platform


def _profile(**kwargs):
    return replace(Profile(packages=ESSENTIAL[:1], folders=()), **kwargs)


def _needs_preparation(session, *keys):
    step = Step.create("prepare", "Temporary ADB", {"was": False}, "Temporarily enable ADB.")
    session.checks = Readiness(("ADB off",), False, prepare=step, affected=keys)


def test_preview_is_read_only_and_keeps_independent_choices(setup):
    engine, platform = setup
    work = platform.sessions["Work"]
    work.folders.update({FOLDERS[0]: {"exists": False},
                         FOLDERS[1]: {"exists": True, "empty": True, "restricted": True}})
    work.packages[ESSENTIAL[0]] = {"status": "protected", "reason": "required dependency"}
    profile = replace(Profile.extended(), excluded=(ESSENTIAL[1],), restrict=True)
    plan = engine.preview(("Work", "Games"), profile)
    assert plan.actionable
    assert "Lab" not in plan.selected
    a, b = plan.items
    assert a.steps[0].kind == "home"
    assert not any(s.target in (ESSENTIAL[0], ESSENTIAL[1], *FOLDERS[:2]) for s in a.steps)
    assert any(s.target == ESSENTIAL[0] for s in b.steps)
    assert any("required dependency" in msg for msg in a.skipped)
    assert len([s for s in b.steps if s.kind == "package"]) == len(CATALOG) - 1
    assert len([s for s in b.steps if s.kind == "folder"]) == len(FOLDERS)
    assert any("sign-in" in s.detail for s in a.steps)
    assert not engine.journal.directory.exists()
    assert not platform.events


def test_never_include_unselected_or_unverified_targets(setup):
    engine, platform = setup
    for selection in ((), ("Work", "Work")):
        with pytest.raises(ValueError):
            engine.preview(selection, Profile())
    with pytest.raises(ValueError):
        engine.preview(("Work",), _profile(packages=()))
    plan = engine.preview(("Missing", "Work"), _profile())
    report = engine.execute(plan)
    assert report.retry == ("Missing",)
    assert all(key == "Work" for key, _, _ in platform.events)


@pytest.mark.parametrize("reason", ["Root unavailable", "ADB port ambiguous", "Permission denied"])
def test_prerequisite_failure_blocks_dependent_but_not_verified_instances(setup, reason):
    engine, platform = setup
    platform.sessions["Games"].fail_check = reason
    _needs_preparation(platform.sessions["Lab"], "Games", "Lab")
    plan = engine.preview(("Work", "Games", "Lab"), _profile())
    assert reason in plan.items[1].blocked and "Games" in plan.items[2].blocked
    report = engine.execute(plan)
    assert not report.complete
    assert report.retry == ("Games", "Lab")
    assert all(key == "Work" for key, _, _ in platform.events)


def test_shared_requires_all_peers_even_on_temporary_changes_and_rechecks_scope(setup):
    engine, platform = setup
    work = platform.sessions["Work"]
    _needs_preparation(work, "Games", "Work")
    partial = engine.preview(("Work",), _profile())
    assert not partial.actionable and "Games" in partial.items[0].blocked
    plan = engine.preview(("Work", "Games"), _profile())
    _needs_preparation(work, "Games", "Work", "Lab")
    report = engine.execute(plan)
    assert report.retry == ("Work",)
    assert not any(key == "Work" for key, _, _ in platform.events)


def test_dependent_change_waits_for_earlier_independent_backup(setup):
    engine, platform = setup
    _needs_preparation(platform.sessions["Lab"], "Games", "Lab")
    platform.sessions["Games"].fail_at = ESSENTIAL[0]
    plan = engine.preview(("Lab", "Games", "Work"), _profile())
    report = engine.execute(plan)
    assert report.retry == ("Lab", "Games")
    assert "Games" in report.results[0].messages[0]
    assert not any(key == "Lab" for key, _, _ in platform.events)
    assert platform.sessions["Work"].changes


def test_preparation_requires_fresh_preview_and_restores_after_failure(setup):
    engine, platform = setup
    work = platform.sessions["Work"]
    _needs_preparation(work, "Work")
    report = engine.execute(engine.preview(("Work",), _profile()))
    assert report.prepared == ("Work",) and not report.complete
    assert work.changes == {"Temporary ADB"}
    work.checks = Readiness(("ADB ready",), True, "device")
    work.fail_at = ESSENTIAL[0]
    next_plan = engine.preview(("Work",), _profile())
    assert "Restore temporary" in next_plan.items[0].checks[-1]
    report = engine.execute(next_plan)
    assert report.retry == ("Work",)
    assert not work.changes
    assert all(r.state == "restored" for r in engine.journal.records())


def test_stale_confirmation_and_retry_do_not_repeat_completed_removals(setup):
    engine, platform = setup
    plan = engine.preview(("Work", "Games"), _profile())
    games = platform.sessions["Games"]
    games.instance = replace(games.instance, identity="replacement-disk")
    result = engine.execute(plan)
    assert result.retry == ("Games",)
    assert not games.changes
    assert engine.execute(engine.preview(result.retry, _profile())).complete
    assert not engine.preview(("Work", "Games"), _profile()).actionable
    assert platform.events.count(("Work", "apply", ESSENTIAL[0])) == 1


def test_failed_home_switch_stops_before_touching_old_launcher(setup):
    engine, platform = setup
    work = platform.sessions["Work"]
    work.fail_at = "Replacement Home"
    result = engine.execute(engine.preview(("Work",), Profile.extended()))
    assert not result.complete
    assert platform.events == [("Work", "apply", "Replacement Home"),
                               ("Work", "undo", "Replacement Home")]
    assert not work.changes


def test_missing_and_orphaned_registration_are_distinct(setup):
    engine, platform = setup
    work = platform.sessions["Work"]
    work.packages[ESSENTIAL[0]] = {"status": "missing", "reason": "absent"}
    item = engine.preview(("Work",), _profile()).items[0]
    assert not item.steps and not item.blocked
    work.packages[ESSENTIAL[0]] = {"status": "orphan", "reason": "missing APK"}
    item = engine.preview(("Work",), _profile()).items[0]
    assert item.blocked and "Registration" in item.blocked
    work.packages.clear()
    work.registration = "The APK was removed but Android still lists the package."
    result = engine.execute(engine.preview(("Work",), _profile()))
    assert not result.complete
    assert result.results[0].status == "Incomplete"
    assert any("Android still lists" in line for line in result.results[0].messages)


def test_process_interruption_and_failed_recovery_survive_restarts(setup):
    engine, platform = setup
    work = platform.sessions["Work"]
    work.interrupt = True
    work.fail_at = FOLDERS[0]
    with pytest.raises(KeyboardInterrupt):
        engine.execute(engine.preview(("Work",), _profile(folders=FOLDERS[:1])))
    assert work.changes
    restarted = Engine(platform, Journal(engine.journal.directory))
    assert not restarted.preview(("Work",), _profile()).actionable
    assert restarted.preview(("Lab",), _profile()).actionable
    work.restore_error = True
    result = restarted.execute(restarted.preview(("Work",), None))
    assert result.retry == ("Work",)
    assert restarted.journal.records()[0].pending
    work.restore_error = False
    recovery = restarted.preview(("Work",), None)
    assert [s.kind for s in recovery.items[0].steps] == ["folder", "shutdown", "package"]
    assert restarted.execute(recovery).complete
    assert not work.changes
    assert restarted.preview(("Work",), _profile()).actionable
    assert not restarted.preview(("Work",), None).actionable


def test_recovery_never_retargets_new_instance(setup):
    engine, platform = setup
    report = engine.execute(engine.preview(("Work",), _profile()))
    assert report.complete
    work = platform.sessions["Work"]
    work.instance = replace(work.instance, identity="other-disk")
    assert not engine.preview(("Work",), None).actionable
    assert not any(op == "undo" for _, op, _ in platform.events)


def test_corrupt_journal_blocks_new_work_and_unknown_actions(setup):
    engine, platform = setup
    engine.journal.directory.mkdir()
    (engine.journal.directory / "bad.json").write_text("{}")
    with pytest.raises(ValueError, match="Unreadable recovery"):
        engine.preview(("Games",), _profile())
    with pytest.raises(ValueError, match="Invalid cleanup step"):
        Step.create("folder", "..", {}, "unsafe")
    assert not platform.events


def test_no_mutation_when_journal_write_fails(setup, monkeypatch):
    engine, platform = setup

    def no_space(record):
        raise OSError("disk full")

    monkeypatch.setattr(engine.journal, "save", no_space)
    result = engine.execute(engine.preview(("Work",), _profile()))
    assert result.retry == ("Work",)
    assert not platform.events
