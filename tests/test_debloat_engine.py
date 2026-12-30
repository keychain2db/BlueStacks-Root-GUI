"""Engine decisions with controlled inventories, failure points and journal restarts."""
from __future__ import annotations

import json
from dataclasses import replace

import pytest

from debloat.engine import Engine, Instance, Readiness
from debloat.journal import Journal, Record, Step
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
        if profile is None and self.instance.key in self.changes:
            return replace(self.checks, running=False)
        return self.checks

    def package(self, package, profile):
        if package.name in self.changes:
            return {"status": "missing", "reason": "already absent"}
        return self.packages.get(package.name, {
            "status": "ready", "paths": [package.directory + "/base.apk"], "reason": "",
        })

    def home(self, removing, local_apk, *, auto_kiss=False, disable_launcher3=False, progress=None):
        self.home_request = (removing, local_apk, auto_kiss)
        self.disable_launcher3 = disable_launcher3
        return Step.create("home", "Replacement Home", {"removed": removing},
                           "Verify that the replacement opens.")

    def folder(self, name, restrict):
        return {"supported": True, **self.folders.get(
            name, {"exists": True, "empty": False, "restricted": False})}

    def apply(self, step, operation, *, local_apk="", progress=None):
        if local_apk:
            assert step.kind == "home"
            self.chosen_apk = local_apk
        self.events.append((self.instance.key, "apply", step.target))
        self.changes.add(step.target)
        if step.target == self.fail_at:
            if self.interrupt:
                raise KeyboardInterrupt
            raise RuntimeError("backup or verification failed")
        return self.registration if step.kind == "package" else ""

    def review_preparation(self, step, affected):
        return step, affected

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


def test_cancel_preparation_leaves_previous_completed_work_untouched(setup):
    engine, platform = setup
    engine.execute(engine.preview(("Work",), _profile()))
    work = platform.sessions["Work"]
    completed = set(work.changes)
    _needs_preparation(work, "Work")
    assert engine.execute(engine.preview(("Work",), _profile())).prepared == ("Work",)
    assert engine.cancel_preparation(("Work",)).complete
    assert work.changes == completed
    assert not engine.cancel_preparation(("Work",)).results
    assert engine.preview(("Work",), None).actionable


@pytest.mark.parametrize("fail_restore", [False, True])
def test_interruption_after_shared_preparation_restores_settings_last(setup, monkeypatch, fail_restore):
    engine, platform = setup
    work, games = (platform.sessions[k] for k in ("Work", "Games"))
    keys = ("Work", "Games")
    for session in (work, games):
        _needs_preparation(session, *keys)
    prepared = engine.execute(engine.preview(keys, _profile()))
    assert prepared.prepared == keys
    for session in (work, games):
        session.checks = Readiness(("Ready",), True, session.instance.key)
    work.interrupt = True
    work.fail_at = ESSENTIAL[0]
    with pytest.raises(KeyboardInterrupt):
        engine.execute(engine.preview(keys, _profile()))

    restarted = Engine(platform, Journal(engine.journal.directory))
    assert not restarted.preview(("Work",), None).actionable
    assert "Games" in restarted.preview(("Work",), None).items[0].blocked
    review = restarted.preview(keys, None)
    assert review.actionable
    assert len(review.settings) == 1 and review.settings[0].affected == keys
    assert review.items[0].steps[0].kind == "package"
    restore = work.restore

    def attempt(step, operation):
        if fail_restore and step.kind == "package":
            raise RuntimeError("Guest detached")
        restore(step, operation)

    monkeypatch.setattr(work, "restore", attempt)
    result = restarted.execute(review)
    assert result.retry == (("Work",) if fail_restore else ())
    assert result.results[1].status == "Restored"
    assert "Temporary ADB" not in work.changes
    assert (ESSENTIAL[0] in work.changes) == fail_restore
    assert platform.events[-1] == ("Work", "undo", "Temporary ADB")
    assert all(r.state == "restored" for r in engine.journal.records() if r.steps[0].kind == "prepare")


def test_confirmed_cleanup_cannot_unwind_an_unseen_preparation(setup):
    engine, platform = setup
    work = platform.sessions["Work"]
    plan = engine.preview(("Work",), _profile())
    original = work.checks
    _needs_preparation(work, "Work")
    assert engine.execute(engine.preview(("Work",), _profile())).prepared == ("Work",)
    work.checks = original
    result = engine.execute(plan)
    assert result.retry == ("Work",)
    assert work.changes == {"Temporary ADB"}
    assert engine.execute(engine.preview(("Work",), None)).complete
    assert not work.changes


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


def test_local_file_is_bound_to_home_and_never_written_to_journal(setup):
    engine, platform = setup
    session = platform.sessions["Work"]
    plan = engine.preview(("Work",), Profile.extended(), "private-local-launcher.apk")
    assert engine.execute(plan).complete
    assert session.chosen_apk == plan.local_apk
    record = next(engine.journal.directory.glob("*.json"))
    assert plan.local_apk not in record.read_text(encoding="utf-8")


def test_failed_home_switch_stops_before_touching_old_launcher(setup):
    engine, platform = setup
    work = platform.sessions["Work"]
    work.fail_at = "Replacement Home"
    result = engine.execute(engine.preview(("Work",), Profile.extended()))
    assert not result.complete
    assert platform.events[:2] == [("Work", "apply", "Replacement Home"),
                                  ("Work", "undo", "Replacement Home")]
    assert not any(p.name in work.changes for p in CATALOG.values() if p.home)
    assert ESSENTIAL[0] in work.changes and FOLDERS[0] in work.changes
    assert result.results[0].status == "Incomplete"
    assert engine.execute(engine.preview(("Work",), None)).complete
    assert not work.changes


def test_failed_home_recovery_leaves_pending_record_and_stops_this_player(setup):
    engine, platform = setup
    work = platform.sessions["Work"]
    work.fail_at, work.restore_error = "Replacement Home", True
    result = engine.execute(engine.preview(("Work", "Games"), Profile()))
    assert result.retry == ("Work",)
    assert work.changes == {"Replacement Home"}
    assert ESSENTIAL[0] in platform.sessions["Games"].changes
    assert not engine.preview(("Work",), Profile()).actionable
    work.restore_error = False
    assert engine.execute(engine.preview(("Work",), None)).complete
    assert not work.changes


def test_verified_previous_home_with_retained_app_no_longer_blocks_recovery(setup, monkeypatch):
    engine, platform = setup
    work = platform.sessions["Work"]
    work.fail_at, work.interrupt = "Replacement Home", True
    with pytest.raises(KeyboardInterrupt):
        engine.execute(engine.preview(("Work",), Profile()))
    undo = work.restore

    def keep_new_app(step, operation):
        undo(step, operation)
        return "Kept the unowned installed launcher. Previous Home verified."

    monkeypatch.setattr(work, "restore", keep_new_app)
    report = engine.execute(engine.preview(("Work",), None))
    assert report.results[0].status == "Home restored"
    assert "Kept" in report.results[0].messages[0]
    assert not report.retry
    assert engine.preview(("Work",), Profile()).actionable


def test_home_rollback_after_interruption_does_not_remove_old_launcher(setup):
    engine, platform = setup
    work = platform.sessions["Work"]
    work.fail_at, work.interrupt = "Replacement Home", True
    with pytest.raises(KeyboardInterrupt):
        engine.execute(engine.preview(("Work",), Profile()))
    assert work.changes == {"Replacement Home"}
    restarted = Engine(platform, Journal(engine.journal.directory))
    assert not restarted.preview(("Work",), Profile()).actionable
    assert restarted.execute(restarted.preview(("Work",), None)).complete
    assert not work.changes


@pytest.mark.parametrize("phase", ["preview", "confirm", "both"])
def test_metadata_unavailable_keeps_independent_work_and_preserves_home(setup, phase, monkeypatch):
    engine, platform = setup
    work = platform.sessions["Work"]
    original = work.home

    def missing(*args, **kwargs):
        raise RuntimeError("Check the network and retry F-Droid.")

    if phase != "confirm":
        monkeypatch.setattr(work, "home", missing)
    plan = engine.preview(("Work",), Profile())
    if phase != "confirm":
        assert "F-Droid" in plan.items[0].home_issue
    monkeypatch.setattr(work, "home", original if phase == "preview" else missing)
    report = engine.execute(plan)
    assert report.retry == ("Work",)
    assert ESSENTIAL[0] in work.changes and FOLDERS[0] in work.changes
    assert not any(p.name in work.changes for p in CATALOG.values() if p.home)
    assert "Replacement Home" not in work.changes


def test_launcher_only_without_guest_root_never_requests_file_actions_or_shutdown(setup):
    engine, platform = setup
    work = platform.sessions["Work"]
    work.checks = replace(work.checks, package_issue="Guest file cleanup needs root.")
    profile = replace(Profile(), folders=())
    plan = engine.preview(("Work",), profile)
    assert work.home_request == ((), "", True)
    assert work.disable_launcher3 is True
    assert [s.kind for s in plan.items[0].steps] == ["home"]
    assert engine.execute(plan).results[0].status == "Incomplete"
    assert work.changes == {"Replacement Home"}
    assert not engine.preview(("Work",), replace(profile, auto_kiss=False)).actionable


def test_reversible_stock_launcher_setting_requires_selected_apk_and_missing_file_access(setup):
    engine, platform = setup
    work = platform.sessions["Work"]
    profile = replace(Profile(), folders=())
    engine.preview(("Work",), profile)
    assert work.disable_launcher3 is False
    work.checks = replace(work.checks, package_issue="File access unavailable.")
    for limited in (replace(profile, apk=False),
                    replace(profile, excluded=("com.uncube.launcher3",), auto_kiss=True),
                    replace(profile, allowlist=("com.uncube.launcher3",), auto_kiss=True)):
        engine.preview(("Work",), limited)
        assert work.disable_launcher3 is False
    engine.preview(("Work",), replace(profile, auto_kiss=False), "local.apk")
    assert work.home_request == ((), "local.apk", False)
    assert work.disable_launcher3 is True


def test_stock_system_launcher_uses_same_reversible_setting_with_root(setup):
    engine, platform = setup
    work = platform.sessions["Work"]
    name = "com.uncube.launcher3"
    facts = dict(pm_supported=True, user0_exists=True, current_user0=True,
                 installed=True, system=True, shared_uid=False)
    work.packages[name] = dict(status="protected", reason="System package.", facts=facts)
    plan = engine.preview(("Work",), Profile())
    assert work.disable_launcher3 and name not in work.home_request[0]
    assert not any(s.target == name for s in plan.items[0].steps if s.kind == "package")
    facts["shared_uid"] = True
    engine.preview(("Work",), Profile())
    assert not work.disable_launcher3


def test_manual_apk_suppresses_automatic_download_while_preserving_guard(setup):
    engine, platform = setup
    work = platform.sessions["Work"]
    profile = _profile(packages=("com.uncube.launcher3",))
    engine.preview(("Work",), profile, "local.apk")
    assert work.home_request == (profile.packages, "local.apk", False)
    engine.preview(("Work",), replace(profile, auto_kiss=False))
    assert work.home_request == (profile.packages, "", False)
    engine.preview(("Work",), profile)
    assert work.home_request == (profile.packages, "", True)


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


@pytest.mark.parametrize("case", ["empty", "duplicate-scope", "mixed", "wrong-state", "shared-files"])
def test_invalid_recovery_scope_is_rejected_before_writing(setup, case):
    engine, platform = setup
    work = platform.sessions["Work"].instance
    record = Record.start(work.key, work.identity, (work.key,))
    prepare = Step.create("prepare", "Work", {}, "Start")
    folder = Step.create("folder", "Flyers", {}, "Backup")
    if case == "duplicate-scope":
        record.affected = ("Work", "Work")
        record.steps = [prepare]
    elif case == "mixed":
        record.steps = [prepare, folder]
    elif case == "wrong-state":
        record.steps = [folder]
        record.state = "prepared"
    elif case == "shared-files":
        record.steps = [folder]
        record.affected = ("Work", "Games")
    with pytest.raises(ValueError, match="recovery record"):
        engine.journal.save(record)
    assert not engine.journal.directory.exists()
    assert not platform.events


def test_well_formed_but_corrupt_backup_record_stops_before_recovery(setup):
    engine, platform = setup
    assert engine.execute(engine.preview(("Work",), _profile())).complete
    path = next(engine.journal.directory.glob("*.json"))
    envelope = json.loads(path.read_text(encoding="utf-8"))
    envelope["record"] = envelope["record"].replace("Work", "Games")
    path.write_text(json.dumps(envelope), encoding="utf-8")
    before = list(platform.events)
    with pytest.raises(ValueError, match="Unreadable recovery"):
        engine.preview(("Games",), None)
    assert platform.events == before


@pytest.mark.parametrize("reason", ["extended_acl", "explicit_acl", "null_dacl", "acl_inspection_failed"])
def test_unsupported_permissions_block_before_shutdown_or_guest_writes(setup, reason):
    engine, platform = setup
    platform.sessions["Games"].folders["Flyers"] = {
        "exists": True, "empty": False, "restricted": False, "supported": False,
        "support_reason": reason}
    plan = engine.preview(("Games", "Work"), _profile(folders=("Flyers",)))
    assert not plan.items[0].ready and "Exclude this folder" in plan.items[0].blocked
    assert plan.items[1].ready
    report = engine.execute(plan)
    assert report.retry == ("Games",)
    assert all(key == "Work" for key, _, _ in platform.events)


def test_noop_folder_needs_no_permissions_change(setup):
    engine, platform = setup
    platform.sessions["Games"].folders["Flyers"] = {
        "exists": True, "empty": True, "restricted": False, "supported": False,
        "support_reason": "extended_acl"}
    plan = engine.preview(("Games",), _profile(folders=("Flyers",), restrict=False))
    assert plan.actionable
    assert not any(s.kind == "folder" for s in plan.items[0].steps)
    assert any("already matches" in s for s in plan.items[0].skipped)


def test_no_mutation_when_journal_write_fails(setup, monkeypatch):
    engine, platform = setup

    def no_space(record):
        raise OSError("disk full")

    monkeypatch.setattr(engine.journal, "save", no_space)
    result = engine.execute(engine.preview(("Work",), _profile()))
    assert result.retry == ("Work",)
    assert not platform.events
