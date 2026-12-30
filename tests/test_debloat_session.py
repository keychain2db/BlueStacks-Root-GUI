"""Native preparation and shutdown tests on temporary, self-contained fixtures."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from debloat.engine import Engine
from debloat.journal import Journal, Record, Step
from debloat.platforms import _settings, WindowsAdapter
from debloat.profiles import Profile
from debloat import session
from .test_debloat_platforms import installation


@pytest.fixture
def players(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    inst = installation(root, "NXT", ("Alpha", "Beta"))
    monkeypatch.setattr("registry_handler.get_all_bluestacks_installations", lambda: [inst])
    adapter = WindowsAdapter()
    running = set()
    def player(entry):
        if entry.name in running:
            return SimpleNamespace(pid=81 if entry.name == "Alpha" else 82, create_time=lambda: 9876)
        return None

    monkeypatch.setattr(adapter, "process", player)
    monkeypatch.setattr(adapter, "_request_close", lambda entry, pid: running.discard(entry.name))
    monkeypatch.setattr(session.instance_handler, "launch_instance",
                        lambda install, name: running.add(name))
    monkeypatch.setattr(session.CleanupSession, "_device", lambda self, entry: SimpleNamespace(
        connected=lambda: True, sdk=29, root_available=True, probe=lambda: "boot-" + entry.name,
        power_off=lambda: running.discard(entry.name)))
    return adapter, Path(inst["config_path"]), running


def test_classic_settings_are_restored_and_shared_steps_run_once(players, tmp_path):
    adapter, config, running = players
    config.write_text(config.read_text().replace('="1"', '="0"') + 'bst.unrelated="keep"\n')
    original = config.read_bytes()
    engine = Engine(adapter, Journal(tmp_path / "journal"))
    keys = tuple(adapter.discover())
    assert len(keys) == 2
    plan = engine.preview(keys[:1], Profile())
    assert not plan.actionable and keys[1] in plan.items[0].blocked
    assert config.read_bytes() == original
    assert not running
    plan = engine.preview(keys, Profile())
    assert all(item.preparation for item in plan.items)
    report = engine.execute(plan)
    assert report.prepared == keys
    assert running == {"Alpha", "Beta"}
    assert len(engine.journal.records()) == 1
    assert _settings(config)[0]["bst.enable_adb_access"] == "1"
    assert not engine.preview(keys[:1], None).actionable
    assert engine.execute(engine.preview(keys, None)).complete
    assert config.read_bytes() == original and not running


def test_disconnected_instance_loses_no_settings_or_other_player(players, tmp_path, monkeypatch):
    adapter, config, running = players
    running.add("Beta")
    engine = Engine(adapter, Journal(tmp_path / "journal"))
    original = config.read_bytes()
    prepared = engine.execute(engine.preview(("Alpha (NXT)",), Profile()))
    assert prepared.prepared == ("Alpha (NXT)",)
    assert running == {"Alpha", "Beta"}
    assert engine.execute(engine.preview(("Alpha (NXT)",), None)).complete
    assert running == {"Beta"} and config.read_bytes() == original


def test_refused_root_can_close_the_started_player_and_restore_config(players, tmp_path, monkeypatch):
    adapter, config, running = players
    config.write_text(config.read_text().replace('="1"', '="0"'))
    original = config.read_bytes()
    attempts = []

    def denied(*, require_root=True):
        attempts.append(require_root)
        raise session.AccessRequired("Root request declined.")

    monkeypatch.setattr(session.CleanupSession, "_device", lambda *a: SimpleNamespace(
        connected=lambda: True, probe=denied))
    engine = Engine(adapter, Journal(tmp_path / "journal"))
    keys = tuple(adapter.discover())
    result = engine.execute(engine.preview(keys, Profile()))
    assert set(result.retry) == set(keys)
    assert attempts == [True, False]
    assert not running and config.read_bytes() == original
    assert all(record.state == "restored" for record in engine.journal.records())


def test_shared_membership_rechecked_after_preview(players, tmp_path):
    adapter, config, running = players
    config.write_text(config.read_text().replace('bst.enable_adb_access="1"', 'bst.enable_adb_access="0"'))
    engine = Engine(adapter, Journal(tmp_path / "journal"))
    keys = tuple(adapter.discover())
    plan = engine.preview(keys, Profile())
    config.write_text(config.read_text() + 'bst.instance.Gamma.enable_root_access="1"\n')
    result = engine.execute(plan)
    assert not result.complete and not running
    assert _settings(config)[0]["bst.enable_adb_access"] == "0"


def test_changed_scope_between_temporary_writes_stops_further_changes(players, tmp_path, monkeypatch):
    adapter, config, running = players
    config.write_text(config.read_text().replace('="1"', '="0"'))
    engine = Engine(adapter, Journal(tmp_path / "journal"))
    keys = tuple(adapter.discover())
    writes = []
    original = session.config_handler.modify_config_file

    def add_peer(path, name, value):
        original(path, name, value)
        writes.append(name)
        config.write_text(config.read_text() + 'bst.instance.Gamma.enable_root_access="1"\n')

    monkeypatch.setattr(session.config_handler, "modify_config_file", add_peer)
    report = engine.execute(engine.preview(keys, Profile()))
    assert set(report.retry) == set(keys) and len(writes) == 1
    assert not running
    assert any(r.pending for r in engine.journal.records())


def test_unparseable_duplicate_switch_is_never_overwritten(players, tmp_path):
    adapter, config, running = players
    config.write_text(config.read_text() + 'bst.enable_adb_access="unknown"\n')
    original = config.read_bytes()
    engine = Engine(adapter, Journal(tmp_path / "journal"))
    plan = engine.preview(("Alpha (NXT)", "Beta (NXT)"), Profile())
    assert not plan.actionable and not running and config.read_bytes() == original


def test_new_peer_requires_explicit_recovery_without_starting_or_closing_it(players, tmp_path):
    adapter, config, running = players
    config.write_text(config.read_text().replace('bst.enable_adb_access="1"', 'bst.enable_adb_access="0"'))
    engine = Engine(adapter, Journal(tmp_path / "journal"))
    original_keys = tuple(adapter.discover())
    assert engine.execute(engine.preview(original_keys, Profile())).prepared == original_keys
    assert running == {"Alpha", "Beta"}
    gamma = config.parent / "Engine" / "Gamma"
    gamma.mkdir()
    (gamma / "Gamma.bstk").write_text('<HardDisk location="Data.vhdx" type="Normal"/>')
    config.write_text(config.read_text() + 'bst.instance.Gamma.enable_root_access="1"\n')
    assert engine.cancel_preparation(original_keys).retry == original_keys
    assert _settings(config)[0]["bst.enable_adb_access"] == "1"
    partial = engine.preview(original_keys, None)
    assert not partial.actionable and "Gamma" in partial.items[0].blocked
    all_keys = tuple(adapter.discover())
    assert len(all_keys) == 3
    review = engine.preview(all_keys, None)
    assert review.actionable and set(review.settings[0].affected) == set(all_keys)
    running.add("Gamma")
    assert engine.execute(review).retry
    assert running == {"Alpha", "Beta", "Gamma"}
    assert _settings(config)[0]["bst.enable_adb_access"] == "1"
    running.remove("Gamma")
    assert engine.execute(engine.preview(all_keys, None)).complete
    assert not running and _settings(config)[0]["bst.enable_adb_access"] == "0"
    assert _settings(config)[0]["bst.instance.Gamma.enable_root_access"] == "1"


def test_misleading_config_recovery_is_rejected(players):
    adapter, config, running = players
    instance = next(iter(adapter.discover().values()))
    player = adapter.open(instance)
    with pytest.raises(ValueError, match="Unrecognized"):
        player.restore(Step.create("prepare", instance.key, {
            "targets": {instance.key: instance.identity}, "launch": False,
            "settings": {"bst.unrelated": "0"}}, "Unknown"), "1" * 32)


def test_closed_host_only_preview_never_needs_root_or_a_player(players, monkeypatch):
    adapter, _, running = players
    session_ = adapter.open(next(iter(adapter.discover().values())))
    monkeypatch.setattr(session_, "_device", lambda *a: pytest.fail("unexpected ADB access"))
    assert not session_.check(replace(Profile(), packages=())).running
    assert not running


def test_running_folder_only_cleanup_requests_native_quit_without_root(players, tmp_path, monkeypatch):
    adapter, config, running = players
    running.update(("Alpha", "Beta"))
    config.write_text(config.read_text().replace('="1"', '="0"'))
    original = config.read_bytes()
    process = SimpleNamespace(pid=4433, create_time=lambda: 123.4)
    monkeypatch.setattr(adapter, "process", lambda entry: process if entry.name in running else None)
    monkeypatch.setattr(session.CleanupSession, "_device", lambda *a: pytest.fail("unexpected ADB access"))
    events = []

    def close(layout, pid):
        assert pid == process.pid
        events.append(("close", layout.name))
        running.discard(layout.name)

    def apply(name, *args):
        assert running == {"Beta"}
        events.append(("backup", name))

    host = SimpleNamespace(inspect=lambda *a: {"exists": True, "supported": True,
                                                "empty": False, "restricted": False}, apply=apply)
    monkeypatch.setattr(adapter, "_request_close", close)
    monkeypatch.setattr(session.CleanupSession, "_hosts", lambda self: host)
    engine = Engine(adapter, Journal(tmp_path / "journal"))
    plan = engine.preview(("Alpha (NXT)",), Profile(packages=(), folders=("Flyers",)))
    assert [s.kind for s in plan.items[0].steps] == ["shutdown", "folder"]
    assert engine.execute(plan).complete
    assert config.read_bytes() == original
    assert events == [("close", "Alpha"), ("backup", "Flyers")]


def test_no_config_unlock_and_no_process_start_if_temp_exists(players, tmp_path):
    adapter, config, running = players
    config.write_text(config.read_text().replace('bst.feature.rooting="1"', 'bst.feature.rooting="0"'))
    sibling = Path(str(config) + ".tmp")
    sibling.write_bytes(b"somebody else's work")
    engine = Engine(adapter, Journal(tmp_path / "journal"))
    plan = engine.preview(tuple(adapter.discover()), Profile())
    assert not plan.actionable and all("locked" in i.blocked for i in plan.items)
    assert not running and sibling.read_bytes() == b"somebody else's work"


def test_failed_shutdown_never_reaches_host_cleanup(players, monkeypatch):
    adapter, _, running = players
    running.add("Alpha")
    entry = adapter.open(next(iter(adapter.discover().values())))
    status = entry.check(Profile())
    monkeypatch.setattr(session, "_STOP_TIMEOUT", 0)
    entry.device.power_off = lambda: None
    with pytest.raises(RuntimeError, match="Shutdown was not confirmed"):
        entry.apply(Step.create("shutdown", entry.instance.key, {"device": status.device}, "Stop"), "a" * 32)
    with pytest.raises(RuntimeError, match="restarted"):
        entry.apply(Step.create("folder", "Flyers", {}, "Empty"), "a" * 32)


@pytest.mark.parametrize("fail_guest", [False, True])
def test_recovery_temporarily_prepares_only_the_reviewed_player(
        players, tmp_path, monkeypatch, fail_guest):
    adapter, config, running = players
    config.write_text(config.read_text().replace('="1"', '="0"'))
    original = config.read_bytes()
    journal = Journal(tmp_path / "recovery")
    engine = Engine(adapter, journal)
    alpha, beta = adapter.discover().values()
    record = Record.start(alpha.key, alpha.identity, (alpha.key,))
    record.steps = [
        Step.create("package", "com.bluestacks.quest", {}, "Quests"),
        Step.create("shutdown", alpha.key, {}, "Shutdown"),
        Step.create("folder", "Flyers", {"state": {}, "restrict": False}, "Flyers"),
    ]
    record.state = "complete"
    journal.save(record)

    calls = []

    def restore_folder(*args):
        assert not running
        calls.append("folder")

    def restore_package(*args):
        assert running == {"Alpha"}
        values = _settings(config)[0]
        assert values["bst.enable_adb_access"] == values["bst.instance.Alpha.enable_root_access"] == "1"
        assert values["bst.instance.Beta.enable_root_access"] == "0"
        assert any(r.pending and r.steps[0].kind == "prepare" for r in journal.records())
        calls.append("package")
        if fail_guest:
            raise RuntimeError("guest restoration interrupted")

    monkeypatch.setattr(session.CleanupSession, "_hosts", lambda self: SimpleNamespace(restore=restore_folder))
    monkeypatch.setattr(session.CleanupSession, "_packages", lambda self: SimpleNamespace(restore=restore_package))
    partial = engine.preview((alpha.key,), None)
    assert not partial.actionable and beta.key in partial.items[0].blocked
    plan = engine.preview((alpha.key, beta.key), None)
    assert plan.actionable and "Temporarily enable ADB" in " ".join(plan.items[0].checks)
    assert not running and config.read_bytes() == original
    report = engine.execute(plan)
    assert calls == ["folder", "package"], report.results
    assert report.complete is not fail_guest
    assert not running and config.read_bytes() == original
    records = journal.records()
    assert len(records) == 2
    assert all(r.state == "restored" for r in records if r.operation != record.operation)
    assert next(r for r in records if r.operation == record.operation).pending == fail_guest


def test_existing_manager_root_prevents_enabling_native_root(players):
    adapter, config, _ = players
    config.write_text(config.read_text().replace('="1"', '="0"'))
    alpha = next(iter(adapter.discover().values()))
    layout = adapter.resolve(alpha)
    marker = layout.engine / layout.name / ".magisk_system.json"
    marker.write_text('{"magisk": true, "version": "fixture"}')
    switches = adapter.open(alpha)._switches(layout)
    assert switches == ["bst.enable_adb_access"]
    marker.write_text("broken")
    with pytest.raises(RuntimeError, match="Manager Root"):
        adapter.open(alpha)._switches(layout)
