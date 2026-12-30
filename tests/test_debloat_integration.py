"""Integrated cleanup and recovery through native adapters on disposable trees."""
from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from debloat.engine import Engine
from debloat.host import HostFolders
from debloat.journal import Journal
from debloat.platforms import MacOSAdapter, WindowsAdapter
from debloat.profiles import Profile
from debloat import session
from .test_debloat_platforms import installation


class SyntheticPermissions:
    """Portable fixture permissions; adapter routing and filesystem writes stay real."""

    name = "integration-mode-v1"

    @staticmethod
    def _mode(path: Path) -> int:
        return stat.S_IMODE(path.lstat().st_mode)

    def inspect(self, path: Path) -> dict[str, object]:
        mode = self._mode(path)
        return {
            "adapter": self.name,
            "supported": True,
            "support_reason": None,
            "mode": mode,
            "restricted": mode & 0o222 == 0,
        }

    def validate_clone(self, snapshot: dict[str, object]) -> None:
        if snapshot.get("adapter") != self.name or not snapshot.get("supported"):
            raise RuntimeError("unsupported synthetic permission snapshot")

    def clone(self, source: Path, destination: Path, snapshot: dict[str, object]) -> None:
        os.chmod(destination, int(snapshot["mode"]))

    def restrict(self, path: Path) -> None:
        os.chmod(path, self._mode(path) & ~0o222)

    def verify_after(self, path: Path, snapshot: dict[str, object], restrict: bool) -> None:
        expected = int(snapshot["mode"]) & (~0o222 if restrict else 0o7777)
        if self._mode(path) != expected:
            raise RuntimeError("synthetic permission verification failed")


@pytest.fixture(params=[WindowsAdapter, MacOSAdapter], ids=["windows-adapter", "air-adapter"])
def native_fixture(request, tmp_path, monkeypatch):
    adapter_type = request.param
    is_air = adapter_type is MacOSAdapter
    source = "AIR" if is_air else "NXT"
    first = installation(tmp_path, source, ("Work",), air=is_air)
    second = installation(tmp_path, "MSI", ("Games",), first_port=5655, air=is_air)
    rows = [first, second]
    monkeypatch.setattr(
        "registry_handler.get_all_bluestacks_installations", lambda: rows
    )
    adapter = adapter_type()
    permissions = SyntheticPermissions()
    monkeypatch.setattr(adapter, "permissions", lambda: permissions)
    # Process discovery is an OS boundary. Keep both players stopped throughout.
    monkeypatch.setattr(adapter, "process", lambda layout: None)
    monkeypatch.setattr(
        session.CleanupSession, "_device",
        lambda *args: pytest.fail("folder-only cleanup must not require Android access"),
    )
    work = Path(first["data_path"]) / "Work" / "Promotions"
    games = Path(second["data_path"]) / "Games" / "Promotions"
    work.mkdir()
    games.mkdir()
    (work / "campaign.bin").write_bytes(b"work promotion fixture")
    (work / "nested").mkdir()
    (work / "nested" / "copy.txt").write_text("work nested fixture", encoding="utf-8")
    (games / "campaign.bin").write_bytes(b"games must remain untouched")
    return adapter, rows, work, games


def _folder_profile() -> Profile:
    return Profile(name="Integration fixture", packages=(), folders=("Promotions",), restrict=True)


def _tree(path: Path) -> tuple[tuple[str, bytes | None, int], ...]:
    result = []
    for item in sorted(path.rglob("*"), key=lambda value: value.relative_to(path).as_posix()):
        mode = stat.S_IMODE(item.lstat().st_mode)
        data = item.read_bytes() if item.is_file() else None
        result.append((item.relative_to(path).as_posix(), data, mode))
    return tuple(result)


def test_real_engine_adapter_folder_flow_is_scoped_and_recoverable(
        native_fixture, tmp_path):
    adapter, _rows, work, games = native_fixture
    work_original = _tree(work)
    games_original = _tree(games)
    config_original = tuple(Path(row["config_path"]).read_bytes() for row in _rows)
    work_key = "Work (AIR)" if isinstance(adapter, MacOSAdapter) else "Work (NXT)"
    games_key = "Games (MSI)"
    engine = Engine(adapter, Journal(tmp_path / "journal"))

    # A folder-only task must not probe ADB or require an Android transport.
    plan = engine.preview((work_key,), _folder_profile())
    assert plan.selected == (work_key,)
    assert plan.actionable, plan.items
    assert _tree(work) == work_original
    assert _tree(games) == games_original

    report = engine.execute(plan)
    assert report.complete, report.results
    assert report.results[0].status == "Completed"
    assert work.is_dir() and list(work.iterdir()) == []
    assert list(work.parent.glob(".bst-root-gui-debloat-Promotions-*.backup"))
    assert _tree(games) == games_original
    assert tuple(Path(row["config_path"]).read_bytes() for row in _rows) == config_original

    recovery = engine.preview((work_key, games_key), None)
    assert recovery.actionable
    restored = engine.execute(recovery)
    assert restored.complete, restored.results
    assert _tree(work) == work_original
    assert _tree(games) == games_original
    assert not list(work.parent.glob(".bst-root-gui-debloat-Promotions-*.backup"))
    assert engine.execute(engine.preview((work_key,), None)).complete


def test_interrupted_real_folder_apply_can_recover_after_engine_restart(
        native_fixture, tmp_path, monkeypatch):
    adapter, _rows, work, games = native_fixture
    original = _tree(work)
    games_original = _tree(games)
    key = "Work (AIR)" if isinstance(adapter, MacOSAdapter) else "Work (NXT)"
    journal = Journal(tmp_path / "journal")
    engine = Engine(adapter, journal)
    real_apply = HostFolders.apply
    interrupted = {"once": True}

    def apply_then_interrupt(manager, folder, restrict, snapshot, operation_id):
        real_apply(manager, folder, restrict, snapshot, operation_id)
        if folder == "Promotions" and interrupted["once"]:
            interrupted["once"] = False
            raise KeyboardInterrupt("simulated process interruption after folder mutation")

    monkeypatch.setattr(HostFolders, "apply", apply_then_interrupt)
    with pytest.raises(KeyboardInterrupt):
        engine.execute(engine.preview((key,), _folder_profile()))
    assert work.is_dir() and list(work.iterdir()) == []
    assert _tree(games) == games_original
    assert journal.records()[0].pending

    restarted = Engine(adapter, Journal(journal.directory))
    recovery = restarted.preview((key,), None)
    assert recovery.actionable
    report = restarted.execute(recovery)
    assert report.complete, report.results
    assert _tree(work) == original
    assert not restarted.journal.records()[0].pending
    # Recovery restores the original data and leaves new cleanup eligible.
    assert restarted.preview((key,), _folder_profile()).actionable
