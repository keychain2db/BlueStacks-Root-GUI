"""One native Privacy-to-adapter cleanup and recovery workflow on fixture data."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest
from PyQt5.QtWidgets import QDialog

from debloat.platforms import MacOSAdapter, WindowsAdapter
from debloat.profiles import Profile, ProfileStore
from views import debloat_controller
from views.debloat_dialogs import ReviewDialog
from views.main_window import MainWindow

from .test_debloat_platforms import installation


@pytest.mark.skipif(sys.platform not in ("win32", "darwin"),
                    reason="requires native Windows or macOS permissions")
def test_privacy_ui_native_folder_cleanup_and_recovery(qtbot, tmp_path, monkeypatch):
    is_windows = sys.platform == "win32"
    adapter_type = WindowsAdapter if is_windows else MacOSAdapter
    adapter = adapter_type()
    installation_data = installation(
        tmp_path, "NXT" if is_windows else "AIR", ("Work", "Games"), air=not is_windows
    )
    monkeypatch.setattr(
        "registry_handler.get_all_bluestacks_installations", lambda: [installation_data]
    )
    monkeypatch.setattr(adapter_type, "process", lambda self, layout: None)

    work = Path(installation_data["data_path"]) / "Work" / "Promotions"
    games = Path(installation_data["data_path"]) / "Games" / "Promotions"
    work.mkdir()
    games.mkdir()
    payload = b"selected Work promotional fixture"
    untouched = b"unselected Games fixture"
    (work / "offer.bin").write_bytes(payload)
    (games / "offer.bin").write_bytes(untouched)
    work_state = adapter.permissions().inspect(work)
    games_state = adapter.permissions().inspect(games)
    config_before = Path(installation_data["config_path"]).read_bytes()

    monkeypatch.setattr(MainWindow, "initialize_paths_and_instances", lambda self: None)
    window = MainWindow()
    qtbot.addWidget(window)
    window.status_refresh_timer.stop()
    window.pages.setCurrentWidget(window.privacy_page)
    window.nav_rail._buttons["privacy"].setChecked(True)
    source = installation_data["source"]
    work_key, games_key = f"Work ({source})", f"Games ({source})"
    window.instance_data = {
        key: {"original_name": key, "display_name": key, "config_path": "",
              "data_path": installation_data["data_path"]}
        for key in (work_key, games_key)
    }
    manager = window.privacy_controller.debloat
    manager.base = tmp_path / "privacy-data"
    manager.store = ProfileStore(manager.base / "Profiles")
    manager._loaded = False
    window.privacy_controller._hosts_status = lambda _record: None
    window.update_instance_statuses = lambda **_kwargs: None
    section = manager.section
    window.privacy_controller.refresh_statuses()
    section.select((work_key,))
    section.set_advanced(Profile(name="Native UI fixture", packages=(), folders=("Promotions",),
                                 restrict=True))

    reviews = []
    reports = []

    def accept_review(dialog):
        assert window._op_thread is None
        reviews.append(dialog.content.toPlainText())
        # Both preview and recovery review happen before any corresponding write.
        if len(reviews) == 1:
            assert (work / "offer.bin").read_bytes() == payload
            assert adapter.permissions().inspect(work) == work_state
            assert (games / "offer.bin").read_bytes() == untouched
        return QDialog.Accepted

    monkeypatch.setattr(ReviewDialog, "exec_", accept_review)
    monkeypatch.setattr(debloat_controller, "show_report", lambda _parent, report: reports.append(report))

    window.show()
    try:
        section.preview.click()
        qtbot.waitUntil(lambda: len(reports) == 1, timeout=15000)
        assert isinstance(manager._engine.platform, adapter_type)
        assert tuple(row.key for row in reports[0].results) == (work_key,)
        assert reports[0].complete, reports[0].results
        assert "restrict writes" in reviews[0].lower()
        assert work.is_dir() and list(work.iterdir()) == []
        restricted = adapter.permissions().inspect(work)
        assert restricted["restricted"] is True
        assert restricted["supported"] is True
        assert adapter.permissions().inspect(games) == games_state
        assert (games / "offer.bin").read_bytes() == untouched
        assert Path(installation_data["config_path"]).read_bytes() == config_before

        section.restore.click()
        qtbot.waitUntil(lambda: len(reports) == 2, timeout=15000)
        assert reports[1].complete, reports[1].results
        assert (work / "offer.bin").read_bytes() == payload
        assert adapter.permissions().inspect(work) == work_state
        assert (games / "offer.bin").read_bytes() == untouched
        assert adapter.permissions().inspect(games) == games_state
        assert Path(installation_data["config_path"]).read_bytes() == config_before
        assert window._op_thread is None
    finally:
        # Recover fixture-owned ACL and bytes even if an assertion fails mid-flow.
        records = manager._engine.journal.records() if manager._engine else []
        if records and records[-1].state != "restored":
            recovery = manager._engine.preview((work_key,), None)
            manager._engine.execute(recovery)
