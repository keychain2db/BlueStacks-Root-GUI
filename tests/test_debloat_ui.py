"""Qt controller integration, including real worker threads and no live emulator."""
from __future__ import annotations

import threading
from dataclasses import replace
from types import SimpleNamespace

import pytest
from PyQt5.QtCore import Qt
from PyQt5.QtWidgets import QDialog, QFileDialog, QLabel, QMessageBox

from debloat.engine import Engine, Instance, Item, Plan
from debloat.fdroid import CancelledError
from debloat.journal import Journal, Step
from debloat.model import ESSENTIAL, FOLDERS
from debloat.profiles import Profile, ProfileStore
from views import debloat_controller as controller
from views.debloat_dialogs import ProfileEditor, ReviewDialog
from views.main_window import MainWindow
from views.privacy_page import PrivacyPage
from views.progress import StepReporter

from .test_debloat_engine import FakePlatform, _needs_preparation


@pytest.fixture
def subject(qtbot, tmp_path, monkeypatch):
    monkeypatch.setattr(MainWindow, "initialize_paths_and_instances", lambda self: None)
    window = MainWindow()

    def drain_worker(widget):
        # Even a failed test must let a simulated journal write finish before
        # pytest-qt closes the window or tears down its temporary directory.
        qtbot.waitUntil(lambda: getattr(widget, "_op_thread", None) is None, timeout=30000)

    qtbot.addWidget(window, before_close_func=drain_worker)
    window.status_refresh_timer.stop()
    page = window.privacy_page
    window.pages.setCurrentWidget(page)
    window.nav_rail._buttons["privacy"].setChecked(True)
    window.instance_data = {key: {"original_name": key, "display_name": f"My {key}",
                                  "config_path": "", "data_path": "fixture"}
                            for key in ("Work", "Games")}
    monkeypatch.setattr(window.privacy_controller, "_hosts_status", lambda record: None)
    monkeypatch.setattr(window, "update_instance_statuses", lambda **kwargs: None)
    manager = window.privacy_controller.debloat
    manager.base = tmp_path
    manager.store = ProfileStore(tmp_path / "profiles")
    manager._loaded = False
    platform = FakePlatform("Work", "Games")
    manager._engine = Engine(platform, Journal(tmp_path / "records"))
    window.privacy_controller.refresh_statuses()
    reports = []
    monkeypatch.setattr(controller, "show_report", lambda parent, report: reports.append(report))
    window.show()
    return window, manager, platform, reports


def test_selection_is_independent_from_tracker_and_refresh_never_widens(qtbot):
    page = PrivacyPage()
    qtbot.addWidget(page)
    page.set_instances({"A": None, "B": None})
    section = page.debloat
    assert not section.preview.isEnabled()
    section.select_all.click()
    assert set(section.selected()) == {"A", "B"}
    assert section.preview.isEnabled()
    assert page.selected_instance_id() is None
    page._radios["A"].setChecked(True)
    page.set_instances({"B": None, "C": None})
    assert section.selected() == ("B",)
    assert not section.select_all.isChecked()
    assert page.selected_instance_id() is None
    page.set_busy(True)
    assert not section.preview.isEnabled()
    assert not section.customize.isEnabled()
    assert section.cancel_transfer.isHidden()
    page.set_busy(False)
    section.instances.setCurrentRow(0)
    qtbot.keyClick(section.instances, Qt.Key_Space)
    assert not section.selected()
    assert not section.restore.isEnabled()


def test_all_presets_and_profile_editor(qtbot, subject):
    window, manager, _, _ = subject
    section = manager.section
    assert section.profiles.currentIndex() == 1
    assert section.profile() == Profile.extended()
    assert section.profile().restrict
    assert [section.profiles.itemText(i) for i in range(4)] == [
        "Essential Debloat", "Extended Debloat", "Advanced", "Custom…"]
    assert not section.home_row.isHidden()
    section.set_profiles([])
    assert section.profile() == Profile.extended()
    section.profiles.setCurrentIndex(0)
    assert section.profile() == Profile.essential()
    section.set_profiles([])
    assert section.profile() == Profile.essential()
    section.profiles.setCurrentIndex(1)
    assert section.profile() == Profile.extended()
    assert not section.home_row.isHidden()
    section.set_local_apk("launcher.apk")
    assert section.local_apk() == "launcher.apk"
    assert "local APK takes precedence" in section.home_note.text()
    assert "working third-party Home default" in section.home_note.text()
    section.clear_apk.click()
    assert not section.local_apk()
    assert "Automatic KISS is enabled" in section.home_note.text()
    section.profiles.setCurrentIndex(0)
    assert section.local_apk() == ""
    assert section.home_row.isHidden()
    edit = ProfileEditor(window, Profile.essential())
    qtbot.addWidget(edit)
    assert edit.restrict.isChecked()
    edit.choices[ESSENTIAL[0]][1].setCurrentIndex(1)
    edit.choices[ESSENTIAL[1]][1].setCurrentIndex(3)
    edit.choices["gg.now.accounts"][1].setCurrentIndex(2)
    edit.folders[FOLDERS[0]].setChecked(False)
    edit.operations["apk"].setChecked(False)
    edit.operations["data"].setChecked(True)
    edit.restrict.setChecked(True)
    assert "Everyone" in edit.warning.text()
    edit.finish(True)
    assert not edit.error.isHidden()
    edit.name.setText("Games")
    edit.finish(True)
    assert edit.result() == QDialog.Accepted
    assert edit.value.data and edit.value.restrict and not edit.value.apk
    assert ESSENTIAL[0] not in edit.value.selected
    assert ESSENTIAL[1] not in edit.value.selected
    assert "gg.now.accounts" in edit.value.selected
    assert FOLDERS[0] not in edit.value.folders


def test_profile_editor_shows_effective_policy_and_remembers_the_checkbox(qtbot):
    original = replace(Profile.essential(), allowlist=ESSENTIAL[:1])
    editor = ProfileEditor(None, original)
    qtbot.addWidget(editor)
    row, policy = editor.choices[ESSENTIAL[0]]
    assert row.checkState(0) == Qt.Unchecked
    assert not row.flags() & Qt.ItemIsUserCheckable
    policy.setCurrentIndex(0)
    assert row.checkState(0) == Qt.Checked and row.flags() & Qt.ItemIsUserCheckable
    row.setCheckState(0, Qt.Unchecked)
    policy.setCurrentIndex(2)
    assert row.checkState(0) == Qt.Checked and not row.flags() & Qt.ItemIsUserCheckable
    editor.finish(False)
    assert ESSENTIAL[0] in editor.value.selected
    assert ESSENTIAL[0] not in editor.value.packages


@pytest.mark.parametrize("palette", ["dark", "light"])
def test_package_column_headings_have_visible_text(qtbot, palette):
    from PyQt5.QtGui import QFontDatabase
    from views import theme

    if not QFontDatabase().families():
        pytest.skip("Qt needs installed fonts to check rendered label contrast")

    editor = ProfileEditor(None, Profile.extended())
    qtbot.addWidget(editor)
    editor.setStyleSheet(theme.stylesheet_for(palette))
    editor.show()
    header = editor.packages.header()
    image = header.viewport().grab().toImage()
    # Sample the interior of each section. A native light header with white
    # labels in dark mode otherwise renders as an entirely blank strip.
    scale = image.devicePixelRatio()
    for index in range(header.count()):
        x = header.sectionViewportPosition(index)
        w = header.sectionSize(index)
        values = [
            image.pixelColor(col, row).lightness()
            for col in range(int((x + 4) * scale), int((x + w - 4) * scale))
            for row in range(int(3 * scale), image.height() - int(3 * scale))
        ]
        assert max(values) - min(values) > 100


def test_wrapped_kiss_caption_toggles_the_same_preference(qtbot):
    editor = ProfileEditor(None, Profile.extended())
    qtbot.addWidget(editor)
    editor.show()
    assert editor.auto_kiss.isChecked() and editor._auto_kiss is None
    qtbot.mouseClick(editor.kiss_label, Qt.LeftButton)
    assert not editor.auto_kiss.isChecked() and editor._auto_kiss is False
    qtbot.mouseClick(editor.kiss_label, Qt.LeftButton)
    assert editor.auto_kiss.isChecked() and editor._auto_kiss is True
    for op in editor.operations.values():
        op.setChecked(False)
    assert not editor.kiss_label.isEnabled()
    qtbot.mouseClick(editor.kiss_label, Qt.LeftButton)
    assert not editor.auto_kiss.isChecked() and editor._auto_kiss is True
    editor.operations["apk"].setChecked(True)
    assert editor.kiss_label.isEnabled() and editor.auto_kiss.isChecked()
    editor.kiss_reset.click()
    assert editor._auto_kiss is None and editor.auto_kiss.isChecked()


def test_automatic_kiss_tracks_package_policies_and_manual_override(qtbot):
    extended = ProfileEditor(None, Profile.extended())
    qtbot.addWidget(extended)
    assert extended.auto_kiss.isChecked()
    assert extended.kiss_reset.isHidden()

    editor = ProfileEditor(None, Profile.essential())
    qtbot.addWidget(editor)
    target = "com.uncube.launcher3"
    row, policy = editor.choices[target]
    assert not editor.auto_kiss.isChecked()
    assert editor.auto_kiss.isEnabled()
    assert editor.kiss_reset.isHidden()
    assert "working third-party Home app" in editor.kiss_note.text()

    row.setCheckState(0, Qt.Checked)
    assert editor.auto_kiss.isChecked()
    policy.setCurrentIndex(1)
    assert not editor.auto_kiss.isChecked()
    policy.setCurrentIndex(2)
    assert editor.auto_kiss.isChecked()
    policy.setCurrentIndex(3)
    assert not editor.auto_kiss.isChecked()
    policy.setCurrentIndex(0)
    assert editor.auto_kiss.isChecked()

    editor.operations["apk"].setChecked(False)
    editor.operations["compiled"].setChecked(False)
    assert not editor.auto_kiss.isChecked()
    assert not editor.auto_kiss.isEnabled()
    editor.operations["apk"].setChecked(True)
    assert editor.auto_kiss.isChecked()

    editor.auto_kiss.click()
    assert editor._auto_kiss is False
    assert not editor.auto_kiss.isChecked()
    assert not editor.kiss_reset.isHidden()
    policy.setCurrentIndex(3)
    assert editor._auto_kiss is False
    assert not editor.auto_kiss.isChecked()
    editor.kiss_reset.click()
    assert editor._auto_kiss is None
    assert editor.auto_kiss.isChecked() is False
    policy.setCurrentIndex(2)
    assert editor.auto_kiss.isChecked()

    editor.finish(False)
    assert editor.value.auto_kiss is None
    assert editor.result() == QDialog.Accepted


def test_saved_manual_kiss_choice_survives_editor_package_changes(qtbot):
    saved = replace(Profile.extended(), auto_kiss=False)
    editor = ProfileEditor(None, saved)
    qtbot.addWidget(editor)
    assert not editor.auto_kiss.isChecked()
    assert not editor.kiss_reset.isHidden()
    row, policy = editor.choices["com.uncube.launcher3"]
    policy.setCurrentIndex(3)
    policy.setCurrentIndex(0)
    assert not editor.auto_kiss.isChecked()
    editor.finish(False)
    assert editor.value.auto_kiss is False


def test_get_kiss_cancel_is_scoped_and_next_transfer_starts_fresh(
        subject, qtbot, monkeypatch, tmp_path):
    _, manager, _, _ = subject
    section = manager.section
    section.select(("Work",))
    destination = tmp_path / "KISS-Launcher.apk"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a: (str(destination), ""))
    started = threading.Event()
    release = threading.Event()
    cancelled_callbacks = []

    def blocked_download(path, *, progress=None, cancelled=None):
        cancelled_callbacks.append(cancelled)
        started.set()
        if not release.wait(5):
            raise TimeoutError("fixture transfer was not released")
        if cancelled and cancelled():
            raise CancelledError("fixture transfer cancelled")
        return SimpleNamespace(version="3.30.3")

    monkeypatch.setattr(controller, "download_kiss", blocked_download)
    manager.get_kiss()
    qtbot.waitUntil(started.is_set, timeout=3000)
    assert section.cancel_transfer.isVisible() and section.cancel_transfer.isEnabled()
    assert not section.profiles.isEnabled()
    assert section.selected() == ("Work",)
    assert callable(cancelled_callbacks[0]) and not cancelled_callbacks[0]()

    section.cancel_transfer.click()
    assert not section.cancel_transfer.isEnabled()
    assert "Cancellation requested" in section.status.text()
    release.set()
    qtbot.waitUntil(lambda: "cancelled" in section.status.text().lower(), timeout=5000)
    assert section.cancel_transfer.isHidden()
    assert section.profiles.isEnabled()
    assert section.selected() == ("Work",)
    assert cancelled_callbacks[0]()
    assert not destination.exists()

    starts = []

    def successful_download(path, *, progress=None, cancelled=None):
        starts.append(cancelled())
        return SimpleNamespace(version="3.30.3")

    monkeypatch.setattr(controller, "download_kiss", successful_download)
    manager.get_kiss()
    qtbot.waitUntil(lambda: section.local_apk() == str(destination), timeout=5000)
    assert starts == [False]
    assert section.profiles.isEnabled()
    assert section.cancel_transfer.isHidden()


def test_automatic_home_preview_receives_cancel_event_through_step_reporter(
        subject, qtbot, monkeypatch):
    window, manager, platform, _ = subject
    section = manager.section
    section.select(("Work",))
    started = threading.Event()
    release = threading.Event()
    observed = {}
    original = manager._engine.preview

    def preview(keys, profile, local_apk, progress):
        observed["progress"] = progress
        observed["cancelled_callable"] = callable(progress.cancelled)
        started.set()
        if not release.wait(5):
            raise TimeoutError("fixture preview was not released")
        observed["cancelled"] = progress.cancelled()
        return original(keys, profile, local_apk, progress)

    monkeypatch.setattr(manager._engine, "preview", preview)
    monkeypatch.setattr(ReviewDialog, "exec_", lambda dialog: QDialog.Rejected)
    manager.preview()
    qtbot.waitUntil(started.is_set, timeout=3000)
    assert section.cancel_transfer.isVisible() and section.cancel_transfer.isEnabled()
    assert isinstance(observed["progress"], StepReporter)
    assert observed["cancelled_callable"]

    section.cancel_transfer.click()
    release.set()
    qtbot.waitUntil(lambda: section.cancel_transfer.isHidden()
                    and window._op_thread is None, timeout=5000)
    assert observed["cancelled"]
    assert section.selected() == ("Work",)
    assert not platform.events


def test_cancel_transfer_control_fits_narrow_privacy_layout(qtbot):
    page = PrivacyPage()
    qtbot.addWidget(page)
    page.set_instances({"A": None}, {"A": "Work"})
    width = max(580, page.scroll.widget().minimumSizeHint().width() + 64)
    page.resize(width, 360)
    page.show()
    section = page.debloat
    section.set_transfer_cancel_available(True)
    section.set_busy(True)
    qtbot.waitUntil(lambda: section.cancel_transfer.isVisible())
    assert section.cancel_transfer.isEnabled()
    assert section.cancel_transfer.geometry().right() < section.width()
    assert page.scroll.horizontalScrollBar().maximum() == 0
    section.set_busy(False)
    section.set_transfer_cancel_available(False)
    assert section.profiles.isEnabled()
    assert section.cancel_transfer.isHidden()


def test_profile_export_import_and_save_are_choice_only(subject, monkeypatch, tmp_path):
    _, manager, platform, _ = subject
    path = tmp_path / "choices.json"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a: (str(path), ""))
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *a: (str(path), ""))
    manager.export_profile()
    assert Profile.read(path) == Profile.extended()

    def accept(editor):
        editor.name.setText("Backup")
        editor.finish(True)
        return editor.result()

    monkeypatch.setattr(ProfileEditor, "exec_", accept)
    manager.import_profile()
    assert manager.section.profile() == replace(Profile.extended(), name="Backup")
    assert manager.store.all() == [manager.section.profile()]
    before = manager.section.profile()
    monkeypatch.setattr(QMessageBox, "question", lambda *a: QMessageBox.No)
    manager.edit(True)
    assert manager.section.profile() == before
    path.write_text('{"command":"run"}', encoding="utf-8")
    manager.import_profile()
    assert "profile with an integer version" in manager.section.status.text()
    assert not platform.events


def test_large_controls_reflow_and_keyboard_selection(qtbot):
    page = PrivacyPage()
    qtbot.addWidget(page)
    page.set_instances({"A": None, "B": None}, {"A": "Games <A>", "B": "Work"})
    # Offscreen Qt can use very wide fallback fonts. Keep the original group
    # titles visible, then make the new controls too wide to fit on one line.
    width = max(580, page.scroll.widget().minimumSizeHint().width() + 64)
    page.resize(width, 320)
    page.show()
    section = page.debloat
    section.instances.setCurrentRow(0)
    section.instances.setFocus()
    qtbot.keyClick(section.instances, Qt.Key_Space)
    assert section.selected() == ("A",)
    assert "&lt;A&gt;" in section.instances.item(0).toolTip()
    section.profiles.setMinimumWidth(width // 2)
    section.customize.setMinimumWidth(width // 3)
    section.manage.setMinimumWidth(width // 4)
    section.instances.setStyleSheet("QListWidget::item { padding: 12px; }")
    qtbot.waitUntil(lambda: section.customize.y() > section.profiles.y() + section.profiles.height())
    qtbot.waitUntil(lambda: section.instances.height() >= 2 * section.instances.sizeHintForRow(0))
    assert section.manage.geometry().right() < section.width()
    qtbot.waitUntil(lambda: page.scroll.horizontalScrollBar().maximum() == 0)
    assert page.scroll.verticalScrollBar().maximum() > 0
    section.select_all.click()
    assert section.selected() == ("A", "B")


def test_review_is_safe_by_default_and_shows_consequences(qtbot):
    home = Step.create("home", "Test", {"source": "local"}, "Signer hash 123\nsource.apk")
    folder = Step.create("folder", "Flyers", {}, "Empty Flyers")
    item = Item(Instance("Work", "<b>Work</b>", "id"), (home, folder))
    plan = Plan((item,), Profile(restrict=True))
    dialog = ReviewDialog(None, plan)
    qtbot.addWidget(dialog)
    dialog.show()
    assert "<b>Work</b>" in dialog.content.toPlainText()
    assert "Signer hash 123" in dialog.content.toPlainText()
    assert not dialog.confirm.isEnabled()
    assert dialog.trust.isVisible()
    dialog.trust.click()
    assert dialog.confirm.isEnabled()
    assert not dialog.confirm.isDefault()
    qtbot.keyClick(dialog, Qt.Key_Escape)
    assert dialog.result() == QDialog.Rejected


def test_review_calls_out_skipped_home_replacement(qtbot):
    issue = "A verified third-party Home app is already the default."
    item = Item(Instance("Work", "Work", "id"), home_issue=issue)
    dialog = ReviewDialog(None, Plan((item,), Profile.essential()))
    qtbot.addWidget(dialog)
    content = dialog.content.toPlainText()
    assert "Home replacement skipped." in content
    assert issue in content


@pytest.mark.parametrize("operation", ["apk", "compiled", "data"])
def test_file_review_discloses_force_stop_before_confirmation(subject, qtbot, operation):
    _, manager, platform, _ = subject
    profile = Profile(packages=ESSENTIAL[:1], folders=(), apk=operation == "apk",
                      compiled=operation == "compiled", data=operation == "data")
    plan = manager._engine.preview(("Work",), profile)
    dialog = ReviewDialog(None, plan)
    qtbot.addWidget(dialog)
    assert f"Force-stop {ESSENTIAL[0]}" in dialog.content.toPlainText()
    notes = " ".join(label.text() for label in dialog.findChildren(QLabel))
    assert "unsaved changes" in notes and "background activity" in notes
    assert ("stale Android registration" in notes) == (operation == "apk")
    assert not platform.events


def test_preview_and_decline_have_no_effect_and_run_off_ui_thread(subject, qtbot, monkeypatch):
    window, manager, platform, reports = subject
    section = manager.section
    section.select(("Work",))
    threads = []
    seen = []
    main_thread = threading.get_ident()
    original = manager._engine.preview

    def preview(*args):
        threads.append(threading.get_ident())
        return original(*args)

    def reject(dialog):
        assert threading.get_ident() == main_thread
        assert window._op_thread is None
        seen.append(dialog.content.toPlainText())
        return QDialog.Rejected

    monkeypatch.setattr(manager._engine, "preview", preview)
    monkeypatch.setattr(ReviewDialog, "exec_", reject)
    section.preview.click()
    assert not section.preview.isEnabled()
    qtbot.waitUntil(lambda: bool(seen), timeout=8000)
    assert threads and main_thread not in threads
    assert ESSENTIAL[0] in seen[0]
    assert not platform.events and not reports
    assert not manager._engine.journal.directory.exists()


def test_apply_partial_retry_and_restore_through_real_window(subject, qtbot, monkeypatch):
    window, manager, platform, reports = subject
    section = manager.section
    section.select_all.click()
    platform.sessions["Games"].fail_check = "Root unavailable"
    monkeypatch.setattr(ReviewDialog, "exec_", lambda dialog: QDialog.Accepted)
    section.preview.click()
    qtbot.waitUntil(lambda: len(reports) == 1, timeout=10000)
    assert reports[0].retry == ("Games",)
    assert section.retry.isEnabled()
    prior = list(platform.sessions["Work"].changes)
    assert prior and not platform.sessions["Games"].changes
    platform.sessions["Games"].fail_check = ""
    section.retry.click()
    qtbot.waitUntil(lambda: len(reports) == 2, timeout=10000)
    assert section.selected() == ("Games",)
    assert reports[1].complete and section.retry.isHidden()
    assert platform.events.count(("Work", "apply", ESSENTIAL[0])) == 1
    section.restore.click()
    qtbot.waitUntil(lambda: len(reports) == 3, timeout=10000)
    assert not platform.sessions["Games"].changes
    assert set(prior) == platform.sessions["Work"].changes
    assert window._op_thread is None


def test_cancel_after_preparation_rolls_back_only_temporary_work(subject, qtbot, monkeypatch):
    _, manager, platform, reports = subject
    work = platform.sessions["Work"]
    ready = work.checks
    _needs_preparation(work, "Work")
    original = work.apply

    def prepare(*args, **kwargs):
        work.checks = ready
        return original(*args, **kwargs)

    monkeypatch.setattr(work, "apply", prepare)
    decisions = iter([QDialog.Accepted, QDialog.Rejected])
    monkeypatch.setattr(ReviewDialog, "exec_", lambda dialog: next(decisions))
    manager.section.select(("Work",))
    manager.section.preview.click()
    qtbot.waitUntil(lambda: bool(reports), timeout=10000)
    assert reports[0].complete and reports[0].results[0].status == "Restored"
    assert not work.changes
    assert platform.events == [("Work", "apply", "Temporary ADB"), ("Work", "undo", "Temporary ADB")]


def test_blocked_post_preparation_check_remains_visible_after_settings_recovery(
        subject, qtbot, monkeypatch):
    _, manager, platform, reports = subject
    work = platform.sessions["Work"]
    _needs_preparation(work, "Work")
    original = work.apply

    def prepare(*args, **kwargs):
        work.fail_check = "Android connection lost"
        return original(*args, **kwargs)

    monkeypatch.setattr(work, "apply", prepare)
    decisions = iter([QDialog.Accepted, QDialog.Rejected])
    monkeypatch.setattr(ReviewDialog, "exec_", lambda dialog: next(decisions))
    manager.section.select(("Work",))
    manager.section.preview.click()
    qtbot.waitUntil(lambda: bool(reports), timeout=10000)
    row, = reports[0].results
    assert row.status == "Blocked" and reports[0].retry == ("Work",)
    assert "Android connection lost" in row.messages
    assert "restored and verified" in row.messages[-1]
    assert not work.changes


def test_changed_selection_after_preparation_cancels_before_reinspection(subject, qtbot, monkeypatch):
    _, manager, platform, reports = subject
    work = platform.sessions["Work"]
    _needs_preparation(work, "Work")
    assert manager._engine.execute(manager._engine.preview(("Work",), Profile())).prepared
    monkeypatch.setattr(ReviewDialog, "exec_", lambda dialog: pytest.fail("stale confirmation"))
    manager.section.select(("Games",))
    manager.preview(prepared=("Work",))
    qtbot.waitUntil(lambda: bool(reports), timeout=10000)
    assert not work.changes and reports[0].retry == ("Work",)
    assert "selection changed" in reports[0].results[0].messages[0]
    assert manager.section.selected() == ("Games",)
    assert all(key == "Work" for key, _, _ in platform.events)


def test_review_explains_temporary_settings_even_when_no_files_need_recovery(subject, qtbot):
    _, manager, platform, _ = subject
    keys = ("Work", "Games")
    for key in keys:
        _needs_preparation(platform.sessions[key], *keys)
    assert manager._engine.execute(manager._engine.preview(keys, Profile())).prepared == keys
    review = ReviewDialog(None, manager._engine.preview(keys, None))
    qtbot.addWidget(review)
    content = review.content.toPlainText()
    assert "Temporary settings" in content and "Games" in content and "Work" in content
    assert review.confirm.isEnabled() and review.confirm.text() == "Restore backup"
    assert manager._engine.cancel_preparation(keys).complete


def test_retry_failed_restore_never_turns_into_cleanup(subject, qtbot, monkeypatch):
    _, manager, platform, reports = subject
    section = manager.section
    section.select(("Work",))
    monkeypatch.setattr(ReviewDialog, "exec_", lambda dialog: QDialog.Accepted)
    section.preview.click()
    qtbot.waitUntil(lambda: len(reports) == 1, timeout=10000)
    work = platform.sessions["Work"]
    assert work.changes
    work.restore_error = True
    section.restore.click()
    qtbot.waitUntil(lambda: len(reports) == 2, timeout=10000)
    assert reports[-1].retry == ("Work",)
    work.restore_error = False
    section.retry.click()
    qtbot.waitUntil(lambda: len(reports) == 3, timeout=10000)
    assert reports[-1].results[0].status == "Restored"
    assert not work.changes
    assert platform.events.count(("Work", "apply", ESSENTIAL[0])) == 1


def test_cancel_after_mixed_preparation_keeps_other_outcomes(subject, qtbot, monkeypatch):
    _, manager, platform, reports = subject
    work = platform.sessions["Work"]
    ready = work.checks
    _needs_preparation(work, "Work")
    original = work.apply

    def prepare(*args, **kwargs):
        work.checks = ready
        return original(*args, **kwargs)

    monkeypatch.setattr(work, "apply", prepare)
    decisions = iter([QDialog.Accepted, QDialog.Rejected])
    monkeypatch.setattr(ReviewDialog, "exec_", lambda dialog: next(decisions))
    manager.section.select_all.click()
    manager.section.preview.click()
    qtbot.waitUntil(lambda: bool(reports), timeout=30000)
    assert {row.key: row.status for row in reports[0].results} == {
        "Work": "Restored", "Games": "Completed"}
    assert not work.changes
    assert platform.sessions["Games"].changes
