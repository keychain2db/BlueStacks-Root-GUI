"""Drive the shared engine from Privacy using the window's existing async runner."""
from __future__ import annotations

import errno
import ssl
from threading import Event
from collections import Counter
from urllib.error import HTTPError, URLError
from pathlib import Path

from PyQt5.QtCore import QStandardPaths
from PyQt5.QtWidgets import QDialog, QFileDialog, QMessageBox

from debloat.apk import download_kiss
from debloat.engine import Engine, Outcome, Report
from debloat.fdroid import CancelledError
from debloat.journal import Journal
from debloat.platforms import native_adapter
from debloat.profiles import Profile, ProfileStore
from views.debloat_dialogs import ProfileEditor, ReviewDialog, show_report
from views.progress import StepReporter


def _summary(report):
    totals = Counter(row.status for row in report.results)
    return "  /  ".join(f"{key} {count}" for key, count in totals.items()) or "No changes needed."


def _failure(exc):
    """Return actionable, path-free text to both status labels."""
    if isinstance(exc, HTTPError):
        return f"F-Droid returned HTTP {exc.code}. Retry later or choose a verified local APK."
    if isinstance(exc, URLError):
        exc = exc.reason
    if isinstance(exc, ssl.SSLError):
        return "F-Droid certificate verification failed. Check the system clock and secure connection."
    if isinstance(exc, TimeoutError):
        return "The connection timed out. Check your network and retry."
    if isinstance(exc, PermissionError):
        return "Permission denied. Check access to the selected folder or choose a writable location."
    if isinstance(exc, FileExistsError):
        return "Choose a new filename. Existing APKs are preserved."
    if isinstance(exc, OSError) and exc.errno == errno.ENOSPC:
        return "There is not enough free space. Free up space in the destination and retry."
    if isinstance(exc, (ConnectionError, OSError)) and getattr(exc, "filename", None) is None:
        return "Could not connect to F-Droid. Check the network or use a verified local APK."
    if isinstance(exc, (RuntimeError, ValueError)) and str(exc).strip():
        return " ".join(str(exc).split())[:400]
    return (f"Could not complete this step ({type(exc).__name__}). "
            "Check access and available space, then retry.")


class DebloatController:
    def __init__(self, window):
        self.window = window
        self.section = section = window.privacy_page.debloat
        root = QStandardPaths.writableLocation(QStandardPaths.GenericDataLocation)
        self.base = Path(root) / "RobThePCGuy" / "BlueStacksRootGUI" / "Privacy" if root else None
        self.store = ProfileStore(self.base / "Profiles") if self.base else None
        self._loaded = False
        self._engine = None
        self._retry_recovery = False
        self._transfer_cancel_event = None
        section.preview_requested.connect(self.preview)
        section.retry_requested.connect(self.retry)
        section.edit_requested.connect(self.edit)
        section.import_requested.connect(self.import_profile)
        section.export_requested.connect(self.export_profile)
        section.browse_requested.connect(self.browse)
        section.download_requested.connect(self.get_kiss)
        section.cancel_transfer_requested.connect(self.cancel_transfer)

    def refresh(self):
        if not self._loaded and self.store:
            self._loaded = True
            try:
                self.section.set_profiles(self.store.all())
            except (ValueError, OSError):
                self.section.show_status("A saved profile is unreadable. Check your profile folder.")

    def edit(self, save_as=False, profile=None):
        dialog = ProfileEditor(self.window, profile or self.section.profile(), save_as)
        if dialog.exec_() != QDialog.Accepted:
            return
        if not dialog.save:
            self.section.set_advanced(dialog.value)
            return
        if not self.store:
            self.section.show_status("Local profile storage is unavailable.")
            return
        try:
            if self.store.path(dialog.value.name).exists() and QMessageBox.question(
                    self.window, "Replace saved profile?", f"Replace “{dialog.value.name}” with these choices?",
                    QMessageBox.Yes | QMessageBox.No, QMessageBox.No) != QMessageBox.Yes:
                return
            self.store.save(dialog.value)
            self.section.set_profiles(self.store.all(), dialog.value)
            self.section.show_status("Saved the profile on this computer.")
        except (ValueError, OSError):
            self.section.show_status("Could not save or reload the profile. Check the local profile folder.")

    def import_profile(self):
        path, _ = QFileDialog.getOpenFileName(self.window, "Import profile", "", "Cleanup profiles (*.json)")
        if not path:
            return
        try:
            profile = Profile.read(Path(path))
        except (ValueError, OSError) as exc:
            self.section.show_status(str(exc) if isinstance(exc, ValueError) else "Cannot read that profile.")
            return
        self.edit(True, profile)

    def export_profile(self):
        profile = self.section.profile()
        path, _ = QFileDialog.getSaveFileName(
            self.window, "Export profile", profile.name + ".json", "Cleanup profiles (*.json)")
        if path:
            try:
                if Path(path).suffix.lower() != ".json":
                    raise ValueError("Choose a file ending in .json.")
                profile.write(Path(path))
                self.section.show_status("Exported the cleanup choices without devices, files or trust.")
            except (ValueError, OSError):
                self.section.show_status("Choose a writable JSON file to export this profile.")

    def browse(self):
        path, _ = QFileDialog.getOpenFileName(self.window, "Choose local Home app", "", "Android APK (*.apk)")
        if path:
            self.section.set_local_apk(path)
            self.section.show_status("The preview will verify the local APK if a replacement is needed.")

    def get_kiss(self):
        path, _ = QFileDialog.getSaveFileName(
            self.window, "Download verified KISS from F-Droid", "KISS-Launcher.apk",
            "New Android APK (*.apk)")
        if not path:
            return
        if Path(path).exists():
            self.section.show_status("Choose a new filename. Existing APKs are preserved.")
            return

        def save(progress):
            progress("Checking the latest stable KISS release from F-Droid…")
            info = download_kiss(Path(path), progress=progress, cancelled=progress.cancelled)
            progress(f"KISS {info.version} download verified.")
            return info.version

        def ready(version):
            self.section.set_local_apk(path)
            self.section.show_status(f"KISS {version} verified. Preview to confirm compatibility with each player.")

        self._background(save, "Downloading and verifying KISS…", ready, expected=12,
                         cancellable=True)

    def cancel_transfer(self):
        event = self._transfer_cancel_event
        if event is None or event.is_set():
            return
        event.set()
        self.section.set_transfer_cancel_pending()

    def retry(self):
        failed = self.section.retry_keys()
        if failed:
            self.section.select(failed)
            self.preview(self._retry_recovery)

    def _background(self, work, message, finished, failed=None, *, expected=1,
                    cancellable=False):
        """Pass structured results only after the Qt worker and window interlock finish."""
        result = []
        can_start = (getattr(self.window, "_op_thread", None) is None
                     and self._transfer_cancel_event is None)
        cancel_event = Event() if cancellable and can_start else None
        if cancel_event is not None:
            self._transfer_cancel_event = cancel_event
            self.section.set_transfer_cancel_available(True)

        def job(progress):
            try:
                progress(message, 0)
                reporter = StepReporter(progress, expected)
                reporter.cancelled = (cancel_event.is_set if cancel_event is not None
                                      else lambda: False)
                value = work(reporter)
            except CancelledError:
                detail = "F-Droid transfer cancelled. Choose Get KISS again to retry."
                result.append(("cancelled", detail))
                return True, detail
            except Exception as exc:
                detail = _failure(exc)
                result.append(("failed", detail))
                return False, detail
            result.append(("ok", value))
            if isinstance(value, Report):
                return not bool(value.retry), _summary(value)
            return "Review ready." if not isinstance(value, str) else "Download verified."

        def done():
            if cancel_event is not None and self._transfer_cancel_event is cancel_event:
                self._transfer_cancel_event = None
                self.section.set_transfer_cancel_available(False)
            if not result:
                return
            status, value = result[0]
            if status == "cancelled":
                self.section.show_status(value)
            elif status == "ok":
                finished(value)
            else:
                self.section.show_status(value)
                if failed:
                    failed(value)

        self.window._run_async(job, message, on_finished=done)

    def preview(self, recovery=False, *, prepared=(), prior=()):
        if not self.base:
            self.section.show_status("Local backup storage is unavailable. Cleanup is blocked.")
            return
        if self._engine is None:
            try:
                self._engine = Engine(native_adapter(), Journal(self.base / "Recovery"))
            except RuntimeError as exc:
                self.section.show_status(str(exc))
                return
        current = self.section.selected()
        keys = prepared or current
        profile = None if recovery else self.section.profile()
        local = "" if recovery else self.section.local_apk()
        cancellable = bool(profile and profile.automatic_kiss and not local)
        if not keys:
            return
        inspections = 1
        if profile:
            inspections += len(profile.folders) + (len(profile.selected) if profile.guest else 0)
        expected = len(keys) * inspections

        def cancel(blocked=None):
            if prepared:
                issues = blocked or {}

                def restored(report):
                    rows = []
                    for row in report.results:
                        if row.key in issues:
                            status = "Failed" if row.status == "Failed" else "Blocked"
                            row = Outcome(row.key, row.label, status, (issues[row.key],) + row.messages)
                        rows.append(row)
                    self._results(Report(prior + tuple(rows)))

                self._background(lambda notify: self._engine.cancel_preparation(prepared, notify),
                                 "Restoring temporary settings…", restored, expected=len(prepared))

        def cancel_after_error(message):
            cancel({key: message for key in prepared})

        if prepared and not set(prepared).issubset(current):
            cancel({key: "The instance selection changed after preparation." for key in prepared})
            return

        def review(plan):
            dialog = ReviewDialog(self.window, plan)
            if dialog.exec_() != QDialog.Accepted or not plan.actionable:
                cancel({item.instance.key: item.blocked for item in plan.items if item.blocked})
                return
            if (self.section.selected() != current
                    or (not recovery and (self.section.profile() != profile
                                          or self.section.local_apk() != local))):
                message = "The selection changed. Preview again."
                self.section.show_status(message)
                cancel({key: message for key in prepared})
                return

            def received(report):
                if report.prepared:
                    completed = tuple(r for r in report.results if r.status != "Prepared")
                    self.preview(prepared=report.prepared, prior=prior + completed)
                else:
                    self._results(Report(prior + report.results), recovery)

            self._background(lambda notify: self._engine.execute(plan, notify),
                             "Restoring reviewed backups…" if recovery else "Applying reviewed changes…",
                             received, cancel_after_error, expected=expected + sum(
                                 len(item.steps) for item in plan.items if item.ready),
                             cancellable=bool(plan.profile and plan.profile.automatic_kiss
                                              and not plan.local_apk))

        self._background(lambda notify: self._engine.preview(keys, profile, local, notify),
                         "Checking backups…" if recovery else "Checking the selected instances…",
                         review, cancel_after_error, expected=expected,
                         cancellable=cancellable)

    def _results(self, report, recovery=False):
        self._retry_recovery = recovery
        message = _summary(report)
        if report.retry:
            message += ". Review the results before retrying."
        self.section.show_status(message, report.retry)
        show_report(self.window, report)
