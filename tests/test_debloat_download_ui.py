"""Exercise the real Privacy worker and both download status surfaces."""
from __future__ import annotations

import errno
from io import BytesIO
import ssl
from urllib.error import HTTPError, URLError

import pytest
from PyQt5.QtCore import Qt

from debloat.apk import KISS
from views import debloat_controller as controller
from .test_debloat_ui import subject  # shared isolated Qt window fixture


@pytest.mark.parametrize(("failure", "expected"), [
    (RuntimeError("F-Droid signature check failed. Retry later."), "signature check failed"),
    (URLError(TimeoutError()), "timed out"),
    (URLError(ssl.SSLCertVerificationError()), "certificate"),
    (HTTPError("https://f-droid.org", 503, "unavailable", {}, BytesIO()), "HTTP 503"),
    (PermissionError("sensitive location"), "Permission denied"),
    (OSError(errno.ENOSPC, "sensitive location"), "free space"),
], ids=("signature", "timeout", "certificate", "unavailable", "permissions", "disk-space"))
def test_download_errors_are_actionable_in_both_status_labels(
        subject, qtbot, tmp_path, monkeypatch, failure, expected):
    window, manager, _, _ = subject
    section = manager.section
    target = tmp_path / "new.apk"
    section.set_local_apk("previous.apk")
    monkeypatch.setattr(controller.QFileDialog, "getSaveFileName", lambda *args: (str(target), ""))

    def failed(*args, **kwargs):
        raise failure

    monkeypatch.setattr(controller, "download_kiss", failed)
    section.download.click()
    qtbot.waitUntil(lambda: expected in section.status.text(), timeout=8000)
    message = window.progress_bar._label
    assert expected in message.text()
    assert message.textFormat() == Qt.PlainText
    assert all(text not in message.text() + section.status.text()
               for text in ("The operation needs attention.", "sensitive location"))
    assert section.local_apk() == "previous.apk" and not target.exists()
    assert section.download.isEnabled()


def test_download_success_selects_only_verified_output_and_reports_progress(
        subject, qtbot, tmp_path, monkeypatch):
    window, manager, _, _ = subject
    section = manager.section
    target = tmp_path / "new.apk"
    seen = []
    monkeypatch.setattr(controller.QFileDialog, "getSaveFileName", lambda *args: (str(target), ""))
    report = window.progress_bar.set_progress

    def record(message, percent):
        seen.append(message)
        report(message, percent)

    def save(path, *, progress, cancelled):
        assert path == target
        assert callable(cancelled) and not cancelled()
        progress("Verifying the signed release")
        path.write_bytes(b"fake")
        return KISS

    monkeypatch.setattr(window.progress_bar, "set_progress", record)
    monkeypatch.setattr(controller, "download_kiss", save)
    section.download.click()
    qtbot.waitUntil(lambda: section.local_apk() == str(target), timeout=8000)
    assert "Verifying the signed release" in seen
    assert KISS.version in section.status.text()
    assert window.progress_bar._label.text() == "Download verified."
    section.download.click()
    assert "Existing APKs are preserved" in section.status.text()
    assert target.read_bytes() == b"fake"
