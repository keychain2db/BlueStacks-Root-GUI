"""The Debloating group inside Privacy. No device or filesystem operations."""
from __future__ import annotations

from html import escape
from pathlib import Path

from PyQt5.QtCore import QEvent, Qt, pyqtSignal
from PyQt5.QtWidgets import (
    QAbstractItemView, QBoxLayout, QCheckBox, QComboBox, QGroupBox, QHBoxLayout, QLabel,
    QListWidget, QListWidgetItem, QMenu, QPushButton, QVBoxLayout, QWidget,
)

from debloat.model import CATALOG
from debloat.profiles import Profile


def text_label(text=""):
    label = QLabel(text)
    label.setTextFormat(Qt.PlainText)
    label.setWordWrap(True)
    label.setTextInteractionFlags(Qt.TextSelectableByMouse | Qt.TextSelectableByKeyboard)
    return label


def button(text, tip):
    widget = QPushButton(text)
    widget.setToolTip(tip)
    return widget


class _InstanceList(QListWidget):
    """Show up to four complete rows, including after a theme or font change."""

    def fit_rows(self):
        if self.count():
            row = max(self.sizeHintForRow(0), self.fontMetrics().height() + 8)
            target = row * min(self.count(), 4) + 2 * self.frameWidth() + 4
            if self.height() != target:
                self.setFixedHeight(target)

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() in (QEvent.FontChange, QEvent.StyleChange):
            self.fit_rows()


class DebloatSection(QGroupBox):
    preview_requested = pyqtSignal(bool)
    retry_requested = pyqtSignal()
    edit_requested = pyqtSignal(bool)
    import_requested = pyqtSignal()
    export_requested = pyqtSignal()
    browse_requested = pyqtSignal()
    download_requested = pyqtSignal()
    cancel_transfer_requested = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__("Debloating", parent)
        self.setObjectName("DebloatSection")
        self._labels = {}
        self._local = ""
        self._retry = ()
        self._busy = False
        self._transfer_cancel_available = False
        self._transfer_cancel_pending = False
        self._advanced = Profile(name="Advanced")
        self._previous_index = 0
        layout = QVBoxLayout(self)
        layout.setSpacing(8)

        self._rows = []
        tools = QHBoxLayout()
        profile_label = QLabel("&Profile")
        self.profiles = QComboBox()
        profile_label.setBuddy(self.profiles)
        self.profiles.setToolTip("Choose the cleanup candidates. Preview checks each selected instance.")
        self.profiles.setMinimumContentsLength(12)
        self.profiles.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        self.customize = button("Customize…", "Edit individual packages, exceptions, folders and permissions.")
        self.manage = button("Profiles", "Save a reusable profile, import choices or export them to a file.")
        menu = QMenu(self.manage)
        menu.addAction("Save as custom profile…", lambda: self.edit_requested.emit(True))
        menu.addAction("Import profile…", self.import_requested.emit)
        menu.addAction("Export profile…", self.export_requested.emit)
        self.manage.setMenu(menu)
        chooser = QHBoxLayout()
        chooser.addWidget(profile_label)
        chooser.addWidget(self.profiles, 1)
        buttons = QHBoxLayout()
        buttons.addWidget(self.customize)
        buttons.addWidget(self.manage)
        tools.addLayout(chooser, 1)
        tools.addLayout(buttons)
        self._rows.append(tools)
        layout.addLayout(tools)

        self.description = text_label()
        self.description.setObjectName("DebloatDescription")
        layout.addWidget(self.description)

        selection = QHBoxLayout()
        self.count = text_label("Instances")
        self.select_all = QCheckBox("Select all")
        self.select_all.setToolTip("Select or clear the instances currently listed. New instances stay unchecked.")
        selection.addWidget(self.count, 1)
        selection.addWidget(self.select_all)
        layout.addLayout(selection)
        self.instances = _InstanceList()
        self.instances.setAccessibleName("Instances for debloating")
        self.instances.setSelectionMode(QAbstractItemView.NoSelection)
        self.instances.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.instances.setToolTip("Use the checkboxes or press Space to select one or more instances.")
        self.empty = text_label("No instances found. Open BlueStacks and create an instance to begin.")
        layout.addWidget(self.instances)
        layout.addWidget(self.empty)

        self.home_row = QWidget()
        home = QVBoxLayout(self.home_row)
        home.setContentsMargins(0, 0, 0, 0)
        controls = QHBoxLayout()
        controls.setContentsMargins(0, 0, 0, 0)
        self.home_controls = controls
        self.launcher = text_label()
        self.browse = button("Local APK…", "Review a local Home APK. Signer trust applies to this file only.")
        self.download = button("Get KISS…", "Save the verified KISS release from F-Droid for one-file review.")
        self.clear_apk = button(
            "Clear local APK", "Clear this file and return to the profile's automatic Home choice.")
        self.clear_apk.setAccessibleName("Clear local Home APK")
        controls.addWidget(self.launcher, 1)
        sources = QHBoxLayout()
        for widget in (self.browse, self.download, self.clear_apk):
            sources.addWidget(widget)
        controls.addLayout(sources)
        home.addLayout(controls)
        self.home_note = text_label()
        self.home_note.setObjectName("DebloatHomeNote")
        self.home_note.setAccessibleName("Home replacement choice")
        home.addWidget(self.home_note)
        self._rows.append(controls)
        layout.addWidget(self.home_row)

        actions = QHBoxLayout()
        self.preview = button("Preview cleanup", "Inspect selected instances without changing files, apps or settings.")
        self.preview.setObjectName("DebloatPrimary")
        self.restore = button("Restore backup…", "Review the latest backup or interrupted operation for each selection.")
        self.retry = button("Retry failed…", "Preview only the instances that failed or were blocked.")
        primary = QHBoxLayout()
        primary.addWidget(self.preview)
        primary.addWidget(self.restore)
        actions.addLayout(primary)
        actions.addWidget(self.retry)
        actions.addStretch(1)
        self._rows.append(actions)
        layout.addLayout(actions)
        self.status = text_label()
        self.status.setAccessibleName("Debloating status")
        status_row = QHBoxLayout()
        status_row.setContentsMargins(0, 0, 0, 0)
        status_row.addWidget(self.status, 1)
        self.cancel_transfer = button(
            "Cancel F-Droid transfer",
            "Stop current or pending F-Droid metadata and APK transfers only. "
            "Other cleanup and previously verified installs continue normally.")
        self.cancel_transfer.setAccessibleName("Cancel F-Droid transfer")
        self.cancel_transfer.setObjectName("DebloatCancelTransfer")
        self.cancel_transfer.hide()
        status_row.addWidget(self.cancel_transfer)
        layout.addLayout(status_row)
        self.status.hide()

        self.customize.clicked.connect(lambda: self.edit_requested.emit(False))
        self.profiles.activated.connect(self._activated)
        self.profiles.currentIndexChanged.connect(self._profile_changed)
        self.instances.itemChanged.connect(self._selection_changed)
        self.select_all.clicked.connect(self._toggle_all)
        self.preview.clicked.connect(lambda: self.preview_requested.emit(False))
        self.restore.clicked.connect(lambda: self.preview_requested.emit(True))
        self.retry.clicked.connect(self.retry_requested.emit)
        self.browse.clicked.connect(self.browse_requested.emit)
        self.download.clicked.connect(self.download_requested.emit)
        self.clear_apk.clicked.connect(lambda: self.set_local_apk(""))
        self.cancel_transfer.clicked.connect(self.cancel_transfer_requested.emit)
        self.set_profiles([])
        self.set_instances({})

    def fit_controls(self, width):
        """Wrap related controls together at large text sizes or narrow widths."""
        frame = self.contentsMargins() + self.layout().contentsMargins()
        available = width - frame.left() - frame.right()
        for row in self._rows:
            sizes = [row.itemAt(i).minimumSize().width() for i in range(row.count())]
            if row is self.home_controls:
                sizes[0] = max(sizes[0], self.launcher.fontMetrics().horizontalAdvance(self.launcher.text()))
            required = sum(sizes) + max(0, len(sizes) - 1) * row.spacing()
            direction = QBoxLayout.TopToBottom if required > available else QBoxLayout.LeftToRight
            if row.direction() != direction:
                row.setDirection(direction)
        self.instances.fit_rows()

    def set_profiles(self, saved, selected=None):
        previous = self.profiles.currentData() if self.profiles.count() else None
        self.profiles.blockSignals(True)
        self.profiles.clear()
        for choice in (Profile.essential(), Profile.extended(), self._advanced):
            self.profiles.addItem(choice.name if self.profiles.count() < 2 else "Advanced", choice)
        self.profiles.addItem("Custom…", None)
        for choice in saved:
            self.profiles.addItem("Custom / " + choice.name, choice)
        wanted = selected if selected is not None else previous
        start = 4 if selected is not None else 0
        index = 1
        if wanted is not None:
            index = next((i for i in range(start, self.profiles.count())
                          if self.profiles.itemData(i) == wanted), 1)
        self.profiles.setCurrentIndex(index)
        self.profiles.blockSignals(False)
        self._previous_index = index
        self._profile_changed()

    def _activated(self, index):
        if index == 3:
            self.profiles.setCurrentIndex(self._previous_index)
            self.edit_requested.emit(True)
        else:
            self._previous_index = index
            if index == 2:
                self.edit_requested.emit(False)

    def set_advanced(self, profile):
        self._advanced = profile
        self.profiles.setItemData(2, profile)
        self.profiles.setCurrentIndex(2)
        self._previous_index = 2
        self._profile_changed()

    def profile(self):
        return self.profiles.currentData() or self._advanced

    def _profile_changed(self):
        profile = self.profile()
        operations = [name for flag, name in (
            (profile.apk, "APKs"), (profile.compiled, "compiled code"),
            (profile.data, "app data"), (profile.restrict, "write restrictions")) if flag]
        scope = {0: "Promotions and advertising", 1: "All verified optional apps"}.get(
            self.profiles.currentIndex(), f"{len(profile.selected)} package candidates")
        self.description.setText(f"{scope}  /  {len(profile.folders)} folders"
                                 + ("  /  " + ", ".join(operations) if operations else ""))
        needs_home = profile.guest and (
            profile.automatic_kiss or any(CATALOG[name].home for name in profile.selected))
        self.home_row.setVisible(needs_home)
        self.set_local_apk(self._local)
        self._refresh()

    def _update_home_note(self):
        profile = self.profile()
        if self._local:
            self.home_note.setText(
                "This local APK takes precedence for a needed Home replacement. Clear it to use "
                "the profile's automatic KISS choice. A working third-party Home default is kept.")
        else:
            kiss = "enabled" if profile.automatic_kiss else "disabled"
            self.home_note.setText(
                f"Automatic KISS is {kiss} for this profile. Preview checks for a working "
                "third-party Home default and keeps it.")

    def set_local_apk(self, path):
        self._local = path
        name = Path(path).name if path else "Automatic"
        self.launcher.setToolTip("<qt>" + escape(name) + "</qt>")
        display = name if len(name) <= 30 else name[:15] + "…" + name[-12:]
        self.launcher.setText(
            f"Home app (local APK: {display})" if path else "Home app (profile choice)")
        self.clear_apk.setVisible(bool(path))
        self._update_home_note()

    def local_apk(self):
        return self._local if not self.home_row.isHidden() else ""

    def set_instances(self, labels):
        previous = set(self.selected())
        if self._labels != labels:
            self._labels = dict(labels)
            self.instances.blockSignals(True)
            self.instances.clear()
            for key, label in sorted(labels.items()):
                item = QListWidgetItem(label)
                item.setData(Qt.UserRole, key)
                item.setToolTip("<qt>" + escape(label) + "</qt>")
                item.setData(Qt.AccessibleTextRole, label)
                item.setFlags(Qt.ItemIsEnabled | Qt.ItemIsUserCheckable | Qt.ItemIsSelectable)
                item.setCheckState(Qt.Checked if key in previous else Qt.Unchecked)
                self.instances.addItem(item)
            self.instances.blockSignals(False)
        count = self.instances.count()
        self.instances.fit_rows()
        self.empty.setVisible(not count)
        self.instances.setVisible(bool(count))
        self._selection_changed()

    def selected(self):
        return tuple(self.instances.item(i).data(Qt.UserRole) for i in range(self.instances.count())
                     if self.instances.item(i).checkState() == Qt.Checked)

    def _toggle_all(self, checked):
        self.select(tuple(self._labels) if checked else ())

    def select(self, keys):
        self.instances.blockSignals(True)
        for i in range(self.instances.count()):
            item = self.instances.item(i)
            item.setCheckState(Qt.Checked if item.data(Qt.UserRole) in keys else Qt.Unchecked)
        self.instances.blockSignals(False)
        self._selection_changed()

    def _selection_changed(self):
        n = len(self.selected())
        total = len(self._labels)
        self.count.setText(f"Instances  /  {n} of {total} selected" if total else "Instances")
        self.select_all.setChecked(bool(total) and n == total)
        self._refresh()

    def show_status(self, message, retry=()):
        self.status.setText(message)
        self.status.setVisible(bool(message))
        self._retry = tuple(retry)
        self._refresh()

    def retry_keys(self):
        return tuple(k for k in self._retry if k in self._labels)

    def set_busy(self, busy):
        self._busy = busy
        for widget in (self.profiles, self.customize, self.manage, self.select_all,
                       self.instances, self.home_row, self.preview, self.restore, self.retry):
            widget.setEnabled(not busy)
        self._refresh()
        self._refresh_transfer_cancel()

    def set_transfer_cancel_available(self, available):
        """Expose cancellation only for a KISS-capable F-Droid operation."""
        self._transfer_cancel_available = bool(available)
        self._transfer_cancel_pending = False
        if available:
            self.status.setText(
                "Cancel applies to current or pending F-Droid transfers only. "
                "Other cleanup and previously verified installs continue normally.")
            self.status.show()
        self._refresh_transfer_cancel()

    def set_transfer_cancel_pending(self, pending=True):
        self._transfer_cancel_pending = bool(pending)
        if pending:
            self.status.setText(
                "Cancellation requested for F-Droid transfers. Other cleanup and "
                "previously verified installs are unaffected.")
            self.status.show()
        self._refresh_transfer_cancel()

    def _refresh_transfer_cancel(self):
        self.cancel_transfer.setVisible(self._transfer_cancel_available)
        self.cancel_transfer.setEnabled(
            self._transfer_cancel_available and self._busy and not self._transfer_cancel_pending)

    def _refresh(self):
        profile = self.profile()
        active = bool(self.selected()) and not self._busy
        self.preview.setEnabled(active and bool(profile.guest or profile.folders))
        self.restore.setEnabled(active)
        self.retry.setVisible(bool(self._retry))
        self.retry.setEnabled(bool(self.retry_keys()) and not self._busy)
        self.select_all.setEnabled(bool(self._labels) and not self._busy)
