"""Focused editing, review and results dialogs owned by the Privacy panel."""
from __future__ import annotations

from html import escape

from PyQt5.QtCore import Qt
from PyQt5.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QDialogButtonBox, QGridLayout, QHBoxLayout,
    QFrame, QHeaderView, QLabel, QLineEdit, QPushButton, QScrollArea, QTextBrowser,
    QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget,
)

from debloat.model import CATALOG, FOLDERS
from debloat.profiles import Profile
from views.debloat_section import text_label


class ProfileEditor(QDialog):
    """A candidate is always subject to the device's independent safety checks."""

    def __init__(self, parent, profile: Profile, save_as=False):
        super().__init__(parent)
        self.setObjectName("DebloatEditor")
        self.setWindowTitle("Customize debloating")
        self.resize(650, 610)
        frame = QVBoxLayout(self)
        scroll = QScrollArea()
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setWidgetResizable(True)
        body = QWidget()
        layout = QVBoxLayout(body)
        layout.setContentsMargins(0, 0, 0, 0)
        scroll.setWidget(body)
        frame.addWidget(scroll, 1)
        self.save = save_as
        self.value = None
        name_row = QHBoxLayout()
        label = QLabel("Profile &name")
        self.name = QLineEdit()
        self.name.setMaxLength(64)
        if profile.name not in ("Advanced", "Essential Debloat", "Extended Debloat"):
            self.name.setText(profile.name)
        self.name.setPlaceholderText("Name this profile to save it")
        label.setBuddy(self.name)
        name_row.addWidget(label)
        name_row.addWidget(self.name)
        layout.addLayout(name_row)

        self.packages = QTreeWidget()
        self.packages.setRootIsDecorated(False)
        self.packages.setAccessibleName("Cleanup packages and exceptions")
        self.packages.setHeaderLabels(["Package", "Category", "Policy"])
        self.packages.header().setStretchLastSection(False)
        self.packages.header().setSectionResizeMode(0, QHeaderView.Stretch)
        self.packages.header().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.packages.header().resizeSection(
            2, max(172, self.packages.fontMetrics().horizontalAdvance("Protect (allowlist)") + 48))
        self.packages.setMinimumHeight(140)
        layout.addWidget(self.packages, 1)
        self.choices = {}
        for key, package in CATALOG.items():
            row = QTreeWidgetItem(self.packages, [key, package.group])
            row.setToolTip(0, f"{package.label}  /  {package.directory}")
            row.setCheckState(0, Qt.Checked if key in profile.packages else Qt.Unchecked)
            policy = QComboBox()
            policy.setAccessibleName(f"Package policy for {key}")
            policy.addItems(["Use checkbox", "Protect (allowlist)", "Clean (blocklist)", "Exclude"])
            policy.setCurrentIndex(3 if key in profile.excluded else 1 if key in profile.allowlist
                                   else 2 if key in profile.blocklist else 0)
            policy.setToolTip("Protect and Exclude override removal. Clean still requires device checks.")
            policy.currentIndexChanged.connect(lambda index, item=row: self._policy(item, index))
            self._policy(row, policy.currentIndex())
            self.packages.setItemWidget(row, 2, policy)
            self.choices[key] = row, policy

        layout.addWidget(text_label(
            "Checked packages are candidates. Protect and Exclude always win. "
            "Clean requests removal only when the package is verified as optional."))
        operations = QHBoxLayout()
        self.operations = {}
        for key, title in (("apk", "APK files"), ("compiled", "Compiled code"),
                           ("data", "Application data")):
            widget = QCheckBox(title)
            widget.setChecked(getattr(profile, key))
            operations.addWidget(widget)
            self.operations[key] = widget
        self.operations["data"].setToolTip("May remove local progress, downloads and sign-in state.")
        layout.addLayout(operations)

        layout.addWidget(QLabel("Promotional folders"))
        folders = QGridLayout()
        self.folders = {}
        for i, name in enumerate(FOLDERS):
            widget = QCheckBox(name)
            widget.setChecked(name in profile.folders)
            folders.addWidget(widget, i // 3, i % 3)
            self.folders[name] = widget
        layout.addLayout(folders)
        self.restrict = QCheckBox("Restrict future writes to the selected folders")
        self.restrict.setChecked(profile.restrict)
        layout.addWidget(self.restrict)
        self.warning = text_label(
            "Windows denies writes to Everyone, including you. On macOS this removes write "
            "permissions. These restrictions can interfere with updates.")
        self.restrict.toggled.connect(self.warning.setVisible)
        self.warning.setVisible(profile.restrict)
        layout.addWidget(self.warning)
        self.error = text_label()
        self.error.hide()
        frame.addWidget(self.error)
        buttons = QDialogButtonBox(QDialogButtonBox.Cancel)
        self.use = buttons.addButton("Use choices", QDialogButtonBox.AcceptRole)
        self.store = buttons.addButton("Save profile", QDialogButtonBox.ActionRole)
        self.use.clicked.connect(lambda: self.finish(False))
        self.store.clicked.connect(lambda: self.finish(True))
        buttons.rejected.connect(self.reject)
        frame.addWidget(buttons)
        (self.store if save_as else self.use).setDefault(True)
        if save_as:
            self.name.setFocus()
            self.name.selectAll()

    @staticmethod
    def _policy(row, index):
        # A forced policy displays the effective choice. Switching back to
        # "Use checkbox" restores the user's original checkbox preference.
        remembered = row.data(0, Qt.UserRole)
        if index:
            if remembered is None:
                row.setData(0, Qt.UserRole, int(row.checkState(0)))
            row.setCheckState(0, Qt.Checked if index == 2 else Qt.Unchecked)
            row.setFlags(row.flags() & ~Qt.ItemIsUserCheckable)
        elif remembered is not None:
            row.setFlags(row.flags() | Qt.ItemIsUserCheckable)
            row.setCheckState(0, Qt.CheckState(remembered))
            row.setData(0, Qt.UserRole, None)

    def finish(self, save):
        def keys(index):
            return tuple(k for k, (_, policy) in self.choices.items() if policy.currentIndex() == index)

        try:
            self.value = Profile(
                name=self.name.text().strip() or ("" if save else "Advanced"),
                packages=tuple(k for k, (row, policy) in self.choices.items()
                               if (row.data(0, Qt.UserRole) if policy.currentIndex()
                                   else row.checkState(0)) == Qt.Checked),
                folders=tuple(k for k, widget in self.folders.items() if widget.isChecked()),
                allowlist=keys(1), blocklist=keys(2), excluded=keys(3),
                restrict=self.restrict.isChecked(),
                **{k: widget.isChecked() for k, widget in self.operations.items()})
        except ValueError as exc:
            self.error.setText(str(exc))
            self.error.show()
            self.name.setFocus()
            return
        if not self.value.guest and not self.value.folders:
            self.error.setText("Select a package operation or a promotional folder.")
            self.error.show()
            return
        self.save = save
        self.accept()


def _lines(values):
    return "<br>".join(escape(value).replace("\n", "<br>") for value in values)


def _review(plan):
    html = []
    for item in plan.items:
        html.append(f"<h3>{escape(item.instance.label)}</h3>")
        if item.checks:
            html.append("<p>" + _lines(item.checks) + "</p>")
        if item.blocked:
            html.append("<p><b>Blocked.</b> " + escape(item.blocked) + "</p>")
        elif item.steps:
            if len(item.affected) > 1:
                html.append("<p><b>Shared change</b><br>" + _lines(item.affected) + "</p>")
            html.append("<ol>")
            for step in item.steps:
                if plan.recovery:
                    description = {
                        "folder": f"Restore {step.target} and its permissions.",
                        "package": f"Restore the reviewed backup for {step.target}.",
                        "prepare": "Undo temporary preparation and restore previous settings.",
                        "home": "Restore Home where possible. Android may ask you to confirm again.",
                        "shutdown": "No shutdown to undo. Android access is checked separately.",
                    }[step.kind]
                else:
                    description = step.detail
                html.append("<li>" + _lines([description]) + "</li>")
            html.append("</ol>")
        elif not item.skipped:
            html.append("<p>No changes needed.</p>")
        if item.skipped:
            html.append("<p><b>Skipped</b><br>" + _lines(item.skipped) + "</p>")
    if plan.recovery and plan.settings:
        html.append("<h3>Temporary settings</h3>")
        for entry in plan.settings:
            html.append("<p>" + _lines(entry.affected) + "</p>")
            if entry.blocked:
                html.append("<p><b>Blocked.</b> " + escape(entry.blocked) + "</p>")
            else:
                html.append("<p>Restore the previous settings after any interrupted cleanup, "
                            "even if file recovery fails. Only players started during preparation "
                            "may be closed. Close any new players yourself first.</p>")
    return "".join(html)


class ReviewDialog(QDialog):
    """The confirmation covers exactly the immutable plan displayed here."""

    def __init__(self, parent, plan):
        super().__init__(parent)
        self.setWindowTitle("Review recovery" if plan.recovery else "Review cleanup")
        self.resize(650, 540)
        layout = QVBoxLayout(self)
        ready = [it for it in plan.items if it.ready]
        if plan.recovery:
            ready.extend(it for it in plan.settings if it.ready)
        preparing = any(it.preparation for it in ready)
        count = sum(bool(it.blocked) for it in plan.items)
        title = f"{len(ready)} ready to change, {count} blocked"
        if not ready:
            title = "No eligible changes"
        elif preparing:
            title = "Preparation is required before the full file review"
        self.heading = text_label(title)
        self.heading.setObjectName("DebloatHeading")
        layout.addWidget(self.heading)
        self.content = QTextBrowser()
        self.content.setOpenLinks(False)
        self.content.setAccessibleName("Review by instance")
        self.content.setHtml(_review(plan))
        layout.addWidget(self.content, 1)

        notes = []
        if ready and not plan.recovery:
            profiles = plan.profile
            if any(s.kind == "package" for it in ready for s in it.steps):
                notes.append("Force-stopping an app can discard unsaved changes. "
                             "You may need to reopen it to resume background activity.")
                if profiles.apk:
                    notes.append("File removal and Android uninstallation are separate. "
                                 "A stale Android registration will be reported.")
                if profiles.data:
                    notes.append("App data can include local progress and sign-in state.")
            if any(s.kind == "folder" for it in ready for s in it.steps) and profiles.restrict:
                notes.append("Windows will deny writes to Everyone, including you. "
                             "macOS will remove write access. Updates may fail.")
            if any(s.kind in ("folder", "package") for it in ready for s in it.steps):
                notes.append("Backups stay on the same storage. Recovery refuses conflicting files.")
        elif ready:
            notes.append("Recovery may start the selected player. Close it first to recover host folders. "
                         "Conflicting files will be preserved.")
        if notes:
            layout.addWidget(text_label(" ".join(notes)))

        self.trust = QCheckBox("Trust this signer and local APK for this operation only")
        local = not plan.recovery and any(
            s.kind == "home" and s.snapshot().get("source") == "local"
            for item in ready for s in item.steps)
        self.trust.setVisible(local)
        layout.addWidget(self.trust)

        buttons = QDialogButtonBox(QDialogButtonBox.Cancel)
        cancel = buttons.button(QDialogButtonBox.Cancel)
        cancel.setDefault(True)
        cancel.setFocus()
        cancel.setText("Cancel" if ready else "Close")
        action = "Restore backup" if plan.recovery else "Apply reviewed changes"
        if preparing and all(i.preparation for i in ready):
            action = "Prepare and preview"
        self.confirm = buttons.addButton(action, QDialogButtonBox.AcceptRole)
        self.confirm.setVisible(bool(ready))
        self.confirm.setEnabled(bool(ready) and not local)
        self.confirm.setAutoDefault(False)
        self.trust.toggled.connect(self.confirm.setEnabled)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)


def show_report(parent, report):
    dialog = QDialog(parent)
    dialog.setWindowTitle("Debloating results")
    dialog.resize(610, 435)
    layout = QVBoxLayout(dialog)
    output = QTextBrowser()
    output.setAccessibleName("Results by instance")
    output.setOpenLinks(False)
    output.setHtml("".join(f"<h3>{escape(row.label)} ({escape(row.status)})</h3>"
                           f"<p>{_lines(row.messages)}</p>" for row in report.results))
    layout.addWidget(output)
    close = QPushButton("Close")
    close.clicked.connect(dialog.accept)
    layout.addWidget(close, 0, Qt.AlignRight)
    dialog.exec_()
