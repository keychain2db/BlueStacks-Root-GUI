"""Regenerate the README screenshots in docs/screenshots/.

    python tools/readme_screenshots.py

Builds the real window from the app's own widgets and drives it through the
same setters the app uses, so every label is the app's current text. Only the
install and instance state is supplied, so no BlueStacks install is needed.
Renders the window contents directly (no title bar), so the result is the
same on every run and nothing else on screen can leak into it. Run it on
Windows: the shots show the Windows layout and fonts.
"""
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(REPO, "docs", "screenshots")
sys.path.insert(0, REPO)
os.chdir(REPO)
os.makedirs(OUT, exist_ok=True)

from PyQt5.QtWidgets import QApplication

app = QApplication(sys.argv)

import constants
from debloat.engine import Instance, Item, Plan
from debloat.journal import Step
from debloat.profiles import Profile
from views import theme
from views.debloat_dialogs import ProfileEditor, ReviewDialog
from views.main_window import MainWindow
from PyQt5.QtTest import QTest

# No real BlueStacks here: stop the startup scan from replacing supplied state.
MainWindow.initialize_paths_and_instances = lambda self: None

app.setStyleSheet(theme.stylesheet_for(theme.DARK))  # no QSettings write

W, H = 760, 560
NXT = r"C:\ProgramData\BlueStacks_nxt"
T13, P9 = "Tiramisu64 (NXT)", "Pie64 (NXT)"
KYUBI = {"magisk": True, "version": "30.2-kyubi", "components": ["system", "manager"]}


def inst(name, root=False, rw=False):
    return {"patch_mode": True, "root_enabled": root, "original_name": name,
            "display_name": "BlueStacks App Player",
            "rw_mode": constants.MODE_READWRITE if rw else "Readonly",
            "config_path": "c", "data_path": NXT, "install_path": "C:\\bs"}


def new_window():
    # QTest.qWait processes timers. The override above keeps discovery disabled.
    w = MainWindow()
    w.resize(W, H)
    w.move(80, 80)
    return w


def goto(w, key):
    rail = w.nav_rail
    rail.blockSignals(True)
    for k, b in rail._buttons.items():
        b.setChecked(k == key)
    rail.blockSignals(False)
    w.pages.setCurrentWidget(w._pages_by_key[key])


def windows_state(w, data, magisk, engine):
    w.installations = [{"source": "NXT", "patch_mode": True}]
    w._air_mode = False
    w.dashboard_page.set_paths_text(
        "Installations Found:\n  - NXT v5.22.250.1015: " + NXT)
    w.instance_data = data
    w.instances_page.set_air_mode(False)
    w.instances_page.set_instances(data, preserve_selection=False)
    w.instances_page.set_magisk_statuses(magisk)
    w._refresh_patch_ui(engine)


def tick(w, uid):
    w.instances_page.checkboxes[uid].setChecked(True)


def shoot(w, name):
    w.show()
    QTest.qWait(300)
    pix = w.grab()
    pix.save(os.path.join(OUT, name), "PNG")
    print("saved", name, pix.width(), pix.height())
    w.hide()


# 1. First run: engine not patched yet.
w = new_window()
windows_state(w, {T13: inst("Tiramisu64"), P9: inst("Pie64")}, {T13: None, P9: None},
              "unpatched")
goto(w, "dashboard")
shoot(w, "dashboard-unpatched.png")

# 3. Engine patched, one instance ticked, Native Root on.
w = new_window()
windows_state(w, {T13: inst("Tiramisu64", root=True), P9: inst("Pie64")},
              {T13: None, P9: None}, "patched")
goto(w, "dashboard")
shoot(w, "dashboard-patched.png")
goto(w, "instances")
tick(w, T13)
shoot(w, "instances-native-root.png")

# 5. Manager Root (Kyubi) in, module buttons showing.
w = new_window()
windows_state(w, {T13: inst("Tiramisu64"), P9: inst("Pie64")},
              {T13: KYUBI, P9: None}, "patched")
goto(w, "instances")
tick(w, T13)
shoot(w, "instances-manager-root.png")

# 6. Modules: running instance picked, module chosen.
goto(w, "modules")
w.modules_page.set_running_instances([T13])
next(iter(w.modules_page._radios.values())).setChecked(True)
w.modules_page.set_zip_path(r"C:\Users\you\Downloads\my-module.zip")
shoot(w, "modules.png")

# 7. Privacy uses independent selections for cleanup and the existing tracker block.
goto(w, "privacy")
w.resize(880, 620)
page = w.privacy_page
page.set_ad_status(None, total_switches=27)
page.set_instances({T13: None, P9: None}, {T13: f"Games [{T13}]", P9: f"Work [{P9}]"})
page.debloat.select((T13,))
page._radios[P9].setChecked(True)
shoot(w, "privacy.png")
editor = ProfileEditor(w, Profile.extended(), save_as=True)
editor.name.setText("Games")
editor.name.deselect()
editor.choices["com.bluestacks.home"][1].setCurrentIndex(1)
editor.choices["gg.now.accounts"][1].setCurrentIndex(3)
editor.resize(755, 665)
editor.packages.setFocus()
shoot(editor, "privacy-profile.png")

# The review uses sample installed apps and folders without contacting Android.
sample_package = "com.bluestacks.quest"
selected = Profile(name="Games", packages=(sample_package, "com.uncube.launcher3"),
                   folders=("Promotions",), compiled=False)
ready = Item(
    Instance(T13, f"Games [{T13}]", "sample"),
    (Step.create("home", "fr.neamar.kiss", {"source": "existing"},
                 "Use installed Home fr.neamar.kiss. Keep com.uncube.launcher3 until "
                 "Android confirms the selected Home opens in the foreground. Android "
                 "will use the supported Home assignment command when allowed, then "
                 "verify it in the foreground.\nAfter the new Home opens and stays selected, "
                 "disable com.uncube.launcher3 for Android user 0 to keep BlueStacks "
                 "from resetting Home on restart. Keep its APK and data. Restore backup "
                 "will re-enable it and restore the prior Home."),
     Step.create("package", sample_package, {},
                 f"Force-stop {sample_package}, then back up and remove these files\n"
                 f"/data/downloads/{sample_package}/base.apk"),
     Step.create("shutdown", T13, {}, "Shut down this instance and verify that it stopped."),
     Step.create("folder", "Promotions", {},
                 "Back up and empty Promotions and restrict writes and deletion. "
                 "This may prevent BlueStacks updates.")),
    ("BlueStacks 5.22.250.1015", "System disk R/W mode: Readonly (unchanged)",
     "Existing Engine patch verified.", "Android API 33. ADB, root and writable app storage verified."))
blocked = Item(Instance(P9, f"Work [{P9}]", "sample"),
               blocked="The selected player does not own this ADB listener.")
app.setStyleSheet(theme.stylesheet_for(theme.LIGHT))
review = ReviewDialog(w, Plan((ready, blocked), selected))
review.resize(750, 455)
shoot(review, "privacy-review.png")
app.setStyleSheet(theme.stylesheet_for(theme.DARK))
w.resize(W, H)

# 8. Help dialog over the Instances page.
goto(w, "instances")
w.show()
w._show_help()
d = w._help_dialog
d.show_page("instances", False)
d.move(140, 60)
d.show()
QTest.qWait(300)
d.grab().save(
    os.path.join(OUT, "help.png"), "PNG")
print("saved help.png")
d.hide()
w.hide()
