"""Reversible Android user setting for the verified BlueStacks Launcher 3."""
from __future__ import annotations

import re

from .model import CATALOG, LAUNCHER3


def validate(snapshot: dict) -> None:
    if (not isinstance(snapshot, dict) or set(snapshot) != {"version_code", "enabled"}
            or type(snapshot["version_code"]) is not int or snapshot["version_code"] < 1
            or type(snapshot["enabled"]) is not int or snapshot["enabled"] not in (0, 1)):
        raise ValueError("Invalid Launcher 3 recovery setting.")


def _read(home) -> dict:
    """Bind the setting to the installed system package, version and user."""
    directory = CATALOG[LAUNCHER3].directory
    if (home._shell("am get-current-user") != "0" or home._users() != (0,)
            or home._paths(LAUNCHER3) != (f"{directory}/{LAUNCHER3}.apk",)):
        raise RuntimeError("Cannot verify the original Launcher 3 package for Android user 0.")
    lines = [line.strip() for line in home._shell(f"dumpsys package {LAUNCHER3}").splitlines()]
    paths = [line[9:] for line in lines if line.startswith("codePath=")]
    users = [line for line in lines if line.startswith("User 0:")]
    versions = [line for line in lines if line.startswith("versionCode=")]
    system = any(re.match(r"(?:pkgFlags|flags)=\[.*\bSYSTEM\b", line) for line in lines)
    if (paths != [directory] or not system or len(users) != 1 or len(versions) != 1
            or not {"installed=true", "hidden=false", "suspended=false"}.issubset(users[0].split())):
        raise RuntimeError("Launcher 3 is not a verified active BlueStacks system package.")
    enabled = re.findall(r"\benabled=(\d+)\b", users[0])
    version = re.match(r"versionCode=([1-9]\d{0,18})\b", versions[0])
    if len(enabled) != 1 or not version:
        raise RuntimeError("Cannot read the Launcher 3 version and prior Android setting.")
    return {"version_code": int(version[1]), "enabled": int(enabled[0])}


def preview(home) -> dict:
    before = _read(home)
    validate(before)
    # Never request a change if the matching undo operation is unavailable.
    usage = home._shell("pm 2>&1 || true")
    undo = "default-state" if before["enabled"] == 0 else "enable"
    if not all(re.search(rf"(?m)^\s*(?:pm )?{verb}\s+\[--user\b", usage)
               for verb in ("disable-user", undo)):
        raise RuntimeError("Android does not advertise a reversible Launcher 3 setting.")
    return before


def disable(home, before: dict) -> None:
    validate(before)
    if _read(home) != before:
        raise RuntimeError("The Launcher 3 setting changed after preview. Review it again.")
    home.guard(LAUNCHER3)
    home._report("Disabling Launcher 3 for Android user 0 after verifying the new Home")
    home._shell(f"pm disable-user --user 0 {LAUNCHER3}")
    if _read(home) != dict(before, enabled=3) or LAUNCHER3 in home._handlers():
        raise RuntimeError("Android did not confirm the reversible Launcher 3 change.")


def restore(home, before: dict) -> None:
    """Restore availability first, even if no Home currently resolves."""
    validate(before)
    current = _read(home)
    if current == before:
        return
    if current != dict(before, enabled=3):
        raise RuntimeError("The Launcher 3 package or setting changed. Restore it in Android Settings.")
    verb = "default-state" if before["enabled"] == 0 else "enable"
    home._shell(f"pm {verb} --user 0 {LAUNCHER3}")
    if _read(home) != before or LAUNCHER3 not in home._handlers():
        raise RuntimeError("Android did not re-enable Launcher 3. Keep the working replacement installed.")
