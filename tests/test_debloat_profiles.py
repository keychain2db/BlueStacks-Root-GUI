"""Pure package catalog and portable profile tests (no emulator or Qt)."""
import json
from dataclasses import replace

import pytest

from debloat.model import CATALOG, ESSENTIAL, FOLDERS
from debloat.profiles import Profile, ProfileStore


def test_closed_catalog_and_billing_alias():
    assert len(CATALOG) == len({p.directory for p in CATALOG.values()}) == 13
    assert len(FOLDERS) == 5
    assert len([p for p in CATALOG.values() if p.home]) == 3
    assert len([p for p in CATALOG.values() if p.sensitive]) == 5
    assert CATALOG["gg.now.billing.service"].directory == "/data/priv-downloads/now.gg.billing.service"
    assert all(p.directory.split("/")[2] in ("downloads", "priv-downloads")
               for p in CATALOG.values())


def test_profiles_album_only_contains_choices(tmp_path):
    store = ProfileStore(tmp_path / "profiles")
    assert not store.all()
    base = replace(Profile.extended(), name="Office", folders=FOLDERS[:2], data=True)
    personal = replace(Profile(), name="München")
    for profile in (base, personal):
        store.save(profile)
    assert store.all() == [personal, base]
    edited = replace(base, name="office", apk=False, compiled=False, restrict=True)
    store.save(edited)
    assert store.all() == [personal, edited]
    portable = tmp_path / "my-profile.json"
    edited.write(portable)
    assert Profile.read(portable) == edited
    assert set(json.loads(portable.read_bytes())) == {
        "version", "name", "packages", "folders", "apk", "compiled", "data",
        "allowlist", "blocklist", "excluded", "restrict", "auto_kiss",
    }


def test_essential_and_extended_request_candidates_without_authorizing_data():
    assert Profile.essential().selected == ESSENTIAL
    assert Profile() == Profile.extended()
    assert Profile().name == "Extended Debloat"
    assert all(CATALOG[name].group == "Promotions" for name in ESSENTIAL)
    assert Profile.extended().selected == tuple(CATALOG)
    assert not Profile.extended().data
    assert Profile.extended().restrict and Profile.essential().restrict
    assert Profile.extended().automatic_kiss
    assert not Profile.essential().automatic_kiss
    assert not Profile(packages=()).guest
    assert not Profile(apk=False, compiled=False).guest


def test_preservation_precedes_requested_and_blocklisted_targets():
    a, b, c = tuple(CATALOG)[:3]
    profile = Profile(packages=(a, b), allowlist=(b,), blocklist=(a, b, c), excluded=(a,))
    assert profile.selected == (c,)


@pytest.mark.parametrize("updates", [
    {"packages": ["com.android.vending"]}, {"packages": ["android"]},
    {"packages": [ESSENTIAL[0], ESSENTIAL[0]]}, {"packages": [None]},
    {"allowlist": [1]}, {"blocklist": ["com.example.user"]}, {"folders": ["../Engine"]},
    {"folders": ["topbar/.."]}, {"folders": ["C:\\"]}, {"excluded": "all"},
    {"name": "\u202eexe"}, {"name": "  "}, {"name": "../backup"}, {"name": "."},
    {"version": True}, {"version": "1"}, {"version": 3}, {"apk": 1},
    {"version": 1, "auto_kiss": True}, {"auto_kiss": "yes"}, {"auto_kiss": 1},
    {"data": "false"}, {"restrict": []}, {"compiled": None},
    {"launcher": "custom.apk"}, {"confirmed": True}, {"adb": "remote"},
    {"download": "https://example.org"}, {"command": "arbitrary"},
])
def test_reject_unsafe_or_invalid_input(updates):
    obj = json.loads(Profile().dumps())
    with pytest.raises(ValueError):
        Profile.loads(json.dumps({**obj, **updates}).encode())


@pytest.mark.parametrize("raw", [
    b'{"version":1,"version":1}', b"[]", b"null", b"{}", b"\xff", b"x" * 33000,
    b"[" * 2000 + b"]" * 2000,
])
def test_reject_malformed_profile(raw):
    with pytest.raises(ValueError):
        Profile.loads(raw)


@pytest.mark.parametrize("override", [None, True, False])
def test_automatic_home_preference_follows_effective_selection_until_overridden(override):
    package = "com.uncube.launcher3"
    profile = replace(Profile.essential(), auto_kiss=override)
    assert profile.automatic_kiss is (override is True)
    requested = replace(profile, blocklist=(package,))
    assert requested.automatic_kiss is (override is not False)
    for field in ("allowlist", "excluded"):
        preserved = replace(requested, **{field: (package,)})
        assert preserved.automatic_kiss is (override is True)
    assert not replace(requested, apk=False, compiled=False).automatic_kiss
    assert not replace(profile, packages=()).automatic_kiss
    assert Profile.loads(requested.dumps().encode()) == requested


def test_legacy_profile_keeps_its_permission_and_download_choices():
    obj = json.loads(Profile().dumps())
    obj.pop("auto_kiss")
    obj.update(version=1, restrict=False)
    migrated = Profile.loads(json.dumps(obj).encode())
    assert not migrated.restrict and migrated.auto_kiss is False
    assert not migrated.automatic_kiss
    assert Profile.loads(migrated.dumps().encode()) == migrated
    del obj["restrict"]
    with pytest.raises(ValueError):
        Profile.loads(json.dumps(obj).encode())


def test_failed_replace_preserves_previous_file(tmp_path, monkeypatch):
    path = tmp_path / "safe.json"
    Profile().write(path)

    def fail(*args):
        raise OSError("disk full")

    monkeypatch.setattr("debloat.profiles.os.replace", fail)
    with pytest.raises(OSError, match="disk full"):
        Profile.essential().write(path)
    assert Profile.read(path) == Profile()
    assert list(tmp_path.iterdir()) == [path]
