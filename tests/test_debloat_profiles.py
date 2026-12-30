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
        "allowlist", "blocklist", "excluded", "restrict",
    }


def test_essential_and_extended_request_candidates_without_authorizing_data():
    assert Profile().selected == ESSENTIAL
    assert all(CATALOG[name].group == "Promotions" for name in ESSENTIAL)
    assert Profile.extended().selected == tuple(CATALOG)
    assert not Profile.extended().data
    assert not Profile.extended().restrict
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
    {"version": True}, {"version": "1"}, {"version": 2}, {"apk": 1},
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


def test_failed_replace_preserves_previous_file(tmp_path, monkeypatch):
    path = tmp_path / "safe.json"
    Profile().write(path)

    def fail(*args):
        raise OSError("disk full")

    monkeypatch.setattr("debloat.profiles.os.replace", fail)
    with pytest.raises(OSError, match="disk full"):
        Profile.extended().write(path)
    assert Profile.read(path) == Profile()
    assert list(tmp_path.iterdir()) == [path]
