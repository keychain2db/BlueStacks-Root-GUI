"""Launcher trust and manifest tests without installing Android SDK or an APK."""
from __future__ import annotations

import hashlib
from dataclasses import replace

import pytest

from debloat import apk

SIGNER = "24" * 32
TREE = """E: manifest
  E: application
    E: activity
      E: intent-filter
        E: action
          A: android:name(0x01010003)="android.intent.action.MAIN"
        E: category
          A: android:name(0x01010003)="android.intent.category.HOME"
        E: category
          A: android:name(0x01010003)="android.intent.category.DEFAULT"
"""
BADGING = ("package: name='org.example.home' versionCode='15' versionName='1.5'\n"
           "sdkVersion:'23'\nnative-code: 'arm64-v8a' 'x86_64'\n")


@pytest.fixture
def local(tmp_path, monkeypatch):
    path = tmp_path / "launcher with spaces.apk"
    path.write_bytes(b"synthetic signed APK for tool contract tests")
    responses = {"signer": f"Signer #1 certificate SHA-256 digest: {SIGNER}\n",
                 "manifest": TREE, "package": BADGING}
    monkeypatch.setattr(apk, "_tools", lambda: ("aapt", "java", "apksigner.jar"))

    def run(tool, *args):
        assert args[-1] in (path, "AndroidManifest.xml")
        if tool == "java":
            assert args[:4] == ("-jar", "apksigner.jar", "verify", "--print-certs")
            return responses["signer"]
        return responses["package" if "badging" in args else "manifest"]

    monkeypatch.setattr(apk, "_run", run)
    return path, responses


def test_local_metadata_and_pinned_bytes(local):
    path, _ = local
    info = apk.inspect_apk(path, 30, ("arm64-v8a",))
    assert info.package == "org.example.home" and info.signer == SIGNER
    assert info.min_sdk == 23 and info.version == "15"
    with apk.verified_copy(path, info.digest) as staged:
        assert staged != path and staged.read_bytes() == path.read_bytes()
    assert not staged.exists()
    path.write_bytes(b"modified")
    with pytest.raises(RuntimeError, match="changed"):
        with apk.verified_copy(path, info.digest):
            pytest.fail("changed file cannot be installed")


def test_incompatible_android_or_cpu_and_missing_metadata(local):
    path, responses = local
    with pytest.raises(RuntimeError, match="incompatible"):
        apk.inspect_apk(path, 22, ("arm64-v8a",))
    with pytest.raises(RuntimeError, match="incompatible"):
        apk.inspect_apk(path, 29, ("armeabi",))
    responses["package"] += "maxSdkVersion:'31'\n"
    with pytest.raises(RuntimeError, match="older"):
        apk.inspect_apk(path, 33, ("x86_64",))
    responses["package"] = ""
    with pytest.raises(RuntimeError, match="identity"):
        apk.inspect_apk(path, 33, ("x86_64",))


@pytest.mark.parametrize("name", ["com.android.settings", "com.google.android.gms",
                                  "com.bluestacks.quest", "fr.neamar.kiss", "bad;name"])
def test_reject_protected_packages_invalid_id_or_known_signer_conflict(local, name):
    path, responses = local
    responses["package"] = BADGING.replace("org.example.home", name)
    with pytest.raises(RuntimeError):
        apk.inspect_apk(path, 33, ("x86_64",))


@pytest.mark.parametrize("element", ["service", "receiver", "provider"])
def test_only_activity_handlers_are_eligible_for_home(element):
    assert not apk._home_filter(TREE.replace("E: activity", "E: " + element))


@pytest.mark.parametrize("scope", ["application", "activity", "activity-alias"])
def test_unavailable_home_is_rejected(scope):
    tree = TREE.replace("E: activity", "E: activity-alias") if scope == "activity-alias" else TREE
    assert apk._home_filter(tree)
    attr = "enabled" if scope == "application" else "exported"
    indent = "    " if scope == "application" else "      "
    disabled = tree.replace("E: " + scope + "\n",
                            f"E: {scope}\n{indent}A: android:{attr}(0x0101000e)=(type 0x12)0x0\n")
    assert not apk._home_filter(disabled)
    assert not apk._home_filter(disabled.replace("(type 0x12)0x0", "@0x7f0e0012"))
    assert apk._home_filter(disabled.replace("(type 0x12)0x0", "(type 0x12)0xffffffff"))
    assert not apk._home_filter(tree.replace("android.intent.category.DEFAULT", "other"))


def test_reject_unverified_signer_and_mismatched_intent_filters(local):
    path, responses = local
    responses["manifest"] = TREE.replace("        E: category",
                                         "      E: intent-filter\n        E: category")
    with pytest.raises(RuntimeError, match="Home activity"):
        apk.inspect_apk(path, 33, ("arm64-v8a",))
    responses["signer"] = ""
    with pytest.raises(RuntimeError, match="signer"):
        apk.inspect_apk(path, 33, ("arm64-v8a",))


def test_pinned_download_source_digest_and_no_overwrite(tmp_path, monkeypatch):
    content = b"pinned bytes"
    expected = hashlib.sha256(content).hexdigest()
    monkeypatch.setattr(apk, "KISS", replace(apk.KISS, digest=expected))
    target = tmp_path / "KISS.apk"

    def fake_download(url, dest, expected_sha256, **kwargs):
        assert url == "https://f-droid.org/repo/fr.neamar.kiss_233.apk"
        assert expected_sha256 == expected
        apk.Path(dest).write_bytes(content)

    monkeypatch.setattr(apk, "fetch_verified", fake_download)
    apk.download_kiss(target)
    assert apk.inspect_apk(target, 21, ()) == apk.KISS
    with pytest.raises(RuntimeError, match="incompatible"):
        apk.inspect_apk(target, 19, ())
    with pytest.raises(FileExistsError):
        apk.download_kiss(target)
    assert target.read_bytes() == content


def test_wrong_download_never_becomes_installable(tmp_path, monkeypatch):
    monkeypatch.setattr(apk, "fetch_verified",
                        lambda url, dest, *args, **kw: apk.Path(dest).write_bytes(b"incorrect"))
    with pytest.raises(RuntimeError, match="verification failed"):
        apk.download_kiss(tmp_path / "KISS.apk")
    assert not list(tmp_path.iterdir())
