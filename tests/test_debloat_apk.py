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


def test_saved_newer_kiss_matches_signed_metadata_without_sdk_tools(tmp_path, monkeypatch):
    content = b"synthetic newer F-Droid KISS"
    digest = hashlib.sha256(content).hexdigest()
    path = tmp_path / "KISS-3.31.0.apk"
    path.write_bytes(content)
    info = replace(apk.KISS, version="3.31.0", digest=digest)
    release = apk.fdroid.Release(info.package, info.version, 234, info.min_sdk, None,
                                 digest, info.signer, (), "fr.neamar.kiss_234.apk",
                                 len(content))
    monkeypatch.setattr(apk, "_tools", lambda: (_ for _ in ()).throw(
        apk.ApkToolsUnavailableError("Android SDK Build Tools and Java are unavailable.")))
    matched = []

    def lookup(local_digest, expected_signer, **_kwargs):
        matched.append((local_digest, expected_signer))
        return release if local_digest == digest else None

    monkeypatch.setattr(apk.fdroid, "release_by_digest", lookup)
    assert apk.inspect_apk(path, 33, ()) == info
    assert matched == [(digest, apk.KISS.signer)]


def test_unmatched_saved_apk_reports_sdk_requirement_when_offline(tmp_path, monkeypatch):
    path = tmp_path / "unverified.apk"
    path.write_bytes(b"not a signed F-Droid KISS release")
    monkeypatch.setattr(apk, "_tools", lambda: (_ for _ in ()).throw(
        apk.ApkToolsUnavailableError("Android SDK Build Tools and Java are unavailable.")))
    monkeypatch.setattr(apk.fdroid, "release_by_digest", lambda *_args, **_kwargs: None)
    with pytest.raises(apk.ApkToolsUnavailableError, match="Android SDK Build Tools"):
        apk.inspect_apk(path, 33, ())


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


def test_reviewed_dynamic_download_returns_identity_and_refuses_overwrite(tmp_path, monkeypatch):
    content = b"pinned bytes"
    expected = hashlib.sha256(content).hexdigest()
    info = replace(apk.KISS, version="3.31.0", digest=expected)
    release = apk.fdroid.Release(info.package, info.version, 234, info.min_sdk, None,
                                 expected, info.signer, (), "fr.neamar.kiss_234.apk",
                                 len(content))
    target = tmp_path / "KISS.apk"

    monkeypatch.setattr(apk.fdroid, "release_for_info", lambda *_a, **_k: release)
    monkeypatch.setattr(apk.fdroid, "download_release",
                        lambda _release, dest, **_kwargs: apk.Path(dest).write_bytes(content))

    assert apk.download_kiss(target, info) == info
    assert target.read_bytes() == content
    with pytest.raises(FileExistsError):
        apk.download_kiss(target, info)
    assert target.read_bytes() == content


def test_wrong_download_never_becomes_installable(tmp_path, monkeypatch):
    release = apk.fdroid.Release(apk.KISS.package, apk.KISS.version, 233,
                                 apk.KISS.min_sdk, None, apk.KISS.digest, apk.KISS.signer,
                                 (), "fr.neamar.kiss_233.apk", 12)
    monkeypatch.setattr(apk.fdroid, "release_for_info", lambda *_a, **_k: release)
    monkeypatch.setattr(apk.fdroid, "download_release",
                        lambda _release, dest, **_kwargs: apk.Path(dest).write_bytes(b"incorrect"))
    with pytest.raises(apk.fdroid.SignatureError, match="signed metadata"):
        apk.download_kiss(tmp_path / "KISS.apk", apk.KISS)
    assert not list(tmp_path.iterdir())
