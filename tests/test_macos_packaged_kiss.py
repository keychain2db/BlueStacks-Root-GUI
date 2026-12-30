"""Offline checks for the explicit network diagnostic in the frozen Mac app."""
from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from debloat import apk, fdroid
from tools import macos_tls as hook
from tools import verify_macos_app as checker

from .test_debloat_fdroid import Repository, signing_keys as signing_keys

_RECEIPT = "bsrootgui-live-kiss-receipt.json"
_PAYLOAD = b"synthetic stable arm64 release"
_APK_URL = fdroid._REPO + "fr.neamar.kiss_310.apk"


@pytest.fixture(autouse=True)
def _mac_permissions(monkeypatch):
    if os.name == "nt":
        # Windows has no POSIX permission bits. Native CI exercises the real mode.
        monkeypatch.setattr(stat, "S_IMODE", lambda mode: 0o700)


def _scratch(monkeypatch, directory):
    monkeypatch.chdir(directory)
    monkeypatch.setenv("TMPDIR", str(directory))
    monkeypatch.setattr(tempfile, "tempdir", str(directory))
    monkeypatch.setattr(hook, "sys", SimpleNamespace(
        argv=["App", "--verify-packaged-kiss"], platform="darwin",
        frozen=True, _MEIPASS=str(directory),
    ))


@pytest.fixture
def repository(monkeypatch, signing_keys):
    # Use the same test signing keys as the downloader suite. Route every
    # request to the in-memory repository, including any unexpected retry.
    pinned = apk.KISS
    rows = [
        Repository.version(310, "4.1.0", nativecode=["arm64-v8a"], payload=_PAYLOAD,
                           signer=pinned.signer),
        Repository.version(311, "4.2.0", min_sdk=34, signer=pinned.signer),
        Repository.version(312, "4.3.0", nativecode=["x86_64"], signer=pinned.signer),
        Repository.version(313, "4.4.0-beta", signer=pinned.signer),
    ]
    repo = Repository(monkeypatch, signing_keys, rows)
    monkeypatch.setattr(apk, "KISS", pinned)
    return repo


def test_live_kiss_download_in_isolated_child(monkeypatch, tmp_path, repository):
    executable = tmp_path / "App with spaces"
    monkeypatch.setenv("SSL_CERT_FILE", "do-not-inherit")
    monkeypatch.setenv("SSL_CERT_DIR", "do-not-inherit")
    roots = []

    def child(argv, *, env, cwd, timeout, **kwargs):
        assert argv == [str(executable), "--verify-packaged-kiss"]
        assert 0 < timeout <= 600
        assert "SSL_CERT_FILE" not in env and "SSL_CERT_DIR" not in env
        root = Path(cwd).resolve()
        scratch = Path(env["TMPDIR"]).resolve()
        roots.append(root)
        assert root == scratch and Path(env["HOME"]).resolve().is_dir()
        with patch.dict(os.environ, env, clear=True), monkeypatch.context() as child_patch:
            _scratch(child_patch, scratch)
            child_patch.setattr(hook, "_packaged_tls_is_ready", lambda: True)
            hook.sys.argv = argv
            with pytest.raises(SystemExit) as result:
                hook._runtime_hook()
            assert result.value.code == 0
            assert {p.name for p in scratch.iterdir()} == {_RECEIPT}
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(checker.subprocess, "run", child)
    result = checker._verify_packaged_kiss(executable)
    assert len(roots) == 1 and not roots[0].exists()
    assert repository.calls.count(_APK_URL) == 1
    assert repository.calls.count(fdroid._ENTRY_SIGNATURE_URL) >= 2
    assert result == dict(schema=1, package=apk.KISS.package, version="4.1.0",
                          digest=hashlib.sha256(_PAYLOAD).hexdigest(),
                          signer=apk.KISS.signer, bytes=len(_PAYLOAD))


@pytest.mark.parametrize("fault", ["trust", "signature", "bytes"])
def test_download_failure_leaves_no_receipt_or_apk(monkeypatch, tmp_path, repository, fault):
    scratch = tmp_path.resolve() / "private"
    scratch.mkdir(mode=0o700)
    _scratch(monkeypatch, scratch)
    monkeypatch.setattr(hook, "_packaged_tls_is_ready", lambda: fault != "trust")
    if fault == "signature":
        repository.responses[fdroid._ENTRY_URL] += b" "
    if fault == "bytes":
        repository.responses[_APK_URL] = b"x" * len(_PAYLOAD)
    assert hook._verify_packaged_kiss() == {"trust": 10, "signature": 12, "bytes": 14}[fault]
    assert not list(scratch.iterdir())
    if fault == "trust":
        assert not repository.calls
    elif fault == "signature":
        assert _APK_URL not in repository.calls
    else:
        assert _APK_URL in repository.calls


def test_existing_receipt_is_never_reused_or_overwritten(monkeypatch, tmp_path, repository):
    scratch = tmp_path.resolve() / "private"
    scratch.mkdir(mode=0o700)
    _scratch(monkeypatch, scratch)
    monkeypatch.setattr(hook, "_packaged_tls_is_ready", lambda: True)
    previous = scratch / _RECEIPT
    assert hook._private_receipt_path() == previous
    previous.write_bytes(b"unrelated file")
    assert hook._verify_packaged_kiss() == 15
    assert previous.read_bytes() == b"unrelated file" and not repository.calls


@pytest.mark.parametrize("fault", ["source", "wrong directory", "shared directory"])
def test_live_check_rejects_unsafe_context_before_download(monkeypatch, tmp_path, repository, fault):
    scratch = tmp_path.resolve() / "private"
    scratch.mkdir(mode=0o700)
    _scratch(monkeypatch, scratch)
    monkeypatch.setattr(hook, "_packaged_tls_is_ready", lambda: True)
    if fault == "source":
        hook.sys.frozen = False
    elif fault == "wrong directory":
        monkeypatch.chdir(tmp_path)
    else:
        monkeypatch.setattr(stat, "S_IMODE", lambda mode: 0o755)
    assert hook._verify_packaged_kiss() == (11 if fault == "source" else 15)
    assert not repository.calls and not list(scratch.iterdir())


@pytest.mark.parametrize("fault", [
    "timeout", "nonzero", "missing", "wrong signer", "unsafe version", "oversized", "bad length",
])
def test_checker_requires_success_and_valid_receipt(monkeypatch, tmp_path, capsys, fault):
    roots = []

    def child(argv, *, env, cwd, timeout, **kwargs):
        roots.append(Path(cwd))
        if fault == "timeout":
            raise subprocess.TimeoutExpired(argv, timeout)
        receipt = dict(schema=1, package="fr.neamar.kiss", version="4.1.0", digest="ab" * 32,
                       signer=apk.KISS.signer, bytes=1234)
        if fault == "wrong signer":
            receipt["signer"] = "cd" * 32
        if fault == "unsafe version":
            receipt["version"] = "4.1.0\n::warning::untrusted"
        if fault == "bad length":
            receipt["bytes"] = True
        if fault != "missing":
            content = json.dumps(receipt)
            if fault == "oversized":
                content += " " * 512
            (Path(env["TMPDIR"]) / _RECEIPT).write_text(content, encoding="utf-8")
        return subprocess.CompletedProcess(argv, 14 if fault == "nonzero" else 0)

    monkeypatch.setattr(checker.subprocess, "run", child)
    with pytest.raises(checker.VerifyError):
        checker._verify_packaged_kiss(tmp_path / "App")
    assert len(roots) == 1 and not roots[0].exists()
    assert "untrusted" not in capsys.readouterr().out


@pytest.mark.parametrize("live", [False, True])
def test_network_requires_explicit_opt_in(monkeypatch, live, capsys):
    calls = []

    def verify(app, live_kiss=False):
        calls.append((app, live_kiss))
        if live_kiss:
            return dict(schema=1, package=apk.KISS.package, version="4.1.0",
                        digest="ab" * 32, signer=apk.KISS.signer, bytes=1234)

    monkeypatch.setattr(checker, "verify", verify)
    argv = ["verify_macos_app.py", "Test.app"] + (["--live-kiss"] if live else [])
    monkeypatch.setattr(checker.sys, "argv", argv)
    assert checker.main() == 0
    assert calls == [("Test.app", live)]
    output = capsys.readouterr().out
    assert ("ab" * 32 in output) == live
    assert (apk.KISS.signer in output) == live


def test_live_check_cannot_silently_fall_back_to_offline(monkeypatch):
    monkeypatch.setattr(checker, "verify", lambda *args, **kwargs: None)
    monkeypatch.setattr(checker.sys, "argv", ["verify_macos_app.py", "Test.app", "--live-kiss"])
    assert checker.main() != 0
