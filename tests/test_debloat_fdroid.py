"""Synthetic signed-index, compatibility, retry, and download checks."""
from __future__ import annotations

import gzip
import hashlib
import http.client
import io
import json
import time
import urllib.error
import zlib
from dataclasses import replace

import pytest
from pgpy import PGPKey, PGPUID
from pgpy.constants import (CompressionAlgorithm, HashAlgorithm, KeyFlags,
                            PubKeyAlgorithm, SymmetricKeyAlgorithm)

from debloat import apk, fdroid

APK_SIGNER = "ab" * 32
APK_BYTES = b"synthetic but exactly digest checked KISS APK"


@pytest.fixture(scope="module")
def signing_keys():
    primary = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    primary.add_uid(
        PGPUID.new("Synthetic F-Droid test"),
        usage={KeyFlags.Certify, KeyFlags.Sign},
        hashes=[HashAlgorithm.SHA256],
        ciphers=[SymmetricKeyAlgorithm.AES256],
        compression=[CompressionAlgorithm.Uncompressed],
    )
    signing = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    primary.add_subkey(signing, usage={KeyFlags.Sign}, hashes=[HashAlgorithm.SHA256])
    signing._parent = primary
    alternate = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    primary.add_subkey(alternate, usage={KeyFlags.Sign}, hashes=[HashAlgorithm.SHA256])
    alternate._parent = primary
    return {
        "primary_key": primary,
        "public": bytes(primary.pubkey),
        "primary": str(primary.fingerprint).upper(),
        "signing": str(signing.fingerprint).upper(),
        "alternate": alternate,
        "sign": signing.sign,
    }


class Response(io.BytesIO):
    def __init__(self, data: bytes, url: str, headers: dict[str, str] | None = None):
        super().__init__(data)
        self._url = url
        self.headers = headers or {"Content-Length": str(len(data))}

    def geturl(self) -> str:
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()


class Repository:
    def __init__(self, monkeypatch, signing_keys, versions=None, *, gzip_index=True):
        self.key = signing_keys
        monkeypatch.setattr(apk, "KISS", replace(apk.KISS, signer=APK_SIGNER))
        monkeypatch.setattr(fdroid, "_FDROID_PUBLIC_KEY", signing_keys["public"])
        monkeypatch.setattr(fdroid, "_FDROID_PRIMARY_FINGERPRINT", signing_keys["primary"])
        monkeypatch.setattr(fdroid, "_FDROID_SIGNING_SUBKEY_FINGERPRINT", signing_keys["signing"])
        monkeypatch.setattr(fdroid, "_INDEX_CACHE_DIGEST", None)
        monkeypatch.setattr(fdroid, "_INDEX_CACHE_RELEASES", ())
        monkeypatch.setattr(fdroid.time, "sleep", lambda _seconds: None)
        self.calls: list[str] = []
        self.responses: dict[str, bytes] = {}
        self.failures: dict[str, int] = {}
        self.gzip_index = gzip_index
        self.urlopen = self._urlopen
        monkeypatch.setattr(fdroid.urllib.request, "urlopen", self.urlopen)
        self.set_versions(versions or [self.version(233, "3.30.3")])

    @staticmethod
    def version(code, name, *, min_sdk=21, nativecode=None, signer=APK_SIGNER,
                max_sdk=None, payload=None, filename=None):
        payload = payload if payload is not None else f"synthetic KISS {code}".encode()
        digest = hashlib.sha256(payload).hexdigest()
        uses_sdk = {"minSdkVersion": min_sdk}
        if max_sdk is not None:
            uses_sdk["maxSdkVersion"] = max_sdk
        return digest, {
            "manifest": {
                "versionCode": code,
                "versionName": name,
                "usesSdk": uses_sdk,
                "nativecode": nativecode,
                "signer": {"sha256": [signer]},
            },
            "file": {
                "name": filename or f"/fr.neamar.kiss_{code}.apk",
                "size": len(payload),
                "sha256": digest,
            },
            "_test_payload": payload,
        }

    def set_versions(self, versions, *, timestamp_ms=None, index_name="/index-v2.json",
                     corrupt_index=False):
        clean_versions = {digest: {k: v for k, v in row.items() if k != "_test_payload"}
                          for digest, row in versions}
        index = {"repo": {}, "packages": {"fr.neamar.kiss": {"metadata": {},
                                                                    "versions": clean_versions}}}
        index_bytes = json.dumps(index, separators=(",", ":"), sort_keys=True).encode()
        descriptor_bytes = (b"tampered index".ljust(len(index_bytes), b"x")
                            if corrupt_index else index_bytes)
        digest = hashlib.sha256(index_bytes).hexdigest()
        entry = {
            "version": 30000,
            "timestamp": timestamp_ms if timestamp_ms is not None else int(time.time() * 1000),
            "maxAge": 14,
            "index": {"name": index_name, "sha256": digest, "size": len(index_bytes),
                      "numPackages": 1},
            "diffs": {},
        }
        entry_bytes = json.dumps(entry, separators=(",", ":"), sort_keys=True).encode()
        self.responses[fdroid._ENTRY_URL] = entry_bytes
        self.responses[fdroid._ENTRY_SIGNATURE_URL] = bytes(self.key["sign"](entry_bytes, detached=True))
        index_url = fdroid._REPO + "index-v2.json"
        self.responses[index_url] = (gzip.compress(descriptor_bytes) if self.gzip_index
                                     else descriptor_bytes)
        if self.gzip_index:
            self.response_headers = {index_url: {
                "Content-Encoding": "gzip",
                "Content-Length": str(len(self.responses[index_url])),
            }}
        else:
            self.response_headers = {index_url: {
                "Content-Length": str(len(self.responses[index_url])),
            }}
        for _, row in versions:
            name = row["file"]["name"].lstrip("/")
            self.responses[fdroid._REPO + name] = row.get("_test_payload", APK_BYTES)

    def _urlopen(self, request, timeout):
        url = request.full_url
        self.calls.append(url)
        if self.failures.get(url, 0):
            self.failures[url] -= 1
            raise urllib.error.URLError("synthetic transient failure")
        if url not in self.responses:
            raise urllib.error.HTTPError(url, 404, "missing", {}, None)
        body = self.responses[url]
        headers = getattr(self, "response_headers", {}).get(
            url, {"Content-Length": str(len(body))})
        return Response(body, url, headers)


def use_signer(monkeypatch, keys):
    monkeypatch.setattr(fdroid, "_FDROID_PUBLIC_KEY", keys["public"])
    monkeypatch.setattr(fdroid, "_FDROID_PRIMARY_FINGERPRINT", keys["primary"])
    monkeypatch.setattr(fdroid, "_FDROID_SIGNING_SUBKEY_FINGERPRINT", keys["signing"])


def test_signed_entry_and_index_resolve_latest_stable_compatible(monkeypatch, signing_keys):
    rows = [
        Repository.version(233, "3.30.3"),
        Repository.version(234, "3.31.0", min_sdk=35),
        Repository.version(235, "3.32.0-beta1"),
    ]
    repo = Repository(monkeypatch, signing_keys, rows)
    info = apk.latest_kiss(33, ("x86_64",))
    assert info.version == "3.30.3" and info.digest == rows[0][0]
    assert info.signer == APK_SIGNER and info.min_sdk == 21 and info.abis == ()
    assert (fdroid._REPO + "index-v2.json") in repo.calls


def test_signed_index_cache_avoids_second_large_transfer(monkeypatch, signing_keys):
    repo = Repository(monkeypatch, signing_keys)
    assert apk.latest_kiss(33, ()).version == "3.30.3"
    before = repo.calls.count(fdroid._REPO + "index-v2.json")
    assert apk.latest_kiss(33, ()).version == "3.30.3"
    assert repo.calls.count(fdroid._REPO + "index-v2.json") == before == 1
    assert repo.calls.count(fdroid._ENTRY_URL) == 2


def test_large_metadata_progress_is_throttled_and_cancel_checks_stay_per_chunk(monkeypatch):
    payload = b"x" * (8 * 1024 * 1024)
    url = fdroid._REPO + "index-v2.json"
    monkeypatch.setattr(fdroid.urllib.request, "urlopen", lambda *_a, **_k: Response(
        payload, url, {"Content-Length": str(len(payload))}))
    messages = []
    result = fdroid._read_response(url, max_bytes=10 * 1024 * 1024, label="F-Droid index",
                                   expected_size=len(payload), progress=messages.append)
    assert result == payload
    assert 1 <= len(messages) <= 9
    assert "100%" in messages[-1] and "8.0 MiB" in messages[-1]

    checks = 0

    def cancel_after_three_chunks():
        nonlocal checks
        checks += 1
        return checks == 3

    with pytest.raises(fdroid.CancelledError):
        fdroid._read_response(url, max_bytes=10 * 1024 * 1024, label="F-Droid index",
                              expected_size=len(payload), cancelled=cancel_after_three_chunks)
    assert checks == 3


def test_incomplete_metadata_read_retries_then_returns_actionable_download_error(monkeypatch):
    payload = b"verified metadata body"
    url = fdroid._REPO + "entry.json"
    attempts = 0

    class Interrupted(Response):
        def read(self, _size=-1):
            raise http.client.IncompleteRead(b"partial", len(payload) - 7)

    def urlopen(_request, timeout):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return Interrupted(payload, url)
        return Response(payload, url)

    monkeypatch.setattr(fdroid.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(fdroid.time, "sleep", lambda _seconds: None)
    messages = []
    result = fdroid._fetch_bytes(
        url, max_bytes=1024, label="F-Droid entry", progress=messages.append,
        expected_size=len(payload), expected_sha256=hashlib.sha256(payload).hexdigest(),
    )
    assert result == payload and attempts == 2
    assert any("retrying" in message for message in messages)

    attempts = 0

    def always_truncated(_request, timeout):
        nonlocal attempts
        attempts += 1
        raise http.client.IncompleteRead(b"partial", 50)

    monkeypatch.setattr(fdroid.urllib.request, "urlopen", always_truncated)
    with pytest.raises(fdroid.DownloadError, match="F-Droid entry failed after"):
        fdroid._fetch_bytes(url, max_bytes=1024, label="F-Droid entry")
    assert attempts == fdroid._ATTEMPTS


def test_corrupt_gzip_metadata_retries_and_never_becomes_signature_fallback(
        monkeypatch, signing_keys):
    payload = b"synthetic signed index content"
    url = fdroid._REPO + "index-v2.json"
    compressed = gzip.compress(payload)
    attempts = 0

    class ZlibInterrupted(Response):
        def read(self, size=-1):
            raise zlib.error("synthetic corrupt deflate stream")

    def urlopen(_request, timeout):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return ZlibInterrupted(compressed, url, {
                "Content-Encoding": "gzip", "Content-Length": str(len(compressed)),
            })
        return Response(compressed, url, {
            "Content-Encoding": "gzip", "Content-Length": str(len(compressed)),
        })

    monkeypatch.setattr(fdroid.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(fdroid.time, "sleep", lambda _seconds: None)
    result = fdroid._fetch_bytes(
        url, max_bytes=1024, label="F-Droid index", allow_gzip=True,
        expected_size=len(payload), expected_sha256=hashlib.sha256(payload).hexdigest(),
    )
    assert result == payload and attempts == 2

    attempts = 0

    def corrupt_gzip(_request, timeout):
        nonlocal attempts
        attempts += 1
        return Response(b"not a gzip stream", url, {
            "Content-Encoding": "gzip", "Content-Length": "17",
        })

    monkeypatch.setattr(fdroid.urllib.request, "urlopen", corrupt_gzip)
    with pytest.raises(fdroid.DownloadError, match="F-Droid index failed after"):
        fdroid._fetch_bytes(
            url, max_bytes=1024, label="F-Droid index", allow_gzip=True,
            expected_size=len(payload), expected_sha256=hashlib.sha256(payload).hexdigest(),
        )
    assert attempts == fdroid._ATTEMPTS


def test_manual_download_chooses_newest_stable_and_rechecks_sdk_caps(
        monkeypatch, signing_keys, tmp_path):
    rows = [Repository.version(233, "3.30.3"),
            Repository.version(234, "3.31.0", min_sdk=29, max_sdk=34,
                               nativecode=["x86_64"], payload=APK_BYTES)]
    Repository(monkeypatch, signing_keys, rows)
    target = tmp_path / "KISS-latest.apk"
    info = apk.download_kiss(target)
    assert info.version == "3.31.0" and info.max_sdk == 34
    assert target.read_bytes() == APK_BYTES

    monkeypatch.setattr(apk, "_tools", lambda: (_ for _ in ()).throw(
        apk.ApkToolsUnavailableError("Android SDK Build Tools and Java are unavailable.")))
    assert apk.inspect_apk(target, 33, ("x86_64",)) == info
    with pytest.raises(RuntimeError, match="incompatible"):
        apk.inspect_apk(target, 35, ("x86_64",))
    with pytest.raises(RuntimeError, match="incompatible"):
        apk.inspect_apk(target, 33, ("arm64-v8a",))


def test_compatibility_checks_sdk_and_native_abi(monkeypatch, signing_keys):
    rows = [Repository.version(233, "3.30.3", min_sdk=30, nativecode=["x86_64"])]
    Repository(monkeypatch, signing_keys, rows)
    with pytest.raises(fdroid.CompatibilityError, match="Android SDK and CPU"):
        apk.latest_kiss(29, ("x86_64",))
    with pytest.raises(fdroid.CompatibilityError, match="Android SDK and CPU"):
        apk.latest_kiss(33, ("arm64-v8a",))


def test_entry_signature_and_payload_tampering_fail_closed(monkeypatch, signing_keys):
    repo = Repository(monkeypatch, signing_keys)
    entry = repo.responses[fdroid._ENTRY_URL]
    repo.responses[fdroid._ENTRY_URL] = entry + b" "
    with pytest.raises(fdroid.SignatureError, match="signature"):
        apk.latest_kiss(33, ())
    assert fdroid._REPO + "index-v2.json" not in repo.calls


def test_wrong_or_missing_signer_issuer_is_rejected(monkeypatch, signing_keys):
    payload = b"signed entry"
    wrong = bytes(signing_keys["alternate"].sign(payload, detached=True))
    use_signer(monkeypatch, signing_keys)
    with pytest.raises(fdroid.SignatureError, match="unexpected key"):
        fdroid._verify_detached(payload, wrong)
    with pytest.raises(fdroid.SignatureError, match="signature"):
        fdroid._verify_detached(payload, b"not a signature")


def test_stale_or_future_signed_entry_is_rejected(monkeypatch, signing_keys):
    old = int((time.time() - 15 * 24 * 60 * 60) * 1000)
    repo = Repository(monkeypatch, signing_keys)
    repo.set_versions([Repository.version(233, "3.30.3")], timestamp_ms=old)
    with pytest.raises(fdroid.MetadataError, match="expired"):
        apk.latest_kiss(33, ())
    future = int((time.time() + 10 * 60) * 1000)
    repo.set_versions([Repository.version(233, "3.30.3")], timestamp_ms=future)
    with pytest.raises(fdroid.MetadataError, match="future"):
        apk.latest_kiss(33, ())


def test_only_rooted_or_bare_index_descriptor_names_are_accepted(monkeypatch, signing_keys):
    repo = Repository(monkeypatch, signing_keys)
    repo.set_versions([Repository.version(233, "3.30.3")], index_name="/index-v2.json")
    assert apk.latest_kiss(33, ()).version == "3.30.3"
    repo.set_versions([Repository.version(233, "3.30.3")], index_name="index-v2.json")
    assert apk.latest_kiss(33, ()).version == "3.30.3"
    repo.set_versions([Repository.version(233, "3.30.3")], index_name="../index-v2.json")
    with pytest.raises(fdroid.MetadataError, match="does not reference"):
        apk.latest_kiss(33, ())


def test_signed_index_digest_mismatch_does_not_fallback(monkeypatch, signing_keys):
    repo = Repository(monkeypatch, signing_keys)
    repo.set_versions([Repository.version(233, "3.30.3")], corrupt_index=True)
    with pytest.raises(fdroid.SignatureError, match="SHA-256"):
        apk.latest_kiss(33, ())
    assert repo.calls.count(fdroid._REPO + "index-v2.json") == fdroid._ATTEMPTS


def test_wrong_apk_signer_and_unsafe_filename_are_rejected(monkeypatch, signing_keys):
    wrong_signer = [Repository.version(233, "3.30.3", signer="cd" * 32)]
    Repository(monkeypatch, signing_keys, wrong_signer)
    with pytest.raises(fdroid.SignatureError, match="pinned APK signer"):
        apk.latest_kiss(33, ())
    unsafe = [Repository.version(233, "3.30.3", filename="/../outside.apk")]
    Repository(monkeypatch, signing_keys, unsafe)
    with pytest.raises(fdroid.MetadataError, match="file record"):
        apk.latest_kiss(33, ())


def test_progress_and_cancellation_are_reported(monkeypatch, signing_keys, tmp_path):
    repo = Repository(monkeypatch, signing_keys)
    messages = []
    info = apk.latest_kiss(33, (), progress=messages.append)
    assert any("Refreshing" in message for message in messages)
    target = tmp_path / "KISS.apk"
    with pytest.raises(fdroid.CancelledError):
        apk.download_kiss(target, info, progress=messages.append, cancelled=lambda: True)
    assert not target.exists()
    assert not any(url.endswith(".apk") for url in repo.calls)


def test_download_retries_transient_failure_and_verifies_final_bytes(
        monkeypatch, signing_keys, tmp_path):
    repo = Repository(monkeypatch, signing_keys,
                      [Repository.version(233, "3.30.3", payload=APK_BYTES)])
    info = apk.latest_kiss(33, ())
    url = fdroid._REPO + "fr.neamar.kiss_233.apk"
    repo.failures[url] = 2
    messages = []
    target = tmp_path / "KISS.apk"
    result = apk.download_kiss(target, info, progress=messages.append)
    assert result == info and target.read_bytes() == APK_BYTES
    assert repo.calls.count(url) == 3
    assert any("retrying" in message for message in messages)
    assert any("Downloading KISS" in message for message in messages)
    assert len(list(tmp_path.iterdir())) == 1


def test_truncated_apk_read_retries_from_clean_temp_file(monkeypatch, signing_keys, tmp_path):
    repo = Repository(monkeypatch, signing_keys,
                      [Repository.version(233, "3.30.3", payload=APK_BYTES)])
    info = apk.latest_kiss(33, ())
    url = fdroid._REPO + "fr.neamar.kiss_233.apk"
    attempts = 0
    fail_all = False

    class PartialThenIncomplete(Response):
        def __init__(self, data, response_url, headers):
            super().__init__(data, response_url, headers)
            self._reads = 0

        def read(self, size=-1):
            self._reads += 1
            if self._reads == 1:
                return APK_BYTES[:7]
            if self._reads == 2:
                raise http.client.IncompleteRead(APK_BYTES[:7], len(APK_BYTES) - 7)
            return b""

    def urlopen(request, timeout):
        nonlocal attempts
        if request.full_url == url:
            attempts += 1
            if fail_all or attempts == 1:
                return PartialThenIncomplete(APK_BYTES, url, {
                    "Content-Length": str(len(APK_BYTES)),
                })
        return repo.urlopen(request, timeout)

    monkeypatch.setattr(fdroid.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(fdroid.time, "sleep", lambda _seconds: None)
    messages = []
    target = tmp_path / "KISS.apk"
    result = apk.download_kiss(target, info, progress=messages.append)

    assert result == info and target.read_bytes() == APK_BYTES
    assert attempts == 2
    assert any("retrying" in message for message in messages)
    assert list(tmp_path.iterdir()) == [target]

    attempts = 0
    fail_all = True
    failed_target = tmp_path / "KISS-failed.apk"
    with pytest.raises(fdroid.DownloadError, match="failed after"):
        apk.download_kiss(failed_target, info)
    assert attempts == fdroid._ATTEMPTS
    assert not failed_target.exists()


def test_bad_apk_digest_and_existing_destination_never_overwrite(
        monkeypatch, signing_keys, tmp_path):
    repo = Repository(monkeypatch, signing_keys)
    info = apk.latest_kiss(33, ())
    url = fdroid._REPO + "fr.neamar.kiss_233.apk"
    repo.responses[url] = b"bad bytes with wrong signed digest"
    target = tmp_path / "KISS.apk"
    with pytest.raises(fdroid.DownloadError, match="failed after"):
        apk.download_kiss(target, info)
    assert not target.exists()
    target.write_bytes(b"user data")
    with pytest.raises(FileExistsError):
        apk.download_kiss(target, info)
    assert target.read_bytes() == b"user data"
