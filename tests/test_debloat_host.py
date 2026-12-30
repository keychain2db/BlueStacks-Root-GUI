from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

import debloat.host as host_module
from debloat.host import HostFolderError, HostFolders, MacPermissions, WindowsPermissions


_OPERATION_ID = "0123456789abcdef0123456789abcdef"


class SyntheticPermissions:
    """Use POSIX mode bits on test folders to exercise the recovery protocol."""

    name = "synthetic-mode-v1"

    @staticmethod
    def _mode(path: Path) -> int:
        return stat.S_IMODE(path.lstat().st_mode)

    def inspect(self, path: Path) -> dict[str, object]:
        mode = self._mode(path)
        return {
            "adapter": self.name,
            "supported": True,
            "support_reason": None,
            "mode": mode,
            "restricted": mode & 0o222 == 0,
        }

    def validate_clone(self, snapshot: dict[str, object]) -> None:
        if not snapshot.get("supported"):
            raise HostFolderError("synthetic ACL is unsupported")

    def clone(self, source: Path, destination: Path, snapshot: dict[str, object]) -> None:
        os.chmod(destination, int(snapshot["mode"]))

    def restrict(self, path: Path) -> None:
        os.chmod(path, self._mode(path) & ~0o222)

    def verify_after(
        self, path: Path, snapshot: dict[str, object], restrict: bool
    ) -> None:
        expected = int(snapshot["mode"]) & (~0o222 if restrict else 0o7777)
        if self._mode(path) != expected:
            raise HostFolderError("synthetic permission verification failed")


def _host(tmp_path: Path, permissions: object = None) -> tuple[HostFolders, Path]:
    engine = tmp_path / "Engine"
    instance = engine / "Pie64"
    instance.mkdir(parents=True)
    return HostFolders(engine, "Pie64", permissions or SyntheticPermissions()), instance


def _seed_folder(instance: Path, content: bytes = b"promotion fixture") -> Path:
    folder = instance / "Promotions"
    folder.mkdir()
    (folder / "fixture.bin").write_bytes(content)
    (folder / "nested").mkdir()
    (folder / "nested" / "detail.txt").write_text("synthetic only", encoding="utf-8")
    return folder


def test_inspect_is_stable_json_and_allowlisted(tmp_path: Path) -> None:
    manager, instance = _host(tmp_path)
    folder = _seed_folder(instance)

    first = manager.inspect("Promotions", restrict=False)
    second = manager.inspect("Promotions", restrict=False)

    assert first == second
    assert first["exists"] is True
    assert first["empty"] is False
    assert first["supported"] is True
    assert first["content"]["entries"] == 3
    assert first["content"]["bytes"] > 0
    json.dumps(first, sort_keys=True)
    with pytest.raises(HostFolderError, match="allowlist"):
        manager.inspect("..", restrict=False)
    assert folder.exists()


def test_apply_quarantines_and_restore_is_idempotent(tmp_path: Path) -> None:
    manager, instance = _host(tmp_path)
    folder = _seed_folder(instance)
    snapshot = manager.inspect("Promotions", restrict=True)

    manager.apply("Promotions", True, snapshot, _OPERATION_ID)
    empty = manager.inspect("Promotions", restrict=True)

    assert empty["exists"] is True
    assert empty["empty"] is True
    assert empty["restricted"] is True
    backup_root = instance / f".bst-root-gui-debloat-Promotions-{_OPERATION_ID}.backup"
    assert (backup_root / "original" / "fixture.bin").read_bytes() == b"promotion fixture"
    assert list(folder.iterdir()) == []

    manager.restore("Promotions", snapshot, _OPERATION_ID)
    manager.restore("Promotions", snapshot, _OPERATION_ID)

    assert manager.inspect("Promotions", True) == snapshot
    assert (folder / "fixture.bin").read_bytes() == b"promotion fixture"
    assert not backup_root.exists()


def test_no_restriction_purge_preserves_permissions_and_restores(tmp_path: Path) -> None:
    manager, instance = _host(tmp_path)
    folder = _seed_folder(instance)
    snapshot = manager.inspect("Promotions", restrict=False)

    manager.apply("Promotions", False, snapshot, _OPERATION_ID)
    replacement = manager.inspect("Promotions", restrict=False)

    assert replacement["empty"] is True
    assert replacement["restricted"] is False
    assert replacement["permissions"]["mode"] == snapshot["permissions"]["mode"]
    manager.restore("Promotions", snapshot, _OPERATION_ID)
    assert manager.inspect("Promotions", False) == snapshot
    assert (folder / "fixture.bin").read_bytes() == b"promotion fixture"


def test_apply_resume_after_permission_failure(tmp_path: Path) -> None:
    class FailingOnce(SyntheticPermissions):
        failed = False

        def restrict(self, path: Path) -> None:
            if not self.failed:
                self.failed = True
                raise HostFolderError("synthetic interruption")
            super().restrict(path)

    permissions = FailingOnce()
    manager, instance = _host(tmp_path, permissions)
    folder = _seed_folder(instance)
    snapshot = manager.inspect("Promotions", restrict=True)

    with pytest.raises(HostFolderError, match="synthetic interruption"):
        manager.apply("Promotions", True, snapshot, _OPERATION_ID)

    manager.apply("Promotions", True, snapshot, _OPERATION_ID)
    assert manager.inspect("Promotions", True)["empty"] is True
    manager.restore("Promotions", snapshot, _OPERATION_ID)
    assert (folder / "fixture.bin").read_bytes() == b"promotion fixture"
    assert not list(instance.glob(".bst-root-gui-debloat-Promotions-*.empty"))


def test_stale_snapshot_and_restore_conflict_preserve_data(tmp_path: Path) -> None:
    manager, instance = _host(tmp_path)
    folder = _seed_folder(instance)
    snapshot = manager.inspect("Promotions", restrict=False)
    (folder / "fixture.bin").write_bytes(b"changed after preview")

    with pytest.raises(HostFolderError, match="changed after preview"):
        manager.apply("Promotions", False, snapshot, _OPERATION_ID)
    assert (folder / "fixture.bin").read_bytes() == b"changed after preview"

    snapshot = manager.inspect("Promotions", restrict=False)
    manager.apply("Promotions", False, snapshot, _OPERATION_ID)
    (folder / "unexpected.txt").write_text("conflict", encoding="utf-8")
    with pytest.raises(HostFolderError, match="identity changed|unrelated folder|contains data"):
        manager.restore("Promotions", snapshot, _OPERATION_ID)
    assert (instance / f".bst-root-gui-debloat-Promotions-{_OPERATION_ID}.backup" / "original" / "fixture.bin").exists()


def test_absent_folder_is_a_noop_and_rejects_later_conflict(tmp_path: Path) -> None:
    manager, instance = _host(tmp_path)
    snapshot = manager.inspect("Flyers", restrict=True)

    manager.apply("Flyers", True, snapshot, _OPERATION_ID)
    manager.restore("Flyers", snapshot, _OPERATION_ID)
    assert not (instance / "Flyers").exists()

    (instance / "Flyers").mkdir()
    with pytest.raises(HostFolderError, match="Unexpected data"):
        manager.restore("Flyers", snapshot, _OPERATION_ID)


def test_mac_inspect_surfaces_extended_acl_as_unsupported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = tmp_path / "mac-folder"
    folder.mkdir()
    monkeypatch.setattr(host_module.sys, "platform", "darwin")
    monkeypatch.setattr(
        host_module.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0], 0, stdout="drwxr-xr-x  2 user  staff  64 Dec 30 00:00 folder\n 0: group:everyone deny write\n", stderr=""
        ),
    )

    state = MacPermissions().inspect(folder)

    assert state["supported"] is False
    assert state["support_reason"] == "extended_acl"


@pytest.mark.skipif(os.name != "nt", reason="requires native NTFS ACLs")
def test_native_windows_acl_restriction_and_restore_use_synthetic_folder(tmp_path: Path) -> None:
    manager, instance = _host(tmp_path, WindowsPermissions())
    folder = _seed_folder(instance)
    snapshot = manager.inspect("Promotions", restrict=True)
    if not snapshot["supported"]:
        pytest.skip(f"temporary directory has unsupported ACLs: {snapshot['support_reason']}")

    manager.apply("Promotions", True, snapshot, _OPERATION_ID)
    restricted = manager.inspect("Promotions", restrict=True)
    assert restricted["restricted"] is True
    assert restricted["empty"] is True
    windows = WindowsPermissions()
    security, _ = windows._modules()
    descriptor = security.GetNamedSecurityInfo(
        str(folder), security.SE_FILE_OBJECT, security.DACL_SECURITY_INFORMATION
    )
    acl = descriptor.GetSecurityDescriptorDacl()
    assert any(
        windows._is_everyone_restriction_deny(security, acl.GetAce(index))
        for index in range(acl.GetAceCount())
    )
    manager.restore("Promotions", snapshot, _OPERATION_ID)
    assert manager.inspect("Promotions", True) == snapshot
    assert (folder / "fixture.bin").read_bytes() == b"promotion fixture"


@pytest.mark.skipif(os.name != "nt", reason="requires native NTFS ACLs")
def test_native_windows_legacy_write_deny_can_be_upgraded_synthetically(
    tmp_path: Path,
) -> None:
    folder = tmp_path / "legacy-restricted"
    folder.mkdir()
    permissions = WindowsPermissions()
    security, _ = permissions._modules()
    descriptor = security.GetNamedSecurityInfo(
        str(folder),
        security.SE_FILE_OBJECT,
        security.DACL_SECURITY_INFORMATION | security.OWNER_SECURITY_INFORMATION,
    )
    original_acl = descriptor.GetSecurityDescriptorDacl()
    everyone = security.ConvertStringSidToSid("S-1-1-0")
    old_entry = {
        "AccessPermissions": host_module._WINDOWS_WRITE_MASK,
        "AccessMode": security.DENY_ACCESS,
        "Inheritance": security.OBJECT_INHERIT_ACE | security.CONTAINER_INHERIT_ACE,
        "Trustee": {
            "TrusteeForm": security.TRUSTEE_IS_SID,
            "TrusteeType": security.TRUSTEE_IS_WELL_KNOWN_GROUP,
            "Identifier": everyone,
        },
    }
    original_acl.SetEntriesInAcl([old_entry])
    security.SetNamedSecurityInfo(
        str(folder), security.SE_FILE_OBJECT, security.DACL_SECURITY_INFORMATION,
        None, None, original_acl, None,
    )

    try:
        legacy = permissions.inspect(folder)
        assert legacy["supported"] is True
        assert legacy["restricted"] is True
        permissions.restrict(folder)
        upgraded = permissions.inspect(folder)
        assert upgraded["supported"] is True
        assert upgraded["restricted"] is True
    finally:
        security.SetFileSecurity(str(folder), security.DACL_SECURITY_INFORMATION, descriptor)


@pytest.mark.skipif(sys.platform != "win32", reason="requires native NTFS permissions")
def test_windows_flyers_guard_is_verifiable_idempotent_and_reversible(tmp_path):
    permissions = WindowsPermissions()
    manager, instance = _host(tmp_path, permissions)
    folder = instance / "Flyers"
    folder.mkdir()
    (folder / "payload").write_bytes(b"preserve on restore")
    parent = permissions.inspect(instance)
    snapshot = manager.inspect("Flyers", True)
    assert snapshot["guard"] is True and snapshot["supported"]
    assert "guard" not in manager.inspect("Flyers", False)
    try:
        manager.apply("Flyers", True, snapshot, _OPERATION_ID)
        marker, = folder.iterdir()
        assert marker.name == f".bst-root-gui-{_OPERATION_ID}.guard" and marker.stat().st_size == 0
        assert marker.stat().st_file_attributes & stat.FILE_ATTRIBUTE_READONLY
        with pytest.raises(PermissionError):
            (folder / "file").write_bytes(b"write denied")
        with pytest.raises(PermissionError):
            marker.unlink()
        current = manager.inspect("Flyers", True)
        assert current["empty"] and current["restricted"] and current["content"]["entries"] == 1
        manager.apply("Flyers", True, snapshot, _OPERATION_ID)
        assert manager.inspect("Flyers", True) == current
        assert permissions.inspect(instance) == parent
    finally:
        manager.restore("Flyers", snapshot, _OPERATION_ID)
    assert manager.inspect("Flyers", True) == snapshot
    assert (folder / "payload").read_bytes() == b"preserve on restore"
    assert permissions.inspect(instance) == parent


@pytest.mark.skipif(sys.platform != "win32", reason="requires native NTFS permissions")
@pytest.mark.parametrize("conflict", ["data", "replaced", "extra"])
def test_flyers_restore_preserves_unrelated_or_modified_files(tmp_path, conflict):
    permissions = WindowsPermissions()
    manager, instance = _host(tmp_path, permissions)
    folder = instance / "Flyers"
    folder.mkdir()
    original = folder / "original.dat"
    original.write_bytes(b"original")
    snapshot = manager.inspect("Flyers", True)
    manager.apply("Flyers", True, snapshot, _OPERATION_ID)
    root, _ = manager._operation_paths("Flyers", _OPERATION_ID)
    try:
        marker, = folder.iterdir()
    finally:
        permissions.clone(root / "original", folder, snapshot["permissions"])
    # Simulate a user editing this test folder after removing the restrictions.
    permissions.release_guard(marker)
    if conflict == "data":
        marker.write_bytes(b"new work")
    elif conflict == "replaced":
        marker.rename(tmp_path / "saved-marker")
        marker.touch()
    else:
        (folder / "new.dat").write_bytes(b"unrelated")
    before = {p.name: (p.stat().st_ino, p.read_bytes()) for p in folder.iterdir()}
    with pytest.raises(HostFolderError, match="guard|unexpected"):
        manager.restore("Flyers", snapshot, _OPERATION_ID)
    assert before == {p.name: (p.stat().st_ino, p.read_bytes()) for p in folder.iterdir()}
    assert (root / "original" / original.name).read_bytes() == b"original"


def test_resume_restore_after_original_folder_was_moved_back(tmp_path, monkeypatch):
    manager, instance = _host(tmp_path)
    folder = _seed_folder(instance)
    snapshot = manager.inspect("Promotions", True)
    manager.apply("Promotions", True, snapshot, _OPERATION_ID)
    root, placeholder = manager._operation_paths("Promotions", _OPERATION_ID)

    def interrupt(path):
        assert path == root and not (root / "original").exists()
        assert not placeholder.exists() and manager.inspect("Promotions", True) == snapshot
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(manager, "_cleanup_empty_backup_root", interrupt)
        with pytest.raises(KeyboardInterrupt):
            manager.restore("Promotions", snapshot, _OPERATION_ID)

    assert (root / "manifest.json").is_file()
    (folder / "extra").write_bytes(b"preserve")
    with pytest.raises(HostFolderError, match="missing"):
        manager.restore("Promotions", snapshot, _OPERATION_ID)
    assert (folder / "extra").read_bytes() == b"preserve"
    (folder / "extra").unlink()
    placeholder.mkdir()
    with pytest.raises(HostFolderError, match="missing"):
        manager.restore("Promotions", snapshot, _OPERATION_ID)
    placeholder.rmdir()
    manager.restore("Promotions", snapshot, _OPERATION_ID)
    manager.restore("Promotions", snapshot, _OPERATION_ID)
    assert not root.exists() and manager.inspect("Promotions", True) == snapshot


@pytest.mark.skipif(sys.platform != "win32", reason="requires native NTFS permissions")
@pytest.mark.parametrize("resume", ["apply", "restore", "unexpected", "changed"])
def test_interrupted_guard_creation_only_resumes_own_empty_file(tmp_path, monkeypatch, resume):
    manager, instance = _host(tmp_path, WindowsPermissions())
    folder = instance / "Flyers"
    folder.mkdir()
    (folder / "payload").write_bytes(b"original")
    snapshot = manager.inspect("Flyers", True)
    root, _ = manager._operation_paths("Flyers", _OPERATION_ID)
    write = manager._write_manifest

    def interrupt(path, manifest):
        if "guard_identity" in manifest:
            raise KeyboardInterrupt
        write(path, manifest)

    with monkeypatch.context() as patch:
        patch.setattr(manager, "_write_manifest", interrupt)
        with pytest.raises(KeyboardInterrupt):
            manager.apply("Flyers", True, snapshot, _OPERATION_ID)

    pending = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    assert pending["stage"] == "placeholder_ready" and "guard_identity" not in pending
    marker, = folder.iterdir()
    if resume in {"unexpected", "changed"}:
        new_data = folder / "new" if resume == "unexpected" else marker
        new_data.write_bytes(b"preserve")
        with pytest.raises(HostFolderError, match="guard|unexpected"):
            manager.restore("Flyers", snapshot, _OPERATION_ID)
        with pytest.raises(HostFolderError, match="guard|unexpected"):
            manager.apply("Flyers", True, snapshot, _OPERATION_ID)
        assert new_data.read_bytes() == b"preserve"
        assert (root / "original" / "payload").read_bytes() == b"original"
        return
    if resume == "apply":
        manager.apply("Flyers", True, snapshot, _OPERATION_ID)
        assert marker.stat().st_file_attributes & stat.FILE_ATTRIBUTE_READONLY
        assert manager.inspect("Flyers", True)["restricted"]
    manager.restore("Flyers", snapshot, _OPERATION_ID)
    assert manager.inspect("Flyers", True) == snapshot
    assert (folder / "payload").read_bytes() == b"original"


@pytest.mark.skipif(sys.platform != "win32", reason="requires native NTFS permissions")
def test_interrupted_flyers_guard_before_permissions_can_be_restored(tmp_path, monkeypatch):
    permissions = WindowsPermissions()
    manager, instance = _host(tmp_path, permissions)
    folder = instance / "Flyers"
    folder.mkdir()
    snapshot = manager.inspect("Flyers", True)

    def interrupt(path):
        assert next(path.iterdir()).name.endswith(".guard")
        raise KeyboardInterrupt

    monkeypatch.setattr(permissions, "restrict", interrupt)
    with pytest.raises(KeyboardInterrupt):
        manager.apply("Flyers", True, snapshot, _OPERATION_ID)
    manager.restore("Flyers", snapshot, _OPERATION_ID)
    assert manager.inspect("Flyers", True) == snapshot


@pytest.mark.skipif(sys.platform != "darwin", reason="requires native macOS permissions")
def test_native_macos_permission_restriction_and_restore_use_synthetic_folder(tmp_path: Path) -> None:
    manager, instance = _host(tmp_path, MacPermissions())
    folder = _seed_folder(instance)
    snapshot = manager.inspect("Promotions", restrict=True)
    if not snapshot["supported"]:
        pytest.skip(f"temporary directory has unsupported ACLs: {snapshot['support_reason']}")

    manager.apply("Promotions", True, snapshot, _OPERATION_ID)
    restricted = manager.inspect("Promotions", restrict=True)
    assert restricted["restricted"] is True
    assert restricted["empty"] is True
    manager.restore("Promotions", snapshot, _OPERATION_ID)
    assert manager.inspect("Promotions", True) == snapshot
    assert (folder / "fixture.bin").read_bytes() == b"promotion fixture"
