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
    manager.restore("Promotions", snapshot, _OPERATION_ID)
    assert manager.inspect("Promotions", True) == snapshot
    assert (folder / "fixture.bin").read_bytes() == b"promotion fixture"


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
