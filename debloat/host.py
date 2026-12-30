"""Reversible host-side handling for BlueStacks promotional folders.

The engine must confirm that the selected instance is shut down before calling
``apply``.  This module deliberately handles one allowlisted folder at a time.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Optional, Protocol

from .model import FOLDERS


_OPERATION_ID = re.compile(r"^[0-9a-f]{32}$")
_REPARSE_POINT = 0x400
_WINDOWS_WRITE_MASK = 0x0002 | 0x0004 | 0x0010 | 0x0100
_WINDOWS_DELETE_MASK = 0x00010000 | 0x0040  # DELETE and FILE_DELETE_CHILD on this folder only
_WINDOWS_RESTRICTION_MASK = _WINDOWS_WRITE_MASK | _WINDOWS_DELETE_MASK
_MAX_TREE_ENTRIES = 100_000
_MAX_TREE_BYTES = 512 * 1024 * 1024
_MANIFEST_NAME = "manifest.json"
_DATA_NAME = "original"
_MANIFEST_TMP_NAME = "manifest.json.tmp"


class HostFolderError(RuntimeError):
    """A host folder could not be inspected or changed safely."""


class PermissionAdapter(Protocol):
    name: str

    def inspect(self, path: Path) -> dict[str, Any]: ...

    def validate_clone(self, snapshot: dict[str, Any]) -> None: ...

    def clone(self, source: Path, destination: Path, snapshot: dict[str, Any]) -> None: ...

    def restrict(self, path: Path) -> None: ...

    def verify_after(
        self, path: Path, snapshot: dict[str, Any], restrict: bool
    ) -> None: ...


def _is_reparse_point(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & _REPARSE_POINT
    )


def _handle_identity(descriptor: int) -> list[int]:
    if os.name == "nt":
        try:
            import msvcrt
            import win32file

            information = win32file.GetFileInformationByHandle(msvcrt.get_osfhandle(descriptor))
        except Exception as exc:
            raise HostFolderError(f"Could not verify Windows file identity: {exc}") from exc
        volume = int(information[4])
        index = (int(information[8]) << 32) | int(information[9])
        return [volume, index]
    info = os.fstat(descriptor)
    return [int(info.st_dev), int(info.st_ino)]


def _path_identity(path: Path) -> list[int]:
    if os.name != "nt":
        info = path.lstat()
        return [int(info.st_dev), int(info.st_ino)]
    try:
        import win32con
        import win32file

        handle = win32file.CreateFile(
            str(path),
            0x80,
            win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE | win32con.FILE_SHARE_DELETE,
            None,
            win32con.OPEN_EXISTING,
            win32con.FILE_FLAG_BACKUP_SEMANTICS | 0x00200000,
            None,
        )
    except Exception as exc:
        raise HostFolderError(f"Could not verify host path identity: {exc}") from exc
    try:
        information = win32file.GetFileInformationByHandle(handle)
        if int(information[0]) & _REPARSE_POINT:
            raise HostFolderError(f"Links and reparse points are not supported: {path}")
        volume = int(information[4])
        index = (int(information[8]) << 32) | int(information[9])
        return [volume, index]
    except HostFolderError:
        raise
    except Exception as exc:
        raise HostFolderError(f"Could not verify host path identity: {exc}") from exc
    finally:
        handle.Close()


def _identity(path: Path) -> list[int]:
    return _path_identity(path)


def _check_path_chain(path: Path, *, allow_missing_final: bool = False) -> Path:
    """Reject links/reparse points and non-directory ancestors without following them."""
    absolute = Path(os.path.abspath(os.fspath(path)))
    components = [Path(absolute.anchor)]
    cursor = components[0]
    for part in absolute.parts[1:]:
        cursor = cursor / part
        components.append(cursor)

    for index, component in enumerate(components):
        try:
            info = component.lstat()
        except FileNotFoundError:
            if allow_missing_final and index == len(components) - 1:
                return absolute
            raise HostFolderError(f"Required host path is missing: {component}") from None
        except OSError as exc:
            raise HostFolderError(f"Could not inspect host path {component}: {exc}") from exc

        if _is_reparse_point(info):
            raise HostFolderError(f"Links and reparse points are not supported: {component}")
        if index < len(components) - 1 and not stat.S_ISDIR(info.st_mode):
            raise HostFolderError(f"Host path ancestor is not a directory: {component}")

    return absolute


def _hash_piece(digest: Any, value: bytes) -> None:
    digest.update(len(value).to_bytes(8, "big"))
    digest.update(value)


def _file_digest(path: Path, expected_identity: list[int]) -> tuple[str, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise HostFolderError(f"Could not read host folder file {path}: {exc}") from exc
    digest = hashlib.sha256()
    try:
        opened = os.fstat(descriptor)
        if _is_reparse_point(opened) or _handle_identity(descriptor) != expected_identity:
            raise HostFolderError(f"Host folder changed while being inspected: {path}")
        if _path_identity(path) != expected_identity:
            raise HostFolderError(f"Host folder changed while being inspected: {path}")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            while True:
                block = stream.read(1024 * 1024)
                if not block:
                    break
                digest.update(block)
        after = os.fstat(descriptor)
        if (
            _handle_identity(descriptor) != expected_identity
            or (opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns)
            != (
                after.st_size,
                after.st_mtime_ns,
                after.st_ctime_ns,
            )
        ):
            raise HostFolderError(f"Host folder file changed while being inspected: {path}")
        return digest.hexdigest(), after
    finally:
        os.close(descriptor)


def _tree_snapshot(root: Path) -> dict[str, Any]:
    """Hash names, file bytes, types, and modes without following any links."""
    digest = hashlib.sha256()
    entries = 0
    total_bytes = 0
    stack: list[tuple[Path, str, list[int]]] = [(root, "", _path_identity(root))]

    while stack:
        directory, prefix, directory_identity = stack.pop()
        try:
            before_directory = directory.lstat()
            if _path_identity(directory) != directory_identity:
                raise HostFolderError(f"Host folder changed while being inspected: {directory}")
            with os.scandir(directory) as iterator:
                children = sorted(iterator, key=lambda item: item.name)
        except OSError as exc:
            raise HostFolderError(f"Could not list host folder {directory}: {exc}") from exc

        directories: list[tuple[Path, str, list[int]]] = []
        for child in children:
            child_path = Path(child.path)
            relative = f"{prefix}/{child.name}" if prefix else child.name
            try:
                info = child.stat(follow_symlinks=False)
            except OSError as exc:
                raise HostFolderError(f"Could not inspect host folder entry {child_path}: {exc}") from exc
            if _is_reparse_point(info):
                raise HostFolderError(f"Links and reparse points are not supported: {child_path}")
            if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                raise HostFolderError(f"Unsupported special file in host folder: {child_path}")

            entries += 1
            if entries > _MAX_TREE_ENTRIES:
                raise HostFolderError("Host folder has too many entries to verify safely.")
            _hash_piece(digest, b"D" if stat.S_ISDIR(info.st_mode) else b"F")
            _hash_piece(digest, relative.encode("utf-8", "surrogatepass"))
            _hash_piece(digest, f"{stat.S_IMODE(info.st_mode):o}".encode("ascii"))

            if stat.S_ISDIR(info.st_mode):
                directories.append((child_path, relative, _path_identity(child_path)))
                continue

            total_bytes += info.st_size
            if total_bytes > _MAX_TREE_BYTES:
                raise HostFolderError("Host folder is too large to verify safely.")
            content_hash, after = _file_digest(child_path, _path_identity(child_path))
            _hash_piece(digest, str(after.st_size).encode("ascii"))
            _hash_piece(digest, content_hash.encode("ascii"))

        try:
            after_directory = directory.lstat()
        except OSError as exc:
            raise HostFolderError(f"Could not recheck host folder {directory}: {exc}") from exc
        if (
            _path_identity(directory) != directory_identity
            or (before_directory.st_mtime_ns, before_directory.st_ctime_ns)
            != (after_directory.st_mtime_ns, after_directory.st_ctime_ns)
        ):
            raise HostFolderError(f"Host folder changed while being inspected: {directory}")
        stack.extend(reversed(directories))

    return {
        "sha256": digest.hexdigest(),
        "entries": entries,
        "bytes": total_bytes,
    }


def _json_copy(value: dict[str, Any]) -> dict[str, Any]:
    try:
        copied = json.loads(json.dumps(value, sort_keys=True, separators=(",", ":")))
    except (TypeError, ValueError) as exc:
        raise HostFolderError("Host folder snapshot is not stable JSON.") from exc
    if not isinstance(copied, dict):
        raise HostFolderError("Host folder snapshot is invalid.")
    return copied


class WindowsPermissions:
    """NTFS adapter using exact SIDs and ACL entries through pywin32."""

    name = "windows-acl-v1"

    @staticmethod
    def _modules() -> tuple[Any, Any]:
        if os.name != "nt":
            raise HostFolderError("Windows ACL operations are available only on Windows.")
        try:
            import ntsecuritycon
            import win32security
        except ImportError as exc:
            raise HostFolderError("The existing pywin32 ACL dependency is unavailable.") from exc
        return win32security, ntsecuritycon

    @staticmethod
    def _sddl(win32security: Any, descriptor: Any) -> str:
        return win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(
            descriptor,
            win32security.SDDL_REVISION_1,
            win32security.DACL_SECURITY_INFORMATION,
        )

    @staticmethod
    def _ace_entry(win32security: Any, ace: Any) -> str:
        header = ace[0]
        return "|".join(
            [str(int(header[0])), str(int(header[1]))]
            + [
                win32security.ConvertSidToStringSid(item)
                if item.__class__.__name__ == "PySID"
                else str(item)
                for item in ace[1:]
            ]
        )

    @classmethod
    def _acl_entries(cls, win32security: Any, acl: Any) -> list[str]:
        return [
            cls._ace_entry(win32security, acl.GetAce(index))
            for index in range(acl.GetAceCount())
        ]

    @staticmethod
    def _sddl_aces(value: str) -> tuple[str, list[str]]:
        aces = re.findall(r"\([^()]*\)", value)
        if not aces and value.startswith("D:") and len(value) > 2:
            raise HostFolderError("Windows ACL could not be parsed safely.")
        first = value.find("(")
        return (value if first < 0 else value[:first]), aces

    @staticmethod
    def _normalized_dacl_prefix(prefix: str) -> str:
        if not prefix.startswith("D:"):
            raise HostFolderError("Windows DACL control flags could not be verified.")
        # SetNamedSecurityInfo marks the verified ACL auto-inherited after adding
        # an inheritable deny ACE. Keep all other DACL control flags in the hash.
        return prefix.replace("AI", "")

    @staticmethod
    def _everyone_deny_mask(win32security: Any, ace: Any) -> Optional[int]:
        try:
            ace_type, _ = ace[0]
            deny_types = {
                win32security.ACCESS_DENIED_ACE_TYPE,
                getattr(win32security, "ACCESS_DENIED_OBJECT_ACE_TYPE", -1),
            }
            if ace_type not in deny_types:
                return None
            sid = next(
                item for item in reversed(ace[2:]) if item.__class__.__name__ == "PySID"
            )
            return int(ace[1]) if win32security.ConvertSidToStringSid(sid) == "S-1-1-0" else None
        except (StopIteration, TypeError, ValueError):
            return None

    @classmethod
    def _is_everyone_write_deny(cls, win32security: Any, ace: Any) -> bool:
        mask = cls._everyone_deny_mask(win32security, ace)
        return mask is not None and mask & _WINDOWS_WRITE_MASK == _WINDOWS_WRITE_MASK

    @classmethod
    def _is_everyone_restriction_deny(cls, win32security: Any, ace: Any) -> bool:
        mask = cls._everyone_deny_mask(win32security, ace)
        return mask is not None and mask & _WINDOWS_RESTRICTION_MASK == _WINDOWS_RESTRICTION_MASK

    @classmethod
    def _is_everyone_delete_deny(cls, win32security: Any, ace: Any) -> bool:
        mask = cls._everyone_deny_mask(win32security, ace)
        return mask is not None and mask & _WINDOWS_DELETE_MASK == _WINDOWS_DELETE_MASK

    @classmethod
    def _acl_has_full_restriction(cls, win32security: Any, acl: Any) -> bool:
        if any(
            cls._is_everyone_restriction_deny(win32security, acl.GetAce(index))
            for index in range(acl.GetAceCount())
        ):
            return True
        explicit = [
            acl.GetAce(index)
            for index in range(acl.GetAceCount())
            if not acl.GetAce(index)[0][1] & win32security.INHERITED_ACE
        ]
        masks = [
            mask
            for ace in explicit
            if (mask := cls._everyone_deny_mask(win32security, ace)) is not None
        ]
        return (
            len(explicit) == 2
            and len(masks) == 2
            and all(mask & ~_WINDOWS_RESTRICTION_MASK == 0 for mask in masks)
            and masks[0] | masks[1] == _WINDOWS_RESTRICTION_MASK
        )

    def _read(self, path: Path) -> tuple[Any, Any, str, dict[str, Any]]:
        win32security, ntsecuritycon = self._modules()
        try:
            descriptor = win32security.GetNamedSecurityInfo(
                str(path),
                win32security.SE_FILE_OBJECT,
                win32security.DACL_SECURITY_INFORMATION,
            )
            acl = descriptor.GetSecurityDescriptorDacl()
        except Exception as exc:
            raise HostFolderError(f"Could not inspect Windows folder ACL: {exc}") from exc
        if acl is None:
            return win32security, ntsecuritycon, "", {
                "adapter": self.name,
                "supported": False,
                "support_reason": "null_dacl",
                "acl_sha256": None,
                "inherited_only": False,
                "restricted": False,
            }

        try:
            sddl = self._sddl(win32security, descriptor)
            raw_entries = self._acl_entries(win32security, acl)
        except Exception as exc:
            raise HostFolderError(f"Could not decode Windows folder ACL: {exc}") from exc
        inherited_only = True
        for index in range(acl.GetAceCount()):
            if not acl.GetAce(index)[0][1] & win32security.INHERITED_ACE:
                inherited_only = False
                break
        prefix, _ = self._sddl_aces(sddl)
        explicit_aces = [
            acl.GetAce(index)
            for index in range(acl.GetAceCount())
            if not acl.GetAce(index)[0][1] & win32security.INHERITED_ACE
        ]
        explicit_deny_masks = [
            mask
            for ace in explicit_aces
            if (mask := self._everyone_deny_mask(win32security, ace)) is not None
        ]
        legacy_pair = (
            len(explicit_aces) == 2
            and len(explicit_deny_masks) == 2
            and all(mask & ~_WINDOWS_RESTRICTION_MASK == 0 for mask in explicit_deny_masks)
            and explicit_deny_masks[0] | explicit_deny_masks[1] == _WINDOWS_RESTRICTION_MASK
        )
        recognized_restriction = (
            (len(explicit_aces) == 1 and self._is_everyone_write_deny(win32security, explicit_aces[0]))
            or legacy_pair
        )
        restricted = any(
            self._is_everyone_write_deny(win32security, acl.GetAce(index))
            for index in range(acl.GetAceCount())
        ) or legacy_pair
        supported = inherited_only or recognized_restriction
        prefix = self._normalized_dacl_prefix(prefix)
        return win32security, ntsecuritycon, sddl, {
            "adapter": self.name,
            "supported": supported,
            "support_reason": None if supported else "explicit_acl",
            "acl_sha256": hashlib.sha256(
                (prefix + "\n" + "\n".join(sorted(raw_entries))).encode("utf-8")
            ).hexdigest(),
            "ace_sha256": hashlib.sha256("\n".join(raw_entries).encode("utf-8")).hexdigest(),
            "inherited_only": inherited_only,
            "restricted": restricted,
        }

    def inspect(self, path: Path) -> dict[str, Any]:
        return self._read(path)[3]

    def validate_clone(self, snapshot: dict[str, Any]) -> None:
        if snapshot.get("adapter") != self.name or not snapshot.get("supported"):
            reason = snapshot.get("support_reason") or "unsupported_acl"
            raise HostFolderError(f"Folder ACL is unsupported for safe replacement: {reason}.")

    def clone(self, source: Path, destination: Path, snapshot: dict[str, Any]) -> None:
        source_state = self.inspect(source)
        if source_state.get("acl_sha256") != snapshot.get("acl_sha256"):
            raise HostFolderError("The quarantined folder ACL changed after preview.")
        if not source_state.get("supported"):
            raise HostFolderError("The quarantined folder has unsupported explicit NTFS rules.")
        win32security, _, _, _ = self._read(source)
        try:
            descriptor = win32security.GetNamedSecurityInfo(
                str(source),
                win32security.SE_FILE_OBJECT,
                win32security.DACL_SECURITY_INFORMATION,
            )
            win32security.SetFileSecurity(
                str(destination), win32security.DACL_SECURITY_INFORMATION, descriptor
            )
        except Exception as exc:
            raise HostFolderError(f"Could not copy the verified NTFS ACL: {exc}") from exc
        destination_state = self.inspect(destination)
        if (
            not destination_state.get("supported")
            or destination_state.get("acl_sha256") != source_state.get("acl_sha256")
        ):
            raise HostFolderError("The replacement folder permissions differ from the original.")

    def release_guard(self, path: Path) -> None:
        """Undo read-only on our verified file after restoring its parent ACL."""
        if not path.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_READONLY:
            return
        security, _ = self._modules()
        # SetFileSecurity on a folder need not propagate to existing files.
        # Restore inheritance on this one app-owned file, never its siblings.
        try:
            security.SetNamedSecurityInfo(
                str(path), security.SE_FILE_OBJECT,
                security.DACL_SECURITY_INFORMATION | security.UNPROTECTED_DACL_SECURITY_INFORMATION,
                None, None, security.ACL(), None,
            )
            path.chmod(stat.S_IWRITE)
        except Exception as exc:
            raise HostFolderError("Cannot remove the read-only Flyers guard. Check folder access.") from exc

    def restrict(self, path: Path) -> None:
        win32security, ntsecuritycon, _, state = self._read(path)
        if not state.get("supported"):
            raise HostFolderError("Folder ACL is unsupported for safe restriction.")
        try:
            descriptor = win32security.GetNamedSecurityInfo(
                str(path),
                win32security.SE_FILE_OBJECT,
                win32security.DACL_SECURITY_INFORMATION,
            )
            acl = descriptor.GetSecurityDescriptorDacl()
            if self._acl_has_full_restriction(win32security, acl):
                return
            everyone = win32security.ConvertStringSidToSid("S-1-1-0")
            explicit_aces = [
                acl.GetAce(index)
                for index in range(acl.GetAceCount())
                if not acl.GetAce(index)[0][1] & win32security.INHERITED_ACE
            ]
            legacy_write_deny = (
                len(explicit_aces) == 1
                and self._is_everyone_write_deny(win32security, explicit_aces[0])
                and not self._is_everyone_restriction_deny(win32security, explicit_aces[0])
            )
            entry = {
                "AccessPermissions": (
                    _WINDOWS_DELETE_MASK if legacy_write_deny else _WINDOWS_RESTRICTION_MASK
                ),
                "AccessMode": win32security.DENY_ACCESS,
                "Inheritance": win32security.OBJECT_INHERIT_ACE
                | win32security.CONTAINER_INHERIT_ACE,
                "Trustee": {
                    "TrusteeForm": win32security.TRUSTEE_IS_SID,
                    "TrusteeType": win32security.TRUSTEE_IS_WELL_KNOWN_GROUP,
                    "Identifier": everyone,
                },
            }
            acl.SetEntriesInAcl([entry])
            win32security.SetNamedSecurityInfo(
                str(path),
                win32security.SE_FILE_OBJECT,
                win32security.DACL_SECURITY_INFORMATION,
                None,
                None,
                acl,
                None,
            )
        except Exception as exc:
            raise HostFolderError(f"Could not apply the Everyone write restriction: {exc}") from exc
        win32security, _, _, _ = self._read(path)
        descriptor = win32security.GetNamedSecurityInfo(
            str(path),
            win32security.SE_FILE_OBJECT,
            win32security.DACL_SECURITY_INFORMATION,
        )
        if not self._acl_has_full_restriction(
            win32security, descriptor.GetSecurityDescriptorDacl()
        ):
            raise HostFolderError("The Windows write restriction could not be verified.")

    def verify_after(self, path: Path, snapshot: dict[str, Any], restrict: bool) -> None:
        actual = self.inspect(path)
        baseline_hash = snapshot.get("acl_sha256")
        if not restrict:
            if actual.get("acl_sha256") != baseline_hash:
                raise HostFolderError("Windows ACL changed beyond the reviewed snapshot.")
            return
        win32security, _, sddl, _ = self._read(path)
        descriptor = win32security.GetNamedSecurityInfo(
            str(path),
            win32security.SE_FILE_OBJECT,
            win32security.DACL_SECURITY_INFORMATION,
        )
        acl = descriptor.GetSecurityDescriptorDacl()
        if not self._acl_has_full_restriction(win32security, acl):
            raise HostFolderError("The Windows write and delete restriction is missing.")
        if actual.get("acl_sha256") == baseline_hash:
            return
        added = [
            acl.GetAce(index)
            for index in range(acl.GetAceCount())
            if not acl.GetAce(index)[0][1] & win32security.INHERITED_ACE
            and self._is_everyone_delete_deny(win32security, acl.GetAce(index))
        ]
        raw_entries = self._acl_entries(win32security, acl)
        if len(added) != 1:
            raise HostFolderError("The Windows restriction change could not be isolated and verified.")
        added_entry = self._ace_entry(win32security, added[0])
        if added_entry not in raw_entries:
            raise HostFolderError("The Windows restriction ACE could not be identified.")
        raw_entries.remove(added_entry)
        prefix = self._normalized_dacl_prefix(self._sddl_aces(sddl)[0])
        remaining_hash = hashlib.sha256(
            (prefix + "\n" + "\n".join(sorted(raw_entries))).encode("utf-8")
        ).hexdigest()
        if remaining_hash != baseline_hash and snapshot.get("inherited_only") is False:
            ace = added[0]
            legacy_ace = (ace[0], _WINDOWS_WRITE_MASK, *ace[2:])
            raw_entries.append(self._ace_entry(win32security, legacy_ace))
            remaining_hash = hashlib.sha256(
                (prefix + "\n" + "\n".join(sorted(raw_entries))).encode("utf-8")
            ).hexdigest()
        if remaining_hash != baseline_hash:
            raise HostFolderError("Windows ACL changed beyond the reviewed snapshot.")


class MacPermissions:
    """macOS mode adapter; ACL-bearing folders fail closed until they can be copied."""

    name = "macos-mode-v1"

    @staticmethod
    def _require_macos() -> None:
        if sys.platform != "darwin":
            raise HostFolderError("macOS permission operations are available only on macOS.")

    def _state(self, path: Path) -> dict[str, Any]:
        self._require_macos()
        mode = stat.S_IMODE(path.lstat().st_mode)
        try:
            result = subprocess.run(
                ["/bin/ls", "-lde", "-d", str(path)],
                check=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired):
            return {
                "adapter": self.name,
                "supported": False,
                "support_reason": "acl_inspection_failed",
                "mode": mode,
                "restricted": (mode & 0o222) == 0,
                "acl": "unknown",
            }
        if result.returncode != 0:
            supported = False
            reason = "acl_inspection_failed"
        elif len([line for line in result.stdout.splitlines() if line.strip()]) != 1:
            supported = False
            reason = "extended_acl"
        else:
            supported = True
            reason = None
        return {
            "adapter": self.name,
            "supported": supported,
            "support_reason": reason,
            "mode": mode,
            "restricted": (mode & 0o222) == 0,
            "acl": "none" if supported else "unsupported",
        }

    def inspect(self, path: Path) -> dict[str, Any]:
        return self._state(path)

    def validate_clone(self, snapshot: dict[str, Any]) -> None:
        if (
            snapshot.get("adapter") != self.name
            or not snapshot.get("supported")
            or not isinstance(snapshot.get("mode"), int)
        ):
            raise HostFolderError("The macOS permission snapshot is invalid.")

    def clone(self, source: Path, destination: Path, snapshot: dict[str, Any]) -> None:
        if not self.inspect(source).get("supported") or self.inspect(source).get("mode") != snapshot.get("mode"):
            raise HostFolderError("The quarantined folder permissions changed after preview.")
        try:
            os.chmod(destination, int(snapshot["mode"]))
        except OSError as exc:
            raise HostFolderError(f"Could not copy macOS folder permissions: {exc}") from exc
        if self.inspect(destination).get("mode") != snapshot.get("mode"):
            raise HostFolderError("The replacement folder permissions differ from the original.")

    def restrict(self, path: Path) -> None:
        state = self.inspect(path)
        if state["restricted"]:
            return
        try:
            os.chmod(path, state["mode"] & ~0o222)
        except OSError as exc:
            raise HostFolderError(f"Could not restrict macOS folder writes: {exc}") from exc
        if not self.inspect(path)["restricted"]:
            raise HostFolderError("macOS did not apply the folder write restriction.")

    def verify_after(self, path: Path, snapshot: dict[str, Any], restrict: bool) -> None:
        actual = self.inspect(path)
        expected_mode = int(snapshot["mode"]) & (~0o222 if restrict else 0o7777)
        if not actual.get("supported") or actual["mode"] != expected_mode:
            raise HostFolderError("macOS permissions changed beyond the reviewed restriction.")


class HostFolders:
    """Preview, quarantine, and restore one promotional folder in an instance."""

    def __init__(self, engine: Path, instance: str, permissions: PermissionAdapter):
        if not isinstance(instance, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", instance):
            raise HostFolderError("The BlueStacks instance identifier is not a safe path component.")
        if instance in {".", ".."}:
            raise HostFolderError("The BlueStacks instance identifier is not a safe path component.")
        self.engine = _check_path_chain(Path(engine))
        try:
            self.engine = self.engine.resolve(strict=True)
        except OSError as exc:
            raise HostFolderError(f"Could not resolve BlueStacks Engine path: {exc}") from exc
        if not self.engine.is_dir():
            raise HostFolderError("BlueStacks Engine path is not a directory.")
        self.instance = instance
        self.instance_path = _check_path_chain(self.engine / instance)
        try:
            info = self.instance_path.lstat()
        except OSError as exc:
            raise HostFolderError(f"Could not inspect BlueStacks instance path: {exc}") from exc
        if not stat.S_ISDIR(info.st_mode):
            raise HostFolderError("BlueStacks instance path is not a directory.")
        self.permissions = permissions
        self._engine_identity = _identity(self.engine)
        self._instance_identity = _identity(self.instance_path)

    def _folder_path(self, folder: str, *, allow_missing: bool = True) -> Path:
        if not isinstance(folder, str) or folder not in FOLDERS:
            raise HostFolderError("Host folder is not in the approved promotional-folder allowlist.")
        path = self.instance_path / folder
        _check_path_chain(path, allow_missing_final=allow_missing)
        return path

    def _operation_paths(self, folder: str, operation_id: str) -> tuple[Path, Path]:
        if not isinstance(operation_id, str) or not _OPERATION_ID.fullmatch(operation_id):
            raise HostFolderError("Operation ID must be 32 lowercase hexadecimal characters.")
        backup_root = self.instance_path / f".bst-root-gui-debloat-{folder}-{operation_id}.backup"
        placeholder = self.instance_path / f".bst-root-gui-debloat-{folder}-{operation_id}.empty"
        _check_path_chain(backup_root, allow_missing_final=True)
        _check_path_chain(placeholder, allow_missing_final=True)
        return backup_root, placeholder

    def _check_snapshot(self, folder: str, restrict: bool, snapshot: dict[str, Any]) -> None:
        required = {
            "schema",
            "engine",
            "engine_identity",
            "instance",
            "instance_identity",
            "folder",
            "path",
            "restriction_requested",
            "exists",
            "empty",
            "supported",
            "support_reason",
            "restricted",
            "identity",
            "content",
            "permissions",
        }
        if isinstance(snapshot, dict) and "guard" in snapshot:
            if (snapshot["guard"] is not True or folder != "Flyers" or not restrict
                    or not isinstance(self.permissions, WindowsPermissions)):
                raise HostFolderError("Unexpected folder guard request.")
            required.add("guard")
        if not isinstance(snapshot, dict) or set(snapshot) != required:
            raise HostFolderError("Host folder snapshot fields do not match the supported schema.")
        if snapshot.get("schema") != 1 or snapshot.get("engine") != str(self.engine):
            raise HostFolderError("Host folder snapshot belongs to a different engine or schema.")
        if snapshot.get("engine_identity") != self._engine_identity:
            raise HostFolderError("BlueStacks Engine changed after the folder was inspected.")
        if snapshot.get("instance") != self.instance or snapshot.get("folder") != folder:
            raise HostFolderError("Host folder snapshot belongs to a different instance or folder.")
        if snapshot.get("instance_identity") != self._instance_identity:
            raise HostFolderError("BlueStacks instance changed after the folder was inspected.")
        if snapshot.get("path") != str(self.instance_path / folder):
            raise HostFolderError("Host folder snapshot path does not match the allowlisted target.")
        if snapshot.get("restriction_requested") is not restrict:
            raise HostFolderError("Folder restriction choice changed after preview.")
        if not isinstance(snapshot.get("exists"), bool) or not isinstance(snapshot.get("empty"), bool):
            raise HostFolderError("Host folder snapshot state is invalid.")

    def _observe(self, path: Path) -> dict[str, Any]:
        _check_path_chain(path)
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise HostFolderError(f"Host cleanup target is not a directory: {path}")
        tree = _tree_snapshot(path)
        permission_state = self.permissions.inspect(path)
        if not isinstance(permission_state, dict) or not isinstance(
            permission_state.get("restricted"), bool
        ):
            raise HostFolderError("Permission adapter returned an invalid state.")
        return {
            "identity": _identity(path),
            "empty": tree["entries"] == 0,
            "supported": bool(permission_state.get("supported", True)),
            "support_reason": permission_state.get("support_reason"),
            "content": tree,
            "restricted": permission_state["restricted"],
            "permissions": permission_state,
        }

    def inspect(self, folder: str, restrict: bool) -> dict[str, Any]:
        path = self._folder_path(folder)
        if not isinstance(restrict, bool):
            raise HostFolderError("Folder restriction choice must be boolean.")
        snapshot: dict[str, Any] = {
            "schema": 1,
            "engine": str(self.engine),
            "engine_identity": self._engine_identity,
            "instance": self.instance,
            "instance_identity": self._instance_identity,
            "folder": folder,
            "path": str(path),
            "restriction_requested": restrict,
        }
        try:
            info = path.lstat()
        except FileNotFoundError:
            snapshot.update(
                {
                    "exists": False,
                    "empty": False,
                    "supported": True,
                    "support_reason": None,
                    "restricted": False,
                    "identity": None,
                    "content": {"sha256": hashlib.sha256(b"").hexdigest(), "entries": 0, "bytes": 0},
                    "permissions": {"adapter": self.permissions.name, "present": False, "restricted": False},
                }
            )
            return snapshot
        if _is_reparse_point(info):
            raise HostFolderError(f"Links and reparse points are not supported: {path}")
        observation = self._observe(path)
        if folder == "Flyers" and isinstance(self.permissions, WindowsPermissions):
            # On startup some players delete and recreate an empty Flyers folder
            # via DELETE_CHILD on its parent. Do not change the parent's ACL.
            if restrict and not observation["restricted"]:
                snapshot["guard"] = True
            if observation["content"]["entries"] == 1:
                entry = next(path.iterdir(), None)
                match = entry and re.fullmatch(r"\.bst-root-gui-([a-f0-9]{32})\.guard", entry.name)
                if match:
                    root, _ = self._operation_paths(folder, match[1])
                    if not self._check_backup_root(root):
                        raise HostFolderError("The Flyers guard has no matching recovery folder.")
                    manifest = self._read_manifest(root, match[1])
                    if not manifest or manifest.get("instance") != self.instance:
                        raise HostFolderError("The Flyers guard has no matching recovery record.")
                    self._verified_guard(path, manifest)
                    # The tree fingerprint still covers the guard's name and bytes.
                    observation["empty"] = True
        snapshot.update({"exists": True, **observation})
        return snapshot

    def _validate_snapshot_current(self, folder: str, restrict: bool, snapshot: dict[str, Any]) -> None:
        self._check_snapshot(folder, restrict, snapshot)
        current = self.inspect(folder, restrict)
        if current != snapshot:
            raise HostFolderError("Host folder changed after preview; inspect it again before cleanup.")

    @staticmethod
    def _snapshot_matches_path(path: Path, snapshot: dict[str, Any]) -> bool:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return False
        if _is_reparse_point(info) or not stat.S_ISDIR(info.st_mode):
            return False
        return _identity(path) == snapshot["identity"]

    def _matches_original(self, path: Path, snapshot: dict[str, Any]) -> bool:
        try:
            observation = self._observe(path)
        except (HostFolderError, FileNotFoundError):
            return False
        return (
            observation["identity"] == snapshot["identity"]
            and observation["content"] == snapshot["content"]
            and observation["empty"] == snapshot["empty"]
            and observation["restricted"] == snapshot["restricted"]
            and observation["permissions"] == snapshot["permissions"]
        )

    @staticmethod
    def _read_manifest(backup_root: Path, operation_id: str) -> Any:
        manifest_path = backup_root / _MANIFEST_NAME
        try:
            info = manifest_path.lstat()
        except FileNotFoundError:
            return None
        if _is_reparse_point(info) or not stat.S_ISREG(info.st_mode) or info.st_size > 64 * 1024:
            raise HostFolderError("Operation recovery manifest is not a safe regular file.")
        try:
            value = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise HostFolderError(f"Could not read operation recovery manifest: {exc}") from exc
        if not isinstance(value, dict) or value.get("schema") != 1 or value.get("operation_id") != operation_id:
            raise HostFolderError("Operation recovery manifest does not match this operation.")
        if value.get("stage") not in {"prepared", "backed_up", "placeholder_ready", "applied"}:
            raise HostFolderError("Operation recovery manifest has an unsupported stage.")
        placeholder_identity = value.get("placeholder_identity")
        if placeholder_identity is not None and (
            not isinstance(placeholder_identity, list)
            or len(placeholder_identity) != 2
            or any(not isinstance(item, int) for item in placeholder_identity)
        ):
            raise HostFolderError("Operation recovery manifest has an invalid placeholder identity.")
        return value

    @staticmethod
    def _write_manifest(backup_root: Path, manifest: dict[str, Any]) -> None:
        temporary = backup_root / _MANIFEST_TMP_NAME
        try:
            if temporary.exists() or temporary.is_symlink():
                temporary_info = temporary.lstat()
                if _is_reparse_point(temporary_info) or not stat.S_ISREG(temporary_info.st_mode):
                    raise HostFolderError("Operation manifest temporary path is not a regular file.")
                temporary.unlink()
            temporary.write_text(
                json.dumps(manifest, sort_keys=True, separators=(",", ":")),
                encoding="utf-8",
            )
            os.replace(temporary, backup_root / _MANIFEST_NAME)
        except OSError as exc:
            raise HostFolderError(f"Could not persist host-folder recovery state: {exc}") from exc

    @staticmethod
    def _directory_empty(path: Path) -> bool:
        try:
            with os.scandir(path) as entries:
                return next(entries, None) is None
        except OSError as exc:
            raise HostFolderError(f"Could not verify placeholder folder {path}: {exc}") from exc

    @staticmethod
    def _remove_empty(path: Path, expected_identity: Optional[list[int]] = None) -> None:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        if _is_reparse_point(info) or not stat.S_ISDIR(info.st_mode):
            raise HostFolderError(f"Refusing to remove a non-directory placeholder: {path}")
        identity = _identity(path)
        if expected_identity is not None and identity != expected_identity:
            raise HostFolderError(f"Placeholder identity changed; refusing to remove {path}.")
        if not HostFolders._directory_empty(path):
            raise HostFolderError(f"Placeholder contains data; refusing to remove {path}.")
        try:
            path.rmdir()
        except OSError as exc:
            raise HostFolderError(f"Could not remove empty placeholder {path}: {exc}") from exc

    def _check_backup_root(self, backup_root: Path) -> bool:
        try:
            info = backup_root.lstat()
        except FileNotFoundError:
            return False
        if _is_reparse_point(info) or not stat.S_ISDIR(info.st_mode):
            raise HostFolderError("Operation backup path is not a safe directory.")
        return True

    def _new_manifest(
        self, folder: str, operation_id: str, snapshot: dict[str, Any]
    ) -> dict[str, Any]:
        return {
            "schema": 1,
            "operation_id": operation_id,
            "instance": self.instance,
            "folder": folder,
            "snapshot": _json_copy(snapshot),
            "stage": "prepared",
            "placeholder_identity": None,
        }

    def _validate_manifest(
        self,
        manifest: dict[str, Any],
        folder: str,
        operation_id: str,
        snapshot: dict[str, Any],
    ) -> None:
        if (
            manifest.get("instance") != self.instance
            or manifest.get("folder") != folder
            or manifest.get("snapshot") != snapshot
        ):
            raise HostFolderError("Operation recovery manifest conflicts with the reviewed snapshot.")

    @staticmethod
    def _verified_guard(path: Path, manifest: dict[str, Any], *, binding: bool = False) -> Path:
        """Match the one operation-specific marker in our verified replacement."""
        identity = manifest.get("guard_identity")
        operation = manifest.get("operation_id", "")
        intent = (binding and "guard_identity" not in manifest
                  and manifest.get("stage") == "placeholder_ready")
        valid_id = (isinstance(identity, list) and len(identity) == 2
                    and all(type(number) is int for number in identity))
        if (path.name != "Flyers" or manifest.get("folder") != "Flyers"
                or not isinstance(operation, str) or not _OPERATION_ID.fullmatch(operation)
                or not (valid_id or intent)
                or not isinstance(manifest.get("snapshot"), dict)
                or manifest["snapshot"].get("guard") is not True
                or _identity(path) != manifest.get("placeholder_identity")):
            raise HostFolderError("Flyers guard ownership could not be verified.")
        guard = path / f".bst-root-gui-{operation}.guard"
        if list(path.iterdir()) != [guard]:
            raise HostFolderError("Flyers contains unexpected data. No files were replaced.")
        info = guard.lstat()
        if (_is_reparse_point(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_size != 0 or (not intent and _identity(guard) != identity)):
            raise HostFolderError("The Flyers guard changed. No files were replaced.")
        return guard

    def _bind_guard(self, target: Path, backup_root: Path, manifest: dict[str, Any]) -> None:
        # A power loss can interrupt creation before the file ID is recorded.
        # Only resume the exact intent inside this operation's replacement.
        guard = self._verified_guard(target, manifest, binding=True)
        manifest["guard_identity"] = _identity(guard)
        self._write_manifest(backup_root, manifest)

    def _finish_replacement(self, target: Path, backup_root: Path, manifest: dict[str, Any]) -> None:
        """Finalize or resume a replacement after its identity is durable."""
        snapshot = manifest["snapshot"]
        if snapshot.get("guard"):
            if "guard_identity" not in manifest:
                if self._directory_empty(target):
                    guard = target / f".bst-root-gui-{manifest['operation_id']}.guard"
                    with guard.open("xb"):
                        pass
                self._bind_guard(target, backup_root, manifest)
            guard = self._verified_guard(target, manifest)
            if not guard.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_READONLY:
                guard.chmod(stat.S_IREAD)
        elif not self._directory_empty(target):
            raise HostFolderError("Replacement folder contains data. Recovery is blocked.")
        restrict = snapshot["restriction_requested"]
        if restrict:
            self.permissions.restrict(target)
        self.permissions.verify_after(target, snapshot["permissions"], restrict)
        if snapshot.get("guard"):
            guard = self._verified_guard(target, manifest)
            if not guard.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_READONLY:
                raise HostFolderError("The read-only Flyers guard could not be verified.")
        elif not self._directory_empty(target):
            raise HostFolderError("Replacement folder is not empty after cleanup.")
        if manifest["stage"] != "applied":
            manifest["stage"] = "applied"
            self._write_manifest(backup_root, manifest)

    def apply(self, folder: str, restrict: bool, snapshot: dict[str, Any], operation_id: str) -> None:
        if not isinstance(restrict, bool):
            raise HostFolderError("Folder restriction choice must be boolean.")
        self._check_snapshot(folder, restrict, snapshot)
        target = self._folder_path(folder)
        backup_root, placeholder = self._operation_paths(folder, operation_id)
        if not snapshot["exists"]:
            self._validate_snapshot_current(folder, restrict, snapshot)
            return
        self.permissions.validate_clone(snapshot["permissions"])

        if not self._check_backup_root(backup_root):
            self._validate_snapshot_current(folder, restrict, snapshot)
            if placeholder.exists():
                raise HostFolderError("The operation-specific placeholder path already exists.")
            try:
                backup_root.mkdir(mode=0o700)
            except OSError as exc:
                raise HostFolderError(f"Could not create same-volume backup directory: {exc}") from exc
            manifest = self._new_manifest(folder, operation_id, snapshot)
            try:
                self._write_manifest(backup_root, manifest)
            except Exception:
                if self._directory_empty(backup_root):
                    backup_root.rmdir()
                raise
        else:
            manifest = self._read_manifest(backup_root, operation_id)
            if manifest is None:
                if not self._directory_empty(backup_root) or not self._matches_original(target, snapshot):
                    raise HostFolderError("Existing operation backup directory has no valid recovery manifest.")
                backup_root.rmdir()
                self.apply(folder, restrict, snapshot, operation_id)
                return
            self._validate_manifest(manifest, folder, operation_id, snapshot)

        data = backup_root / _DATA_NAME
        data_exists = data.exists()
        if data_exists:
            if not self._matches_original(data, snapshot):
                raise HostFolderError("Quarantined folder does not match the verified backup snapshot.")
            if manifest["stage"] == "prepared":
                manifest["stage"] = "backed_up"
                self._write_manifest(backup_root, manifest)
        elif manifest["stage"] != "prepared":
            raise HostFolderError("Recovery state says the folder was backed up, but the backup is missing.")

        if not data_exists:
            if not self._matches_original(target, snapshot):
                raise HostFolderError("Host folder changed after preview; the original data was left in place.")
            try:
                os.rename(target, data)
            except OSError as exc:
                raise HostFolderError(f"Could not quarantine the original host folder: {exc}") from exc
            if not self._matches_original(data, snapshot):
                try:
                    if not target.exists():
                        os.rename(data, target)
                finally:
                    raise HostFolderError("Quarantined folder failed its post-rename integrity check.")
            manifest["stage"] = "backed_up"
            self._write_manifest(backup_root, manifest)

        target_exists = target.exists()
        placeholder_exists = placeholder.exists()
        known_placeholder = manifest.get("placeholder_identity")
        if target_exists:
            if known_placeholder is None or not self._snapshot_matches_path(target, {"identity": known_placeholder}):
                raise HostFolderError("The original folder path is occupied by an unrelated directory.")
            self._finish_replacement(target, backup_root, manifest)
            return

        if placeholder_exists:
            _check_path_chain(placeholder)
            if not self._directory_empty(placeholder):
                raise HostFolderError("Operation placeholder contains unexpected data.")
            placeholder_identity = _identity(placeholder)
            if known_placeholder is not None and placeholder_identity != known_placeholder:
                raise HostFolderError("Operation placeholder identity changed.")
            self.permissions.clone(data, placeholder, snapshot["permissions"])
            self.permissions.verify_after(placeholder, snapshot["permissions"], False)
        else:
            try:
                placeholder.mkdir(mode=0o700)
            except OSError as exc:
                raise HostFolderError(f"Could not create empty replacement folder: {exc}") from exc
            placeholder_identity = _identity(placeholder)
            self.permissions.clone(data, placeholder, snapshot["permissions"])
            self.permissions.verify_after(placeholder, snapshot["permissions"], False)

        manifest["stage"] = "placeholder_ready"
        manifest["placeholder_identity"] = placeholder_identity
        self._write_manifest(backup_root, manifest)
        try:
            os.rename(placeholder, target)
        except OSError as exc:
            raise HostFolderError(f"Could not install the empty replacement folder: {exc}") from exc
        if not self._snapshot_matches_path(target, {"identity": placeholder_identity}):
            raise HostFolderError("Replacement folder identity changed during installation.")
        self._finish_replacement(target, backup_root, manifest)

    def restore(self, folder: str, snapshot: dict[str, Any], operation_id: str) -> None:
        self._check_snapshot(folder, bool(snapshot.get("restriction_requested")), snapshot)
        target = self._folder_path(folder)
        backup_root, placeholder = self._operation_paths(folder, operation_id)
        backup_exists = self._check_backup_root(backup_root)

        if not snapshot["exists"]:
            if target.exists() or backup_exists or placeholder.exists():
                raise HostFolderError("Unexpected data exists for a folder that was absent in the snapshot.")
            return

        if not backup_exists:
            if not placeholder.exists() and self._matches_original(target, snapshot):
                return
            raise HostFolderError("Original host folder and verified backup are both missing or changed.")

        manifest = self._read_manifest(backup_root, operation_id)
        if manifest is None:
            if self._directory_empty(backup_root) and self._matches_original(target, snapshot):
                backup_root.rmdir()
                return
            raise HostFolderError("Operation backup has no valid recovery manifest.")
        self._validate_manifest(manifest, folder, operation_id, snapshot)

        data = backup_root / _DATA_NAME
        data_exists = data.exists()
        if not data_exists:
            # A previous Restore may have been interrupted between moving
            # the exact original back and retiring the operation manifest.
            if not placeholder.exists() and self._matches_original(target, snapshot):
                self._cleanup_empty_backup_root(backup_root)
                return
            raise HostFolderError("Verified folder backup is missing; restore cannot continue.")
        if not self._matches_original(data, snapshot):
            raise HostFolderError("Quarantined folder failed integrity checks; restore is blocked.")

        known_placeholder = manifest.get("placeholder_identity")
        if target.exists():
            if known_placeholder is None or not self._snapshot_matches_path(
                target, {"identity": known_placeholder}
            ):
                raise HostFolderError("Restore target contains an unrelated folder; no data was replaced.")
            has_guard = snapshot.get("guard") and not self._directory_empty(target)
            if has_guard:
                if "guard_identity" not in manifest:
                    self._bind_guard(target, backup_root, manifest)
                self._verified_guard(target, manifest)
            elif not self._directory_empty(target):
                raise HostFolderError("Replacement folder contains data; restore is blocked.")
            self.permissions.clone(data, target, snapshot["permissions"])
            if has_guard:
                guard = self._verified_guard(target, manifest)
                if not isinstance(self.permissions, WindowsPermissions):
                    raise HostFolderError("Unexpected folder guard adapter.")
                self.permissions.release_guard(guard)
                self._verified_guard(target, manifest).unlink()
            self._remove_empty(target, known_placeholder)
        if placeholder.exists():
            _check_path_chain(placeholder)
            identity = _identity(placeholder)
            if known_placeholder is not None and identity != known_placeholder:
                raise HostFolderError("Operation placeholder identity changed; restore is blocked.")
            if not self._directory_empty(placeholder):
                raise HostFolderError("Operation placeholder contains data; restore is blocked.")
            self.permissions.clone(data, placeholder, snapshot["permissions"])
            self._remove_empty(placeholder, identity)

        if target.exists():
            raise HostFolderError("Restore target is still occupied; no data was replaced.")
        try:
            os.rename(data, target)
        except OSError as exc:
            raise HostFolderError(f"Could not restore quarantined host folder: {exc}") from exc
        if not self._matches_original(target, snapshot):
            raise HostFolderError("Restored folder did not match the original snapshot.")
        self._cleanup_empty_backup_root(backup_root)

    @staticmethod
    def _cleanup_empty_backup_root(backup_root: Path) -> None:
        temporary = backup_root / _MANIFEST_TMP_NAME
        for path in (temporary, backup_root / _MANIFEST_NAME):
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            if _is_reparse_point(info) or not stat.S_ISREG(info.st_mode):
                raise HostFolderError("Refusing to remove an unexpected recovery artifact.")
            try:
                path.unlink()
            except OSError as exc:
                raise HostFolderError(f"Could not remove recovery manifest {path}: {exc}") from exc
        try:
            backup_root.rmdir()
        except OSError as exc:
            raise HostFolderError(f"Recovery directory contains unexpected data: {exc}") from exc
