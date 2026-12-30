"""Portable cleanup choices. No instance IDs, paths, consent or trust settings."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unicodedata
from dataclasses import asdict, dataclass, fields
from pathlib import Path

from .model import CATALOG, ESSENTIAL, FOLDERS

_VERSION = 2
_MAX_SIZE = 32 * 1024
_LISTS = ("packages", "folders", "allowlist", "blocklist", "excluded")


@dataclass(frozen=True)
class Profile:
    name: str = "Extended Debloat"
    packages: tuple[str, ...] = tuple(CATALOG)
    folders: tuple[str, ...] = FOLDERS
    apk: bool = True
    compiled: bool = True
    data: bool = False
    restrict: bool = True
    allowlist: tuple[str, ...] = ()
    blocklist: tuple[str, ...] = ()
    excluded: tuple[str, ...] = ()
    # None follows the effective package selection. Explicit choices survive edits.
    auto_kiss: bool | None = None

    def __post_init__(self) -> None:
        if (not isinstance(self.name, str) or not 1 <= len(self.name) <= 64
                or self.name.strip() != self.name
                or any(not (c.isalnum() or c in " -_().") for c in self.name)
                or not any(c.isalnum() for c in self.name)):
            raise ValueError("Use a profile name with 1–64 letters, numbers, spaces or -_().")
        for key in _LISTS:
            items = getattr(self, key)
            known = FOLDERS if key == "folders" else CATALOG
            if (not isinstance(items, tuple)
                    or any(not isinstance(v, str) or v not in known for v in items)
                    or len(items) != len(set(items))):
                raise ValueError(f"Unknown or duplicate choice in {key}.")
        if any(type(v) is not bool for v in (self.apk, self.compiled, self.data, self.restrict)):
            raise ValueError("Cleanup switches must be true or false.")

        if self.auto_kiss is not None and type(self.auto_kiss) is not bool:
            raise ValueError("Automatic KISS must follow the selection or be on or off.")

    @classmethod
    def essential(cls) -> Profile:
        return cls("Essential Debloat", ESSENTIAL)

    @classmethod
    def extended(cls) -> Profile:
        return cls()

    @property
    def automatic_kiss(self) -> bool:
        """Extended includes Launcher 3. Advanced changes follow its effective policy."""
        if not self.guest:
            return False
        if self.auto_kiss is not None:
            return self.auto_kiss
        return "com.uncube.launcher3" in self.selected

    @property
    def selected(self) -> tuple[str, ...]:
        """Blocklist requests cleanup. Preservation and exclusions always win."""
        include = set(self.packages).union(self.blocklist)
        include.difference_update(self.excluded, self.allowlist)
        return tuple(name for name in CATALOG if name in include)

    @property
    def guest(self) -> bool:
        return bool(self.selected) and (self.apk or self.compiled or self.data)

    def dumps(self) -> str:
        return json.dumps({"version": _VERSION, **asdict(self)}, indent=2, ensure_ascii=False) + "\n"

    @classmethod
    def loads(cls, raw: bytes) -> Profile:
        if len(raw) > _MAX_SIZE:
            raise ValueError("A cleanup profile cannot exceed 32 KiB.")

        def unique(pairs):
            obj = dict(pairs)
            if len(obj) != len(pairs):
                raise ValueError("Duplicate profile field.")
            return obj

        try:
            obj = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
        except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
            raise ValueError("Choose a valid UTF-8 cleanup profile.") from exc
        if not isinstance(obj, dict) or type(obj.get("version")) is not int:
            raise ValueError("Expected a cleanup profile with an integer version.")
        version = obj.pop("version")
        if version == 1 and "auto_kiss" not in obj:
            # A saved v1 choice never requested an automatic launcher download.
            obj["auto_kiss"] = False
        elif version != _VERSION:
            raise ValueError("Unsupported cleanup profile version.")
        if set(obj) != {f.name for f in fields(cls)}:
            raise ValueError("Missing choices or unexpected profile fields.")
        for key in _LISTS:
            if not isinstance(obj[key], list):
                raise ValueError(f"Expected a list of {key}.")
            obj[key] = tuple(obj[key])
        return cls(**obj)

    @classmethod
    def read(cls, path: Path) -> Profile:
        if not path.is_file() or path.is_symlink():
            raise ValueError("Choose a regular cleanup profile file.")
        with path.open("rb") as stream:
            return cls.loads(stream.read(_MAX_SIZE + 1))

    def write(self, path: Path) -> None:
        write_atomic(path, self.dumps())


def write_atomic(path: Path, text: str) -> None:
    """Replace one file only after a complete, flushed write in its directory."""
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError("Unsafe destination for cleanup settings.")
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


class ProfileStore:
    """Names identify profiles but can never introduce filesystem components."""

    def __init__(self, directory: Path):
        self.directory = directory

    def path(self, name: str) -> Path:
        key = unicodedata.normalize("NFC", name).casefold().encode()
        return self.directory / (hashlib.sha256(key).hexdigest() + ".json")

    def save(self, profile: Profile) -> None:
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        profile.write(self.path(profile.name))

    def all(self) -> list[Profile]:
        profiles = []
        for file in self.directory.glob("*.json"):
            profile = Profile.read(file)
            if self.path(profile.name) != file:
                raise ValueError("A saved profile has a mismatched name. Import it again.")
            profiles.append(profile)
        return sorted(profiles, key=lambda item: item.name.casefold())
