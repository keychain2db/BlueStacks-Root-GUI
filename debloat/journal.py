"""Write-ahead recovery records, kept apart from portable cleanup profiles."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from .model import CATALOG, FOLDERS
from .profiles import write_atomic


@dataclass(frozen=True)
class Step:
    """Snapshot is canonical JSON so a confirmed preview cannot change in place."""

    kind: str
    target: str
    before: str
    detail: str

    @classmethod
    def create(cls, kind: str, target: str, snapshot: dict, detail: str) -> Step:
        return cls(kind, target, json.dumps(snapshot, sort_keys=True, allow_nan=False), detail)

    def snapshot(self) -> dict:
        value = json.loads(self.before)
        if not isinstance(value, dict):
            raise ValueError("Invalid cleanup snapshot.")
        return value

    def __post_init__(self) -> None:
        if (not all(isinstance(v, str) for v in (self.target, self.detail, self.before))
                or self.kind not in ("package", "folder", "home", "shutdown", "prepare")
                or (self.kind == "package" and self.target not in CATALOG)
                or (self.kind == "folder" and self.target not in FOLDERS)):
            raise ValueError("Invalid cleanup step.")


@dataclass
class Record:
    operation: str
    created: str
    instance: str
    identity: str
    affected: tuple[str, ...]
    steps: list[Step]
    state: str = "pending"

    @classmethod
    def start(cls, instance: str, identity: str, affected: tuple[str, ...]) -> Record:
        return cls(uuid4().hex, datetime.now(timezone.utc).isoformat(),
                   instance, identity, affected, [])

    @property
    def pending(self) -> bool:
        return self.state in ("pending", "recovering")

    def validate(self) -> None:
        if (not re.fullmatch(r"[0-9a-f]{32}", self.operation)
                or self.state not in ("pending", "prepared", "complete", "recovering", "restored")
                or not isinstance(self.steps, list) or not self.steps
                or len(self.steps) > len(CATALOG) + len(FOLDERS) + 3
                or not isinstance(self.affected, tuple) or self.instance not in self.affected
                or not all(isinstance(k, str) and k for k in (*self.affected, self.identity))
                or len(set(self.affected)) != len(self.affected)
                or len({(s.kind, s.target) for s in self.steps}) != len(self.steps)):
            raise ValueError("Invalid cleanup recovery record.")
        # Preparation is always journaled on its own. A mixed record could
        # undo a shared switch while recovering an unrelated file backup.
        preparation = any(step.kind == "prepare" for step in self.steps)
        if ((preparation and (len(self.steps) != 1 or self.state == "complete"))
                or (not preparation and (self.state == "prepared" or self.affected != (self.instance,)))):
            raise ValueError("Invalid preparation scope in cleanup recovery record.")
        datetime.fromisoformat(self.created)
        for step in self.steps:
            step.snapshot()


class Journal:
    """One record per instance and run. Preview never creates the directory."""

    def __init__(self, directory: Path):
        self.directory = directory

    def _check(self) -> None:
        if (self.directory.is_symlink() or getattr(self.directory, "is_junction", lambda: False)()
                or (self.directory.exists() and not self.directory.is_dir())):
            raise ValueError("Unsafe cleanup recovery folder.")

    def save(self, record: Record) -> None:
        record.validate()
        self._check()
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = self.directory / (record.operation + ".json")
        payload = json.dumps(asdict(record), sort_keys=True, allow_nan=False)
        write_atomic(path, json.dumps({
            "version": 1, "record": payload,
            "sha256": hashlib.sha256(payload.encode()).hexdigest(),
        }))

    def records(self) -> list[Record]:
        self._check()
        if not self.directory.exists():
            return []
        records = []
        for path in self.directory.iterdir():
            if path.suffix != ".json":
                continue
            try:
                if path.is_symlink() or not path.is_file():
                    raise ValueError("Invalid file.")
                wrapper = json.loads(path.read_text(encoding="utf-8"))
                payload = wrapper["record"]
                if (set(wrapper) != {"version", "record", "sha256"}
                        or type(wrapper["version"]) is not int or wrapper["version"] != 1
                        or hashlib.sha256(payload.encode()).hexdigest() != wrapper["sha256"]):
                    raise ValueError("Corrupt recovery data.")
                obj = json.loads(payload)
                if not isinstance(obj["affected"], list):
                    raise ValueError("Invalid format.")
                obj["affected"] = tuple(obj["affected"])
                obj["steps"] = [Step(**step) for step in obj["steps"]]
                item = Record(**obj)
                item.validate()
                if path.stem != item.operation:
                    raise ValueError("Invalid name.")
                records.append(item)
            except (KeyError, TypeError, AttributeError, ValueError, RecursionError) as exc:
                raise ValueError(
                    f"Unreadable recovery record {path.name}. Keep the backup and inspect it "
                    "before starting another cleanup.") from exc
        return sorted(records, key=lambda rec: rec.created, reverse=True)
