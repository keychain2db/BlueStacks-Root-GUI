"""Plan, confirm, execute and undo cleanup without GUI or platform imports.

Adapters own live device evidence. They must recheck ownership before mutation,
verify effects on return and raise on uncertainty. Plans contain only immutable
values. Each write is preceded by a durable recovery entry.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Callable, Protocol

from .journal import Journal, Record, Step
from .model import CATALOG, Package
from .profiles import Profile


@dataclass(frozen=True)
class Instance:
    key: str
    label: str
    identity: str


@dataclass(frozen=True)
class Readiness:
    details: tuple[str, ...]
    running: bool
    device: str = ""
    prepare: Step | None = None
    affected: tuple[str, ...] = ()


class Session(Protocol):
    def check(self, profile: Profile) -> Readiness: ...
    def package(self, package: Package, profile: Profile) -> dict: ...
    def home(self, removing: tuple[str, ...], local_apk: str) -> Step: ...
    def folder(self, name: str, restrict: bool) -> dict: ...
    def apply(self, step: Step, operation: str) -> str:
        """Return a verification warning, or an empty string for verified success."""
        ...
    def restore(self, step: Step, operation: str) -> None: ...


class Platform(Protocol):
    def discover(self) -> dict[str, Instance]: ...
    def open(self, instance: Instance) -> Session: ...


@dataclass(frozen=True)
class Item:
    instance: Instance
    steps: tuple[Step, ...] = ()
    checks: tuple[str, ...] = ()
    skipped: tuple[str, ...] = ()
    blocked: str = ""
    affected: tuple[str, ...] = ()
    recovery: str = ""
    temporary: tuple[str, ...] = ()
    device: str = ""

    @property
    def ready(self) -> bool:
        return bool(self.steps) and not self.blocked

    @property
    def preparation(self) -> bool:
        return bool(self.steps) and self.steps[0].kind == "prepare" and not self.recovery


@dataclass(frozen=True)
class Plan:
    items: tuple[Item, ...]
    profile: Profile | None
    local_apk: str = ""

    @property
    def selected(self) -> tuple[str, ...]:
        return tuple(item.instance.key for item in self.items)

    @property
    def actionable(self) -> bool:
        return any(item.ready for item in self.items)

    @property
    def recovery(self) -> bool:
        return self.profile is None


@dataclass(frozen=True)
class Outcome:
    key: str
    label: str
    status: str
    messages: tuple[str, ...]


@dataclass(frozen=True)
class Report:
    results: tuple[Outcome, ...]

    @property
    def retry(self) -> tuple[str, ...]:
        return tuple(r.key for r in self.results if r.status in ("Failed", "Blocked", "Incomplete"))

    @property
    def prepared(self) -> tuple[str, ...]:
        return tuple(r.key for r in self.results if r.status == "Prepared")

    @property
    def complete(self) -> bool:
        return bool(self.results) and not self.retry and not self.prepared


Progress = Callable[[str], None]


def _quiet(message: str) -> None:
    pass


def _error(exc: Exception) -> str:
    if isinstance(exc, PermissionError):
        return "Permission denied. Check access before trying again."
    if isinstance(exc, (RuntimeError, ValueError, TimeoutError)) and str(exc):
        return str(exc)
    return f"Could not verify this operation ({type(exc).__name__})."


class Engine:
    def __init__(self, platform: Platform, journal: Journal):
        self.platform = platform
        self.journal = journal

    def _inspect(self, instance: Instance, profile: Profile, local_apk: str,
                 progress: Progress) -> Item:
        session = self.platform.open(instance)
        check = session.check(profile)
        if check.prepare:
            if check.prepare.kind != "prepare" or instance.key not in check.affected:
                raise RuntimeError("Cannot establish which instances need preparation.")
            return Item(instance, (check.prepare,), check.details, affected=check.affected)

        steps, skipped, homes = [], [], []
        for name, package in CATALOG.items():
            if name in profile.allowlist or name in profile.excluded:
                skipped.append(f"{name} is preserved by this profile.")
                continue
            if not profile.guest or name not in profile.selected:
                continue
            progress(f"Checking {instance.label} — {package.label}")
            snapshot = session.package(package, profile)
            status = snapshot["status"]
            if status in ("missing", "protected", "unchanged"):
                skipped.append(f"{name} — {snapshot['reason']}")
                continue
            if status == "orphan":
                raise RuntimeError(f"{name} — {snapshot['reason']} Registration needs review.")
            if status != "ready" or not snapshot["paths"]:
                raise RuntimeError(f"Could not verify the selected files for {name}.")
            if package.home:
                homes.append(name)
            detail = f"Back up and remove {name} files\n" + "\n".join(snapshot["paths"])
            if package.sensitive:
                detail += "\nThis may affect sign-in or purchases."
            steps.append(Step.create("package", name, snapshot, detail))
        if homes:
            steps.insert(0, session.home(tuple(homes), local_apk))

        folders = []
        for name in profile.folders:
            snapshot = session.folder(name, profile.restrict)
            if not snapshot["exists"]:
                skipped.append(f"{name} is absent.")
            elif snapshot["empty"] and (not profile.restrict or snapshot["restricted"]):
                skipped.append(f"{name} already matches the requested state.")
            else:
                detail = f"Back up and empty {name}"
                if profile.restrict:
                    detail += " and restrict writes. This may prevent BlueStacks updates."
                folders.append(Step.create("folder", name, {
                    "state": snapshot, "restrict": profile.restrict,
                }, detail))
        if check.running and (steps or folders):
            steps.append(Step.create("shutdown", instance.key, {"device": check.device},
                                     "Shut down this instance and verify that it stopped."))
        steps.extend(folders)
        return Item(instance, tuple(steps), check.details, tuple(skipped),
                    affected=(instance.key,), device=check.device)

    def preview(self, selected: tuple[str, ...], profile: Profile | None,
                local_apk: str = "", progress: Progress = _quiet) -> Plan:
        """A null profile requests recovery of the latest backup per selected instance."""
        if not selected or len(set(selected)) != len(selected):
            raise ValueError("Select at least one distinct instance.")
        if profile and not (profile.guest or profile.folders):
            raise ValueError("Select a package operation or a promotional folder.")
        records = self.journal.records()
        current = self.platform.discover()
        items = []
        for key in selected:
            instance = current.get(key, Instance(key, key, ""))
            progress(f"Checking {instance.label}")
            try:
                if not instance.identity or instance.key != key:
                    raise RuntimeError("Instance unavailable. Refresh the instance list.")
                relevant = [r for r in records if key in r.affected and r.state != "restored"]
                pending = next((r for r in relevant if r.pending), None)
                if profile is None:
                    previous = pending or next((r for r in relevant if r.state == "prepared"), None)
                    previous = previous or next(iter(relevant), None)
                    if not previous:
                        items.append(Item(instance, skipped=("No active backup.",)))
                    elif previous.instance != key:
                        items.append(Item(instance, skipped=(
                            f"Shared recovery is managed with {previous.instance}.",)))
                        if previous.instance not in selected:
                            items[-1] = replace(items[-1], blocked=f"Also select {previous.instance}.")
                    elif previous.identity != instance.identity:
                        raise RuntimeError("Backup belongs to a different instance.")
                    else:
                        items.append(Item(instance, tuple(reversed(previous.steps)),
                                          (f"Restore the backup from {previous.created}.",),
                                          recovery=previous.operation, affected=previous.affected))
                elif pending:
                    raise RuntimeError("An interrupted operation needs recovery first.")
                else:
                    item = self._inspect(instance, profile, local_apk, progress)
                    temporary = [r for r in relevant if r.state == "prepared"]
                    if temporary:
                        scope = tuple(dict.fromkeys(k for r in temporary for k in r.affected))
                        if not set(scope).issubset(selected) or item.preparation:
                            raise RuntimeError("Restore the previous preparation before continuing.")
                        item = replace(item, temporary=tuple(r.operation for r in temporary),
                                       checks=item.checks + ("Restore temporary settings after cleanup.",))
                    items.append(item)
            except Exception as exc:
                items.append(Item(instance, blocked=_error(exc)))
        return Plan(self._guard_scope(items), profile, local_apk)

    @staticmethod
    def _guard_scope(items: list[Item]) -> tuple[Item, ...]:
        """Selection is never widened. Resolve transitive dependencies to a fixed point."""
        by_key = {it.instance.key: it for it in items}
        changed = True
        while changed:
            changed = False
            for key, it in by_key.items():
                if it.blocked:
                    continue
                missing = [k for k in it.affected if k not in by_key]
                failed = [k for k in it.affected if k in by_key and by_key[k].blocked]
                if missing or failed:
                    reason = ("Also select " + ", ".join(missing) if missing else
                              "Blocked by " + ", ".join(failed))
                    by_key[key] = replace(it, blocked=reason + " for this shared change.")
                    changed = True
        return tuple(by_key.values())

    def _restore(self, record: Record, progress: Progress) -> None:
        current = self.platform.discover().get(record.instance)
        if not current or current.identity != record.identity:
            raise RuntimeError("Cannot restore to a different or missing instance.")
        session = self.platform.open(current)
        record.state = "recovering"
        self.journal.save(record)
        # Each undo is idempotent, including a step interrupted before its first write.
        for step in reversed(record.steps):
            progress(f"Restoring {current.label} — {step.target}")
            session.restore(step, record.operation)
        record.state = "restored"
        self.journal.save(record)

    def _run(self, item: Item, profile: Profile, progress: Progress) -> Outcome:
        target = item.instance
        messages = list(item.skipped)
        record = Record.start(target.key, target.identity, item.affected)
        warnings = []
        try:
            session = self.platform.open(target)
            check = session.check(profile)
            if (check.device != item.device or check.details != (item.checks[:-1] if item.temporary else item.checks)
                    or check.prepare != (item.steps[0] if item.preparation else None)
                    or (item.preparation and check.affected != item.affected)):
                raise RuntimeError("Readiness changed. Review a fresh preview.")
            for step in item.steps:
                progress(f"{target.label} — {step.detail.splitlines()[0]}")
                record.steps.append(step)
                try:
                    self.journal.save(record)
                except Exception:
                    record.steps.pop()
                    raise
                warning = session.apply(step, record.operation)
                if warning:
                    warnings.append(warning)
                else:
                    messages.append(f"Verified {step.target}.")
            record.state = "prepared" if item.preparation else "complete"
            self.journal.save(record)
            status = "Incomplete" if warnings else "Prepared" if item.preparation else "Completed"
            return Outcome(target.key, target.label, status, tuple(messages + warnings))
        except Exception as exc:
            messages.append(_error(exc))
            if record.steps:
                try:
                    self._restore(record, progress)
                    messages.append("Previous state restored and verified.")
                except Exception as failure:
                    messages.append(f"Recovery required. {_error(failure)}")
            return Outcome(target.key, target.label, "Failed", tuple(messages))

    def execute(self, plan: Plan, progress: Progress = _quiet) -> Report:
        """Execute only the confirmed immutable preview, never a newly discovered action."""
        fresh = self.preview(plan.selected, plan.profile, plan.local_apk, progress)
        checked = []
        for previous, current in zip(plan.items, fresh.items):
            if previous != current:
                current = replace(current, blocked="The preview changed. Review a fresh preview.")
            checked.append(current)
        items = self._guard_scope(checked)
        records = {r.operation: r for r in self.journal.records()}
        results = {}
        failed = {it.instance.key for it in items if it.blocked}
        # A shared change may depend on a preceding independent backup or cleanup.
        for item in sorted(items, key=lambda it: len(it.affected)):
            target = item.instance
            reason = item.blocked
            dependencies = failed.intersection(item.affected)
            if not reason and dependencies:
                reason = "Blocked by " + ", ".join(sorted(dependencies)) + "."
            if reason or not item.steps:
                status = "Blocked" if reason else "Skipped"
                messages = (reason,) if reason else item.skipped or ("No changes needed.",)
                result = Outcome(target.key, target.label, status, messages)
            elif plan.recovery:
                try:
                    record = records[item.recovery]
                    if (record.instance != target.key or record.identity != target.identity
                            or record.affected != item.affected
                            or tuple(reversed(record.steps)) != item.steps):
                        raise RuntimeError("The backup changed. Review recovery again.")
                    self._restore(record, progress)
                    result = Outcome(target.key, target.label, "Restored",
                                     ("Previous state restored and verified.",))
                except Exception as exc:
                    result = Outcome(target.key, target.label, "Failed",
                                     (f"Recovery required. {_error(exc)}",))
            else:
                result = self._run(item, plan.profile, progress)
            if result.status in ("Blocked", "Failed", "Incomplete"):
                failed.add(target.key)
            results[target.key] = result
        if not plan.recovery:
            # Never strand settings because a later check, backup or removal failed.
            for record in records.values():
                if record.state != "prepared" or not set(record.affected).issubset(plan.selected):
                    continue
                try:
                    self._restore(record, progress)
                    note = "Temporary settings restored and verified."
                    failed_restore = False
                except Exception as exc:
                    note = f"Settings need recovery. {_error(exc)}"
                    failed_restore = True
                for key in record.affected:
                    result = results[key]
                    results[key] = replace(result, messages=result.messages + (note,),
                                           status="Failed" if failed_restore else result.status)
        return Report(tuple(results[key] for key in plan.selected))
