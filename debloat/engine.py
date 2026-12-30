"""Plan, confirm, execute and undo cleanup without GUI or platform imports.

Adapters own live device evidence. They must recheck ownership before mutation,
verify effects on return and raise on uncertainty. Plans contain only immutable
values. Each write is preceded by a durable recovery entry.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Callable, Protocol

from .journal import Journal, Record, Step
from .model import CATALOG, LAUNCHER3, Package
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
    package_issue: str = ""


class Session(Protocol):
    def check(self, profile: Profile | None) -> Readiness: ...
    def package(self, package: Package, profile: Profile) -> dict: ...
    def home(self, removing: tuple[str, ...], local_apk: str, *, auto_kiss: bool,
             disable_launcher3: bool, progress: Callable[[str], None]) -> Step | None: ...
    def folder(self, name: str, restrict: bool) -> dict: ...
    def apply(self, step: Step, operation: str, *, local_apk: str = "",
              progress: Callable[[str], None] | None = None) -> str:
        """Return a verification warning, or an empty string for verified success."""
        ...
    def review_preparation(self, step: Step, affected: tuple[str, ...]) -> tuple[Step, tuple[str, ...]]: ...
    def restore(self, step: Step, operation: str) -> str | None: ...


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
    recovery_access: Readiness | None = None
    home_issue: str = ""
    package_issue: str = ""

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
    # Outstanding preparation is a separate recovery obligation. Even a failed
    # guest restore must not strand temporary ADB or Native Root settings.
    settings: tuple[Item, ...] = ()

    @property
    def selected(self) -> tuple[str, ...]:
        return tuple(item.instance.key for item in self.items)

    @property
    def actionable(self) -> bool:
        return any(item.ready for item in self.items) or (
            self.recovery and any(item.ready for item in self.settings))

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


def _verified_message(step: Step) -> str:
    if step.kind == "home":
        result = f"Verified {step.target} as the default and foreground Home app."
        if "launcher3" in step.snapshot():
            result += " Launcher 3 is disabled for user 0. Its APK and data are intact."
        return result
    if step.kind == "shutdown":
        return "Verified that the selected player stopped."
    if step.kind == "folder" and step.snapshot().get("restrict"):
        if step.snapshot().get("state", {}).get("guard"):
            return f"Verified the {step.target} write restriction and its zero-byte guard file."
        return f"Verified {step.target} is empty and write-restricted."
    return f"Verified {step.target}."


def _home_step(step: Step) -> bool:
    return step.kind == "home" or step.kind == "package" and CATALOG[step.target].home


def _without_home(item: Item) -> Item:
    steps = tuple(step for step in item.steps if not _home_step(step))
    if not any(step.kind != "shutdown" for step in steps):
        steps = ()
    return replace(item, steps=steps, home_issue="")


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
        stock_system_app = False
        home_issue = ""
        if check.package_issue:
            skipped.append(check.package_issue)
        for name, package in CATALOG.items():
            if name in profile.allowlist or name in profile.excluded:
                skipped.append(f"{name} is preserved by this profile.")
                continue
            if check.package_issue or not profile.guest or name not in profile.selected:
                continue
            progress(f"Checking {package.label} on {instance.label}")
            snapshot = session.package(package, profile)
            status = snapshot["status"]
            if status in ("missing", "protected", "unchanged"):
                if name == LAUNCHER3 and status == "protected" and not snapshot.get("unsafe"):
                    facts = snapshot.get("facts", {})
                    stock_system_app = all(facts.get(key) for key in (
                        "pm_supported", "user0_exists", "current_user0", "installed", "system"
                    )) and not facts.get("shared_uid")
                skipped.append(f"{name}. {snapshot['reason']}")
                continue
            if status == "orphan":
                issue = f"{name}. {snapshot['reason']} Registration needs review."
                if package.home:
                    skipped.append(issue)
                    continue
                raise RuntimeError(issue)
            if status != "ready" or not snapshot["paths"]:
                raise RuntimeError(f"Could not verify the selected files for {name}.")
            detail = f"Force-stop {name}, then back up and remove these files\n" + "\n".join(snapshot["paths"])
            if package.sensitive:
                detail += "\nThis may affect sign-in or purchases."
            (homes if package.home else steps).append(Step.create("package", name, snapshot, detail))
        # Some builds reclaim Home on every boot. The Android user setting is
        # independent of root and leaves the verified system APK intact.
        disable_launcher3 = bool((check.package_issue or stock_system_app)
                                 and profile.apk and LAUNCHER3 in profile.selected
                                 and (profile.automatic_kiss or local_apk))
        if homes or profile.automatic_kiss or (disable_launcher3 and local_apk):
            progress(f"Checking the default Home app on {instance.label}")
            try:
                switch = session.home(tuple(step.target for step in homes), local_apk,
                                      auto_kiss=profile.automatic_kiss and not local_apk,
                                      disable_launcher3=disable_launcher3, progress=progress)
                if homes and not switch:
                    raise RuntimeError("A working replacement Home could not be verified.")
                if switch:
                    if switch.kind != "home":
                        raise RuntimeError("Invalid Home replacement plan.")
                    # Journal the complete Home group first so its rollback can
                    # never reverse unrelated packages or folders.
                    steps = [switch, *homes, *steps]
                else:
                    skipped.append("The current Home is usable. No launcher change is needed.")
            except (OSError, RuntimeError, ValueError) as exc:
                home_issue = f"Launcher changes skipped. {_error(exc)}"
                if homes:
                    skipped.append("Preserved Home packages: " + ", ".join(s.target for s in homes))

        folders = []
        for name in profile.folders:
            progress(f"Checking {name} on {instance.label}")
            snapshot = session.folder(name, profile.restrict)
            if not snapshot["exists"]:
                skipped.append(f"{name} is absent.")
            elif snapshot["empty"] and (not profile.restrict or snapshot["restricted"]):
                skipped.append(f"{name} already matches the requested state.")
            elif snapshot.get("supported") is not True:
                reason = {
                    "extended_acl": "An extended access control list cannot be preserved safely.",
                    "explicit_acl": "Custom folder permissions cannot be copied safely.",
                    "null_dacl": "The folder lacks a permissions list.",
                    "acl_inspection_failed": "The folder permissions could not be inspected.",
                }.get(snapshot.get("support_reason"), "The folder permissions could not be verified.")
                raise RuntimeError(f"{name}. {reason} Exclude this folder to continue.")
            else:
                detail = f"Back up and empty {name}"
                if profile.restrict:
                    detail += " and restrict writes and deletion. This may prevent BlueStacks updates." if (
                        snapshot.get("permissions", {}).get("adapter") == "windows-acl-v1"
                    ) else " and restrict writes. This may prevent BlueStacks updates."
                    if snapshot.get("guard"):
                        detail += (" Keep a zero-byte, read-only guard file in Flyers to protect "
                                   "the folder on startup. Restore removes this file.")
                folders.append(Step.create("folder", name, {
                    "state": snapshot, "restrict": profile.restrict,
                }, detail))
        if check.running and (folders or any(s.kind == "package" for s in steps)):
            steps.append(Step.create("shutdown", instance.key, {"device": check.device},
                                     "Shut down this instance and verify that it stopped."))
        steps.extend(folders)
        blocked = (home_issue or check.package_issue) if not steps else ""
        return Item(instance, tuple(steps), check.details, tuple(skipped), blocked=blocked,
                    affected=(instance.key,), device=check.device,
                    home_issue=home_issue, package_issue=check.package_issue)

    def preview(self, selected: tuple[str, ...], profile: Profile | None,
                local_apk: str = "", progress: Progress = _quiet) -> Plan:
        """A null profile requests recovery of the latest backup per selected instance."""
        if not selected or len(set(selected)) != len(selected):
            raise ValueError("Select at least one distinct instance.")
        if profile and not (profile.guest or profile.folders):
            raise ValueError("Select a package operation or a promotional folder.")
        records = self.journal.records()
        current = self.platform.discover()
        settings = tuple(self._settings_item(r, current, selected, profile is None)
                         for r in records if set(r.affected).intersection(selected)
                         and (r.state == "prepared" or (profile is None and r.pending
                              and len(r.steps) == 1 and r.steps[0].kind == "prepare")))
        items = []
        for key in selected:
            instance = current.get(key, Instance(key, key, ""))
            progress(f"Checking {instance.label}")
            try:
                if not instance.identity or instance.key != key:
                    raise RuntimeError("Instance unavailable. Refresh the instance list.")
                temporary = tuple(it for it in settings if key in it.affected)
                if any(it.blocked for it in temporary):
                    raise RuntimeError(next(it.blocked for it in temporary if it.blocked))
                relevant = [r for r in records if key in r.affected and r.state != "restored"
                            and all(it.recovery != r.operation for it in temporary)]
                pending = next((r for r in relevant if r.pending), None)
                if profile is None:
                    # Undo a suspended preparation without touching older,
                    # completed work. A newer interrupted cleanup comes first.
                    previous = pending or (None if temporary else next(iter(relevant), None))
                    if not previous:
                        note = "Restore temporary settings below." if temporary else "No active backup."
                        items.append(Item(instance, skipped=(note,)))
                    elif previous.instance != key:
                        items.append(Item(instance, skipped=(
                            f"Shared recovery is managed with {previous.instance}.",)))
                        if previous.instance not in selected:
                            items[-1] = replace(items[-1], blocked=f"Also select {previous.instance}.")
                    elif previous.identity != instance.identity:
                        raise RuntimeError("Backup belongs to a different instance.")
                    else:
                        items.append(self._recovery_item(instance, previous))
                elif pending:
                    raise RuntimeError("An interrupted operation needs recovery first.")
                else:
                    item = self._inspect(instance, profile, local_apk, progress)
                    if temporary:
                        if item.preparation:
                            raise RuntimeError("Restore the previous preparation before continuing.")
                        item = replace(item, temporary=tuple(it.recovery for it in temporary),
                                       checks=item.checks + ("Restore temporary settings after cleanup.",))
                    items.append(item)
            except Exception as exc:
                items.append(Item(instance, blocked=_error(exc)))
        return Plan(self._guard_scope(items), profile, local_apk, settings)

    def _settings_item(self, record: Record, current: dict[str, Instance],
                       selected: tuple[str, ...], recovery: bool) -> Item:
        instance = current.get(record.instance, Instance(record.instance, record.instance, ""))
        scope = record.affected
        try:
            if instance.identity != record.identity:
                raise RuntimeError("Cannot verify the instance that prepared these settings.")
            if len(record.steps) != 1 or record.steps[0].kind != "prepare":
                raise RuntimeError("Invalid temporary settings record.")
            step, scope = self.platform.open(instance).review_preparation(record.steps[0], scope)
            if not recovery and (step != record.steps[0] or scope != record.affected):
                raise RuntimeError("Shared settings changed. Use Restore backup to review their new scope.")
            missing = [key for key in scope if key not in selected]
            if missing:
                raise RuntimeError("Also select " + ", ".join(missing) + " to restore temporary settings.")
            return Item(instance, (step,), affected=scope, recovery=record.operation)
        except Exception as exc:
            return Item(instance, affected=scope, recovery=record.operation, blocked=_error(exc))

    def _recovery_item(self, instance: Instance, record: Record) -> Item:
        steps = tuple(reversed(record.steps))
        scope = record.affected
        access = None
        details = (f"Restore the backup from {record.created}.",)
        if any(step.kind in ("home", "package") for step in steps):
            access = self.platform.open(instance).check(None)
            if access.running and any(step.kind == "folder" for step in steps):
                raise RuntimeError("Close this player before restoring its promotional folders.")
            details += access.details
            if access.prepare:
                if access.prepare.kind != "prepare" or instance.key not in access.affected:
                    raise RuntimeError("Cannot verify the recovery preparation scope.")
                scope = tuple(dict.fromkeys(scope + access.affected))
                details += ("Android recovery needs preparation. " + access.prepare.detail,
                            "Undo temporary preparation when recovery ends.")
        return Item(instance, steps, details, recovery=record.operation, affected=scope,
                    recovery_access=access)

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
                conflicts = [k for k in it.affected if k in by_key and it.preparation
                             and by_key[k].preparation and it.steps != by_key[k].steps]
                if conflicts:
                    by_key[key] = replace(it, blocked="The shared preparation scope is inconsistent.")
                    changed = True
                    continue
                if missing or failed:
                    reason = ("Also select " + ", ".join(missing) if missing else
                              "Blocked by " + ", ".join(failed))
                    by_key[key] = replace(it, blocked=reason + " for this shared change.")
                    changed = True
        return tuple(by_key.values())

    def _restore(self, record: Record, progress: Progress, access: Readiness | None = None,
                 reviewed_preparation: Step | None = None) -> tuple[str, ...]:
        current = self.platform.discover().get(record.instance)
        if not current or current.identity != record.identity:
            raise RuntimeError("Cannot restore to a different or missing instance.")
        session = self.platform.open(current)
        if access and session.check(None) != access:
            raise RuntimeError("Recovery readiness changed. Review a fresh preview.")
        record.state = "recovering"
        self.journal.save(record)
        # Host folders must be restored while stopped. Only start the reviewed
        # Android instance once recovery actually reaches a guest step.
        temporary = None
        notes = []
        try:
            for step in reversed(record.steps):
                if access and access.prepare and step.kind in ("home", "package"):
                    if session.check(None) != access:
                        raise RuntimeError("Recovery readiness changed before Android startup.")
                    preparation = Record.start(current.key, current.identity, access.affected)
                    preparation.steps.append(access.prepare)
                    self.journal.save(preparation)
                    temporary = preparation
                    progress(f"Preparing {current.label} for recovery")
                    session.apply(access.prepare, preparation.operation)
                    # Resolve the subject's own transport after preparation.
                    session = self.platform.open(current)
                    access = None
                progress(f"Restoring {step.target} on {current.label}")
                notice = session.restore(reviewed_preparation or step, record.operation)
                if notice:
                    notes.append(notice)
        finally:
            if temporary:
                self._restore(temporary, progress)
        record.state = "restored"
        self.journal.save(record)
        return tuple(notes)

    def _run(self, item: Item, profile: Profile, progress: Progress, local_apk: str) -> Outcome:
        target = item.instance
        messages = list(item.skipped)
        record = Record.start(target.key, target.identity, item.affected)
        warnings = [message for message in (item.home_issue, item.package_issue) if message]
        home_failed = False
        try:
            session = self.platform.open(target)
            check = session.check(profile)
            if (check.device != item.device or check.details != (item.checks[:-1] if item.temporary else item.checks)
                    or check.prepare != (item.steps[0] if item.preparation else None)
                    or (item.preparation and check.affected != item.affected)):
                raise RuntimeError("Readiness changed. Review a fresh preview.")
            for step in item.steps:
                if home_failed and (_home_step(step) or (
                        step.kind == "shutdown" and not _without_home(item).steps)):
                    continue
                progress(f"{step.detail.splitlines()[0]} ({target.label})")
                record.steps.append(step)
                try:
                    self.journal.save(record)
                except Exception:
                    record.steps.pop()
                    raise
                try:
                    if step.kind == "home":
                        warning = session.apply(step, record.operation, local_apk=local_apk, progress=progress)
                        if warning:
                            raise RuntimeError(warning)
                    else:
                        warning = session.apply(step, record.operation)
                except Exception as exc:
                    if not _home_step(step) or not all(_home_step(s) for s in record.steps):
                        raise
                    # The original launcher must be safe before independent
                    # work resumes. If rollback is inconclusive, leave the
                    # pending record intact for explicit recovery.
                    issue = f"Launcher changes stopped. {_error(exc)}"
                    try:
                        retained = self._restore(record, progress)
                    except Exception as failure:
                        return Outcome(target.key, target.label, "Failed", tuple(
                            list(item.skipped) + [issue, f"Home recovery required. {_error(failure)}"]))
                    messages = list(item.skipped) + list(retained or ("Restored and verified the previous Home.",))
                    warnings.append(issue)
                    home_failed = True
                    record = Record.start(target.key, target.identity, item.affected)
                    continue
                if warning:
                    warnings.append(warning)
                else:
                    messages.append(_verified_message(step))
            if record.steps:
                record.state = "prepared" if item.preparation else "complete"
                self.journal.save(record)
            status = "Incomplete" if warnings else "Prepared" if item.preparation else "Completed"
            return Outcome(target.key, target.label, status, tuple(dict.fromkeys(messages + warnings)))
        except Exception as exc:
            messages.append(_error(exc))
            if record.steps:
                try:
                    retained = self._restore(record, progress)
                    messages.extend(retained or ("Previous state restored and verified.",))
                except Exception as failure:
                    messages.append(f"Recovery required. {_error(failure)}")
            return Outcome(target.key, target.label, "Failed", tuple(messages))

    def cancel_preparation(self, selected: tuple[str, ...], progress: Progress = _quiet) -> Report:
        """Undo only approved temporary changes, never an earlier completed cleanup."""
        results = []
        for record in self.journal.records():
            if record.state != "prepared" or not set(record.affected).issubset(selected):
                continue
            try:
                self._restore(record, progress)
                status = "Restored"
                message = "Preparation canceled. Temporary settings restored and verified."
            except Exception as exc:
                status = "Failed"
                message = f"Settings need recovery. {_error(exc)}"
            results.extend(Outcome(key, key, status, (message,)) for key in record.affected)
        return Report(tuple(results))

    def execute(self, plan: Plan, progress: Progress = _quiet) -> Report:
        """Execute only the confirmed immutable preview, never a newly discovered action."""
        fresh = self.preview(plan.selected, plan.profile, plan.local_apk, progress)
        checked = []
        changed_scope = {key for it in set(plan.settings).symmetric_difference(fresh.settings)
                         for key in it.affected}
        for previous, current in zip(plan.items, fresh.items):
            if (not plan.recovery and previous.ready and not current.blocked
                    and current.instance.key not in changed_scope and previous != current
                    and not previous.preparation
                    and (previous.home_issue or current.home_issue)):
                # A launcher's availability can change while the dialog is
                # open. Keep only the identical, already approved independent
                # steps, never add a new download or a newly eligible removal.
                old, new = _without_home(previous), _without_home(current)
                if replace(old, skipped=()) == replace(new, skipped=()):
                    issue = current.home_issue or "Home readiness changed. Preview again to change the launcher."
                    current = replace(new, home_issue=issue)
                    checked.append(current)
                    continue
            if previous != current or current.instance.key in changed_scope:
                current = replace(current, blocked="The preview changed. Review a fresh preview.")
            checked.append(current)
        items = self._guard_scope(checked)
        records = {r.operation: r for r in self.journal.records()}
        results = {}
        preparations = {}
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
                            or self._recovery_item(target, record) != item):
                        raise RuntimeError("The backup changed. Review recovery again.")
                    retained = self._restore(record, progress, item.recovery_access)
                    result = Outcome(target.key, target.label, "Home restored" if retained else "Restored",
                                     retained or ("Previous state restored and verified.",))
                except Exception as exc:
                    result = Outcome(target.key, target.label, "Failed",
                                     (f"Recovery required. {_error(exc)}",))
            elif item.preparation and item.steps[0] in preparations:
                shared = preparations[item.steps[0]]
                result = replace(shared, key=target.key, label=target.label)
            else:
                result = self._run(item, plan.profile, progress, plan.local_apk)
                if item.preparation:
                    preparations[item.steps[0]] = result
            if result.status in ("Blocked", "Failed", "Incomplete"):
                failed.add(target.key)
            results[target.key] = result
        # Only finalize the settings in the confirmed preview, never a new
        # preparation that appeared while the dialog was open.
        for item in plan.settings:
            if not item.ready or item not in fresh.settings or changed_scope.intersection(item.affected):
                continue
            try:
                record = records[item.recovery]
                if self._settings_item(record, self.platform.discover(), plan.selected, plan.recovery) != item:
                    raise RuntimeError("The temporary settings changed. Review recovery again.")
                self._restore(record, progress, reviewed_preparation=item.steps[0])
                note = "Temporary settings restored and verified."
                failed_restore = False
            except Exception as exc:
                note = f"Settings need recovery. {_error(exc)}"
                failed_restore = True
            for key in item.affected:
                result = results[key]
                status = "Failed" if failed_restore else result.status
                if plan.recovery and status == "Skipped":
                    results[key] = replace(result, status="Restored", messages=(note,))
                else:
                    results[key] = replace(result, status=status, messages=result.messages + (note,))
        return Report(tuple(results[key] for key in plan.selected))
