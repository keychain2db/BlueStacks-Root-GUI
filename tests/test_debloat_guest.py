"""Synthetic guest adapter contract and recovery tests; no Android device is used."""
from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import pytest

from debloat.guest import GuestPackages, _FACTS
from debloat.model import CATALOG, Package


_OPERATION = "a" * 32
_TREE = hashlib.sha256(b"tree").hexdigest()
_QUERY_REPORT_COMPLETE = "\n".join((
    "Queries:",
    "  system apps queryable:",
    "  queries via forceQueryable:",
    "  queries via package name:",
    "  queries via component:",
    "  queryable via interaction:",
    "  User 0:",
    "  queryable via uses-library:",
))


def _record(package, category="apk", path=None):
    if path is None:
        path = package.directory + "/base.apk" if category == "apk" else f"/data/app-lib/{package.name}"
    return {
        "category": category,
        "path": path,
        "kind": "directory",
        "mode": "755",
        "uid": "0",
        "gid": "0",
        "size": "4",
        "mtime": "123",
        "inode": "456",
        "tree": _TREE,
    }


def _probe(package, selection=None, facts=None, records=None, sources=None):
    selection = selection or {"apk": True, "compiled": False, "data": False}
    baseline = {
        "pm_supported": True,
        "user0_exists": True,
        "current_user0": True,
        "package_info_supported": True,
        "installed": True,
        "registered": True,
        "system": False,
        "shared_uid": False,
        "role_supported": True,
        "role_reference": False,
        "account_supported": True,
        "account_reference": False,
        "service_supported": True,
        "service_reference": False,
        "consumer_scan_supported": True,
        "consumer_reference": False,
        "authenticator_declared": False,
        "billing_declared": False,
        "version": "1",
        "uid": "10123",
    }
    baseline.update(facts or {})
    if records is None:
        records = []
        if selection["apk"]:
            records.append(_record(package))
        if selection["compiled"]:
            records.append(_record(package, "compiled"))
        if selection["data"]:
            records.append(_record(package, "data", f"/data/user/0/{package.name}"))
    if sources is None:
        sources = [{
            "path": package.directory + "/base.apk",
            "present": True,
            "safe": True,
        }] if baseline["installed"] else []
    lines = [
        "BLUESTACKS_GUEST_PROBE_V1",
        "STATE_BEGIN",
        "SELECTION\t" + "\t".join("1" if selection[key] else "0" for key in ("apk", "compiled", "data")),
    ]
    for key in _FACTS:
        value = baseline[key]
        lines.append(f"FACT\t{key}\t{int(value) if type(value) is bool else value}")
    for source in sources:
        lines.append(
            f"SOURCE\t{source['path']}\t{int(source['present'])}\t{int(source['safe'])}"
        )
    for item in records:
        lines.append(
            "PATH\t" + "\t".join((
                item["category"], item["path"], item["kind"], item["mode"],
                item["uid"], item["gid"], item["size"], item["mtime"],
                item["inode"], item["tree"],
            ))
        )
    lines.append("STATE_END")
    return "\n".join(lines)


class ScriptedShell:
    def __init__(self, probe_text, replies=()):
        self.probe_text = probe_text
        self.replies = list(replies)
        self.scripts = []

    def __call__(self, script):
        self.scripts.append(script)
        if "# BLUESTACKS_GUEST:inspect:v1" in script:
            return self.probe_text
        if self.replies:
            return self.replies.pop(0)
        return ""


def test_catalog_packages_inspect_without_ambient_paths():
    for package in CATALOG.values():
        shell = ScriptedShell(_probe(package))
        snapshot = GuestPackages(shell).inspect(package, apk=True, compiled=False, data=False)
        assert snapshot["status"] == "ready"
        assert snapshot["package"] == package.name
        assert all(Path(path).parent.as_posix() == package.directory for path in snapshot["paths"])
        assert all(path.endswith(".apk") for path in snapshot["paths"])
        assert json.loads(json.dumps(snapshot))["fingerprint"] == snapshot["fingerprint"]
        assert package.directory in shell.scripts[0]
        assert shell.scripts[0].count("pm list users") == 1
        needs_scan = package.group in ("Billing", "Accounts") or package.name == "gg.now.ads.service"
        assert ("dumpsys package queries" in shell.scripts[0]) is needs_scan
        if needs_scan:
            assert shell.scripts[0].count("dumpsys package queries") == 1
            assert 'if [ "$provider_scan_eligible" = 1 ]; then' in shell.scripts[0]


def test_special_billing_directory_is_taken_from_catalog():
    package = CATALOG["gg.now.billing.service"]
    shell = ScriptedShell(_probe(package))
    GuestPackages(shell).inspect(package, apk=True, compiled=False, data=False)
    assert "/data/priv-downloads/now.gg.billing.service" in shell.scripts[0]
    assert "/data/priv-downloads/gg.now.billing.service" not in shell.scripts[0]


def test_no_selected_categories_is_a_noop_without_a_guest_call():
    shell = ScriptedShell("")
    snapshot = GuestPackages(shell).inspect(
        CATALOG["com.bluestacks.piggy"], apk=False, compiled=False, data=False
    )
    assert snapshot["status"] == "unchanged"
    assert snapshot["paths"] == []
    assert shell.scripts == []


@pytest.mark.parametrize("facts,expected", [
    ({"system": True}, "protected"),
    ({"shared_uid": True}, "protected"),
    ({"role_reference": True}, "protected"),
    ({"role_supported": False}, "protected"),
    ({"registered": True, "installed": False}, "protected"),
    ({"pm_supported": False}, "protected"),
    ({"package_info_supported": False}, "protected"),
    ({"user0_exists": False}, "protected"),
    ({"current_user0": False}, "protected"),
    ({"uid": "9999"}, "protected"),
    ({"version": "0"}, "protected"),
])
def test_untrusted_guest_evidence_protects_package(facts, expected):
    package = CATALOG["com.bluestacks.piggy"]
    snapshot = GuestPackages(ScriptedShell(_probe(package, facts=facts))).inspect(
        package, apk=True, compiled=False, data=False
    )
    assert snapshot["status"] == expected
    assert snapshot["reason"]


def test_foreign_package_manager_path_is_protected():
    package = CATALOG["com.bluestacks.piggy"]
    source = {"path": "/data/app/com.example.user/base.apk", "present": True, "safe": True}
    snapshot = GuestPackages(ScriptedShell(_probe(package, sources=[source]))).inspect(
        package, apk=True, compiled=False, data=False
    )
    assert snapshot["status"] == "protected"


def test_installed_package_without_a_usable_pm_path_is_incomplete():
    package = CATALOG["com.bluestacks.piggy"]
    probe = _probe(
        package,
        selection={"apk": False, "compiled": True, "data": False},
        records=[_record(package, "compiled")],
        sources=[],
    )
    snapshot = GuestPackages(ScriptedShell(probe)).inspect(
        package, apk=False, compiled=True, data=False
    )
    assert snapshot["status"] == "protected"
    assert "APK path" in snapshot["reason"]


def test_missing_orphan_and_unselected_data_are_distinct():
    package = CATALOG["com.bluestacks.piggy"]
    absent = _probe(package, facts={"installed": False, "registered": False, "package_info_supported": False},
                    records=[], sources=[])
    assert GuestPackages(ScriptedShell(absent)).inspect(
        package, apk=True, compiled=False, data=False
    )["status"] == "missing"

    stale_source = [{
        "path": package.directory + "/base.apk",
        "present": False,
        "safe": False,
    }]
    unlisted_with_path = _probe(
        package,
        facts={"installed": False, "registered": False, "package_info_supported": False},
        records=[],
        sources=stale_source,
    )
    assert GuestPackages(ScriptedShell(unlisted_with_path)).inspect(
        package, apk=True, compiled=False, data=False
    )["status"] == "protected"

    orphan = _probe(package, selection={"apk": False, "compiled": False, "data": True},
                    facts={"installed": False, "registered": False, "package_info_supported": False},
                    records=[_record(package, "data", f"/data/user/0/{package.name}")], sources=[])
    snapshot = GuestPackages(ScriptedShell(orphan)).inspect(
        package, apk=False, compiled=False, data=True
    )
    assert snapshot["status"] == "orphan"
    assert snapshot["paths"] == [f"/data/user/0/{package.name}"]

    # Data paths cannot enter a preview when the data choice is off.
    selected_apk = GuestPackages(ScriptedShell(_probe(package))).inspect(
        package, apk=True, compiled=False, data=False
    )
    assert all("/data/user/" not in path for path in selected_apk["paths"])


@pytest.mark.parametrize("package_name,facts", [
    ("gg.now.accounts", {"account_supported": False}),
    ("gg.now.accounts", {"account_supported": True, "account_reference": True}),
    ("gg.now.billing.service", {"service_supported": False}),
    ("gg.now.billing.service", {"service_supported": True, "service_reference": True}),
])
def test_account_and_billing_evidence_fails_closed(package_name, facts):
    package = CATALOG[package_name]
    snapshot = GuestPackages(ScriptedShell(_probe(package, facts=facts))).inspect(
        package, apk=True, compiled=False, data=False
    )
    assert snapshot["status"] == "protected"


@pytest.mark.parametrize("package_name,facts", [
    ("gg.now.accounts", {"authenticator_declared": True, "account_reference": False}),
    ("gg.now.billing.service", {"billing_declared": True, "service_reference": False}),
])
def test_inactive_but_declared_sensitive_components_stay_protected(package_name, facts):
    package = CATALOG[package_name]
    snapshot = GuestPackages(ScriptedShell(_probe(package, facts=facts))).inspect(
        package, apk=True, compiled=False, data=False
    )
    assert snapshot["status"] == "protected"


@pytest.mark.parametrize("package_name", [
    "gg.now.billing.service",
    "gg.now.accounts",
    "gg.now.ads.service",
])
@pytest.mark.parametrize("facts,reason_fragment", [
    ({"consumer_scan_supported": False}, "dormant consumers"),
    ({"consumer_scan_supported": True, "consumer_reference": True}, "references this provider"),
])
def test_dormant_consumer_references_and_unknown_declarations_protect_provider(
    package_name, facts, reason_fragment
):
    package = CATALOG[package_name]
    snapshot = GuestPackages(ScriptedShell(_probe(package, facts=facts))).inspect(
        package, apk=True, compiled=False, data=False
    )
    assert snapshot["status"] == "protected"
    assert reason_fragment in snapshot["reason"]


def test_other_android_users_are_rejected_from_snapshot():
    package = CATALOG["com.bluestacks.piggy"]
    record = _record(package, "data", f"/data/user/10/{package.name}")
    snapshot = GuestPackages(ScriptedShell(_probe(
        package,
        selection={"apk": False, "compiled": False, "data": True},
        records=[record],
    ))).inspect(package, apk=False, compiled=False, data=True)
    assert snapshot["status"] == "protected"


def test_private_data_requires_matching_package_manager_uid():
    package = CATALOG["com.bluestacks.piggy"]
    path = f"/data/user/0/{package.name}"
    mismatched = _record(package, "data", path)
    mismatched["uid"] = "0"
    probe = _probe(
        package,
        selection={"apk": False, "compiled": False, "data": True},
        records=[mismatched],
    )
    snapshot = GuestPackages(ScriptedShell(probe)).inspect(
        package, apk=False, compiled=False, data=True
    )
    assert snapshot["status"] == "protected"

    matched = dict(mismatched, uid="10123")
    probe = _probe(
        package,
        selection={"apk": False, "compiled": False, "data": True},
        records=[matched],
    )
    snapshot = GuestPackages(ScriptedShell(probe)).inspect(
        package, apk=False, compiled=False, data=True
    )
    assert snapshot["status"] == "ready"


def test_invalid_package_and_selection_are_rejected():
    package = CATALOG["com.bluestacks.piggy"]
    forged = Package(package.name, package.label, package.group, "/data/downloads/other")
    with pytest.raises(ValueError, match="allowlisted"):
        GuestPackages(ScriptedShell("")).inspect(forged, apk=True, compiled=False, data=False)
    with pytest.raises(ValueError, match="true or false"):
        GuestPackages(ScriptedShell("")).inspect(package, apk=1, compiled=False, data=False)


def test_snapshot_fingerprint_and_derived_paths_are_checked_before_mutation():
    package = CATALOG["com.bluestacks.piggy"]
    shell = ScriptedShell(_probe(package))
    snapshot = GuestPackages(shell).inspect(package, apk=True, compiled=False, data=False)
    snapshot["fingerprint"] = "0" * 64
    with pytest.raises(ValueError, match="fingerprint"):
        GuestPackages(shell).apply(package, snapshot, _OPERATION)
    assert len(shell.scripts) == 1

    snapshot = GuestPackages(ScriptedShell(_probe(package))).inspect(
        package, apk=True, compiled=False, data=False
    )
    snapshot["paths"] = ["/data/user/0/com.bluestacks.piggy"]
    with pytest.raises(ValueError, match="field paths"):
        GuestPackages(ScriptedShell("")).apply(package, snapshot, _OPERATION)


def test_apply_uses_only_snapshot_paths_and_private_reversible_quarantine():
    package = CATALOG["com.bluestacks.piggy"]
    shell = ScriptedShell(_probe(package), [f"APPLIED:{_OPERATION}"])
    guest = GuestPackages(shell)
    snapshot = guest.inspect(package, apk=True, compiled=False, data=False)
    guest.apply(package, snapshot, _OPERATION)
    script = shell.scripts[-1]
    assert 'am force-stop --user 0 "$pkg"' in script
    preflight = script.find("state=$(collect_state)")
    force_stop = script.find('am force-stop --user 0 "$pkg"')
    process_check = script.find("ps -A -o PID,NAME")
    postflight = script.rfind("state=$(collect_state)")
    assert 0 <= preflight < force_stop < process_check < postflight
    assert 'case "$process_name" in "$pkg"|"$pkg":*)' in script
    assert "PROCESS_REMAINS" in script
    assert "/data/local/tmp/.bluestacks-guest-quarantine/" + _OPERATION in script
    assert package.directory + "/base.apk" in script
    assert package.directory + "/oat" not in script
    assert "chmod 000" in script and "chown 0:0" in script
    assert "pm uninstall" not in script
    assert "rm -rf" not in script


def test_home_requires_external_guard_and_runs_it_before_apply():
    package = CATALOG["com.bluestacks.home"]
    probe = _probe(package, facts={"role_reference": True})
    shell = ScriptedShell(probe, [f"APPLIED:{_OPERATION}"])
    snapshot = GuestPackages(shell).inspect(package, apk=True, compiled=False, data=False)
    with pytest.raises(RuntimeError, match="verified replacement"):
        GuestPackages(shell).apply(package, snapshot, _OPERATION)
    assert len(shell.scripts) == 1

    order = []
    guarded = GuestPackages(shell, lambda name: order.append(("guard", name)))
    guarded.apply(package, snapshot, _OPERATION)
    order.append(("shell", "apply"))
    assert order == [("guard", package.name), ("shell", "apply")]
    assert "role_supported=1; role_reference=0" in shell.scripts[0]
    assert "dumpsys role" not in shell.scripts[0]
    assert "STALE_PACKAGE_SNAPSHOT" in shell.scripts[-1]


def test_home_restore_does_not_require_replacement_guard():
    package = CATALOG["com.bluestacks.home"]
    snapshot = GuestPackages(ScriptedShell(_probe(
        package, facts={"role_reference": True}
    ))).inspect(package, apk=True, compiled=False, data=False)
    recovery_shell = ScriptedShell("", [f"RESTORED:{_OPERATION}"])
    GuestPackages(recovery_shell).restore(package, snapshot, _OPERATION)
    assert "# BLUESTACKS_GUEST:restore:v1" in recovery_shell.scripts[0]
    assert "verified replacement Home guard" not in recovery_shell.scripts[0]


def test_verify_reports_stale_pm_registration_after_physical_removal():
    package = CATALOG["com.bluestacks.piggy"]
    shell = ScriptedShell(
        _probe(package),
        [f"PM_STALE\t1\nVERIFIED:{_OPERATION}"],
    )
    guest = GuestPackages(shell)
    snapshot = guest.inspect(package, apk=True, compiled=False, data=False)
    warning = guest.verify(package, snapshot, _OPERATION)
    assert "Package Manager still reports" in warning
    assert "registration was not changed" in warning


def test_verify_requires_physical_and_quarantine_proof():
    package = CATALOG["com.bluestacks.piggy"]
    shell = ScriptedShell(_probe(package), ["VERIFIED:" + _OPERATION])
    snapshot = GuestPackages(shell).inspect(package, apk=True, compiled=False, data=False)
    with pytest.raises(RuntimeError, match="omitted Package Manager"):
        GuestPackages(shell).verify(package, snapshot, _OPERATION)


def test_restore_is_idempotent_for_unstarted_and_interrupted_paths():
    package = CATALOG["com.bluestacks.piggy"]
    shell = ScriptedShell(_probe(package), ["RESTORED:" + _OPERATION])
    guest = GuestPackages(shell)
    snapshot = guest.inspect(package, apk=True, compiled=False, data=False)
    guest.restore(package, snapshot, _OPERATION)
    script = shell.scripts[-1]
    assert "/data/local/tmp/.bluestacks-guest-quarantine/" + _OPERATION in script
    assert "RESTORE_MISSING" in script
    assert "chown \"$uid:$gid\"" in script


_POSIX_SHIM = """#!{python}
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

command = Path(sys.argv[0]).name
args = sys.argv[1:]
guest_package = os.environ["GUEST_PACKAGE"]
apk_path = os.environ["GUEST_APK"]
mode_file = Path(os.environ["GUEST_MODE_FILE"])

def load_modes():
    try:
        return json.loads(mode_file.read_text())
    except FileNotFoundError:
        return {{}}

def save_modes(modes):
    mode_file.write_text(json.dumps(modes))

if command == "pm":
    if args[:2] == ["list", "users"]:
        print(os.environ["GUEST_USERS"])
    elif args and args[0] == "path":
        if Path(apk_path).exists():
            print("package:" + apk_path)
        else:
            sys.exit(1)
    elif args[:2] == ["list", "packages"]:
        if "-s" not in args:
            print(os.environ["GUEST_INSTALLED_PACKAGES"])
    else:
        sys.exit(2)
elif command == "dumpsys":
    if args[:2] == ["package", "queries"]:
        print(os.environ["GUEST_QUERY_REPORT"])
    elif args and args[0] == "package":
        if len(args) > 1 and args[1] == guest_package:
            print("Package [" + guest_package + "]")
            print("  versionCode=1")
            uid_style = os.environ["GUEST_UID_STYLE"]
            if uid_style == "modern":
                print("  appId=10123")
            elif uid_style == "legacy":
                print("  userId=10123")
            elif uid_style == "inconsistent":
                print("  appId=10123")
                print("  userId=10124")
        else:
            print("Package [consumer]")
    elif args and args[0] == "role":
        print("Roles: no active holders")
    elif args[:2] == ["activity", "services"]:
        print("Active services: none")
    else:
        print("Service state: empty")
elif command == "am":
    if args and args[0] == "get-current-user":
        print("0")
elif command == "ps":
    print("PID NAME")
    process_mode = os.environ["GUEST_PS_MODE"]
    if process_mode != "empty":
        print("1 init")
    if process_mode == "active":
        print("123 " + guest_package)
    elif process_mode == "subprocess":
        print("456 " + guest_package + ":worker")
elif command == "id":
    if args == ["-u"]:
        print("0")
    else:
        sys.exit(2)
elif command == "readlink":
    if len(args) == 2 and args[0] == "-f":
        print(os.path.realpath(args[1]))
    elif len(args) == 1:
        print(os.readlink(args[0]))
    else:
        sys.exit(2)
elif command == "stat":
    if len(args) != 3 or args[0] != "-c":
        sys.exit(2)
    fmt, path = args[1], args[2]
    try:
        info = os.lstat(path)
    except OSError:
        sys.exit(1)
    mode = load_modes().get(path, format(stat.S_IMODE(info.st_mode), "o"))
    if mode == "000":
        mode = "0"
    values = {{
        "F": "directory" if stat.S_ISDIR(info.st_mode) else "regular file" if stat.S_ISREG(info.st_mode) else "symbolic link",
        "a": mode,
        "u": "10123" if os.path.abspath(path) == os.path.abspath(os.environ["GUEST_DATA_DIR"]) else "0",
        "g": "0",
        "s": str(info.st_size),
        "Y": str(int(info.st_mtime)),
        "i": str(info.st_ino),
        "d": str(info.st_dev),
    }}
    print(re.sub(r"%([FaugsYid])", lambda match: values[match.group(1)], fmt))
elif command == "sha256sum":
    if not args:
        content = sys.stdin.buffer.read()
        guest_root = os.environ["GUEST_ROOT_DATA"].encode() + b"/"
        content = content.replace(guest_root, b"/data/")
        print(hashlib.sha256(content).hexdigest() + "  -")
    else:
        for path in args:
            content = Path(path).read_bytes()
            print(hashlib.sha256(content).hexdigest() + "  " + path)
elif command == "chmod":
    if len(args) != 2:
        sys.exit(2)
    modes = load_modes()
    modes[args[1]] = args[0]
    save_modes(modes)
elif command == "chown":
    pass
elif command == "sync":
    pass
else:
    sys.exit("unexpected fixture command: " + command)
"""


def test_posix_shim_template_is_valid_python():
    rendered = _POSIX_SHIM.format(python=sys.executable)
    ast.parse(rendered)


def _posix_guest_fixture(tmp: Path, package: Package):
    # Resolve only the host-owned fixture root. POSIX temp aliases such as
    # /var/... may be reported by readlink -f as /private/var/..., while
    # guest paths must retain their original spelling for safety checks.
    tmp = tmp.resolve(strict=True)
    root_data = tmp / "guest-volume"
    relative = package.directory.removeprefix("/data/")
    package_dir = root_data / relative
    package_dir.mkdir(parents=True)
    apk_path = package_dir / "base.apk"
    apk_path.write_bytes(b"synthetic apk content")
    (root_data / "local" / "tmp").mkdir(parents=True)
    (root_data / "dalvik-cache" / "arm64").mkdir(parents=True)
    encoded_dir = package.directory.removeprefix("/").replace("/", "@")
    dalvik = root_data / "dalvik-cache" / "arm64" / f"{encoded_dir}@base.apk@classes.dex"
    app_lib = root_data / "app-lib" / package.name
    oat = package_dir / "oat"
    for compiled_path in (dalvik, app_lib / "libfixture.so", oat / "classes.dex"):
        compiled_path.parent.mkdir(parents=True, exist_ok=True)
        compiled_path.write_bytes(b"synthetic compiled content")
    data_dir = root_data / "user" / "0" / package.name
    nested_data_file = data_dir / "nested" / "prefs.db"
    nested_data_file.parent.mkdir(parents=True)
    nested_data_file.write_bytes(b"synthetic private data")

    shim_dir = tmp / "fake-bin"
    shim_dir.mkdir()
    shim = _POSIX_SHIM.format(python=sys.executable)
    for command in ("pm", "dumpsys", "am", "id", "ps", "readlink", "stat", "sha256sum", "chmod", "chown", "sync"):
        path = shim_dir / command
        path.write_text(shim)
        path.chmod(0o755)
    modes = tmp / "fake-modes.json"
    return root_data, package_dir, apk_path, data_dir, nested_data_file, (app_lib, oat, dalvik), shim_dir, modes


class PosixGuestShell:
    """Run generated scripts only against a redirected temporary guest root."""
    def __init__(
        self,
        root_data: Path,
        apk_path: Path,
        shim_dir: Path,
        mode_file: Path,
        user_output: str = "Users:\n    UserInfo{0:Owner:13}",
        package_name: str = "com.bluestacks.piggy",
        installed_packages: str | None = None,
        ps_mode: str = "stopped",
        uid_style: str = "modern",
        query_report: str = _QUERY_REPORT_COMPLETE,
    ):
        self.root_data = root_data
        self.apk_path = apk_path
        self.shim_dir = shim_dir
        self.mode_file = mode_file
        self.user_output = user_output
        self.package_name = package_name
        self.installed_packages = installed_packages or "package:" + package_name
        self.ps_mode = ps_mode
        self.uid_style = uid_style
        self.query_report = query_report
        self.scripts = []

    def __call__(self, script: str) -> str:
        self.scripts.append(script)
        root_prefix = self.root_data.as_posix() + "/"
        translated = script.replace("/data/", root_prefix)
        assert "/data/" not in translated
        environment = os.environ.copy()
        environment.update({
            "PATH": str(self.shim_dir) + os.pathsep + "/usr/bin:/bin",
            "GUEST_APK": str(self.apk_path),
            "GUEST_MODE_FILE": str(self.mode_file),
            "GUEST_ROOT_DATA": str(self.root_data),
            "GUEST_DATA_DIR": str(self.root_data / "user" / "0" / self.package_name),
            "GUEST_USERS": self.user_output,
            "GUEST_PACKAGE": self.package_name,
            "GUEST_INSTALLED_PACKAGES": self.installed_packages,
            "GUEST_PS_MODE": self.ps_mode,
            "GUEST_UID_STYLE": self.uid_style,
            "GUEST_QUERY_REPORT": self.query_report,
        })
        completed = subprocess.run(
            ["/bin/sh", "-c", translated],
            cwd=self.root_data.parent,
            env=environment,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        output = completed.stdout.replace(root_prefix, "/data/")
        if completed.returncode != 0:
            raise RuntimeError(
                f"synthetic guest script failed ({completed.returncode}): "
                f"{output}{completed.stderr}"
            )
        return output


@pytest.mark.skipif(
    os.name == "nt" or not Path("/bin/sh").is_file(),
    reason="generated guest shell scripts need a local POSIX shell",
)
@pytest.mark.parametrize("selected", ["apk", "compiled"])
def test_posix_shell_apply_verify_restore_round_trip(selected):
    package = CATALOG["com.bluestacks.piggy"]
    with tempfile.TemporaryDirectory(prefix="bluestacks-guest-fixture-") as directory:
        root = Path(directory)
        root_data, package_dir, apk_path, data_dir, nested_data_file, compiled_paths, shim_dir, mode_file = _posix_guest_fixture(root, package)
        apk_original = apk_path.read_bytes()
        apk_mode = apk_path.stat().st_mode & 0o777
        shell = PosixGuestShell(root_data, apk_path, shim_dir, mode_file)
        guest = GuestPackages(shell)
        snapshot = guest.inspect(
            package,
            apk=(selected == "apk"),
            compiled=(selected == "compiled"),
            data=False,
        )
        assert snapshot["status"] == "ready"
        assert snapshot["paths"]
        guest.apply(package, snapshot, _OPERATION)

        if selected == "apk":
            assert not apk_path.exists()
            assert all(path.exists() for path in compiled_paths)
            warning = guest.verify(package, snapshot, _OPERATION)
            assert "Package Manager still reports" in warning
        else:
            assert apk_path.read_bytes() == apk_original
            assert all(not path.exists() for path in compiled_paths)
            assert guest.verify(package, snapshot, _OPERATION) == ""

        backup_dir = root_data / "local" / "tmp" / ".bluestacks-guest-quarantine" / _OPERATION / package.name
        assert any(path.exists() for path in backup_dir.iterdir())
        guest.restore(package, snapshot, _OPERATION)
        assert apk_path.read_bytes() == apk_original
        assert apk_path.stat().st_mode & 0o777 == apk_mode
        assert all(path.exists() for path in compiled_paths)
        assert not backup_dir.exists()


@pytest.mark.skipif(
    os.name == "nt" or not Path("/bin/sh").is_file(),
    reason="generated guest shell scripts need a local POSIX shell",
)
def test_posix_host_temp_alias_is_resolved_but_guest_symlinks_stay_protected(tmp_path):
    package = CATALOG["com.bluestacks.piggy"]
    host_alias = tmp_path.parent / f"{tmp_path.name}-host-alias"
    host_alias.symlink_to(tmp_path, target_is_directory=True)
    try:
        root_data, package_dir, apk_path, _, _, _, shim_dir, mode_file = _posix_guest_fixture(
            host_alias, package
        )
        assert root_data == tmp_path.resolve(strict=True) / "guest-volume"
        shell = PosixGuestShell(root_data, apk_path, shim_dir, mode_file)
        guest = GuestPackages(shell)

        snapshot = guest.inspect(package, apk=True, compiled=False, data=False)
        assert snapshot["status"] == "ready"
        guest.apply(package, snapshot, _OPERATION)
        assert "Package Manager still reports" in guest.verify(package, snapshot, _OPERATION)
        guest.restore(package, snapshot, _OPERATION)
        assert apk_path.is_file()

        oat_dir = package_dir / "oat"
        (oat_dir / "classes.dex").unlink()
        oat_dir.rmdir()
        target_dir = root_data / "nested-target"
        target_dir.mkdir()
        (target_dir / "classes.dex").write_bytes(b"synthetic compiled content")
        oat_dir.symlink_to(target_dir, target_is_directory=True)

        symlinked = guest.inspect(package, apk=False, compiled=True, data=False)
        assert symlinked["status"] == "protected"
        assert package.directory + "/oat" in symlinked["unsafe"]
    finally:
        host_alias.unlink()


@pytest.mark.skipif(
    os.name == "nt" or not Path("/bin/sh").is_file(),
    reason="generated guest shell scripts need a local POSIX shell",
)
def test_posix_data_only_round_trip_rejects_nested_corruption():
    package = CATALOG["com.bluestacks.piggy"]
    with tempfile.TemporaryDirectory(prefix="bluestacks-guest-data-") as directory:
        root = Path(directory)
        root_data, package_dir, apk_path, data_dir, nested_data_file, compiled_paths, shim_dir, mode_file = _posix_guest_fixture(root, package)
        original_data = nested_data_file.read_bytes()
        original_file_stat = nested_data_file.stat()
        shell = PosixGuestShell(root_data, apk_path, shim_dir, mode_file)
        guest = GuestPackages(shell)
        snapshot = guest.inspect(package, apk=False, compiled=False, data=True)
        assert snapshot["status"] == "ready"
        assert snapshot["paths"] == [f"/data/user/0/{package.name}"]
        guest.apply(package, snapshot, _OPERATION)
        assert not data_dir.exists()
        assert apk_path.exists()
        assert all(path.exists() for path in compiled_paths)
        assert guest.verify(package, snapshot, _OPERATION) == ""

        backup_dir = root_data / "local" / "tmp" / ".bluestacks-guest-quarantine" / _OPERATION / package.name
        quarantined_nested = backup_dir / "0000" / "nested" / "prefs.db"
        quarantined_nested.write_bytes(b"synthetic private DATA")
        with pytest.raises(RuntimeError, match="RESTORE_DRIFT"):
            guest.restore(package, snapshot, _OPERATION)

        quarantined_nested.write_bytes(original_data)
        os.utime(
            quarantined_nested,
            ns=(original_file_stat.st_atime_ns, original_file_stat.st_mtime_ns),
        )
        guest.restore(package, snapshot, _OPERATION)
        assert nested_data_file.read_bytes() == original_data
        assert data_dir.exists()
        assert not backup_dir.exists()


@pytest.mark.skipif(
    os.name == "nt" or not Path("/bin/sh").is_file(),
    reason="generated guest shell scripts need a local POSIX shell",
)
@pytest.mark.parametrize("users", [
    "Users:\n    UserInfo{0:Owner:13}\n    UserInfo{10:Work profile:30}",
    "Users:\n  UserInfo{0:Owner:13} running\n  UserInfo{10:",
    "Users:\n  UserInfo{0:Owner:13} running\n  UserInfo{",
    "Users:\n  UserInfo{:Owner:13}",
    "  UserInfo{0:Owner:13} running",
    "Users:\n  UserInfo{0:Owner:13",
    "Users:\n  UserInfo{0:Owner:13} running\n  UserInfo{0:Owner:13}",
    "Users:\n  UserInfo{0:Owner:13} running\n  UserIn",
    "Users:\n  UserInfo{0:Owner:13} running  UserInfo{10:Work:30}",
    "Users:",
    "",
])
def test_posix_inventory_protects_multiple_or_ambiguous_android_users(users):
    package = CATALOG["com.bluestacks.piggy"]
    with tempfile.TemporaryDirectory(prefix="bluestacks-guest-users-") as directory:
        root = Path(directory)
        root_data, _, apk_path, _, _, _, shim_dir, mode_file = _posix_guest_fixture(root, package)
        shell = PosixGuestShell(root_data, apk_path, shim_dir, mode_file, users)
        snapshot = GuestPackages(shell).inspect(package, apk=True, compiled=False, data=False)
        assert snapshot["status"] == "protected"
        assert "only Android user" in snapshot["reason"]


@pytest.mark.skipif(
    os.name == "nt" or not Path("/bin/sh").is_file(),
    reason="generated guest shell scripts need a local POSIX shell",
)
def test_posix_inventory_accepts_localized_owner_and_running_state(tmp_path):
    package = CATALOG["com.bluestacks.piggy"]
    root, _, apk_path, _, _, _, shims, modes = _posix_guest_fixture(tmp_path, package)
    users = "Users:\n\tUserInfo{0:Propriétaire du jeu:c13} running"
    shell = PosixGuestShell(root, apk_path, shims, modes, users)
    snapshot = GuestPackages(shell).inspect(package, apk=True, compiled=False, data=False)
    assert snapshot["status"] == "ready"


@pytest.mark.skipif(
    os.name == "nt" or not Path("/bin/sh").is_file(),
    reason="generated guest shell scripts need a local POSIX shell",
)
@pytest.mark.parametrize(
    "query_report,expected_status,scan_supported,reference",
    [
        (_QUERY_REPORT_COMPLETE, "ready", True, False),
        (
            _QUERY_REPORT_COMPLETE.replace("Queries:", "qUeRiEs:")
            .replace("queries via package name:", "QUERIES VIA PACKAGE NAME:"),
            "ready",
            True,
            False,
        ),
        (_QUERY_REPORT_COMPLETE + "\n  queries via package name: gg.now.billing.service", "protected", True, True),
        (_QUERY_REPORT_COMPLETE + "\n  queries via forceQueryable: gg.now.billing.service", "protected", True, True),
        (_QUERY_REPORT_COMPLETE.rsplit("\n", 1)[0], "protected", False, False),
        ("DISABLED\n" + _QUERY_REPORT_COMPLETE, "protected", False, False),
        ("dump truncated\n" + _QUERY_REPORT_COMPLETE, "protected", False, False),
    ],
)
def test_posix_provider_scan_normalizes_report_and_fails_closed(
    query_report, expected_status, scan_supported, reference
):
    package = CATALOG["gg.now.billing.service"]
    with tempfile.TemporaryDirectory(prefix="bluestacks-guest-provider-") as directory:
        root = Path(directory)
        root_data, _, apk_path, _, _, _, shim_dir, mode_file = _posix_guest_fixture(root, package)
        installed = "package:" + package.name + "\npackage:com.example.consumer"
        shell = PosixGuestShell(
            root_data,
            apk_path,
            shim_dir,
            mode_file,
            package_name=package.name,
            installed_packages=installed,
            query_report=query_report,
        )
        snapshot = GuestPackages(shell).inspect(package, apk=True, compiled=False, data=False)
        assert snapshot["status"] == expected_status
        assert "com.example.consumer" not in snapshot["state"]
        assert snapshot["facts"]["consumer_scan_supported"] is scan_supported
        assert snapshot["facts"]["consumer_reference"] is reference
        if expected_status == "protected":
            assert snapshot["reason"]


@pytest.mark.skipif(
    os.name == "nt" or not Path("/bin/sh").is_file(),
    reason="generated guest shell scripts need a local POSIX shell",
)
@pytest.mark.parametrize(
    "uid_style,expected_status",
    [("modern", "ready"), ("legacy", "ready"), ("inconsistent", "protected"), ("missing", "protected")],
)
def test_posix_uid_evidence_accepts_modern_and_legacy_and_rejects_conflicts(
    uid_style, expected_status
):
    package = CATALOG["com.bluestacks.piggy"]
    with tempfile.TemporaryDirectory(prefix="bluestacks-guest-uid-") as directory:
        root = Path(directory)
        root_data, _, apk_path, _, _, _, shim_dir, mode_file = _posix_guest_fixture(root, package)
        shell = PosixGuestShell(
            root_data, apk_path, shim_dir, mode_file, uid_style=uid_style
        )
        snapshot = GuestPackages(shell).inspect(package, apk=True, compiled=False, data=False)
        assert snapshot["status"] == expected_status


@pytest.mark.skipif(
    os.name == "nt" or not Path("/bin/sh").is_file(),
    reason="generated guest shell scripts need a local POSIX shell",
)
@pytest.mark.parametrize(
    "ps_mode,expected_error",
    [
        ("active", "PROCESS_REMAINS"),
        ("subprocess", "PROCESS_REMAINS"),
        ("empty", "PROCESS_CHECK_UNSUPPORTED"),
    ],
)
def test_posix_apply_stops_before_move_when_app_process_remains(ps_mode, expected_error):
    package = CATALOG["com.bluestacks.piggy"]
    with tempfile.TemporaryDirectory(prefix="bluestacks-guest-process-") as directory:
        root = Path(directory)
        root_data, _, apk_path, _, _, _, shim_dir, mode_file = _posix_guest_fixture(root, package)
        shell = PosixGuestShell(
            root_data, apk_path, shim_dir, mode_file, ps_mode=ps_mode
        )
        guest = GuestPackages(shell)
        snapshot = guest.inspect(package, apk=True, compiled=False, data=False)
        assert snapshot["status"] == "ready"
        with pytest.raises(RuntimeError, match=expected_error):
            guest.apply(package, snapshot, _OPERATION)
        assert apk_path.exists()
        backup_root = root_data / "local" / "tmp" / ".bluestacks-guest-quarantine"
        assert not backup_root.exists()


@pytest.mark.parametrize("operation_id", ["A" * 32, "../" + "a" * 29, "g" * 32, "a" * 31])
def test_operation_id_is_closed_and_validated(operation_id):
    package = CATALOG["com.bluestacks.piggy"]
    shell = ScriptedShell(_probe(package))
    snapshot = GuestPackages(shell).inspect(package, apk=True, compiled=False, data=False)
    with pytest.raises(ValueError, match="32 lowercase hexadecimal"):
        GuestPackages(shell).apply(package, snapshot, operation_id)
    assert len(shell.scripts) == 1
