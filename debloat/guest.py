"""Safe, reversible operations for allowlisted BlueStacks guest packages.

The adapter accepts only catalog Package objects and only moves paths recorded
by a fresh guest inventory. Android Package Manager state is left intact; a
physically removed APK can therefore leave a stale PM record.
"""
from __future__ import annotations

import hashlib
import posixpath
import re
from typing import Callable

from .model import CATALOG, Package

_SCHEMA = 1
_BACKUP_ROOT = "/data/local/tmp/.bluestacks-guest-quarantine"
_OPERATION_ID = re.compile(r"[0-9a-f]{32}\Z")
_HEX_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_UID = re.compile(r"[0-9]+\Z")
_MODE = re.compile(r"[0-7]{3,4}\Z")
_PM_PATH = re.compile(
    r"/data/(?:downloads|priv-downloads)/[A-Za-z0-9_.@+=~-]+"
    r"(?:/[A-Za-z0-9_.@+=~-]+)*\Z"
)
_FACTS = (
    "pm_supported", "user0_exists", "current_user0", "package_info_supported",
    "installed", "registered", "system", "shared_uid", "role_supported", "role_reference",
    "account_supported", "account_reference", "service_supported", "service_reference",
    "authenticator_declared", "billing_declared", "consumer_scan_supported",
    "consumer_reference", "version", "uid",
)
_BOOLEAN_FACTS = frozenset(_FACTS[:-2])
_SELECTION_KEYS = ("apk", "compiled", "data")


def _quote(value: str) -> str:
    """Quote one already-validated POSIX shell argument."""
    return "'" + value.replace("'", "'\"'\"'") + "'"


def _catalog_package(package: Package) -> Package:
    if type(package) is not Package or not isinstance(package.name, str):
        raise ValueError("Choose a package from the cleanup catalog.")
    known = CATALOG.get(package.name)
    if known is None or known != package:
        raise ValueError("Package identity or allowlisted directory changed.")
    return known


def _selection(apk: bool, compiled: bool, data: bool) -> dict[str, bool]:
    values = (apk, compiled, data)
    if any(type(value) is not bool for value in values):
        raise ValueError("Package cleanup switches must be true or false.")
    return dict(zip(_SELECTION_KEYS, values))


def _allowed_path(package: Package, category: str, path: str) -> bool:
    if not isinstance(path, str) or not path.startswith("/data/"):
        return False
    if any(part in (".", "..") for part in path.split("/")):
        return False
    if category == "apk":
        name = posixpath.basename(path)
        return (
            posixpath.dirname(path) == package.directory
            and name.endswith(".apk")
            and re.fullmatch(r"[A-Za-z0-9_.@+=~-]+\.apk", name) is not None
        )
    if category == "compiled":
        return (
            path == f"/data/app-lib/{package.name}"
            or path == f"{package.directory}/oat"
            or re.fullmatch(
                rf"/data/misc/profiles/(?:cur|ref)/0/{re.escape(package.name)}",
                path,
            ) is not None
            or re.fullmatch(
                r"/data/dalvik-cache/[A-Za-z0-9_]+/[A-Za-z0-9_.@+=~-]+",
                path,
            ) is not None
        )
    if category == "data":
        return (
            re.fullmatch(rf"/data/user(?:_de)?/0/{re.escape(package.name)}", path)
            is not None
            or path in (
                f"/data/media/0/Android/data/{package.name}",
                f"/data/media/0/Android/obb/{package.name}",
            )
        )
    return False


def _derived_dalvik_path(path: str, sources: list[dict]) -> bool:
    """Accept only cache entries derived from Package Manager APK paths."""
    if not path.startswith("/data/dalvik-cache/"):
        return True
    for source in sources:
        encoded = source["path"].lstrip("/").replace("/", "@")
        prefix = re.escape(encoded + "@")
        if re.fullmatch(r"/data/dalvik-cache/[A-Za-z0-9_]+/" + prefix + r"[A-Za-z0-9_.@+=~-]+", path):
            return True
    return False


def _selected_categories(selection: dict[str, bool]) -> tuple[str, ...]:
    return tuple(key for key in _SELECTION_KEYS if selection[key])


_DEPENDENCY_PROVIDER_GROUPS = frozenset(("Billing", "Accounts"))
_DEPENDENCY_PROVIDER_NAMES = frozenset(("gg.now.ads.service",))


def _requires_consumer_scan(package: Package) -> bool:
    return package.group in _DEPENDENCY_PROVIDER_GROUPS or package.name in _DEPENDENCY_PROVIDER_NAMES


def _consumer_declaration_scan(package: Package) -> str:
    """Check the complete built-in Package Manager queries report, emitting booleans only."""
    if not _requires_consumer_scan(package):
        return ""
    return """  provider_scan_eligible=1
  [ "$installed" = 1 ] && [ "$registered" = 1 ] && [ "$system" = 0 ] || provider_scan_eligible=0
  [ "$user0_exists" = 1 ] && [ "$current_user0" = 1 ] || provider_scan_eligible=0
  [ "$package_info_supported" = 1 ] && [ "$shared_uid" = 0 ] || provider_scan_eligible=0
  [ "$uid" -ge 10000 ] && [ "$version" -gt 0 ] || provider_scan_eligible=0
  [ "$role_supported" = 1 ] && [ "$role_reference" = 0 ] || provider_scan_eligible=0
  [ -n "$paths_out" ] || provider_scan_eligible=0
  [ "$dependency_provider_gate" = 1 ] || provider_scan_eligible=0
  if [ "$provider_scan_eligible" = 1 ]; then
    query_report=$(dumpsys package queries 2>/dev/null) || query_report=
    query_report_bytes=$(printf "%s" "$query_report" | wc -c | tr -d "[:space:]") || query_report_bytes=
    query_report_complete=1
    case "$query_report_bytes" in ""|*[!0-9]*) query_report_complete=0 ;; esac
    if [ "$query_report_complete" = 1 ]; then
      [ "$query_report_bytes" -le 1048576 ] || query_report_complete=0
    fi
    [ -n "$query_report" ] || query_report_complete=0
    for report_marker in "Queries:" "system apps queryable:" "queries via forceQueryable:" "queries via package name:" "queries via component:" "queryable via interaction:" "User 0:" "queryable via uses-library:"; do
      printf "%s\\n" "$query_report" | grep -Fiq "$report_marker" || query_report_complete=0
    done
    if printf "%s\\n" "$query_report" | grep -Eiq '^[[:space:]]*DISABLED([[:space:]]|$)'; then query_report_complete=0; fi
    if printf "%s\\n" "$query_report" | grep -Eiq 'truncat|output too large|dump incomplete'; then query_report_complete=0; fi
    if [ "$query_report_complete" = 1 ]; then
      consumer_scan_supported=1
      if printf "%s\\n" "$query_report" | grep -Fq "$pkg"; then consumer_reference=1; fi
    fi
  fi"""


def _inventory_program(package: Package, selection: dict[str, bool]) -> str:
    """Return a POSIX shell function that emits a stable guest inventory."""
    name, directory = _quote(package.name), _quote(package.directory)
    need_account = package.group == "Accounts"
    need_services = package.group in ("Billing", "Promotions", "Optional")
    need_dependencies = _requires_consumer_scan(package)
    lines = [
        _tree_digest_function(),
        "collect_state() {",
        f"  pkg={name}",
        f"  appdir={directory}",
        "  pm_supported=1; package_info_supported=0",
        "  user0_exists=0; current_user0=0",
        "  installed=0; registered=0; system=0; shared_uid=0",
        "  version=-; uid=-; role_supported=0; role_reference=0",
        "  account_supported=0; account_reference=0",
        "  service_supported=0; service_reference=0",
        "  authenticator_declared=0; billing_declared=0",
        "  consumer_scan_supported=0; consumer_reference=0",
        '  installed_out=$(pm list packages --user 0 "$pkg" 2>/dev/null) || pm_supported=0',
        '  users_out=$(pm list users 2>/dev/null) || pm_supported=0',
        '  current_user=$(am get-current-user 2>/dev/null) || current_user=-',
        # Require the header and one complete owner row, including in the
        # last check before a move. Reject truncated or condensed user lists.
        '  user_rows=$(printf "%s\\n" "$users_out" | grep -c "[^[:space:]]") || user_rows=0',
        '  if [ "$user_rows" = 2 ] &&',
        '     printf "%s\\n" "$users_out" | head -n 1 | grep -Eq "^[[:space:]]*Users:[[:space:]]*$" &&',
        '     printf "%s\\n" "$users_out" | grep -Eq '
        '"^[[:space:]]*UserInfo[{]0:[^{}]*:[[:xdigit:]]+[}]([[:space:]]+running)?[[:space:]]*$"; then',
        '    user0_exists=1',
        '  fi',
        '  [ "$current_user" = "0" ] && current_user0=1 || :',
        '  registered_out=$(pm list packages -u --user 0 "$pkg" 2>/dev/null) || pm_supported=0',
        '  system_out=$(pm list packages -s --user 0 "$pkg" 2>/dev/null) || pm_supported=0',
        '  paths_out=$(pm path --user 0 "$pkg" 2>/dev/null) || paths_out=$(pm path "$pkg" 2>/dev/null) || paths_out=',
        '  dump=$(dumpsys package "$pkg" 2>/dev/null) || dump=',
        '  printf "%s\\n" "$installed_out" | grep -Fqx "package:$pkg" && installed=1 || :',
        '  printf "%s\\n" "$registered_out" | grep -Fqx "package:$pkg" && registered=1 || :',
        '  printf "%s\\n" "$system_out" | grep -Fqx "package:$pkg" && system=1 || :',
        """  version_values=$(printf '%s\\n' "$dump" | grep -Eo '(^|[[:space:]])versionCode=[0-9]+([[:space:]]|$)' | sed -e 's/.*=//' -e 's/[[:space:]]*$//') || version_values="" """,
        '  version_count=$(printf "%s\\n" "$version_values" | grep -c .) || version_count=0',
        '  version_unique=$(printf "%s\\n" "$version_values" | sort -u | grep -c .) || version_unique=0',
        '  [ "$version_unique" = 1 ] && version=$(printf "%s\\n" "$version_values" | head -n 1) || version=-',
        """  uid_values=$(printf '%s\\n' "$dump" | grep -Eo '(^|[[:space:]])(userId|appId)=[0-9]+([[:space:]]|$)' | sed -e 's/.*=//' -e 's/[[:space:]]*$//') || uid_values="" """,
        '  uid_count=$(printf "%s\\n" "$uid_values" | grep -c .) || uid_count=0',
        '  uid_unique=$(printf "%s\\n" "$uid_values" | sort -u | grep -c .) || uid_unique=0',
        '  [ "$uid_unique" = 1 ] && uid=$(printf "%s\\n" "$uid_values" | head -n 1) || uid=-',
        '  [ "$version_count" -ge 1 ] && [ "$uid_count" -ge 1 ] && [ "$version" != "-" ] && [ "$uid" != "-" ] && package_info_supported=1 || :',
        """  if printf '%s\\n' "$dump" | grep -Eq 'sharedUserId=[^ ,}]+' || printf '%s\\n' "$dump" | grep -q 'sharedUser=SharedUserSetting'; then shared_uid=1; fi""",
        '  printf "%s\\n" "$dump" | grep -Fq "android.accounts.AccountAuthenticator" && authenticator_declared=1 || :',
        '  printf "%s\\n" "$dump" | grep -Eqi "InAppBilling|billingclient|com.android.vending.billing" && billing_declared=1 || :',
    ]
    if package.home:
        # The external Home guard owns role and default validation.
        lines.append("  role_supported=1; role_reference=0")
    else:
        lines.extend([
            "  role_dump=$(dumpsys role 2>/dev/null) || role_dump=",
            """  case "$role_dump" in ""|*"Can't find service"*|*"Permission Denial"*) ;; *) role_supported=1 ;; esac""",
            '  if [ "$role_supported" = 1 ]; then printf "%s\\n" "$role_dump" | grep -Fq "$pkg" && role_reference=1 || :; fi',
        ])
    if need_account:
        lines.extend([
            '  account_dump=$(dumpsys account 2>/dev/null) || account_dump=',
            """  case "$account_dump" in ""|*"Can't find service"*|*"Permission Denial"*) ;; *) account_supported=1 ;; esac""",
            '  if [ "$account_supported" = 1 ]; then printf "%s\\n" "$account_dump" | grep -Fq "$pkg" && account_reference=1 || :; fi',
        ])
    if need_services:
        lines.extend([
            '  service_dump=$(dumpsys activity services 2>/dev/null) || service_dump=',
            """  case "$service_dump" in ""|*"Can't find service"*|*"Permission Denial"*) ;; *) service_supported=1 ;; esac""",
            '  if [ "$service_supported" = 1 ]; then printf "%s\\n" "$service_dump" | grep -Fq "$pkg" && service_reference=1 || :; fi',
        ])
    if need_dependencies:
        lines.append("  dependency_provider_gate=1")
        if need_account:
            lines.append('  [ "$account_supported" = 1 ] && [ "$account_reference" = 0 ] && [ "$authenticator_declared" = 0 ] || dependency_provider_gate=0')
        else:
            lines.append('  [ "$service_supported" = 1 ] && [ "$service_reference" = 0 ] && [ "$billing_declared" = 0 ] || dependency_provider_gate=0')
        lines.append(_consumer_declaration_scan(package))
    lines.extend([
        "  {",
        '    printf "SELECTION\\t%d\\t%d\\t%d\\n" ' +
        " ".join("1" if selection[key] else "0" for key in _SELECTION_KEYS),
    ])
    for fact in _FACTS:
        lines.append('    printf "FACT\\t' + fact + '\\t%s\\n" "$' + fact + '"')
    lines.extend([
        '    printf "%s\\n" "$paths_out" | while IFS= read -r line; do',
        '      case "$line" in package:*) src=$(printf "%s\\n" "$line" | sed "s/^package://"); [ -n "$src" ] || continue;',
        '        present=0; source_safe=0',
        '        if [ -e "$src" ] || [ -L "$src" ]; then present=1; fi',
        '        case "$src" in "$appdir"/*)',
        '          if [ "$present" = 1 ] && [ ! -L "$src" ]; then',
        '            resolved=$(readlink -f "$src" 2>/dev/null) || resolved=',
        '            [ "$resolved" = "$src" ] && source_safe=1',
        '          fi ;;',
        '        esac',
        '        printf "SOURCE\\t%s\\t%s\\t%s\\n" "$src" "$present" "$source_safe" ;;',
        '      esac',
        '    done',
    ])
    for category in _selected_categories(selection):
        if category == "apk":
            candidates = [(f"{package.directory}/*.apk", True)]
        elif category == "compiled":
            encoded_dir = package.directory.lstrip("/").replace("/", "@")
            candidates = [
                (f"/data/app-lib/{package.name}", False),
                (f"/data/misc/profiles/cur/0/{package.name}", False),
                (f"/data/misc/profiles/ref/0/{package.name}", False),
                (f"{package.directory}/oat", False),
                (f"/data/dalvik-cache/*/{encoded_dir}@*.apk@*", True),
            ]
        else:
            candidates = [
                (f"/data/user/0/{package.name}", False),
                (f"/data/user_de/0/{package.name}", False),
                (f"/data/media/0/Android/data/{package.name}", False),
                (f"/data/media/0/Android/obb/{package.name}", False),
            ]
        for candidate, glob in candidates:
            expression = candidate if glob else _quote(candidate)
            lines.extend([
                f"    for p in {expression}; do",
                '      [ -e "$p" ] || [ -L "$p" ] || continue',
                '      if [ -L "$p" ]; then printf "UNSAFE\\t%s\\n" "$p"; continue; fi',
                '      resolved=$(readlink -f "$p" 2>/dev/null) || resolved=',
                '      if [ "$resolved" != "$p" ]; then printf "UNSAFE\\t%s\\n" "$p"; continue; fi',
                '      meta=$(stat -c "%F|%a|%u|%g|%s|%Y|%i" "$p" 2>/dev/null) || meta=',
                '      [ -n "$meta" ] || { printf "UNSAFE\\t%s\\n" "$p"; continue; }',
                '      kind=$(printf "%s\\n" "$meta" | cut -d "|" -f 1)',
                '      mode=$(printf "%s\\n" "$meta" | cut -d "|" -f 2)',
                '      owner=$(printf "%s\\n" "$meta" | cut -d "|" -f 3)',
                '      group=$(printf "%s\\n" "$meta" | cut -d "|" -f 4)',
                '      size=$(printf "%s\\n" "$meta" | cut -d "|" -f 5)',
                '      mtime=$(printf "%s\\n" "$meta" | cut -d "|" -f 6)',
                '      inode=$(printf "%s\\n" "$meta" | cut -d "|" -f 7)',
                '      tree=-',
                '      if [ "$mode" = "0" ]; then mode=000; fi',
                '      case "$kind" in',
                '        directory) tree=$(tree_digest "$p") || { printf "UNSAFE\\t%s\\n" "$p"; continue; } ;;',
                '        "regular file") tree=$(tree_digest "$p") || { printf "UNSAFE\\t%s\\n" "$p"; continue; } ;;',
                '        *) printf "UNSAFE\\t%s\\n" "$p"; continue ;;',
                '      esac',
                f'      if [ "{category}" = "apk" ] && [ "$kind" != "regular file" ]; then printf "UNSAFE\\t%s\\n" "$p"; continue; fi',
                '      printf "PATH\\t' + category + '\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\n" "$p" "$kind" "$mode" "$owner" "$group" "$size" "$mtime" "$inode" "$tree"',
                "    done",
            ])
    lines.extend(["  }", "}"])
    return "\n".join(lines)


def _probe_script(package: Package, selection: dict[str, bool]) -> str:
    return "\n".join([
        "# BLUESTACKS_GUEST:inspect:v1",
        "set -eu",
        '[ "$(id -u)" = "0" ] || { echo GUEST_ROOT_REQUIRED; exit 77; }',
        _inventory_program(package, selection),
        "state=$(collect_state)",
        "printf '%s\\n' BLUESTACKS_GUEST_PROBE_V1 STATE_BEGIN",
        'printf "%s\\n" "$state"',
        "printf '%s\\n' STATE_END",
    ])


def _parse_probe(output: str, package: Package, selection: dict[str, bool]) -> tuple[str, dict, list, list, list]:
    if not isinstance(output, str):
        raise TypeError("The guest shell adapter must return text.")
    lines = output.splitlines()
    try:
        start = lines.index("STATE_BEGIN")
        end = lines.index("STATE_END", start + 1)
    except ValueError as exc:
        raise RuntimeError("Guest package inventory did not return a complete state.") from exc
    if start == 0 or lines[start - 1] != "BLUESTACKS_GUEST_PROBE_V1":
        raise RuntimeError("Guest package inventory returned an unknown protocol.")
    state = "\n".join(lines[start + 1:end])
    facts: dict[str, object] = {}
    sources: list[dict[str, object]] = []
    records: list[dict[str, object]] = []
    unsafe: list[str] = []
    selection_seen = False
    for line in (state.split("\n") if state else []):
        parts = line.split("\t")
        if parts[0] == "SELECTION" and len(parts) == 4 and not selection_seen:
            got = tuple(parts[1:])
            expected = tuple("1" if selection[key] else "0" for key in _SELECTION_KEYS)
            if got != expected:
                raise RuntimeError("Guest package inventory selection changed.")
            selection_seen = True
        elif parts[0] == "FACT" and len(parts) == 3 and parts[1] in _FACTS and parts[1] not in facts:
            key, value = parts[1], parts[2]
            if key in _BOOLEAN_FACTS:
                if value not in ("0", "1"):
                    raise RuntimeError("Guest package inventory returned an invalid flag.")
                facts[key] = value == "1"
            elif key in ("version", "uid"):
                if value != "-" and not _UID.fullmatch(value):
                    raise RuntimeError(f"Guest package inventory returned invalid {key}.")
                facts[key] = value
        elif parts[0] == "SOURCE" and len(parts) == 4:
            path, present, source_safe = parts[1:]
            if present not in ("0", "1") or source_safe not in ("0", "1"):
                raise RuntimeError("Guest package inventory returned invalid APK ownership.")
            sources.append({"path": path, "present": present == "1", "safe": source_safe == "1"})
        elif parts[0] == "PATH" and len(parts) == 11:
            category, path, kind, mode, owner, group, size, mtime, inode, tree = parts[1:]
            records.append({
                "category": category, "path": path, "kind": kind, "mode": mode,
                "uid": owner, "gid": group, "size": size, "mtime": mtime,
                "inode": inode, "tree": tree,
            })
        elif parts[0] == "UNSAFE" and len(parts) == 2:
            unsafe.append(parts[1])
        else:
            raise RuntimeError("Guest package inventory returned malformed state.")
    if not selection_seen or set(facts) != set(_FACTS):
        raise RuntimeError("Guest package inventory omitted required package evidence.")
    for source in sources:
        if (
            not isinstance(source["path"], str)
            or not _PM_PATH.fullmatch(source["path"])
            or posixpath.dirname(source["path"]) != package.directory
            or not posixpath.basename(source["path"]).endswith(".apk")
        ):
            unsafe.append(str(source["path"]))
    for record in records:
        if (
            record["category"] not in _SELECTION_KEYS
            or not _allowed_path(package, record["category"], record["path"])
            or not _derived_dalvik_path(record["path"], sources)
            or not _MODE.fullmatch(record["mode"])
            or not _UID.fullmatch(record["uid"])
            or not _UID.fullmatch(record["gid"])
            or not _UID.fullmatch(record["size"])
            or not re.fullmatch(r"-?[0-9]+", record["mtime"])
            or not _UID.fullmatch(record["inode"])
            or not _HEX_DIGEST.fullmatch(record["tree"])
            or record["kind"] not in ("directory", "regular file")
        ):
            unsafe.append(record["path"])
        elif record["category"] == "apk" and facts["installed"]:
            if record["path"] not in {source["path"] for source in sources}:
                unsafe.append(record["path"])
    if len({record["path"] for record in records}) != len(records):
        raise RuntimeError("Guest package inventory returned duplicate paths.")
    return state, facts, sources, records, unsafe


def _classify(package: Package, selection: dict[str, bool], facts: dict, sources: list, records: list, unsafe: list) -> tuple[str, str]:
    if not any(selection.values()):
        return "unchanged", "No guest package files were selected."
    if unsafe:
        return "protected", "Guest paths or package records were ambiguous or unsafe."
    if not facts["pm_supported"]:
        return "protected", "Android Package Manager evidence is unavailable."
    if not facts["user0_exists"] or not facts["current_user0"]:
        return "protected", "Cleanup requires user 0 to be the only Android user and the current guest user."
    if not facts["installed"] and not facts["registered"]:
        if sources:
            return "protected", "Android Package Manager returned APK ownership for an unlisted package."
        if records:
            return "orphan", "Only allowlisted orphan files remain; Android has no active package."
        return "missing", "Android and the selected allowlisted guest paths do not contain this package."
    if facts["registered"] and not facts["installed"]:
        return "protected", "Android retains a stale or user-disabled package record."
    if facts["system"]:
        return "protected", "Android marks this package as a system app."
    if not facts["package_info_supported"]:
        return "protected", "Package Manager version and UID evidence is unavailable."
    try:
        app_uid = int(facts["uid"])
        version_code = int(facts["version"])
    except (TypeError, ValueError):
        return "protected", "Package Manager returned nonnumeric app UID or version evidence."
    if app_uid < 10000 or version_code < 1:
        return "protected", "Package Manager app UID or version evidence is outside the supported range."
    if facts["shared_uid"]:
        return "protected", "The package shares a UID with another app."
    if not sources:
        return "protected", "Package Manager reports an installed package without an APK path."
    if any(not source["present"] or not source["safe"] for source in sources):
        return "protected", "Package Manager APK ownership does not match a safe allowlisted path."
    if any(posixpath.commonpath((package.directory, source["path"])) != package.directory for source in sources):
        return "protected", "Package Manager points outside the package's allowlisted directory."
    if facts["role_reference"] and not package.home:
        return "protected", "A live Android role refers to this package."
    if not facts["role_supported"] and not package.home:
        return "protected", "Android role ownership could not be verified."
    if package.group == "Accounts" and not facts["account_supported"]:
        return "protected", "Account Manager use could not be verified."
    if package.group == "Accounts" and facts["authenticator_declared"]:
        return "protected", "The package declares an account authenticator and lacks explicit nonessential proof."
    if facts["account_reference"]:
        return "protected", "Android Account Manager currently refers to this package."
    if package.group == "Billing" and facts["billing_declared"]:
        return "protected", "The package declares a billing service and lacks explicit nonessential proof."
    if package.group in ("Billing", "Promotions", "Optional") and not facts["service_supported"]:
        return "protected", "Active service dependencies could not be checked."
    if facts["service_reference"]:
        return "protected", "An active Android service record refers to this package."
    if _requires_consumer_scan(package) and not facts["consumer_scan_supported"]:
        return "protected", "Installed-package declaration evidence could not rule out dormant consumers."
    if _requires_consumer_scan(package) and facts["consumer_reference"]:
        return "protected", "An installed package declaration references this provider."
    if any(
        record["category"] == "data"
        and record["path"].startswith(("/data/user/0/", "/data/user_de/0/"))
        and record["uid"] != facts["uid"]
        for record in records
    ):
        return "protected", "The private app data directory owner does not match Package Manager's app UID."
    if selection["apk"] and not any(record["category"] == "apk" for record in records):
        return "protected", "The allowlisted APK directory is missing or stale."
    if records:
        return "ready", "Package identity and selected paths passed guest checks."
    return "unchanged", "No selected guest paths exist for this package."


def _snapshot(package: Package, selection: dict[str, bool], output: str) -> dict:
    state, facts, sources, records, unsafe = _parse_probe(output, package, selection)
    status, reason = _classify(package, selection, facts, sources, records, unsafe)
    return {
        "schema": _SCHEMA, "package": package.name, "selection": dict(selection),
        "status": status, "reason": reason, "paths": [record["path"] for record in records],
        "facts": facts, "sources": sources, "records": records, "unsafe": unsafe,
        "state": state, "fingerprint": hashlib.sha256(state.encode("utf-8")).hexdigest(),
    }


def _validate_snapshot(package: Package, snapshot: dict) -> dict:
    if (
        type(snapshot) is not dict or type(snapshot.get("schema")) is not int
        or snapshot.get("schema") != _SCHEMA or snapshot.get("package") != package.name
    ):
        raise ValueError("Cleanup snapshot does not match this catalog package.")
    choice = snapshot.get("selection")
    if type(choice) is not dict or set(choice) != set(_SELECTION_KEYS):
        raise ValueError("Cleanup snapshot has invalid package selections.")
    selection = _selection(*(choice[key] for key in _SELECTION_KEYS))
    state, fingerprint = snapshot.get("state"), snapshot.get("fingerprint")
    if not isinstance(state, str) or not isinstance(fingerprint, str) or not _HEX_DIGEST.fullmatch(fingerprint):
        raise ValueError("Cleanup snapshot has no stable guest fingerprint.")
    if hashlib.sha256(state.encode("utf-8")).hexdigest() != fingerprint:
        raise ValueError("Cleanup snapshot fingerprint is invalid.")
    if not any(selection.values()):
        if snapshot.get("status") != "unchanged" or snapshot.get("paths") != [] or state != "SELECTION\t0\t0\t0":
            raise ValueError("No-op package snapshot is inconsistent.")
        return dict(snapshot)
    fake = "BLUESTACKS_GUEST_PROBE_V1\nSTATE_BEGIN\n" + state + "\nSTATE_END"
    checked = _snapshot(package, selection, fake)
    for key in ("status", "reason", "paths", "facts", "sources", "records", "unsafe"):
        if snapshot.get(key) != checked[key]:
            raise ValueError(f"Cleanup snapshot field {key} does not match its evidence.")
    return checked


def _mutation_paths(package: Package, checked: dict) -> list[dict]:
    records = checked["records"]
    if checked["paths"] != [record["path"] for record in records]:
        raise ValueError("Cleanup snapshot path records are incomplete.")
    for record in records:
        if not checked["selection"][record["category"]] or not _allowed_path(package, record["category"], record["path"]):
            raise ValueError("Cleanup snapshot contains an unselected or non-allowlisted path.")
    return records


def _safe_path_function() -> str:
    return """safe_entry() (
  entry_path=$1
  [ -n "$entry_path" ] || return 1
  [ ! -L "$entry_path" ] || return 1
  entry_parent=$(dirname "$entry_path")
  entry_resolved=$(readlink -f "$entry_parent" 2>/dev/null) || return 1
  [ "$entry_resolved" = "$entry_parent" ]
)"""


def _backup_dir(package: Package, operation_id: str) -> str:
    return f"{_BACKUP_ROOT}/{operation_id}/{package.name}"


def _private_backup_function() -> str:
    return """ensure_private_dir() (
  private_path=$1
  if [ -e "$private_path" ] || [ -L "$private_path" ]; then
    [ -d "$private_path" ] && [ ! -L "$private_path" ] || return 1
    private_resolved=$(readlink -f "$private_path" 2>/dev/null) || return 1
    [ "$private_resolved" = "$private_path" ] || return 1
    private_meta=$(stat -c "%a|%u|%g" "$private_path" 2>/dev/null) || return 1
    case "$private_meta" in "700|0|0"|"0700|0|0") return 0 ;; *) return 1 ;; esac
  fi
  private_parent=$(dirname "$private_path")
  private_parent_resolved=$(readlink -f "$private_parent" 2>/dev/null) || return 1
  [ "$private_parent_resolved" = "$private_parent" ] || return 1
  mkdir "$private_path" || return 1
  chmod 700 "$private_path" || { rmdir "$private_path" 2>/dev/null || :; return 1; }
  chown 0:0 "$private_path" || { chmod 700 "$private_path" 2>/dev/null || :; rmdir "$private_path" 2>/dev/null || :; return 1; }
  return 0
)

check_private_dir() (
  private_path=$1
  [ -d "$private_path" ] && [ ! -L "$private_path" ] || return 1
  private_resolved=$(readlink -f "$private_path" 2>/dev/null) || return 1
  [ "$private_resolved" = "$private_path" ] || return 1
  private_meta=$(stat -c "%a|%u|%g" "$private_path" 2>/dev/null) || return 1
  case "$private_meta" in "700|0|0"|"0700|0|0") return 0 ;; *) return 1 ;; esac
)"""


def _tree_digest_function() -> str:
    return """valid_guest_digest() (
  digest_value=$1
  case "$digest_value" in ""|*[!0123456789abcdef]*) return 1 ;; esac
  [ "${#digest_value}" -eq 64 ]
)

guest_file_digest() (
  digest_path=$1
  digest_line=$(sha256sum "$digest_path") || return 1
  digest_value=${digest_line%% *}
  valid_guest_digest "$digest_value" || return 1
  printf "%s\\n" "$digest_value"
)

tree_digest() {
  p=$1
  if [ -d "$p" ] && [ ! -L "$p" ]; then
    manifest=$(cd "$p" && find . -xdev -mindepth 1 -exec sh -c '
      for n do
        name_octets=$(printf "%s" "$n" | od -An -tx1) || exit 1
        name_hex=$(printf "%s" "$name_octets" | tr -d "[:space:]") || exit 1
        [ -n "$name_hex" ] || exit 1
        if [ -L "$n" ]; then
          target=$(readlink "$n") || exit 1
          target_octets=$(printf "%s" "$target" | od -An -tx1) || exit 1
          target_hex=$(printf "%s" "$target_octets" | tr -d "[:space:]") || exit 1
          meta=$(stat -c "%F|%a|%u|%g|%s|%Y|%i" "$n") || exit 1
          printf "L\\t%s\\t%s\\t%s\\n" "$name_hex" "$meta" "$target_hex"
        else
          meta=$(stat -c "%F|%a|%u|%g|%s|%Y|%i" "$n") || exit 1
          printf "M\\t%s\\t%s\\n" "$name_hex" "$meta"
          if [ -f "$n" ]; then
            digest_line=$(sha256sum "$n") || exit 1
            digest=${digest_line%% *}
            case "$digest" in ""|*[!0123456789abcdef]*) exit 1 ;; esac
            [ "${#digest}" -eq 64 ] || exit 1
            printf "C\\t%s\\t%s\\n" "$name_hex" "$digest"
          fi
        fi
      done
    ' sh {} +) || return 1
    sorted_manifest=$(printf "%s\\n" "$manifest" | LC_ALL=C sort) || return 1
    digest_line=$(printf "%s\\n" "$sorted_manifest" | sha256sum) || return 1
    digest=${digest_line%% *}
    valid_guest_digest "$digest" || return 1
    printf "%s\\n" "$digest"
  elif [ -f "$p" ] && [ ! -L "$p" ]; then
    guest_file_digest "$p"
  else
    return 1
  fi
}"""


def _mutation_loop(
    package: Package, records: list[dict], operation_id: str, restore: bool = False
) -> str:
    backup_root = _quote(_BACKUP_ROOT)
    operation_dir = _quote(f"{_BACKUP_ROOT}/{operation_id}")
    backup_dir = _quote(_backup_dir(package, operation_id))
    lines: list[str] = [
        _private_backup_function(),
        _tree_digest_function(),
        f"backup_root={backup_root}",
        f"operation_dir={operation_dir}",
        f"backup_dir={backup_dir}",
    ]
    if restore:
        lines.extend([
            '  if [ -e "$backup_root" ] || [ -L "$backup_root" ]; then check_private_dir "$backup_root" || { echo RESTORE_BACKUP_UNSAFE; exit 77; }; fi',
            '  if [ -e "$operation_dir" ] || [ -L "$operation_dir" ]; then check_private_dir "$operation_dir" || { echo RESTORE_BACKUP_UNSAFE; exit 77; }; fi',
            '  if [ -e "$backup_dir" ] || [ -L "$backup_dir" ]; then check_private_dir "$backup_dir" || { echo RESTORE_BACKUP_UNSAFE; exit 77; }; fi',
        ])
    else:
        lines.extend([
            '  safe_entry "$backup_root" || { echo APPLY_BACKUP_UNSAFE; exit 76; }',
            '  ensure_private_dir "$backup_root" || { echo APPLY_BACKUP_UNSAFE; exit 76; }',
            '  ensure_private_dir "$operation_dir" || { echo APPLY_BACKUP_UNSAFE; exit 76; }',
            '  if [ -e "$backup_dir" ] || [ -L "$backup_dir" ]; then echo APPLY_BACKUP_EXISTS; exit 76; fi',
            '  ensure_private_dir "$backup_dir" || { echo APPLY_BACKUP_UNSAFE; exit 76; }',
        ])
    for index, record in enumerate(records):
        path = record["path"]
        target = f"{_backup_dir(package, operation_id)}/{index:04d}"
        p, q = _quote(path), _quote(target)
        uid, gid, mode = record["uid"], record["gid"], record["mode"]
        tree, size, mtime, inode = record["tree"], record["size"], record["mtime"], record["inode"]
        if restore:
            lines.extend([
                f"p={p}; q={q}; uid={uid}; gid={gid}; mode={_quote(mode)}",
                f"expected_tree={_quote(tree)}; expected_size={size}; expected_mtime={mtime}; expected_inode={inode}",
                '  safe_entry "$p" || { echo RESTORE_UNSAFE; exit 78; }',
                '  if [ -e "$backup_dir" ] || [ -L "$backup_dir" ]; then safe_entry "$q" || { echo RESTORE_UNSAFE; exit 78; }; fi',
                '  if [ -e "$p" ] || [ -L "$p" ]; then',
                '    if [ -e "$q" ] || [ -L "$q" ]; then echo RESTORE_CONFLICT; exit 79; fi',
                '    current=$(tree_digest "$p") || { echo RESTORE_HASH_FAILED; exit 80; }',
                '    [ "$current" = "$expected_tree" ] || { echo RESTORE_DRIFT; exit 80; }',
                '    current_meta=$(stat -c "%a|%u|%g|%s|%Y|%i" "$p" 2>/dev/null) || current_meta=',
                '    current_mode=$(printf "%s\\n" "$current_meta" | cut -d "|" -f 1)',
                '    [ "$current_mode" = "0" ] && current_mode=000',
                '    [ "$current_mode|$(printf "%s\\n" "$current_meta" | cut -d "|" -f 2-)" = "$mode|$uid|$gid|$expected_size|$expected_mtime|$expected_inode" ] || { echo RESTORE_DRIFT; exit 80; }',
                '  elif [ -e "$q" ] || [ -L "$q" ]; then',
                '    [ ! -L "$q" ] || { echo RESTORE_UNSAFE; exit 78; }',
                '    current=$(tree_digest "$q") || { echo RESTORE_HASH_FAILED; exit 80; }',
                '    [ "$current" = "$expected_tree" ] || { echo RESTORE_DRIFT; exit 80; }',
                '    qmeta=$(stat -c "%a|%u|%g|%s|%Y|%i" "$q" 2>/dev/null) || qmeta=',
                '    qmode=$(printf "%s\\n" "$qmeta" | cut -d "|" -f 1)',
                '    quser=$(printf "%s\\n" "$qmeta" | cut -d "|" -f 2)',
                '    qgroup=$(printf "%s\\n" "$qmeta" | cut -d "|" -f 3)',
                '    qsize=$(printf "%s\\n" "$qmeta" | cut -d "|" -f 4)',
                '    qmtime=$(printf "%s\\n" "$qmeta" | cut -d "|" -f 5)',
                '    qinode=$(printf "%s\\n" "$qmeta" | cut -d "|" -f 6)',
                '    [ "$qmode" = "0" ] && qmode=000',
                f'    case "$qmode|$quser|$qgroup|$qsize|$qmtime|$qinode" in "{mode}|{uid}|{gid}|{size}|{mtime}|{inode}"|"000|0|0|{size}|{mtime}|{inode}"|"{mode}|0|0|{size}|{mtime}|{inode}"|"000|{uid}|{gid}|{size}|{mtime}|{inode}") ;; *) echo RESTORE_DRIFT; exit 80 ;; esac',
                '    source_device=$(stat -c "%d" "$q" 2>/dev/null) || source_device=',
                '    target_device=$(stat -c "%d" "$(dirname "$p")" 2>/dev/null) || target_device=',
                '    [ -n "$source_device" ] && [ "$source_device" = "$target_device" ] || { echo RESTORE_DEVICE_CHANGED; exit 80; }',
                '    chown "$uid:$gid" "$q" || { echo RESTORE_METADATA; exit 81; }',
                '    chmod "$mode" "$q" || { echo RESTORE_METADATA; exit 81; }',
                '    mv "$q" "$p" || { echo RESTORE_MOVE; exit 82; }',
                '  else echo RESTORE_MISSING; exit 83; fi',
                '  restored_tree=$(tree_digest "$p") || { echo RESTORE_PROOF_FAILED; exit 84; }',
                '  [ "$restored_tree" = "$expected_tree" ] || { echo RESTORE_CONTENT_DRIFT; exit 84; }',
                '  restored_meta=$(stat -c "%a|%u|%g|%s|%Y|%i" "$p" 2>/dev/null) || restored_meta=',
                '  restored_mode=$(printf "%s\\n" "$restored_meta" | cut -d "|" -f 1)',
                '  [ "$restored_mode" = "0" ] && restored_mode=000',
                '  [ "$restored_mode|$(printf "%s\\n" "$restored_meta" | cut -d "|" -f 2-)" = "$mode|$uid|$gid|$expected_size|$expected_mtime|$expected_inode" ] || { echo RESTORE_METADATA_DRIFT; exit 84; }',
            ])
        else:
            lines.extend([
                f"p={p}; q={q}; uid={uid}; gid={gid}; mode={_quote(mode)}",
                '  safe_entry "$p" && safe_entry "$q" || { echo APPLY_UNSAFE; exit 84; }',
                '  if [ -e "$q" ] || [ -L "$q" ]; then echo APPLY_CONFLICT; exit 85; fi',
                '  [ -e "$p" ] || [ -L "$p" ] || { echo APPLY_MISSING; exit 86; }',
                '  source_device=$(stat -c "%d" "$p" 2>/dev/null) || source_device=',
                '  target_device=$(stat -c "%d" "$backup_dir" 2>/dev/null) || target_device=',
                '  [ -n "$source_device" ] && [ "$source_device" = "$target_device" ] || { echo APPLY_DEVICE_CHANGED; exit 86; }',
            ])
    if restore:
        lines.extend([
            '  if [ -d "$backup_dir" ]; then rmdir "$backup_dir" 2>/dev/null || :; fi',
            '  if [ -d "$operation_dir" ]; then rmdir "$operation_dir" 2>/dev/null || :; fi',
        ])
    else:
        for index, record in enumerate(records):
            p = _quote(record["path"])
            q = _quote(f"{_backup_dir(package, operation_id)}/{index:04d}")
            uid, gid, mode = record["uid"], record["gid"], record["mode"]
            lines.extend([
                f"p={p}; q={q}; uid={uid}; gid={gid}; mode={_quote(mode)}",
                '  mv "$p" "$q" || { echo APPLY_MOVE; exit 87; }',
                '  if ! chown 0:0 "$q"; then mv "$q" "$p" 2>/dev/null || :; echo APPLY_METADATA; exit 88; fi',
                '  if ! chmod 000 "$q"; then chown "$uid:$gid" "$q" 2>/dev/null || :; chmod "$mode" "$q" 2>/dev/null || :; mv "$q" "$p" 2>/dev/null || :; echo APPLY_METADATA; exit 88; fi',
            ])
        lines.append("sync")
    return "\n".join(lines)


def _expected_state_check(fingerprint: str) -> str:
    return "\n".join([
        "state=$(collect_state)",
        'actual_line=$(printf "%s" "$state" | sha256sum) || { echo PACKAGE_SNAPSHOT_HASH_FAILED; exit 89; }',
        'actual=${actual_line%% *}',
        'valid_guest_digest "$actual" || { echo PACKAGE_SNAPSHOT_HASH_FAILED; exit 89; }',
        f'[ "$actual" = "{fingerprint}" ] || {{ echo STALE_PACKAGE_SNAPSHOT; exit 89; }}',
    ])


def _process_check_program() -> str:
    """Confirm force-stop removed every process for the selected package."""
    return """process_dump=$(ps -A -o PID,NAME 2>/dev/null) || { echo PROCESS_CHECK_UNAVAILABLE; exit 92; }
process_header=$(printf "%s\\n" "$process_dump" | head -n 1)
printf "%s\\n" "$process_header" | grep -Eiq '(^|[[:space:]])PID([[:space:]]|$)' || { echo PROCESS_CHECK_UNSUPPORTED; exit 92; }
printf "%s\\n" "$process_header" | grep -Eiq '(^|[[:space:]])NAME([[:space:]]|$)' || { echo PROCESS_CHECK_UNSUPPORTED; exit 92; }
process_check_ok=1; process_active=0; process_rows=0
while IFS=' ' read -r process_pid process_name process_extra; do
  [ "$process_pid" = "PID" ] && continue
  [ -n "$process_pid" ] || continue
  case "$process_pid" in *[!0-9]*) process_check_ok=0; continue ;; esac
  [ -n "$process_name" ] && [ -z "$process_extra" ] || { process_check_ok=0; continue; }
  process_rows=$((process_rows + 1))
  case "$process_name" in "$pkg"|"$pkg":*) process_active=1 ;; esac
done <<BLUESTACKS_GUEST_PROCESSES
$process_dump
BLUESTACKS_GUEST_PROCESSES
[ "$process_check_ok" = 1 ] || { echo PROCESS_CHECK_UNSUPPORTED; exit 92; }
[ "$process_rows" -gt 0 ] || { echo PROCESS_CHECK_UNSUPPORTED; exit 92; }
[ "$process_active" = 0 ] || { echo PROCESS_REMAINS; exit 93; }"""


def _operation_output(output: str, marker: str, operation_id: str) -> None:
    if not isinstance(output, str) or marker + operation_id not in output:
        raise RuntimeError("Guest package operation did not return a verified completion marker.")


class GuestPackages:
    """Guest-side inventory with allowlisted, reversible quarantine."""

    def __init__(
        self,
        shell: Callable[[str], str],
        home_guard: Callable[[str], None] | None = None,
    ) -> None:
        if not callable(shell):
            raise TypeError("shell must be a callable guest command adapter.")
        if home_guard is not None and not callable(home_guard):
            raise TypeError("home_guard must be callable when provided.")
        self._shell = shell
        self._home_guard = home_guard

    def inspect(self, package: Package, *, apk: bool, compiled: bool, data: bool) -> dict:
        known = _catalog_package(package)
        selection = _selection(apk, compiled, data)
        if not any(selection.values()):
            state = "SELECTION\t0\t0\t0"
            return {
                "schema": _SCHEMA, "package": known.name, "selection": selection,
                "status": "unchanged", "reason": "No guest package files were selected.",
                "paths": [], "facts": {}, "sources": [], "records": [], "unsafe": [],
                "state": state, "fingerprint": hashlib.sha256(state.encode("utf-8")).hexdigest(),
            }
        return _snapshot(known, selection, self._shell(_probe_script(known, selection)))

    def apply(self, package: Package, snapshot: dict, operation_id: str) -> None:
        known = _catalog_package(package)
        _check_operation_id(operation_id)
        checked = _validate_snapshot(known, snapshot)
        if checked["status"] != "ready":
            raise RuntimeError("Package is not eligible for guest cleanup.")
        records = _mutation_paths(known, checked)
        if not records:
            raise RuntimeError("No selected allowlisted package paths are available.")
        if known.home:
            self._guard_home(known)
        script = "\n".join([
            "# BLUESTACKS_GUEST:apply:v1",
            "set -eu",
            '[ "$(id -u)" = "0" ] || { echo GUEST_ROOT_REQUIRED; exit 77; }',
            f"pkg={_quote(known.name)}",
            _inventory_program(known, checked["selection"]),
            _expected_state_check(checked["fingerprint"]),
            "if [ " + ("1" if checked["facts"].get("installed") else "0") + ' = 1 ]; then am force-stop --user 0 "$pkg" || exit 90; fi',
            _process_check_program(),
            _expected_state_check(checked["fingerprint"]),
            _safe_path_function(),
            _mutation_loop(known, records, operation_id),
            f"echo APPLIED:{operation_id}",
        ])
        _operation_output(self._shell(script), "APPLIED:", operation_id)

    def verify(self, package: Package, snapshot: dict, operation_id: str) -> str:
        known = _catalog_package(package)
        _check_operation_id(operation_id)
        checked = _validate_snapshot(known, snapshot)
        records = _mutation_paths(known, checked)
        if not records or checked["status"] != "ready":
            raise RuntimeError("No eligible package operation can be verified.")
        lines = [
            "# BLUESTACKS_GUEST:verify:v1",
            "set -eu",
            '[ "$(id -u)" = "0" ] || { echo GUEST_ROOT_REQUIRED; exit 77; }',
            _safe_path_function(),
            _private_backup_function(),
            _tree_digest_function(),
            f"backup_root={_quote(_BACKUP_ROOT)}",
            f"operation_dir={_quote(_BACKUP_ROOT + '/' + operation_id)}",
            f"backup_dir={_quote(_backup_dir(known, operation_id))}",
            'check_private_dir "$backup_root" && check_private_dir "$operation_dir" && check_private_dir "$backup_dir" || { echo VERIFY_BACKUP_UNSAFE; exit 90; }',
        ]
        for index, record in enumerate(records):
            p = _quote(record["path"])
            q = _quote(f"{_backup_dir(known, operation_id)}/{index:04d}")
            tree = _quote(record["tree"])
            lines.extend([
                f"p={p}; q={q}; expected_tree={tree}",
                '  safe_entry "$p" && safe_entry "$q" || { echo VERIFY_UNSAFE; exit 91; }',
                '  if [ -e "$p" ] || [ -L "$p" ]; then echo VERIFY_PATH_REMAINS; exit 92; fi',
                '  [ -e "$q" ] && [ ! -L "$q" ] || { echo VERIFY_QUARANTINE_MISSING; exit 93; }',
                '  qmeta=$(stat -c "%a|%u|%g|%s|%Y|%i" "$q" 2>/dev/null) || qmeta=',
                '  qmode=$(printf "%s\\n" "$qmeta" | cut -d "|" -f 1)',
                '  quser=$(printf "%s\\n" "$qmeta" | cut -d "|" -f 2)',
                '  qgroup=$(printf "%s\\n" "$qmeta" | cut -d "|" -f 3)',
                '  qsize=$(printf "%s\\n" "$qmeta" | cut -d "|" -f 4)',
                '  qmtime=$(printf "%s\\n" "$qmeta" | cut -d "|" -f 5)',
                '  qinode=$(printf "%s\\n" "$qmeta" | cut -d "|" -f 6)',
                '  [ "$qmode" = "0" ] && qmode=000',
                f'  [ "$qmode|$quser|$qgroup|$qsize|$qmtime|$qinode" = "000|0|0|{record["size"]}|{record["mtime"]}|{record["inode"]}" ] || {{ echo VERIFY_QUARANTINE_NOT_PRIVATE; exit 94; }}',
                '  actual_tree=$(tree_digest "$q") || { echo VERIFY_HASH_FAILED; exit 95; }',
                '  [ "$actual_tree" = "$expected_tree" ] || { echo VERIFY_CONTENT_DRIFT; exit 95; }',
            ])
        if checked["selection"]["apk"]:
            lines.extend([
                f"pkg={_quote(known.name)}",
                'pm_paths=$(pm path --user 0 "$pkg" 2>/dev/null) || pm_paths=$(pm path "$pkg" 2>/dev/null) || pm_paths=',
                'pm_installed=$(pm list packages --user 0 "$pkg" 2>/dev/null) || { echo VERIFY_PM_UNAVAILABLE; exit 96; }',
                "stale=0",
                'if [ -n "$pm_paths" ] || printf "%s\\n" "$pm_installed" | grep -Fqx "package:$pkg"; then stale=1; fi',
                'printf "PM_STALE\\t%s\\n" "$stale"',
            ])
        else:
            lines.append('printf "PM_STALE\\t0\\n"')
        lines.append(f"echo VERIFIED:{operation_id}")
        output = self._shell("\n".join(lines))
        _operation_output(output, "VERIFIED:", operation_id)
        if "PM_STALE\t1" in output or "PM_STALE 1" in output:
            return (
                f"{known.name} APK files are physically quarantined, but Android Package Manager "
                "still reports a package record. Its registration was not changed."
            )
        if "PM_STALE\t0" not in output and "PM_STALE 0" not in output:
            raise RuntimeError("Guest verification omitted Package Manager state.")
        return ""

    def restore(self, package: Package, snapshot: dict, operation_id: str) -> None:
        known = _catalog_package(package)
        _check_operation_id(operation_id)
        checked = _validate_snapshot(known, snapshot)
        if checked["status"] != "ready":
            return
        records = _mutation_paths(known, checked)
        if not records:
            return
        script = "\n".join([
            "# BLUESTACKS_GUEST:restore:v1",
            "set -eu",
            '[ "$(id -u)" = "0" ] || { echo GUEST_ROOT_REQUIRED; exit 77; }',
            _safe_path_function(),
            _mutation_loop(known, records, operation_id, restore=True),
            "sync",
            f"echo RESTORED:{operation_id}",
        ])
        _operation_output(self._shell(script), "RESTORED:", operation_id)

    def _guard_home(self, package: Package) -> None:
        if self._home_guard is None:
            raise RuntimeError("Home cleanup requires a verified replacement Home guard.")
        self._home_guard(package.name)


def _check_operation_id(operation_id: str) -> None:
    if not isinstance(operation_id, str) or not _OPERATION_ID.fullmatch(operation_id):
        raise ValueError("operation_id must be 32 lowercase hexadecimal characters.")
