"""PyInstaller runtime hook for portable macOS HTTPS trust."""
from __future__ import annotations

import os
import ssl
import sys
from pathlib import Path


_TRUST_RELATIVE = ("macos_tls_trust", "cacert.pem")
_KISS_RECEIPT = "bsrootgui-live-kiss-receipt.json"
_KISS_PACKAGE = "fr.neamar.kiss"
_KISS_SIGNER = "ec038e5b12c9fb8df23b5ecc1f71dd251bc503b30cec8d58a00cfae2c31abf1b"
_MAX_KISS_BYTES = 256 * 1024 * 1024


def _bundled_ca_file() -> str | None:
    root = getattr(sys, "_MEIPASS", None)
    if not root:
        return None
    try:
        root = Path(root).resolve()
        if root.name == "Frameworks" and root.parent.name == "Contents":
            trust_root = root.parent
            path = trust_root / "Resources" / Path(*_TRUST_RELATIVE)
        else:
            trust_root = root
            path = root.joinpath(*_TRUST_RELATIVE)
        if path.is_symlink() or not path.is_file():
            return None
        resolved = path.resolve()
        return str(resolved) if resolved.is_relative_to(trust_root) else None
    except (OSError, ValueError):
        return None


def _configure_ssl() -> None:
    # Respect an explicit user trust configuration, including an empty value.
    if "SSL_CERT_FILE" in os.environ or "SSL_CERT_DIR" in os.environ:
        return
    ca_file = _bundled_ca_file()
    if ca_file is not None:
        os.environ["SSL_CERT_FILE"] = ca_file


def _default_https_context():
    factory = getattr(ssl, "_create_default_https_context", None)
    return (factory if callable(factory) else ssl.create_default_context)()


def _packaged_tls_is_ready() -> bool:
    ca_file = _bundled_ca_file()
    if ca_file is None:
        return False
    try:
        paths = ssl.get_default_verify_paths()
        if not paths.cafile or os.path.realpath(paths.cafile) != os.path.realpath(ca_file):
            return False
        contexts = (ssl.create_default_context(), _default_https_context())
        return all(
            context is not None
            and context.verify_mode == ssl.CERT_REQUIRED
            and context.check_hostname
            and bool(context.get_ca_certs())
            for context in contexts
        )
    except Exception:
        return False


def _private_receipt_path() -> Path | None:
    import stat

    try:
        tempdir = os.environ.get("TMPDIR")
        if not tempdir:
            return None
        temp_root = Path(tempdir).resolve(strict=True)
        if Path.cwd().resolve(strict=True) != temp_root or not temp_root.is_dir():
            return None
        if stat.S_IMODE(temp_root.stat().st_mode) & 0o077:
            return None
        receipt = temp_root / _KISS_RECEIPT
        return None if receipt.exists() or receipt.is_symlink() else receipt
    except OSError:
        return None


def _write_receipt(path: Path, receipt: dict) -> bool:
    import json

    payload = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(payload) > 512:
        return False
    try:
        with path.open("xb") as output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        return True
    except OSError:
        return False


def _verify_packaged_kiss() -> int:
    """Exercise the signed auto-KISS acquisition path without Android or UI."""
    if not getattr(sys, "frozen", False) or not getattr(sys, "_MEIPASS", None):
        return 11
    import re
    import tempfile

    if not _packaged_tls_is_ready():
        return 10
    receipt_path = _private_receipt_path()
    if receipt_path is None:
        return 15
    try:
        from debloat import apk
    except Exception:
        return 11

    sdk, abis = 33, ("arm64-v8a",)
    try:
        info = apk.latest_kiss(sdk, abis)
    except apk.fdroid.CompatibilityError:
        return 13
    except (apk.fdroid.MetadataError, apk.fdroid.SignatureError):
        return 12
    except apk.fdroid.DownloadError:
        return 14
    except Exception:
        return 11

    if (info.package != _KISS_PACKAGE or info.signer != _KISS_SIGNER
            or not isinstance(info.version, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}", info.version)
            or not isinstance(info.digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", info.digest)):
        return 12
    if (type(info.min_sdk) is not int or info.min_sdk > sdk
            or (info.max_sdk is not None and (type(info.max_sdk) is not int or info.max_sdk < sdk))
            or (info.abis and "arm64-v8a" not in info.abis)):
        return 13

    destination = None
    staged_path = None
    try:
        with tempfile.TemporaryDirectory(prefix="bsrootgui-kiss-download-") as directory:
            destination = Path(directory) / "kiss.apk"
            downloaded = apk.download_kiss(destination, info=info)
            if downloaded != info or destination.is_symlink() or not destination.is_file():
                return 14
            size = destination.stat().st_size
            if not 0 < size <= _MAX_KISS_BYTES:
                return 14
            with apk.verified_copy(destination, info.digest) as staged:
                staged_path = Path(staged)
                if (staged_path.is_symlink() or not staged_path.is_file()
                        or staged_path.stat().st_size != size):
                    return 14
        if ((destination is not None and (destination.exists() or destination.is_symlink()))
                or (staged_path is not None and (staged_path.exists() or staged_path.is_symlink()))):
            return 14
    except apk.fdroid.CompatibilityError:
        return 13
    except apk.fdroid.MetadataError:
        return 12
    except apk.fdroid.SignatureError:
        return 12
    except (apk.fdroid.DownloadError, OSError, RuntimeError):
        return 14
    except Exception:
        return 11

    receipt = {
        "schema": 1, "package": info.package, "version": info.version,
        "digest": info.digest, "signer": info.signer, "bytes": size,
    }
    return 0 if _write_receipt(receipt_path, receipt) else 15


def _runtime_hook() -> None:
    if sys.platform != "darwin":
        return
    _configure_ssl()
    if sys.argv[1:] == ["--verify-packaged-tls"]:
        raise SystemExit(0 if _packaged_tls_is_ready() else 1)
    if sys.argv[1:] == ["--verify-packaged-kiss"]:
        raise SystemExit(_verify_packaged_kiss())


_runtime_hook()
