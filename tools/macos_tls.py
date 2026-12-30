"""PyInstaller runtime hook for portable macOS HTTPS trust."""
from __future__ import annotations

import os
import ssl
import sys
from pathlib import Path


_TRUST_RELATIVE = ("macos_tls_trust", "cacert.pem")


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


def _runtime_hook() -> None:
    if sys.platform != "darwin":
        return
    _configure_ssl()
    if sys.argv[1:] == ["--verify-packaged-tls"]:
        raise SystemExit(0 if _packaged_tls_is_ready() else 1)


_runtime_hook()
