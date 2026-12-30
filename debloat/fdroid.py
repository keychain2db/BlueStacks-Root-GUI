"""Fetch and verify the current KISS release from F-Droid's signed index.

The small signed entry file authenticates the SHA-256 and size of index-v2.
Only the KISS records are retained in a one-entry in-memory cache, keyed by
that signed digest, so a preview and its following download do not repeat the
large index transfer. No unsigned or stale release is used as a fallback.
"""
from __future__ import annotations

import base64
import errno
import gzip
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import warnings
import zlib
from dataclasses import dataclass
from pathlib import Path

_REPO = "https://f-droid.org/repo/"
_ENTRY_URL = _REPO + "entry.json"
_ENTRY_SIGNATURE_URL = _ENTRY_URL + ".asc"
_MAX_ENTRY_BYTES = 64 * 1024
_MAX_SIGNATURE_BYTES = 32 * 1024
_MAX_INDEX_BYTES = 128 * 1024 * 1024
_MAX_COMPRESSED_INDEX_BYTES = 32 * 1024 * 1024
_MAX_APK_BYTES = 256 * 1024 * 1024
_MAX_APK_VERSIONS = 100
_TIMEOUT_SECONDS = 18
_ATTEMPTS = 3
_BACKOFF_SECONDS = (0.2, 0.5)
_MAX_AGE_DAYS = 30
_PROGRESS_MIN_BYTES = 1024 * 1024
_CLOCK_SKEW_MS = 5 * 60 * 1000
_FDROID_PRIMARY_FINGERPRINT = "37D2C98789D8311948394E3E41E7044E1DBA2E89"
_FDROID_SIGNING_SUBKEY_FINGERPRINT = "802A9799016112346E1FEFF47A029E54DD5DCE7A"
_FDROID_PUBLIC_KEY_SHA256 = "907afad38d2fc3d9f68cba882c62620fb2cf8dfb8a4b84573f1efa02e2d6620a"
_FDROID_PUBLIC_KEY_B64 = (
    "LS0tLS1CRUdJTiBQR1AgUFVCTElDIEtFWSBCTE9DSy0tLS0tClZlcnNpb246IEdudVBHIHYxCgptUUlOQkZOYVpCY0JFQURW"
    "eXZna3MyZ2pHOVZySFB2dWxWSDYycHpOMkxwaUQ3bHFMaEF0cFhTTi9aTmd0a1lwCkhiUkpmUmN1WnpCVVZHaHVNcUlSYjgv"
    "QjRPWTE5em9uSGF6c3RaQXl3RDJvalRvQzBvczBoeExEVTJIN2pWbmgKSHpzQXVFa1BSNGhwenNmdGlhMGZ6RDRJbG9tUTB6"
    "UC9DNUs5d3RoMkN3K0dGbXhoSTFhQlpjcnhWSmh1VkxwZQp3U1JTaFV2YTJpWU5VSVB2cTAyeEZoVFd3b0lwUnhHSGVUL1hk"
    "TEVpK0lIdTAzMXYzbWxNNXZVNXpiSTFVRk1iCkk3QW5OQnlIZnVLUTZQaURPeXAxNFF6Q3c1N2JnQVM4YVJCOVVLNmUxeHNW"
    "T1ZZSUdOS3M5eG5FcmRZS0oyOTUKREF4bi9uSEQrb2FvVkhQL05odU1tY05LSzUydmpHNUhlWnlrSE5xbjVHQUo0dVBGc3BX"
    "eFJOQ0YrUG5FbmMyOApFR0dZcWw1VTNqYkl3bWNablZrS1JhaFlSbWY1WlJNeVhyb2xvZURBUnZDajduUzg5RGc3UUFkMXJJ"
    "OHIyUHpZCmVJYnlqcktUT2lYVVdjNk4vMDdrNmsxcWZ6UXVNdUJuekFuWXhVeHM1anMya1FTWjhTWWRaQm1XT2pVSVdBL0UK"
    "L0htekdGRWZINytTZ2poUVBqYjU2Sm5VdW5obWExcCtKRjlaZm52RFFBckUwRDVyQlFrRHFhNFo3Vkp0QkZ6TwpBU1VNQjBF"
    "ektsQ0JOMmc3S1dsandiTUY2WHpDVGtNUG1iUEhMaU4xWG94d2lCb3pCUHRuQnhQRW96K0UwZElVCkJhSWc3OW5xNWYzaHdX"
    "c0ZUV2Z5SjlmRWZpTDBoZzRreWRVblJNVDBXdzlYZjh2V1dMcDA2V3EwZlFBUkFRQUIKdEJ0R0xVUnliMmxrSUR4aFpHMXBi"
    "a0JtTFdSeWIybGtMbTl5Wno2SkFqZ0VFd0VDQUNJRkFsTmFaQmNDR3dFRwpDd2tJQndNQ0JoVUlBZ2tLQ3dRV0FnTUJBaDRC"
    "QWhlQUFBb0pFRUhuQkU0ZHVpNkpNS1VRQUtxNy8vUHlMeGhCCnpMeTJ0VDA1VDFGSnlnZGRoeXE5NHhaZzFRZ1doYkRuVk5z"
    "bGsrZU53U3hucDFMUGY3UXN3TS8xUjRVZ0V6YUoKOGgzYS9pTW9BT1lvWC9sZUFlcE5TeDlWeGxuQnlQdTdoZU42QitjNjFu"
    "WXBWNm5ROXZZd0kzRmlFdmNIczJ2eAptUHcxWWlqdGx1bU1IY3ByN2dYQVdncVN2ZVJCQXJFdnVxb1BMUGl6WU9KZmg4NE5o"
    "Vjl1RWV0aFNXa2FvTTBYCnRYVm1hRFhPRm1ta3ZzZ3FEeEZaZjVqVTRSUW5yeGVrYUdHb2toczdCQ1orRHZhd253MUN1NWVQ"
    "K2dzY2JTYW0KbUF0YnByUm1BTGY1RWNGaGxGNElmcjl2dnl0SmQ0cGpNUm1YbTRQZktla3lPbWo4cFBOKzJkV1hVaUV3TnBy"
    "Nwpkd04xOVdobHlXMXZFWEpnMS9SRDZJTzJoclY4NTRvSko2bVZHTzJSV0E1ZXhpcEROUFlmZnhFR1RuTVJFUXhvCktMVjZs"
    "bzVpbU5vT3ZvUE9vTG0xazkwQ094WDlkOElFcHVSdzRTNUt3a0lobHFNWVIzWVlDMWpnSmw4ZUp6LzMKeVBkdjNGcUJZV0dP"
    "YnoxbjY0SldUanFBUWtZZUFQbm9tSko3N3V2NDdqWGJINStJYU02TnJaQ3hUNlJEMHMzRgpNenVST1F5VHdCNFdacU5qVGRM"
    "OFgzSGM2bGpsV1J2QUlxaUkzanRTR21WQjJPYmFDeWtaQ2JoMFQyUE1aQzBICnp3K1hpZFV0dXVzSzVJVktZeko3ajRwbnF4"
    "TS9hOFdFZGM4ZFozVit0RXVhVzM3LzRoaTRqSkQ2dDJtdGhRaW4KTE8ra25hYWFwK2hSOWtHODRoeEFkSCtRUk44dDZkTFF1"
    "UUdOQkZOYVpPSUJEQUNnVWY4OUZ1Y1VIVUc3K0wvWQpnTEFJY1l2ZW9MaWEzNHFZUFdjVXpQTUVIL2JJdFhqTEttYi9mK202"
    "K0RkdjlOR2wzTjY4SVdGaWw2WW9oY3lXCnd1bzQxWEJFQXhCbjJVOFBlMVErSVZyajllMGRHOG4wZ1dHa1ZPK3hWUnNWalNV"
    "bTdOVzdydUlDMWthcDkzS0EKZzE5Y3RvRFcvdlR1c283MUlqV0VSem9VWHBmNitZcmxpY2l0TG9mRk5UT0FDbDhEQVJuRWp4"
    "Znl4dmUrWWtGcgpHaEtUV2x5TEhHL2owSTY5aGd2ZGpxVUlXTWZaaEl0SnoxLzBDaSswNHJGdWp4NnM1TjZ0eGxpRWl5MzFF"
    "cFZKClZrQ0Y1bHY2aEpPclJRUmVYeWVzWk9pQ3ZLc1hKVG84aW5VNjJ6bjVDbllMMm9jcVREQk9vWTdyUjl6a0o3ME8KVUJn"
    "TEkrMXpmYnBBcW01bTl1WEpVRWc4S1JkMlVsU0o3eEZMM0dvdWlkZjZRc1VEbWo0SlB1QzhaaFR6dmUraApHWDduNjhLbjJr"
    "MTNQSEgvU0pxQy9JeWZSU0xnZzRvMjczSG9SbG8zWXlXOFo0ZW1tWHhtUzExcjNWQUxzaGNPCk16ZFhLMDh5Mkd4RVBpdkRL"
    "OXgxTUpsY3hlODU4eEdRRHAxdVAvb1RTMW11UFdzQUVRRUFBWWtEeEFRWUFRSUEKRHdVQ1UxcGs0Z0liQWdVSkNXWUJnQUdw"
    "Q1JCQjV3Uk9IYm91aWNEZElBUVpBUUlBQmdVQ1UxcGs0Z0FLQ1JCNgpBcDVVM1YzT2VtRVZDLzlCcjZERFBIYzUxcEczWHp1"
    "Z0JIT093NFVtWkdRc2lSbmpjL0YxcG1YdWlqTWlDMjZMClVzdjArYjYzR0g3RmFLZWlXS3dHcXpVNHcxcWNiajJCUjg2aHcr"
    "SlpNMG5tSDVsQW9NTVo2R3AwdHdXUEtFTHAKVm82alN2dHZwQ0FaWnVrVEwyc1ltVWJFWEZnbzVYWXUvc2xJS0hHWWZSU3pu"
    "WGQrL3BldlVRQWtVL3B0cXUyZgpKMnBpTUU1Z0s5YW5ENmEyMDhXYXp3dFpnelJkKzg5RXJvVFhxKy9sd1NMbVVwVkpsR2Fj"
    "YTBrR0VLcUNTZkh1ClV2dHJtTGpzV3ZwYzFrK1dzcElSeUpkOG1oK2J6NGpWMGNKSXJ4aFBQVEtTTTdGYVpjTTNaNWJmR2Zr"
    "RkJuZmMKR0grbDhCcjV3c1UvZU9QNGw3UlBvZE5iVVdtK0ErMWw5a3lTVTh5VGtOMjFXRXAvdTFGTys0Qlc3S2hWS3RZeQps"
    "U1I4T3NJc0hRQlRZcjBKUkZlK2lRNkNjWUF5TGV4NC9BTUFpOXdGMUtmMFdiMGh1eUVlZm9neWt4Zlo4dHlGCnhOcng1ck43"
    "MU9aSG1OQWJiMVFCRFVPQ1hteStleFBUWmtVdThlYTVCTXg5ZnY2OXd5N1NTbWR2UGFkMTVRVzgKZlFKQjRLa25hQ0xuRjU0"
    "blNSQUF3eGYvM3FSR1BoM08wYVcyT1lPbUx2NWc3ZUZJVDJvWjFIdmNxMy81dkNMSwpCQ1JrRmdoeDJCYWs0TlVpOTF4Rk1r"
    "VURPVGtkb1l6cDc3cEZxNkNFekk0M0VpVlF3dFRhRGJQWmo0M2p4N1UyCi9OTVczREJZMWNpTnZqUFdJdGtDYnFqOEt2NC96"
    "UVFsYkE3M1FtbmhIay9pM1ZOelk4S3gwN1Z2Kzh0WWp3MWwKdDlnN3Zrbityb0g2a1BnRjZLeHJtaFl0azdGSjluZFhwdW1t"
    "bnEzdks2bTBpV0d2blAwU05BWFl3MG82c2NFMQpnMlNhN2VxT1UyM1Q0RFgyQ2lYM1FaMmRHK3RWUkcxanRuMEM2MEJjZnFY"
    "d1N6bXRwZXUrdGhVanhOdlByblFZCmNTazV4Ulg2eGJOTlJFdUJIZVF2WUs2TWM2eWJEN0x4ZG5yZ2lGWjVFb1JRU21mYmxk"
    "Nmg5SFZiSGg1cThCS2IKaWZhN1RlQUErUjF6NWRtdUdJc1BVekVQcXJOYXZnaUhQV09MWHZkU3lvQlJqOWYzMm9ZNjB6cUJF"
    "anZGYmF1dgpJRmVyM0FJc0lNVFkyRFdPMEwwYXE2VmI0S1pNREVScmtwaFRuV0RVbHV2YXZHSXNjdDhqVlVzVm5abUJWQ200"
    "CldNM09ueGJKWm54a1UrRm1Pb1FOemZhbVNFWC8wY3AzMm80bFo0b2kzMVIzdXYvWm1rS1MrVC92NGduR0pkd2sKbGdMTU1v"
    "TVVGWVVNYkdQNjc3UDVqdzVkVVQyeDVKN0pUNExiZWE0VjJNSDN6TkR0NjhZZWNZcDNKWE5hcG1RdAp3Kys1YXgveU02cU5O"
    "RG85dWRNK1VFT1huMVFnK0FhREVVVFhQWVBJcGtpN0dsbmVCdFU1TllzWWIyTXVvNis1CkFZMEVVMXBsTVFFTUFMeU00MnVv"
    "dlNBbUVpS25jK3R1Qzh3aXdCdzl3Q3ZHVUNUR3ZyaytZVmxBM1lrZmNKR1UKeFNQN0RrSWd1ZlNjZHc2ZTNOaXpoTGlRcHln"
    "TTU0VlZtQkswWG1VbVZ2WGM1T0pPd0ZYSFRIdDVwWDZIZEw1MgpmWjFBa0d1NUJKWmRNelBxOXpKcnVOc3pZVEFrVGs1ZnNV"
    "MGFMSG5ZUW5Td241bkliT1dodkZqWW5nOGNZYVFkCkFiR1JFMVNkT0VCQm9SaGdhb3FBK2F4cFpPNTFvZzlsZTJ3YklqNHkr"
    "WmJDM284MG1YNFVlellUdTRkNmpzcHoKSGhqdUJQdGhkRWhxUVJ4U3kwVlBFak9HSW9NVmJySXM1UktwaE5GaW5MdEtOYjJa"
    "SnlqbTFmVmlOaTErOWxncgpIT3Q1YVFnQVhpV2xwc2RpanhzeGlYNHA3VjNLSFp1NHZ6MVBBQWwzUTFPSmt2RjZJbk5YOE5Q"
    "eGY0aGpNa0E3CmdiYWNDSnJ0R2trVkY1Smx4SzJlTEEvUURsSTlMN1cwUTRHOHA2eXJaNDcrNkN5S0x3aW5CODRrVURSQmtM"
    "NFoKdDVnUGYwcmNQaGZaNklXc09raWtGTkdKZWp4dnFPNmFZQzhKSzVEVkdkbVpGd2t5Y1Q5NnFuYUVlNklvRDVEagovZ0pq"
    "NVpOL04rRGJVUUFSQVFBQmlRSWxCQmdCQWdBUEJRSlRXbVV4QWhzTUJRa0paZ0dBQUFvSkVFSG5CRTRkCnVpNkpzOUFQL0F0"
    "MmFnNmg4UEZQTTMzbjFOTjRlVk11UCtaaDhFa25YelNkdFNCd3RkamFvZDF3a2dvL0QvdU4KNlM1RUJDMkNabGc3YlR4Q2xa"
    "YXRLQ1kzbGtuL29zamYveXVpcmpXbEFQWnF3NFBSVlMwL25ya3JrWmtXTDNJdgpYdVcrcmhwcVA5S3R0K3NZam0rZWlJWHVG"
    "MGdlTjM0cDhTVzBnNSttVnhFM0ZqZThIVHRUc1diSnBkMG9USzRKCkk2cVltc0VSK2Fuc1pJa25XOVFoRXl2QVVHVFdwa3Mr"
    "WjJENlhvVjZKcUVzdkFzOE0zUGFBL2UvKzIyaU0wT0kKYTR6K09lVjFTWU05dnloQ1pDTk50Qk8vZDF2c0ZpOUlnMWQ0YUFL"
    "KzVMYys5WGp4ekNhdzdESlV5ZlpGWWMvaApKSHBNTVcwY2ZPamdmVWRFcW9YcDVZdUxVZVpUNWxhRHgzOEhlTlVnVlFmYTZV"
    "SlBDV2dHNXVOTnh2ZG1IdzQ5Ck9ZZGZWZi9HUHFCdi93WktrZTFGUnJCRDgya2ZEUnZtbUdOSCt3NnZ4YUd4di9MRUsvaDdL"
    "VUtONWFkRkdUSDEKcWxpN2JvcGhnd2ptRFloREJ3UVEzTmNrWVhRSXdLSWNTUHZvS24xT2tRVDVEd1JPTGs4cjdSUHdOeGY0"
    "YjEvcgpKLzFYQWZMay9mTHBpTjBDcmFpWTJKcTRmMDMzeis5Q2ZQTzBtWWprN25MNUpZVmtmWGpUaENGOWY1MmdSVlM2Cmtr"
    "dE42N0lHYWF5aThwZ0tnajRmL0s0VTNwMHVBVWdLTmo0bCtUZEN5bWlpRXZocUU2RUh4R2ZtSmFVaDlJb2YKSWFxaVVSelpH"
    "eFE4Rk4xQnVJdkp0VTRTYkV5VEdYYUI1WXM5ODkzS044Slgyb3ptc0Y0awo9ZW5GWAotLS0tLUVORCBQR1AgUFVCTElDIEtF"
    "WSBCTE9DSy0tLS0tCg=="
)
_FDROID_PUBLIC_KEY = base64.b64decode(_FDROID_PUBLIC_KEY_B64)
if hashlib.sha256(_FDROID_PUBLIC_KEY).hexdigest() != _FDROID_PUBLIC_KEY_SHA256:
    raise RuntimeError("The embedded F-Droid verification key does not match its reviewed digest.")
_HEX_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_SAFE_APK_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*\.apk\Z")
_PRERELEASE = re.compile(
    r"(?<![a-z])(?:alpha|beta|rc|preview|pre|nightly|dev|snapshot)(?![a-z])",
    re.IGNORECASE,
)


class FdroidError(RuntimeError):
    """Base class for safe, user-actionable KISS acquisition failures."""


class MetadataError(FdroidError):
    """Signed repository metadata is missing, stale, malformed, or inconsistent."""


class SignatureError(FdroidError):
    """Repository signature, index digest, or pinned APK signer did not match."""


class CompatibilityError(FdroidError):
    """No verified stable KISS version supports the selected Android target."""


class DownloadError(FdroidError):
    """A bounded network transfer failed or did not match its signed identity."""


class CancelledError(FdroidError):
    """The caller cancelled KISS metadata or APK acquisition."""


@dataclass(frozen=True)
class Release:
    package: str
    version: str
    version_code: int
    min_sdk: int
    max_sdk: int | None
    digest: str
    signer: str
    abis: tuple[str, ...]
    filename: str
    size: int


_CACHE_LOCK = threading.RLock()
_INDEX_CACHE_DIGEST: str | None = None
_INDEX_CACHE_RELEASES: tuple[Release, ...] = ()


def _progress(callback, message: str) -> None:
    if callback is not None:
        callback(message)


def _progress_interval(total: int | None) -> int:
    """Report no more frequently than one MiB or five percent, whichever is larger."""
    return max(_PROGRESS_MIN_BYTES, (total + 19) // 20) if total else _PROGRESS_MIN_BYTES


def _byte_progress(label: str, current: int, total: int) -> str:
    percent = min(100, int(current * 100 / total)) if total else 0
    if total and total < _PROGRESS_MIN_BYTES:
        return f"{label}: {percent}% ({current / 1024:.1f}/{total / 1024:.1f} KiB)"
    return (f"{label}: {percent}% ({current / (1024 * 1024):.1f}/"
            f"{total / (1024 * 1024):.1f} MiB)")


def _check_cancelled(callback) -> None:
    if callback is not None and callback():
        raise CancelledError("KISS acquisition was cancelled; no APK was saved.")


def _pinned_signing_key(key_data: bytes, primary_fingerprint: str,
                        subkey_fingerprint: str):
    """Return only the exact F-Droid signing subkey after both pins match."""
    from pgpy import PGPKey

    try:
        primary, _ = PGPKey.from_blob(key_data)
    except Exception as exc:
        raise SignatureError("The pinned F-Droid verification key is invalid.") from exc
    if str(primary.fingerprint).upper() != primary_fingerprint:
        raise SignatureError("The F-Droid primary key fingerprint does not match its pin.")
    matches = [key for key in primary.subkeys.values()
               if str(key.fingerprint).upper() == subkey_fingerprint]
    if len(matches) != 1:
        raise SignatureError("The F-Droid signing subkey does not match its pin.")
    # PGPy routes a packet signature by its issuer key ID. The caller checks
    # that ID against this one pinned subkey before asking the primary keyring
    # to verify, avoiding reliance on any other F-Droid subkey.
    return primary


def _verify_detached(payload: bytes, detached: bytes, *, key_data: bytes | None = None,
                     primary_fingerprint: str | None = None,
                     subkey_fingerprint: str | None = None) -> None:
    """Verify exact bytes with the independently pinned F-Droid signing subkey."""
    from pgpy import PGPSignature

    key_data = _FDROID_PUBLIC_KEY if key_data is None else key_data
    primary_fingerprint = (_FDROID_PRIMARY_FINGERPRINT if primary_fingerprint is None
                           else primary_fingerprint)
    subkey_fingerprint = (_FDROID_SIGNING_SUBKEY_FINGERPRINT if subkey_fingerprint is None
                          else subkey_fingerprint)
    try:
        signature = PGPSignature.from_blob(detached)
        if str(signature.signer).upper() != subkey_fingerprint[-16:]:
            raise SignatureError("F-Droid metadata was signed by an unexpected key.")
        signing_key = _pinned_signing_key(key_data, primary_fingerprint, subkey_fingerprint)
        # PGPy 0.6.0 warns that it does not check self-signatures or revocation.
        # This code never trusts key discovery: the published primary and exact
        # signing-subkey fingerprints are both pinned before the signature check.
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", message="TODO: Self-sigs verification.*",
                                    category=UserWarning)
            warnings.filterwarnings("ignore", message="TODO: Revocation checks.*",
                                    category=UserWarning)
            warnings.filterwarnings(r"ignore", message=r"TODO: Flags \(s.a. `disabled`\).*",
                                    category=UserWarning)
            valid = bool(signing_key.verify(payload, signature))
    except SignatureError:
        raise
    except Exception as exc:
        raise SignatureError("F-Droid metadata signature could not be verified.") from exc
    if not valid:
        raise SignatureError("F-Droid metadata signature is invalid; KISS acquisition stopped.")


class _BoundedReader:
    """Limit compressed bytes consumed by gzip without reading the response whole."""

    def __init__(self, stream, limit: int):
        self._stream = stream
        self._limit = limit
        self._read = 0

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = 64 * 1024
        data = self._stream.read(size)
        self._read += len(data)
        if self._read > self._limit:
            raise MetadataError("F-Droid metadata exceeds the compressed size limit.")
        return data


def _validate_response_url(url: str) -> None:
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or not (host == "f-droid.org" or host.endswith(".f-droid.org")):
        raise DownloadError("F-Droid redirected to an unsupported download host.")


def _open_response(request):
    try:
        return urllib.request.urlopen(request, timeout=_TIMEOUT_SECONDS)
    except FileNotFoundError as exc:
        # Some packaged Python runtimes need a separate TLS policy file.
        # Retrying the network cannot repair missing application files.
        raise DownloadError(
            "A file needed to start HTTPS is missing. Repair the app installation "
            "or choose a verified local APK."
        ) from exc


def _read_response(url: str, *, max_bytes: int, label: str, progress=None,
                   cancelled=None, allow_gzip: bool = False,
                   expected_size: int | None = None) -> bytes:
    headers = {"User-Agent": "BlueStacks-Root-GUI KISS verifier", "Accept": "application/json"}
    headers["Accept-Encoding"] = "gzip" if allow_gzip else "identity"
    request = urllib.request.Request(url, headers=headers)
    with _open_response(request) as response:
        _validate_response_url(response.geturl())
        encoding = response.headers.get("Content-Encoding", "identity").strip().lower()
        try:
            content_length = int(response.headers.get("Content-Length", "0") or "0")
        except (TypeError, ValueError) as exc:
            raise MetadataError("F-Droid returned an invalid content length.") from exc
        if content_length < 0:
            raise MetadataError("F-Droid returned an invalid content length.")
        if encoding == "gzip":
            if not allow_gzip or content_length > _MAX_COMPRESSED_INDEX_BYTES:
                raise MetadataError("F-Droid returned unexpectedly large compressed metadata.")
            reader = gzip.GzipFile(fileobj=_BoundedReader(response, _MAX_COMPRESSED_INDEX_BYTES))
            total_hint = expected_size
        elif encoding in ("", "identity"):
            if content_length > max_bytes:
                raise MetadataError("F-Droid metadata exceeds the size limit.")
            reader = response
            total_hint = content_length or expected_size
        else:
            raise MetadataError("F-Droid returned an unsupported content encoding.")

        data = bytearray()
        last_reported = 0
        interval = _progress_interval(total_hint)
        while True:
            _check_cancelled(cancelled)
            chunk = reader.read(64 * 1024)
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > max_bytes:
                raise MetadataError("F-Droid metadata exceeds the size limit.")
            if len(data) - last_reported >= interval:
                if total_hint:
                    message = _byte_progress(label, len(data), total_hint)
                else:
                    message = f"{label}: {len(data)} bytes"
                _progress(progress, message)
                last_reported = len(data)
        if len(data) > last_reported:
            if total_hint:
                message = _byte_progress(label, len(data), total_hint)
            else:
                message = f"{label}: {len(data)} bytes"
            _progress(progress, message)
        if expected_size is not None and len(data) != expected_size:
            raise _RetryableTransfer("F-Droid index size did not match its signed entry.")
        return bytes(data)


class _RetryableTransfer(Exception):
    def __init__(self, message: str, *, integrity: bool = False):
        super().__init__(message)
        self.integrity = integrity


def _retry_or_raise(label: str, exc: Exception, attempt: int, progress) -> None:
    """Share bounded retry policy and path-free diagnostics across both transfers."""
    cause = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    if isinstance(exc, urllib.error.HTTPError):
        reason = f"F-Droid returned HTTP {exc.code}. Try again later or use a verified local APK."
        if 400 <= exc.code < 500 and exc.code not in (408, 429):
            raise DownloadError(reason) from exc
    elif isinstance(cause, ssl.SSLCertVerificationError):
        raise DownloadError(
            "Cannot verify F-Droid's certificate. Check the system clock and secure connection."
        ) from exc
    elif isinstance(cause, PermissionError):
        raise DownloadError("Access denied. Check the temporary folder and download location.") from exc
    elif isinstance(cause, OSError) and cause.errno == errno.ENOSPC:
        raise DownloadError("Not enough free space. Free disk space before downloading KISS.") from exc
    elif isinstance(cause, (TimeoutError, socket.timeout)):
        reason = "The connection timed out. Check your network and retry."
    elif isinstance(exc, _RetryableTransfer):
        reason = f"{exc} Refresh the preview before retrying."
    elif isinstance(exc, (http.client.IncompleteRead, EOFError, zlib.error, gzip.BadGzipFile)):
        reason = "F-Droid sent incomplete or damaged data. Check the connection and retry."
    else:
        reason = "Check the connection and retry, or choose a verified local APK."

    if attempt + 1 >= _ATTEMPTS:
        if isinstance(exc, _RetryableTransfer) and exc.integrity:
            raise SignatureError("F-Droid index failed the signed size or SHA-256 check.") from exc
        raise DownloadError(f"{label} failed after {_ATTEMPTS} attempts. {reason}") from exc
    _progress(progress, f"{label} interrupted, retrying ({attempt + 2}/{_ATTEMPTS}).")
    time.sleep(_BACKOFF_SECONDS[attempt])


def _fetch_bytes(url: str, *, max_bytes: int, label: str, progress=None,
                 cancelled=None, allow_gzip: bool = False,
                 expected_size: int | None = None, expected_sha256: str | None = None) -> bytes:
    for attempt in range(_ATTEMPTS):
        _check_cancelled(cancelled)
        try:
            data = _read_response(url, max_bytes=max_bytes, label=label, progress=progress,
                                  cancelled=cancelled, allow_gzip=allow_gzip,
                                  expected_size=expected_size)
            if expected_sha256 is not None and hashlib.sha256(data).hexdigest() != expected_sha256:
                raise _RetryableTransfer(
                    "F-Droid index did not match its signed SHA-256.", integrity=True
                )
            return data
        except CancelledError:
            raise
        except MetadataError:
            raise
        except (urllib.error.URLError, urllib.error.HTTPError, http.client.IncompleteRead,
                OSError, EOFError, TimeoutError, socket.timeout, zlib.error,
                _RetryableTransfer) as exc:
            _retry_or_raise(label, exc, attempt, progress)
    raise DownloadError(f"{label} could not be started.")


def _parse_entry(raw: bytes) -> tuple[str, int, str]:
    try:
        entry = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MetadataError("The signed F-Droid entry is not valid JSON.") from exc
    if not isinstance(entry, dict) or type(entry.get("timestamp")) is not int:
        raise MetadataError("The signed F-Droid entry has no valid timestamp.")
    max_age = entry.get("maxAge")
    if type(max_age) is not int or not 1 <= max_age <= _MAX_AGE_DAYS:
        raise MetadataError("The signed F-Droid entry has an unsupported freshness window.")
    now_ms = int(time.time() * 1000)
    age_ms = now_ms - entry["timestamp"]
    if age_ms < -_CLOCK_SKEW_MS:
        raise MetadataError("The signed F-Droid entry timestamp is in the future.")
    if age_ms > max_age * 24 * 60 * 60 * 1000:
        raise MetadataError("F-Droid metadata has expired; refresh the signed repository entry.")
    descriptor = entry.get("index")
    if (not isinstance(descriptor, dict)
            or descriptor.get("name") not in ("index-v2.json", "/index-v2.json")):
        raise MetadataError("The signed F-Droid entry does not reference index-v2.json.")
    digest = descriptor.get("sha256")
    size = descriptor.get("size")
    if (not isinstance(digest, str) or not _HEX_SHA256.fullmatch(digest)
            or type(size) is not int or not 0 < size <= _MAX_INDEX_BYTES):
        raise MetadataError("The signed F-Droid index descriptor is invalid.")
    return digest, size, _REPO + "index-v2.json"


def _manifest_release(package: str, digest: str, row: object, expected_signer: str) -> Release:
    if not isinstance(row, dict):
        raise MetadataError("F-Droid KISS version metadata is malformed.")
    manifest = row.get("manifest")
    file_info = row.get("file")
    if not isinstance(manifest, dict) or not isinstance(file_info, dict):
        raise MetadataError("F-Droid KISS version is missing its manifest or APK record.")
    version_code = manifest.get("versionCode")
    version = manifest.get("versionName")
    uses_sdk = manifest.get("usesSdk")
    signer = manifest.get("signer")
    signer_hashes = signer.get("sha256") if isinstance(signer, dict) else None
    if (type(version_code) is not int or version_code <= 0
            or not isinstance(version, str) or not version.strip()
            or not isinstance(uses_sdk, dict)
            or type(uses_sdk.get("minSdkVersion")) is not int
            or uses_sdk["minSdkVersion"] <= 0):
        raise MetadataError("F-Droid KISS manifest identity or SDK requirements are invalid.")
    if (not isinstance(signer_hashes, list) or len(signer_hashes) != 1
            or not isinstance(signer_hashes[0], str)
            or signer_hashes[0].lower() != expected_signer):
        raise SignatureError("The signed KISS release does not use the pinned APK signer.")
    file_digest = file_info.get("sha256")
    filename = file_info.get("name")
    size = file_info.get("size")
    if isinstance(filename, str) and filename.startswith("/") and not filename.startswith("//"):
        filename = filename[1:]
    if (not isinstance(file_digest, str) or not _HEX_SHA256.fullmatch(file_digest)
            or digest != file_digest or not isinstance(filename, str)
            or not _SAFE_APK_NAME.fullmatch(filename) or "/" in filename or "\\" in filename
            or type(size) is not int or not 0 < size <= _MAX_APK_BYTES):
        raise MetadataError("The signed KISS APK file record is invalid.")
    # Index v2 puts maxSdkVersion on the manifest. Accept a nested limit
    # too, but never ignore a conflicting or invalid compatibility constraint.
    max_sdk = None
    for fields in (manifest, uses_sdk):
        if "maxSdkVersion" in fields:
            limit = fields["maxSdkVersion"]
            if (type(limit) is not int or limit < uses_sdk["minSdkVersion"]
                    or (max_sdk is not None and limit != max_sdk)):
                raise MetadataError("The signed KISS maximum SDK value is invalid.")
            max_sdk = limit
    native = manifest.get("nativecode")
    if native is None:
        abis: tuple[str, ...] = ()
    elif isinstance(native, list) and all(isinstance(abi, str) and abi for abi in native):
        abis = tuple(native)
    else:
        raise MetadataError("The signed KISS CPU requirements are invalid.")
    return Release(package, version, version_code, uses_sdk["minSdkVersion"], max_sdk,
                   file_digest, signer_hashes[0].lower(), abis, filename, size)


def _parse_releases(raw: bytes, expected_signer: str) -> tuple[Release, ...]:
    try:
        index = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MetadataError("The verified F-Droid index is not valid JSON.") from exc
    packages = index.get("packages") if isinstance(index, dict) else None
    record = packages.get("fr.neamar.kiss") if isinstance(packages, dict) else None
    versions = record.get("versions") if isinstance(record, dict) else None
    if not isinstance(versions, dict) or not versions:
        raise MetadataError("KISS is missing from the verified F-Droid index.")
    if len(versions) > _MAX_APK_VERSIONS:
        raise MetadataError("The signed KISS version list exceeds the safety limit.")
    releases = []
    for digest, row in versions.items():
        if not isinstance(digest, str) or not _HEX_SHA256.fullmatch(digest):
            raise MetadataError("The signed KISS version digest is invalid.")
        release = _manifest_release("fr.neamar.kiss", digest, row, expected_signer)
        # F-Droid can mark a purely numeric version as Beta. Only the
        # default channel or an explicit stable channel is eligible.
        channels = row.get("releaseChannels", [])
        if (not isinstance(channels, list)
                or any(not isinstance(channel, str) or not channel.strip() for channel in channels)):
            raise MetadataError("The signed KISS release channel list is invalid.")
        if (all(channel.casefold() == "stable" for channel in channels)
                and not _PRERELEASE.search(release.version)):
            releases.append(release)
    if not releases:
        raise MetadataError("The verified F-Droid index has no stable KISS releases.")
    releases.sort(key=lambda release: release.version_code, reverse=True)
    return tuple(releases)


def _verified_releases(expected_signer: str, progress=None, cancelled=None) -> tuple[Release, ...]:
    global _INDEX_CACHE_DIGEST, _INDEX_CACHE_RELEASES
    _check_cancelled(cancelled)
    _progress(progress, "Refreshing the signed F-Droid repository entry.")
    entry = _fetch_bytes(_ENTRY_URL, max_bytes=_MAX_ENTRY_BYTES,
                         label="F-Droid entry", progress=progress, cancelled=cancelled)
    signature = _fetch_bytes(_ENTRY_SIGNATURE_URL, max_bytes=_MAX_SIGNATURE_BYTES,
                             label="F-Droid entry signature", progress=progress,
                             cancelled=cancelled)
    _verify_detached(entry, signature)
    digest, size, index_url = _parse_entry(entry)
    with _CACHE_LOCK:
        if digest == _INDEX_CACHE_DIGEST and _INDEX_CACHE_RELEASES:
            if any(release.signer != expected_signer for release in _INDEX_CACHE_RELEASES):
                raise SignatureError("The cached KISS release does not use the pinned APK signer.")
            _progress(progress, "Using the verified F-Droid index cached for this session.")
            return _INDEX_CACHE_RELEASES
        _progress(progress, "Downloading the signed F-Droid KISS index.")
        index = _fetch_bytes(index_url, max_bytes=_MAX_INDEX_BYTES, label="F-Droid index",
                             progress=progress, cancelled=cancelled, allow_gzip=True,
                             expected_size=size, expected_sha256=digest)
        releases = _parse_releases(index, expected_signer)
        _INDEX_CACHE_DIGEST = digest
        _INDEX_CACHE_RELEASES = releases
        return releases


def latest_kiss(sdk: int, abis: tuple[str, ...], expected_signer: str, *,
                progress=None, cancelled=None) -> Release:
    if type(sdk) is not int or sdk <= 0 or not isinstance(abis, (tuple, list)):
        raise ValueError("Android SDK and ABI information is invalid.")
    if not all(isinstance(abi, str) and abi for abi in abis):
        raise ValueError("Android ABI information is invalid.")
    releases = _verified_releases(expected_signer.lower(), progress, cancelled)
    for release in releases:
        if (sdk >= release.min_sdk and (release.max_sdk is None or sdk <= release.max_sdk)
                and (not release.abis or not set(abis).isdisjoint(release.abis))):
            return release
    raise CompatibilityError("No verified stable KISS release supports this Android SDK and CPU.")


def latest_stable_kiss(expected_signer: str, *, progress=None, cancelled=None) -> Release:
    """Resolve the newest stable signed KISS without assuming a device API level."""
    releases = _verified_releases(expected_signer.lower(), progress, cancelled)
    return releases[0]


def release_for_info(info, expected_signer: str, *, progress=None,
                     cancelled=None) -> Release:
    releases = _verified_releases(expected_signer.lower(), progress, cancelled)
    for release in releases:
        if release.digest == getattr(info, "digest", None):
            expected = (release.package, release.version, release.min_sdk, release.digest,
                        release.signer, release.abis, release.max_sdk)
            actual = (getattr(info, "package", None), getattr(info, "version", None),
                      getattr(info, "min_sdk", None), getattr(info, "digest", None),
                      getattr(info, "signer", None), tuple(getattr(info, "abis", ())),
                      getattr(info, "max_sdk", None))
            if actual != expected:
                raise MetadataError("The reviewed KISS identity no longer matches signed F-Droid metadata.")
            return release
    raise MetadataError("The reviewed KISS release is no longer in signed F-Droid metadata.")


def release_by_digest(digest: str, expected_signer: str, *, progress=None,
                      cancelled=None) -> Release | None:
    """Match a local digest to a fresh signed KISS record without uploading it."""
    if not isinstance(digest, str) or not _HEX_SHA256.fullmatch(digest):
        return None
    for release in _verified_releases(expected_signer.lower(), progress, cancelled):
        if release.digest == digest:
            return release
    return None


def _download_once(release: Release, destination: Path, progress=None, cancelled=None) -> None:
    url = _REPO + urllib.parse.quote(release.filename, safe="._+-")
    request = urllib.request.Request(url, headers={
        "User-Agent": "BlueStacks-Root-GUI KISS verifier",
        "Accept": "application/vnd.android.package-archive",
        "Accept-Encoding": "identity",
    })
    digest = hashlib.sha256()
    total = 0
    last_reported = 0
    interval = _progress_interval(release.size)
    with _open_response(request) as response:
        _validate_response_url(response.geturl())
        encoding = response.headers.get("Content-Encoding", "identity").strip().lower()
        if encoding not in ("", "identity"):
            raise DownloadError("F-Droid returned a compressed APK; download stopped.")
        content_length = response.headers.get("Content-Length")
        if content_length:
            try:
                if int(content_length) != release.size:
                    raise _RetryableTransfer("KISS APK size did not match signed metadata.")
            except ValueError as exc:
                raise DownloadError("F-Droid returned an invalid APK content length.") from exc
        with destination.open("wb") as output:
            while True:
                _check_cancelled(cancelled)
                chunk = response.read(64 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > release.size or total > _MAX_APK_BYTES:
                    raise _RetryableTransfer("KISS APK exceeded its signed size.")
                digest.update(chunk)
                output.write(chunk)
                if total - last_reported >= interval:
                    percent = min(100, int(total * 100 / release.size))
                    _progress(progress, f"Downloading KISS {release.version}: {percent}%")
                    last_reported = total
            output.flush()
            os.fsync(output.fileno())
    if total != release.size or digest.hexdigest() != release.digest:
        raise _RetryableTransfer("KISS APK did not match its signed size and SHA-256.")
    if total > last_reported:
        _progress(progress, f"Downloading KISS {release.version}: 100%")


def download_release(release: Release, destination: Path, *, progress=None,
                     cancelled=None) -> None:
    """Stream a release into an owned temporary path and verify signed bytes."""
    for attempt in range(_ATTEMPTS):
        _check_cancelled(cancelled)
        try:
            _download_once(release, destination, progress, cancelled)
            return
        except CancelledError:
            raise
        except DownloadError:
            raise
        except (urllib.error.URLError, urllib.error.HTTPError, http.client.IncompleteRead,
                OSError, EOFError, TimeoutError, socket.timeout, zlib.error,
                _RetryableTransfer) as exc:
            _retry_or_raise("KISS download", exc, attempt, progress)
