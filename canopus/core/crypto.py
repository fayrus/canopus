import json
import logging

from canopus.cipher import get_cipher_instance
from canopus.cipher.base import CipherBackend
from canopus.config import Config
from canopus.core.keys import (
    KeyStateUnavailable,
    get_keys,
    get_trusted_keys,
    refresh_for_unknown_version,
)
from canopus.storage.base import KeyRecord

_INTERNAL_ERROR_MESSAGE = "Internal server error"
_MAX_NESTING_DEPTH = 100
_audit = logging.getLogger("canopus.audit")


def _parse_ciphertext(ciphertext: str) -> tuple[int, str, str] | None:
    parts = ciphertext.split(":", 3)
    if len(parts) != 4 or parts[0] != "canopus":
        return None
    try:
        return int(parts[1][1:]), parts[2], parts[3]
    except ValueError:
        return None


def _exceeds_nesting(value: object, raw: bytes) -> bool:
    # Fewer openers than the limit can't nest deeper than it, so most values skip the walk.
    if raw.count(b"[") + raw.count(b"{") <= _MAX_NESTING_DEPTH:
        return False
    stack = [(value, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > _MAX_NESTING_DEPTH:
            return True
        children = current.values() if isinstance(current, dict) else current
        stack.extend((child, depth + 1) for child in children if isinstance(child, (dict, list)))
    return False


def ciphertext_key_version(ciphertext: object) -> int | None:
    parsed = _parse_ciphertext(ciphertext) if isinstance(ciphertext, str) else None
    return parsed[0] if parsed else None


def _get_cipher_for(alias: str) -> CipherBackend:
    return get_cipher_instance(alias)


def _error(message: str, code: str) -> dict:
    return {"status": "error", "data": {"message": message, "code": code}}


def _success(data: dict) -> dict:
    return {"status": "success", "data": data}


def _latest_active_version(keys: dict[int, KeyRecord]) -> int | None:
    active = [v for v, r in keys.items() if not r.revoked]
    return max(active) if active else None


_KEY_STATE_UNAVAILABLE_MESSAGE = (
    "Key state could not be refreshed from the storage backend recently enough to be "
    "trusted for a revocation-sensitive operation"
)


def encrypt_data(data: dict, key_version: int | None = None) -> dict:
    try:
        keys = get_trusted_keys()
    except KeyStateUnavailable:
        return _error(_KEY_STATE_UNAVAILABLE_MESSAGE, "KEY_STATE_UNAVAILABLE")
    except Exception:
        return _error(_INTERNAL_ERROR_MESSAGE, "INTERNAL_ERROR")

    try:
        if key_version is not None and key_version not in keys:
            refresh_for_unknown_version(key_version)
            keys = get_keys()
            if key_version not in keys:
                return _error("Unknown key version", "KEY_VERSION_NOT_FOUND")

        if "plaintext" not in data:
            return _error('Missing "plaintext" key in request body', "MISSING_FIELD")

        plaintext = data["plaintext"]
        if not isinstance(plaintext, (str, int, float, dict, list)):
            return _error('Unsupported type for "plaintext" value', "UNSUPPORTED_TYPE")

        key_index = key_version if key_version is not None else _latest_active_version(keys)
        if key_index is None:
            return _error("No active (non-revoked) key version available", "NO_ACTIVE_KEY")

        record = keys[key_index]
        if record.revoked:
            return _error("Cannot encrypt with a revoked key version", "KEY_REVOKED")

        try:
            raw = json.dumps(plaintext, ensure_ascii=False, allow_nan=False).encode()
        except ValueError:
            return _error("NaN and Infinity are not valid JSON numbers", "UNSUPPORTED_TYPE")
        if isinstance(plaintext, (dict, list)) and _exceeds_nesting(plaintext, raw):
            return _error(
                f'"plaintext" is nested deeper than {_MAX_NESTING_DEPTH} levels',
                "NESTING_TOO_DEEP",
            )

        cipher = _get_cipher_for(record.cipher)
        associated_data = f"v{key_index}:{record.cipher}".encode()
        token = cipher.encrypt(record.key, raw, associated_data=associated_data)
        ciphertext = f"canopus:v{key_index}:{record.cipher}:{token}"

        return _success({"ciphertext": ciphertext})
    except Exception:
        return _error(_INTERNAL_ERROR_MESSAGE, "INTERNAL_ERROR")


def decrypt_data(formatted_ciphertext: str) -> dict:
    if not isinstance(formatted_ciphertext, str):
        return _error("Invalid ciphertext format", "INVALID_CIPHERTEXT")

    parsed = _parse_ciphertext(formatted_ciphertext)
    if parsed is None:
        return _error("Invalid ciphertext format", "INVALID_CIPHERTEXT")

    try:
        keys = get_trusted_keys()
    except KeyStateUnavailable:
        return _error(_KEY_STATE_UNAVAILABLE_MESSAGE, "KEY_STATE_UNAVAILABLE")
    except Exception:
        return _error(_INTERNAL_ERROR_MESSAGE, "INTERNAL_ERROR")

    version, alias, token = parsed
    if version not in keys:
        refresh_for_unknown_version(version)
        keys = get_keys()
    if version not in keys:
        return _error("Unknown key version", "KEY_VERSION_NOT_FOUND")

    record = keys[version]

    if record.cipher != alias:
        return _error("Invalid ciphertext or key version", "INVALID_CIPHERTEXT")

    if record.revoked:
        if not Config.ALLOW_REVOKED_DECRYPT:
            return _error("Key version has been revoked", "KEY_REVOKED")
        _audit.warning("decrypt_revoked_key_bypass key_version=%s", version)

    try:
        cipher = _get_cipher_for(alias)
        associated_data = f"v{version}:{alias}".encode()
        raw = cipher.decrypt(
            record.key, token, max_age=Config.TOKEN_MAX_AGE, associated_data=associated_data
        )
        return _success({"plaintext": json.loads(raw.decode())})
    except ValueError:
        return _error("Invalid ciphertext", "INVALID_CIPHERTEXT")
    except Exception:
        return _error(_INTERNAL_ERROR_MESSAGE, "INTERNAL_ERROR")
