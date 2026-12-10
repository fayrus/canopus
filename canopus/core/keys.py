import logging
import os
import random
import threading
import time

from canopus.cipher import get_cipher_class
from canopus.cipher.base import CipherBackend
from canopus.storage.base import KeyRecord, KeyStorageBackend, KeyVersionConflict

_ROTATE_MAX_RETRIES = 5
_audit = logging.getLogger("canopus.audit")
_backend: KeyStorageBackend | None = None
_cipher: CipherBackend | None = None
_keys: dict[int, KeyRecord] = {}
_rotate_lock = threading.Lock()
_RELOAD_MIN_INTERVAL = float(os.getenv("CANOPUS_KEY_RELOAD_MIN_INTERVAL", "5"))
_last_reload_attempt: float = 0.0
_reload_lock = threading.Lock()
_MAX_STALENESS = float(os.getenv("CANOPUS_KEY_MAX_STALENESS", "60"))
_last_successful_reload: float = 0.0
_UNKNOWN_VERSION_RELOAD_MIN_INTERVAL = 1.0
# AWS Secrets Manager can serve the previous value for about 0.5 s after a write, so reads
# that must see a recent write are retried for slightly longer.
_CONSISTENCY_ATTEMPTS = 4
_CONSISTENCY_RETRY_DELAY = 0.25
_LOAD_TIMEOUT = 15.0
_pending_load: threading.Thread | None = None
_last_unknown_version_reload: float = 0.0


def init(backend: KeyStorageBackend, cipher: CipherBackend, allow_bootstrap: bool = True) -> None:
    global _backend, _cipher, _keys, _last_reload_attempt, _last_successful_reload
    global _last_unknown_version_reload
    _backend = backend
    _cipher = cipher
    _keys = backend.load()
    _last_reload_attempt = 0.0
    _last_unknown_version_reload = 0.0
    _last_successful_reload = time.monotonic()
    if not _keys:
        if not allow_bootstrap:
            raise RuntimeError(
                "The storage backend has no keys. Refusing to create a new key, because "
                "existing ciphertexts would become undecryptable if the store was deleted or "
                "misconfigured. If this is the first deployment, start once with "
                "CANOPUS_ALLOW_KEY_BOOTSTRAP=true, then remove it. Otherwise, restore the "
                "store or correct the backend configuration."
            )
        candidate = KeyRecord(cipher.generate_key(), cipher=cipher.alias)
        try:
            try:
                _backend.add_key(0, candidate)
            except NotImplementedError:
                _backend.save({0: candidate})
            _keys = {0: candidate}
            _audit.warning("key_bootstrap version=0 cipher=%s", cipher.alias)
        except KeyVersionConflict:
            _keys = _backend.load()
            _validate_keys(_keys)
    else:
        _validate_keys(_keys)


def _validate_keys(keys: dict[int, KeyRecord]) -> None:
    corrupted = []
    seen_keys: dict[bytes, int] = {}
    duplicates = []
    for version, record in keys.items():
        expected_size = get_cipher_class(record.cipher).key_size
        if len(record.key) != expected_size:
            corrupted.append((version, record.cipher, len(record.key), expected_size))

        if record.key in seen_keys:
            duplicates.append((seen_keys[record.key], version))
        else:
            seen_keys[record.key] = version

    if corrupted:
        corrupted.sort()
        details = ", ".join(
            f"version {v} (cipher '{c}': got {got}B, expected {exp}B)"
            for v, c, got, exp in corrupted
        )
        raise RuntimeError(
            f"Corrupted key store: {details}. Each key version's declared cipher must "
            "match its stored key length — the store may have been edited by hand or "
            "written by an incompatible version of Canopus."
        )
    if duplicates:
        pairs = ", ".join(f"{a}↔{b}" for a, b in sorted(duplicates))
        raise RuntimeError(
            f"Corrupted key store: version(s) {pairs} share identical key material. "
            "Every key version must be independently generated — reusing the same key "
            "across versions breaks the guarantee that a ciphertext's declared version "
            "can't be swapped for another. The store was likely edited or migrated by hand."
        )


def get_keys() -> dict[int, KeyRecord]:
    refresh_if_stale()
    return dict(_keys)


def _rewrites_known_version(cached: KeyRecord, loaded: KeyRecord) -> bool:
    return (loaded.key, loaded.cipher) != (cached.key, cached.cipher) or (
        cached.revoked and not loaded.revoked
    )


def _merge_loaded(loaded: dict[int, KeyRecord]) -> bool:
    # Canopus never deletes versions, changes their key, or undoes a revocation, so any of
    # those means the store was deleted, replaced, or restored from an old copy.
    staleness = time.monotonic() - _last_successful_reload
    missing = sorted(_keys.keys() - loaded.keys())
    if missing:
        _audit.warning(
            "key_refresh_missing_versions versions=%s staleness=%.1fs", missing, staleness
        )
        return False
    changed = sorted(
        version
        for version, record in loaded.items()
        if version in _keys and _rewrites_known_version(_keys[version], record)
    )
    if changed:
        _audit.warning(
            "key_refresh_changed_versions versions=%s staleness=%.1fs", changed, staleness
        )
        return False
    try:
        # The same checks as at startup; their messages never include key material.
        _validate_keys({**_keys, **loaded})
    except RuntimeError, ValueError:
        _audit.warning(
            "key_refresh_invalid_versions versions=%s staleness=%.1fs",
            sorted(loaded.keys() - _keys.keys()),
            staleness,
        )
        return False
    _keys.update(loaded)
    return True


def _load_with_timeout() -> dict[int, KeyRecord]:
    # Some drivers can block forever on a frozen server, so the load runs in its own thread.
    # At most one load is in flight: while a hung one is still running, callers fail fast.
    global _pending_load
    if _pending_load is not None and _pending_load.is_alive():
        raise TimeoutError("A previous key load is still running.")
    result = {}

    def run():
        try:
            result["keys"] = _backend.load()
        except Exception as exc:
            result["error"] = exc

    _pending_load = threading.Thread(target=run, name="canopus-key-load", daemon=True)
    _pending_load.start()
    _pending_load.join(_LOAD_TIMEOUT)
    if _pending_load.is_alive():
        raise TimeoutError(f"Key load did not finish within {_LOAD_TIMEOUT:.0f}s.")
    if "error" in result:
        raise result["error"]
    return result["keys"]


def _require_consistent_store() -> None:
    for attempt in range(_CONSISTENCY_ATTEMPTS):
        if attempt:
            time.sleep(_CONSISTENCY_RETRY_DELAY)
        try:
            loaded = _load_with_timeout()
        except TimeoutError:
            raise KeyStateUnavailable() from None
        except Exception:
            _audit.warning("key_store_check_failed")
            raise KeyStateUnavailable() from None
        if _merge_loaded(loaded):
            return
    raise KeyStateUnavailable()


def _reload(now: float) -> bool:
    global _last_reload_attempt, _last_successful_reload
    _last_reload_attempt = now
    try:
        loaded = _load_with_timeout()
    except TimeoutError:
        _audit.warning("key_refresh_timeout staleness=%.1fs", now - _last_successful_reload)
        return False
    except Exception:
        _audit.warning("key_refresh_failed staleness=%.1fs", now - _last_successful_reload)
        return False
    if not _merge_loaded(loaded):
        return False
    _last_successful_reload = now
    return True


def refresh_if_stale() -> bool:
    if _backend is None or _backend.readonly:
        return False

    if not _reload_lock.acquire(blocking=False):
        return False
    try:
        now = time.monotonic()
        if now - _last_reload_attempt < _RELOAD_MIN_INTERVAL:
            return False
        return _reload(now)
    finally:
        _reload_lock.release()


def refresh_for_unknown_version(version: int) -> None:
    if _backend is None or _backend.readonly:
        return

    global _last_unknown_version_reload
    with _reload_lock:
        now = time.monotonic()
        if now - _last_unknown_version_reload < _UNKNOWN_VERSION_RELOAD_MIN_INTERVAL:
            return
        for attempt in range(_CONSISTENCY_ATTEMPTS):
            if attempt:
                time.sleep(_CONSISTENCY_RETRY_DELAY)
            _reload(time.monotonic())
            if version in _keys:
                break
        _last_unknown_version_reload = time.monotonic()


def is_stale_beyond_max() -> bool:
    if _backend is None or _backend.readonly:
        return False
    return time.monotonic() - _last_successful_reload > _MAX_STALENESS


class KeyStateUnavailable(Exception):
    pass


def get_trusted_keys() -> dict[int, KeyRecord]:
    # Refresh before checking staleness: checking first would skip the reload
    # that lets a task recover once the backend answers again.
    keys = get_keys()
    if is_stale_beyond_max():
        raise KeyStateUnavailable()
    return keys


def validate_reload_config() -> None:
    if _RELOAD_MIN_INTERVAL <= 0:
        raise ValueError("CANOPUS_KEY_RELOAD_MIN_INTERVAL must be positive.")
    if _RELOAD_MIN_INTERVAL > 3600:
        raise ValueError(
            "CANOPUS_KEY_RELOAD_MIN_INTERVAL must not exceed 3600 seconds (1 hour) — a "
            "revocation should never be allowed to stay silently unenforced on another "
            "replica for longer than that."
        )
    if _MAX_STALENESS <= _RELOAD_MIN_INTERVAL:
        raise ValueError(
            "CANOPUS_KEY_MAX_STALENESS must be greater than CANOPUS_KEY_RELOAD_MIN_INTERVAL "
            "— otherwise a normally-succeeding refresh cooldown would itself exceed the "
            "staleness ceiling, and encrypt/decrypt would fail closed even when refreshes "
            "are working."
        )


def rotate_key() -> int:
    if _backend.readonly:
        raise NotImplementedError("The active storage backend does not support key rotation.")

    with _rotate_lock:
        _require_consistent_store()
        for attempt in range(_ROTATE_MAX_RETRIES):
            new_version = max(_keys) + 1
            new_record = KeyRecord(_cipher.generate_key(), cipher=_cipher.alias)
            try:
                _backend.add_key(new_version, new_record)
            except NotImplementedError:
                _backend.save({**_keys, new_version: new_record})
            except KeyVersionConflict:
                # Back off so a read that lags the winning write does not reuse its version.
                time.sleep(random.uniform(0, _CONSISTENCY_RETRY_DELAY * (attempt + 1)))
                _require_consistent_store()
                continue
            _keys[new_version] = new_record
            return new_version

        _audit.warning("key_rotation_conflicts attempts=%s", _ROTATE_MAX_RETRIES)
        raise KeyStateUnavailable()


def revoke_key(version: int) -> None:
    if _backend.readonly:
        raise NotImplementedError("The active storage backend does not support key revocation.")

    with _rotate_lock:
        _require_consistent_store()
        if version not in _keys:
            raise KeyError(version)

        record = _keys[version]
        if record.revoked:
            return

        updated = KeyRecord(record.key, revoked=True, cipher=record.cipher)
        try:
            _backend.update_key(version, updated)
        except NotImplementedError:
            _backend.save({**_keys, version: updated})
        _keys[version] = updated
