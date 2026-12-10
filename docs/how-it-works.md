# How it works

## Ciphertext format

```text
canopus:v{version}:{cipher}:{token}
```

Both the key version and the cipher are embedded in the ciphertext, so clients never need to track them separately.

For AES-256-GCM and AES-256-CBC, the `v{version}:{cipher}` prefix is cryptographically bound to the token, as authenticated associated data or as part of the HMAC input. Changing the version or cipher of a ciphertext invalidates it instead of having it reinterpreted under a different key or algorithm. Fernet's wire format is fixed by its library and has no field for this.

## Ciphers

Select the cipher for new key versions with `CANOPUS_CIPHER`.

| Alias | Cipher | Use case |
|---|---|---|
| `g` | AES-256-GCM | Default; algorithm accepted under NIST/FIPS-aligned profiles |
| `f` | AES-128-CBC + HMAC-SHA256 (Fernet) | General purpose |
| `c` | AES-256-CBC + HMAC-SHA256 | Conservative FIPS 140-2 environments |

!!! note "Compliance"
    The use case column describes algorithm families accepted under the technical controls of common compliance frameworks, such as HIPAA or PCI DSS. They are not certifications Canopus holds or grants: choosing a cipher doesn't make a deployment compliant on its own.

The alias is a single character to save about 10 bytes per ciphertext. It is not a security mechanism: the mapping is published here, Canopus is open source, and the three formats are distinguishable from the token structure itself.

!!! warning "AES-256-GCM nonce limit"
    AES-256-GCM uses random 96-bit nonces, and collision probability becomes non-negligible after roughly 2^32 encryptions under the same key (NIST SP 800-38D). Canopus doesn't count encryptions per key version, because doing so accurately across tasks would need cross-task coordination. Schedule `/rotate-key` instead, for example with cron or EventBridge, so that `(peak encryptions per second) × (interval in seconds)` stays well under 2^32. At a sustained 10,000 encryptions per second, the ceiling is reached in about 5 days, so a daily or weekly rotation leaves a wide margin.

## Key versions

Each key version is an integer, starting at 0, and stores which cipher it uses. A keyring can therefore span a `CANOPUS_CIPHER` change without re-encrypting anything:

- Old versions keep decrypting with the cipher that generated them.
- `/rotate-key` creates each new version with the cipher active at that moment.
- `/encrypt` with an explicit `key_version` uses that version's own cipher.

Every stored key must declare its cipher. A record without one is rejected when it's loaded, and startup fails with an error naming any version whose key length doesn't match its cipher.

## Rotation and revocation

Rotation adds a new key version; new data uses it, and old versions keep decrypting. Revocation marks a version as unusable without deleting it. A revoked version is refused in both directions:

- `/encrypt` refuses it, whether it's requested explicitly or would be the newest version; implicit encryption picks the newest non-revoked version instead. If every version is revoked, `/encrypt` returns `503 NO_ACTIVE_KEY`.
- `/decrypt` refuses any ciphertext under a revoked version with `403 KEY_REVOKED`.

Revocation isn't a deletion so that you can respond to a suspected compromise immediately, with no new data under that key, without losing the ability to read old data. To recover that data:

1. Rotate to a new key version.
2. Revoke the compromised version.
3. If you still need to migrate old ciphertexts, set `CANOPUS_ALLOW_REVOKED_DECRYPT=true` temporarily (a configuration change and restart, not an API call). Decrypt the old data, re-encrypt it under the current version, then unset the setting.

Every use of that setting is audited as `decrypt_revoked_key_bypass key_version=N`. It only affects `/decrypt`: there is no legitimate reason to protect new data with a key known or suspected to be compromised.

## Key propagation across tasks

Tasks share key material only through the storage backend, never directly. Each task loads the keyring at startup and caches it in memory.

Every `/encrypt`, `/decrypt`, and `/health` call reloads the keyring first, at most once per `CANOPUS_KEY_RELOAD_MIN_INTERVAL` (default 5 seconds) per task. This picks up both new versions created by other tasks and revocations of versions already cached.

**Revocation is bounded by that interval, not instant.** A task can keep using a version for up to `CANOPUS_KEY_RELOAD_MIN_INTERVAL` seconds after another task revoked it. Size the interval to the window you accept: shorter means more backend reads. No restart is needed after rotating or revoking.

**A new version is usable right away.** When `/decrypt`, or `/encrypt` with an explicit `key_version`, meets a version this task doesn't know, it reloads immediately, at most once per second, so data produced by another task right after a rotation still works. Because AWS Secrets Manager can return the previous value for about half a second after a write, that reload retries for up to about a second while the version is still missing. If the version still doesn't exist, the response is `404 KEY_VERSION_NOT_FOUND`.

## Failing closed

A task never trusts a keyring that may no longer reflect a revocation.

**Stale keyring.** If the last successful reload is older than `CANOPUS_KEY_MAX_STALENESS` (default 60 seconds), `/encrypt`, `/decrypt`, and `/health` return `503 KEY_STATE_UNAVAILABLE`. Each request attempts the reload before checking, so a task recovers on its own as soon as the backend answers again. Failed reloads are audited as `key_refresh_failed`.

**Slow backend.** While one request reloads, others use the cache and the staleness check instead of waiting; only a request for an unknown version waits. Every reload is capped at 15 seconds whatever the backend, and audited as `key_refresh_timeout` when it runs out. `aws_secrets` also uses a 2-second connect timeout, a 5-second read timeout, and 2 attempts, and `database` uses 5-second connect and query timeouts on PostgreSQL and MySQL.

**Store that no longer matches.** Canopus never deletes a version, changes its key, or undoes a revocation. If the backend shows any of those for a known version, because the secret was deleted, replaced, or restored from an old copy, the reload is rejected and audited as `key_refresh_missing_versions` or `key_refresh_changed_versions`. `/rotate-key` and `/revoke-key` then return `503` immediately rather than write to that store, and the other endpoints follow once the staleness limit passes. Restoring the store is enough to recover.

**Invalid new version.** A reload applies the same checks as startup to the whole keyring: every key must match its cipher's length, every cipher must be known, and no two versions may share key material. If a new version fails them, the reload is rejected and audited as `key_refresh_invalid_versions`, with the same consequences as above. The task keeps using its last valid keyring in the meantime.

**Empty store at startup.** Outside of debug mode, Canopus refuses to start against an empty backend unless `CANOPUS_ALLOW_KEY_BOOTSTRAP=true`, so a deleted secret or a wrong name never silently becomes a new keyring. See [First deployment](deployment.md#first-deployment).
