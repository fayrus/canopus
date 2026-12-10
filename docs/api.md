# API

All endpoints accept and return JSON. Request bodies are capped at 1 MB.

## Authentication

Every endpoint except `/health` requires the `X-Canopus-Token` header with the value of `CANOPUS_API_KEY`:

```http
POST /encrypt
X-Canopus-Token: your-api-key
```

`/rotate-key` and `/revoke-key` additionally require `X-Canopus-Rotate-Token` with the value of `CANOPUS_ROTATE_KEY`.

The server refuses to start without `CANOPUS_API_KEY` unless `CANOPUS_DEBUG=true`, so authentication can't be disabled silently in production.

## Encrypt

```http
POST /encrypt
Content-Type: application/json

{"plaintext": "hello world"}
```

```json
{
  "status": "success",
  "data": {
    "ciphertext": "canopus:v0:g:q83vEjRW..."
  }
}
```

`plaintext` can be a string, a number, `true` or `false`, an object, or an array; decryption returns it with the same type.

- `null` returns `422 UNSUPPORTED_TYPE`, and so do `NaN` and `Infinity` anywhere in the value, because they are not valid JSON.
- Arrays and objects can nest up to 100 levels; deeper values return `422 NESTING_TOO_DEEP`, since many client JSON parsers reject them.
- Add `"key_version": N` to encrypt under a specific version instead of the newest active one.

## Decrypt

```http
POST /decrypt
Content-Type: application/json

{"ciphertext": "canopus:v0:g:q83vEjRW..."}
```

```json
{
  "status": "success",
  "data": {
    "plaintext": "hello world"
  }
}
```

A version this task hasn't seen yet triggers an immediate reload, so a ciphertext produced by another task right after a rotation still decrypts. If the version doesn't exist, the response is `404 KEY_VERSION_NOT_FOUND`.

## Health

```http
GET /health
```

```json
{
  "status": "success",
  "data": {
    "status": "ok"
  }
}
```

No authentication and no rate limit, for load balancer and container health checks. It refreshes the keyring like any other request, subject to `CANOPUS_KEY_RELOAD_MIN_INTERVAL`, and returns `503 KEY_STATE_UNAVAILABLE` once `CANOPUS_KEY_MAX_STALENESS` passes, so a task that can't reach its storage backend is taken out of service. It never exposes key versions or backend details. It is meant for the load balancer only; on AWS, block it for external traffic as described in [Health check](deployment/aws.md#health-check).

## Rotate key

```http
POST /rotate-key
X-Canopus-Rotate-Token: your-rotate-key
```

```json
{
  "status": "success",
  "data": {
    "message": "Key rotated successfully",
    "key_version": 1
  }
}
```

Disabled by default: set `CANOPUS_ROTATION_ENABLED=true` to enable it, because rotation is a privileged operation. Rate limited to 5 requests per hour per IP. The new version uses the cipher active at that moment.

## Revoke key

```http
POST /revoke-key
X-Canopus-Rotate-Token: your-rotate-key
Content-Type: application/json

{"key_version": 0}
```

```json
{
  "status": "success",
  "data": {
    "message": "Key version revoked successfully",
    "key_version": 0
  }
}
```

Gated by the same `CANOPUS_ROTATION_ENABLED=true` setting and `X-Canopus-Rotate-Token` as `/rotate-key`, and rate limited the same way. See [Rotation and revocation](how-it-works.md#rotation-and-revocation) for what a revoked version blocks and how to recover data under it.

## Errors

All error responses, including unknown routes and unexpected failures, follow the same structure:

```json
{
  "status": "error",
  "data": {
    "message": "Human-readable description",
    "code": "MACHINE_READABLE_CODE"
  }
}
```

| Code | HTTP | Meaning |
|---|---|---|
| `INVALID_REQUEST_BODY` | 400 | The body is not a valid JSON object |
| `MISSING_FIELD` | 400 | A required field (`plaintext`, `ciphertext`, `key_version`) is missing |
| `INVALID_KEY_VERSION` | 400 | `key_version` is not an integer |
| `INVALID_CIPHERTEXT` | 400 | The ciphertext is malformed, tampered with, or doesn't match its key version's cipher |
| `BAD_REQUEST` | 400 | The request could not be processed |
| `UNAUTHORIZED` | 401 | Missing or invalid `X-Canopus-Token` or `X-Canopus-Rotate-Token` |
| `ROTATION_DISABLED` | 403 | `/rotate-key` or `/revoke-key` called without `CANOPUS_ROTATION_ENABLED=true` |
| `KEY_REVOKED` | 403 | The key version is revoked |
| `KEY_VERSION_NOT_FOUND` | 404 | No such key version |
| `NOT_FOUND` | 404 | Unknown route |
| `METHOD_NOT_ALLOWED` | 405 | Wrong HTTP method for the route |
| `PAYLOAD_TOO_LARGE` | 413 | The body exceeds 1 MB |
| `UNSUPPORTED_TYPE` | 422 | `plaintext` is `null`, or contains `NaN` or `Infinity` |
| `NESTING_TOO_DEEP` | 422 | `plaintext` nests arrays or objects deeper than 100 levels |
| `RATE_LIMIT_EXCEEDED` | 429 | Too many requests from this client |
| `INTERNAL_ERROR` | 500 | Unexpected failure; details are only in the server log |
| `ROTATION_NOT_SUPPORTED` | 501 | The storage backend is read-only (`env`) |
| `KEY_STATE_UNAVAILABLE` | 503 | The keyring could not be verified against the storage backend recently enough, or `/rotate-key` kept conflicting with concurrent rotations; retry later |
| `NO_ACTIVE_KEY` | 503 | Every key version is revoked; rotate first |
| `HTTP_ERROR` | varies | Any other HTTP error |

## Rate limits

Limits are counted per client IP and per endpoint. `/encrypt` and `/decrypt` each allow `CANOPUS_RATE_LIMIT`, 100 requests per minute by default, and `/rotate-key` and `/revoke-key` each allow 5 per hour. `/health` is not limited. Behind a reverse proxy, or with more than one task, see [Running behind a reverse proxy](deployment.md#running-behind-a-reverse-proxy).

## Audit log

The `canopus.audit` logger records security events as `event key=value` lines, never with plaintext, ciphertext, key material, or submitted tokens:

| Event | Level | When |
|---|---|---|
| `encrypt`, `decrypt`, `rotate`, `revoke` | `info` / `warning` | A successful operation, with the key version |
| `request_failed path=... code=... key_version=... remote=...` | `warning` | Any failed request; `key_version` is `?` when the request doesn't identify one |
| `auth_failed reason=... remote=...` | `warning` | A missing or invalid token |
| `decrypt_revoked_key_bypass key_version=N` | `warning` | A decrypt allowed by `CANOPUS_ALLOW_REVOKED_DECRYPT` |
| `key_bootstrap`, `key_refresh_*` | `warning` | Key creation and reload problems; see [How it works](how-it-works.md) |
| `key_store_check_failed` | `warning` | The storage backend failed while `/rotate-key` or `/revoke-key` verified it; the request returns `503` |
| `key_rotation_conflicts attempts=N` | `warning` | `/rotate-key` gave up after repeated conflicts with concurrent rotations; the request returns `503` |
