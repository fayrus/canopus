# Configuration

All configuration is done through environment variables. `.env.example` lists every variable with its default.

## Server and authentication

| Variable | Default | Description |
|---|---|---|
| `CANOPUS_API_KEY` | _(empty)_ | API key, sent as `X-Canopus-Token`. Required unless `CANOPUS_DEBUG=true` |
| `CANOPUS_DEBUG` | `false` | Allows starting without `CANOPUS_API_KEY` and with the `file`, `sqlite`, or `env` backend, for local development from source only. The Docker image refuses to start with it. Never enables the Flask/Werkzeug debugger |
| `CANOPUS_HOST` | `127.0.0.1` (`0.0.0.0` in the Docker image) | Host interface to bind. Don't expose `0.0.0.0` without a network-layer firewall in front of it |
| `CANOPUS_PORT` | `2107` | Port to listen on |
| `CANOPUS_TRUSTED_PROXY_HOPS` | `0` | Number of reverse proxies in front of Canopus trusted to set `X-Forwarded-For`/`-Proto`/`-Host`/`-Port`. See [Running behind a reverse proxy](deployment.md#running-behind-a-reverse-proxy) |
| `CANOPUS_RATE_LIMIT` | `100 per minute` | Requests allowed per client IP on each of `/encrypt` and `/decrypt`, counted separately, such as `100 per minute` or `50/second`. An invalid value stops startup. `/rotate-key` and `/revoke-key` keep their own limit of 5 per hour each, and `/health` has none |
| `CANOPUS_RATE_LIMIT_STORAGE_URI` | `memory://` | Backing store for the rate limiter. Use a shared store, such as `redis://host:6379`, with more than one task |

## Keys and rotation

| Variable | Default | Description |
|---|---|---|
| `CANOPUS_CIPHER` | `g` | Cipher for new key versions: `g` (AES-256-GCM), `f` (Fernet), `c` (AES-256-CBC + HMAC-SHA256) |
| `CANOPUS_ROTATION_ENABLED` | `false` | Set to `true` to enable `/rotate-key` and `/revoke-key` |
| `CANOPUS_ROTATE_KEY` | _(empty)_ | Separate key for `/rotate-key` and `/revoke-key`, sent as `X-Canopus-Rotate-Token`. Required when rotation is enabled and `CANOPUS_API_KEY` is set |
| `CANOPUS_ALLOW_KEY_BOOTSTRAP` | `false` | Lets Canopus create the first key when the storage backend is empty. Required outside of debug mode, for the first deployment only. See [First deployment](deployment.md#first-deployment) |
| `CANOPUS_ALLOW_REVOKED_DECRYPT` | `false` | Emergency break-glass: lets `/decrypt` accept ciphertexts under a revoked key version, for data recovery only. Never affects `/encrypt`. Every use is audited |
| `CANOPUS_TOKEN_MAX_AGE` | _(unset)_ | Maximum ciphertext age in seconds. Only enforced for Fernet (`f`) tokens; with another cipher, startup logs that it has no effect |
| `CANOPUS_KEY_RELOAD_MIN_INTERVAL` | `5` | Seconds between keyring reloads from the storage backend. Bounds how long a revocation takes to reach every task. Between 0 and 3600 |
| `CANOPUS_KEY_MAX_STALENESS` | `60` | Seconds without a successful reload before `/encrypt`, `/decrypt`, and `/health` return `503 KEY_STATE_UNAVAILABLE`. Must be greater than `CANOPUS_KEY_RELOAD_MIN_INTERVAL` |

## Storage backend

| Variable | Default | Description |
|---|---|---|
| `CANOPUS_STORAGE_BACKEND` | `file` | `file`, `sqlite`, `env`, `database`, or `aws_secrets`. `file`, `sqlite`, and `env` require `CANOPUS_DEBUG=true`, so production must use `aws_secrets` or `database` |
| `CANOPUS_KEYS_FILE` | `keys.txt` | File for the `file` backend |
| `CANOPUS_SQLITE_PATH` | `canopus.db` | Database file for the `sqlite` backend |
| `CANOPUS_DATABASE_URL` | _(empty)_ | SQLAlchemy URL for the `database` backend. SQLite URLs require `CANOPUS_DEBUG=true` |
| `CANOPUS_KEYS` | _(empty)_ | Keys for the `env` backend |
| `CANOPUS_AWS_SECRET_NAME` | _(empty)_ | Secret name for the `aws_secrets` backend |
| `CANOPUS_AWS_REGION` | `us-east-1` | Region for the `aws_secrets` backend |
| `CANOPUS_AWS_ENDPOINT_URL` | _(empty)_ | Local emulator endpoint, such as Floci. Leave unset in production |

See [Storage backends](storage-backends.md) for each backend's format and requirements.

## Startup checks

Canopus refuses to start, with an error naming the variable, when:

- `CANOPUS_DEBUG=true` is set inside the Docker image.
- `CANOPUS_API_KEY` is empty outside of debug mode.
- Debug mode without an API key would bind a non-loopback host.
- `file`, `sqlite`, `env`, or `database` with a SQLite URL is selected outside of debug mode.
- `CANOPUS_STORAGE_BACKEND` or `CANOPUS_CIPHER` has an unknown value.
- `CANOPUS_RATE_LIMIT` is not a valid rate limit, or `CANOPUS_TRUSTED_PROXY_HOPS` is negative.
- Rotation is enabled without `CANOPUS_ROTATE_KEY`.
- The storage backend is empty, outside of debug mode, without `CANOPUS_ALLOW_KEY_BOOTSTRAP=true`.
- The reload settings are out of range, or a stored key has an unknown cipher, a length that doesn't match its cipher, or the same key material as another version.
