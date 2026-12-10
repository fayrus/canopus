# Canopus

Canopus is a lightweight encryption-as-a-service inspired by HashiCorp Vault. Your services send data to a small HTTP API and get back a ciphertext to store; later they send the ciphertext back and get the data. The keys never leave Canopus.

---

## Features

- Encrypt and decrypt strings, numbers, booleans, JSON objects, and arrays.
- Key versioning: every ciphertext carries its key version, and old versions stay decryptable after rotation.
- Rotation and revocation through the API, propagated to every task without restarts.
- Pluggable storage backends: AWS Secrets Manager or PostgreSQL and MySQL in production, and a local file, SQLite, or an environment variable for development.
- AES-256-GCM by default, with Fernet and AES-256-CBC + HMAC-SHA256 available.
- A consistent JSON API with machine-readable error codes, an unauthenticated health check, and an audit log.

---

## How it works

```mermaid
flowchart LR
    C["Your service"]
    K["Canopus<br/>(one or more tasks)"]
    S["Storage backend<br/>(AWS Secrets Manager or a database)"]
    C -- "POST /encrypt {plaintext}" --> K
    K -- "{ciphertext}" --> C
    C -- "POST /decrypt {ciphertext}" --> K
    K -- "{plaintext}" --> C
    K -- "loads and caches key versions" --> S
```

```http
POST /encrypt
X-Canopus-Token: your-api-key
Content-Type: application/json

{"plaintext": {"card": "4242 4242 4242 4242"}}
```

```json
{"status": "success", "data": {"ciphertext": "canopus:v0:g:q83vEjRW..."}}
```

Your service stores `canopus:v0:g:q83vEjRW...` instead of the card number. See [How it works](how-it-works.md) for the ciphertext format, key versions, and how tasks stay in sync.

---

## Trust boundary

There is one API key and one shared keyring per instance. Any caller holding a valid `X-Canopus-Token` can decrypt any ciphertext that instance has produced, under any key version: Canopus doesn't scope keys or ciphertexts to individual callers.

This is a deliberate property of a single-tenant service, not a defect. To isolate callers from each other's data, deploy separate instances, each with its own `CANOPUS_API_KEY` and storage backend.

Canopus does not terminate TLS. Always deploy it behind a TLS-terminating reverse proxy or load balancer; otherwise the API key and every ciphertext travel in plaintext.

---

## Next steps

- [Getting started](getting-started.md): run Canopus locally in a minute.
- [API](api.md): endpoints, plaintext types, and error codes.
- [Deployment](deployment.md): production checklist and the AWS guide.

---

## Name

Canopus is named after the Decree of Canopus (238 BC), a precursor to the Rosetta Stone, inscribed in three scripts so it could be read by all. The parallel felt right for a service that transforms data between readable and unreadable forms.
