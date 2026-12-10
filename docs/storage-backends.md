# Storage backends

Backends are classified by intended purpose. Treat this as a contract, not just a feature comparison.

| Backend | Purpose | Notes |
|---|---|---|
| `aws_secrets` | **Production, primary path** | Encrypted at rest by KMS; source of truth for every task |
| `database` | Production, alternative | PostgreSQL or MySQL; key custody is yours. SQLite URLs require `CANOPUS_DEBUG=true` |
| `env` | Local development, testing | Read-only, no rotation; requires `CANOPUS_DEBUG=true` |
| `file` | Local development | Cleartext on disk; requires `CANOPUS_DEBUG=true` |
| `sqlite` | Local development | Cleartext on disk; requires `CANOPUS_DEBUG=true` |

`CANOPUS_DEBUG=true` only works when running from source: the Docker image refuses to start with it, so the image can only run `aws_secrets` or `database`.

## `aws_secrets`

Stores every key version as a JSON object under a single AWS Secrets Manager secret. Requires the `aws` extra (`pip install "canopus[aws]"`), which the Docker image includes.

```bash
CANOPUS_STORAGE_BACKEND=aws_secrets
CANOPUS_AWS_SECRET_NAME=canopus/keys/production
CANOPUS_AWS_REGION=us-east-1   # optional, default: us-east-1
```

Rotation and revocation write through a compare-and-swap on the secret's `AWSCURRENT` stage, so concurrent writers from different tasks never overwrite each other. See [Deployment on AWS](deployment/aws.md) for credentials, IAM permissions, and a local emulator.

## `database`

Stores keys in a `canopus_keys` table in PostgreSQL or MySQL. Key custody, such as encryption at rest and access control, is yours to arrange. A SQLite URL keeps keys in a local file, so it requires `CANOPUS_DEBUG=true`, like the `sqlite` backend.

```bash
CANOPUS_STORAGE_BACKEND=database
CANOPUS_DATABASE_URL=postgresql://user:pass@host/dbname
# or: mysql+pymysql://user:pass@host/dbname
```

Install the driver with the matching extra; the Docker image includes both:

```bash
python -m pip install "canopus[postgres]"   # psycopg 3
python -m pip install "canopus[mysql]"      # PyMySQL
```

Canopus creates the table on first start. PostgreSQL and MySQL connections use 5-second connect and query timeouts, and are tested against PostgreSQL 18 and MySQL 9.7.

## `env`

Loads keys from an environment variable. Read-only: rotation and revocation return `501 ROTATION_NOT_SUPPORTED`. Requires `CANOPUS_DEBUG=true`, because the keys are visible in the process environment and cannot be rotated.

```bash
CANOPUS_STORAGE_BACKEND=env
CANOPUS_KEYS=0:<base64-key>:0:g   # comma-separated for multiple versions
```

Each entry is `{version}:{base64key}:{revoked}:{cipher}`, with all four fields required: `revoked` is `0` or `1`, and `cipher` is `g`, `f`, or `c`. Generate a key for AES-256-GCM:

```bash
python -c "import base64, os; print(base64.b64encode(os.urandom(32)).decode())"
```

## `file`

Local development only. Stores keys in a file in cleartext, one `{version}:{base64key}:{revoked}:{cipher}` entry per line.

```bash
CANOPUS_STORAGE_BACKEND=file
CANOPUS_KEYS_FILE=keys.txt   # optional, default: keys.txt
```

## `sqlite`

Local development only. Stores keys in a SQLite database in cleartext.

```bash
CANOPUS_STORAGE_BACKEND=sqlite
CANOPUS_SQLITE_PATH=canopus.db   # optional, default: canopus.db
```
