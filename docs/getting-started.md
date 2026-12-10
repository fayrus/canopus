# Getting started

## Run locally

Requires Python 3.15 or later.

```bash
git clone https://github.com/fayrus/canopus.git
cd canopus
python -m venv venv && source venv/bin/activate
python -m pip install -e .
CANOPUS_DEBUG=true python app.py
```

The server starts on `http://localhost:2107` with authentication disabled and keys in a local `keys.txt`.

```bash
curl -s -X POST http://127.0.0.1:2107/encrypt \
  -H 'Content-Type: application/json' -d '{"plaintext": "hello"}'
```

!!! warning "Local development only"
    `CANOPUS_DEBUG=true` disables the API key requirement and allows the `file`, `sqlite`, and `env` backends, which keep keys in cleartext. Outside of debug mode, Canopus requires `CANOPUS_API_KEY` and refuses to start with those backends. The Docker image refuses debug mode entirely.

## Playground with an AWS emulator

`compose.yaml` runs Canopus on the `aws_secrets` backend against [Floci](https://floci.io), a local AWS emulator, with Redis for the rate limiter. No AWS account is needed. It uses the fixed local keys `dev-key` and `dev-rotate-key`.

```bash
docker compose up -d --build --wait
curl -s -X POST http://127.0.0.1:2107/encrypt \
  -H 'X-Canopus-Token: dev-key' -H 'Content-Type: application/json' \
  -d '{"plaintext": "hello"}'
curl -s -X POST http://127.0.0.1:2107/rotate-key \
  -H 'X-Canopus-Token: dev-key' -H 'X-Canopus-Rotate-Token: dev-rotate-key'
docker compose down
```

To run Canopus from source against the same emulator instead, start only `floci` (`docker compose up -d floci`) and set `CANOPUS_AWS_ENDPOINT_URL=http://localhost:4566` with the other variables from `compose.yaml`.

## Run the Docker image

The image is for production: it refuses to start with `CANOPUS_DEBUG=true`, so it only runs the `aws_secrets` backend, or `database` on PostgreSQL or MySQL, with `CANOPUS_API_KEY` set. To try it locally, use the playground above, which builds the image and runs it against the emulator. For production, see [Deployment](deployment.md).

## Development tasks

The `Makefile` wraps the common tasks with [uv](https://docs.astral.sh/uv/), using the same commands and tool versions as CI:

| Target | What it does |
|---|---|
| `make install` | Installs every dependency from `uv.lock` |
| `make run` | Runs Canopus locally in debug mode |
| `make test` | Runs the test suite |
| `make test-db` | Runs the suite against real PostgreSQL and MySQL from `compose.test.yaml`, then removes them |
| `make cover` | Runs the suite with per-file coverage |
| `make lint` | Runs `ruff check` and `ruff format --check` |
| `make format` | Formats the code with `ruff format` |
| `make audit` | Checks dependencies for known vulnerabilities with `pip-audit` |
| `make check` | Runs `lint`, `test`, and `audit`: the minimum before a commit |
| `make lock` | Updates `uv.lock` after changing `pyproject.toml` |
| `make docker-build` | Builds the image as `fayrus/canopus:<version>` |
| `make scan` | Scans that image with Trivy, as the publish workflow does |
| `make up` / `make down` | Starts and stops the playground in `compose.yaml` |
| `make docs-serve` | Serves this documentation with live reload |
| `make docs-build` | Builds the documentation in strict mode |
| `make docs-deps` | Regenerates `docs/requirements.txt` with hashes |
| `make actionlint` | Lints the GitHub Actions workflows |

Without `make`, the equivalent commands are in the `Makefile`. The `database` tests run on SQLite unless `CANOPUS_TEST_DATABASE_URLS` lists real databases, which is what `make test-db` sets.
