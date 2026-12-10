VERSION := $(shell sed -nE 's/^__version__ = "([^"]+)"$$/\1/p' canopus/version.py)
IMAGE   := fayrus/canopus

# Keep in sync with .github/workflows: Dependabot does not update these.
PIP_AUDIT_VERSION  := 2.10.1
TRIVY_VERSION      := 0.76.2
ACTIONLINT_VERSION := 1.7.12

TEST_DATABASE_URLS := postgresql://canopus:canopus@127.0.0.1:55432/canopus,mysql+pymysql://canopus:canopus@127.0.0.1:53306/canopus
DOCS_RUN := uv run --no-project --python 3.13 --with-requirements docs/requirements.txt

.PHONY: install run test test-db cover lint format audit lock \
	docker-build scan up down docs-deps docs-serve docs-build actionlint check

# ── Python ────────────────────────────────────────────────────────────────────

install:
	uv sync --locked --all-extras

run:
	CANOPUS_DEBUG=true uv run --locked python app.py

test:
	uv run --locked --all-extras pytest

test-db:
	docker compose -f compose.test.yaml up -d --wait
	@CANOPUS_TEST_DATABASE_URLS="$(TEST_DATABASE_URLS)" uv run --locked --all-extras pytest; \
	status=$$?; docker compose -f compose.test.yaml down -v; exit $$status

cover:
	uv run --locked --all-extras pytest --cov=canopus --cov-report=term-missing

lint:
	uv run --locked --all-extras ruff check .
	uv run --locked --all-extras ruff format --check .

format:
	uv run --locked --all-extras ruff format .

audit:
	@requirements=$$(mktemp); \
	uv export --locked --all-extras --no-emit-project --no-hashes \
		--format requirements.txt --output-file $$requirements > /dev/null && \
	uvx pip-audit@$(PIP_AUDIT_VERSION) --strict --no-deps --disable-pip -r $$requirements; \
	status=$$?; rm -f $$requirements; exit $$status

lock:
	uv lock

# ── Docker ────────────────────────────────────────────────────────────────────

docker-build:
	docker build -t $(IMAGE):$(VERSION) .

scan:
	@archive=$$(mktemp -d); \
	docker save $(IMAGE):$(VERSION) -o $$archive/image.tar && \
	docker run --rm -v $$archive:/scan:ro -v canopus-trivy-cache:/root/.cache \
		aquasec/trivy:$(TRIVY_VERSION) image --input /scan/image.tar \
		--severity CRITICAL,HIGH --ignore-unfixed --exit-code 1; \
	status=$$?; rm -rf $$archive; exit $$status

up:
	docker compose up -d --build --wait

down:
	docker compose down

# ── Docs ──────────────────────────────────────────────────────────────────────

docs-deps:
	uv pip compile docs/requirements.in --generate-hashes --python-version 3.13 \
		--python-platform x86_64-manylinux_2_28 --output-file docs/requirements.txt

docs-serve:
	$(DOCS_RUN) mkdocs serve -f docs/mkdocs.yml

docs-build:
	$(DOCS_RUN) mkdocs build --strict -f docs/mkdocs.yml

# ── CI ────────────────────────────────────────────────────────────────────────

actionlint:
	docker run --rm -v "$(CURDIR):/repo:ro" -w /repo rhysd/actionlint:$(ACTIONLINT_VERSION) -color

check: lint test audit
