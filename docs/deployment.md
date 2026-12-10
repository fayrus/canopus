# Deployment

## Deployment model

Canopus runs the same code in two shapes:

- **Local development:** a single process with no external dependencies, keys in a file, SQLite, or an environment variable.
- **Production:** multiple tasks behind a load balancer, with a shared storage backend, `aws_secrets` or `database`, as the single source of truth for key material.

Each task runs one gunicorn worker with 4 threads. Scale by adding tasks, not workers: the keyring is cached in process memory without cross-process synchronization, so multiple workers in one container would each hold a different keyring after a rotation. Tasks converge on their own; see [Key propagation across tasks](how-it-works.md#key-propagation-across-tasks).

## Production checklist

- `CANOPUS_DEBUG=false`, with `CANOPUS_STORAGE_BACKEND=aws_secrets` or `database`.
- A random `CANOPUS_API_KEY`, and a different `CANOPUS_ROTATE_KEY` if rotation is enabled.
- `CANOPUS_ALLOW_KEY_BOOTSTRAP=true` for the first deployment only, then removed. See [First deployment](#first-deployment).
- TLS at a reverse proxy or load balancer, with `CANOPUS_TRUSTED_PROXY_HOPS` set to the exact number of proxies.
- `CANOPUS_RATE_LIMIT_STORAGE_URI=redis://...` when running more than one task.
- The load balancer health check pointed at `GET /health`, and `/health` blocked for external traffic. See [Health check](deployment/aws.md#health-check).
- `CANOPUS_RATE_LIMIT` sized for your peak traffic per client IP.
- A `/rotate-key` schedule that keeps each AES-256-GCM key well under 2^32 encryptions. See [Ciphers](how-it-works.md#ciphers).
- The `canopus.audit` logger shipped somewhere it is retained and reviewed.

## First deployment

Outside of debug mode, Canopus refuses to start against an empty storage backend, because a new key can't read existing ciphertexts. A deleted secret or a wrong `CANOPUS_AWS_SECRET_NAME` therefore stops the task instead of silently starting a new keyring.

1. Set `CANOPUS_ALLOW_KEY_BOOTSTRAP=true`.
2. Start Canopus, which creates version 0 and audits `key_bootstrap version=0 cipher=...`. Tasks racing to bootstrap all adopt the same key.
3. Remove the setting. Leaving it on removes this protection.

## Running behind a reverse proxy

The rate limiter keys on the client's IP address. Two things silently defeat it behind an ALB, nginx, Traefik, or a Kubernetes ingress:

1. **Canopus sees the proxy's IP, not the client's,** unless you set how many proxy hops to trust:

    ```bash
    CANOPUS_TRUSTED_PROXY_HOPS=1   # exactly one reverse proxy in front
    ```

    It's off by default, because trusting `X-Forwarded-For` from an untrusted source lets a client choose its own address and rate-limit bucket. Set it to the exact number of proxies: too high is a spoofing risk, and too low collapses every client into one shared limit.

2. **Each task counts separately** with the default in-memory limiter, so 4 tasks multiply the limit by 4. Use a shared store:

    ```bash
    CANOPUS_RATE_LIMIT_STORAGE_URI=redis://host:6379
    ```

    This requires the `redis` extra, which the Docker image includes. Redis only holds rate-limit counters, never key material.

## Docker image

The image is published as `fayrus/canopus` for `linux/amd64` and `linux/arm64`.

- **Server:** gunicorn with one `gthread` worker, 4 threads, and a 30-second timeout, never Flask's development server.
- **Network:** it listens on `0.0.0.0:2107`, so restrict access at the network layer and keep TLS at a proxy. It refuses to start without `CANOPUS_API_KEY`.
- **Production only:** it refuses `CANOPUS_DEBUG=true`, so it only runs the `aws_secrets` backend or `database` on PostgreSQL or MySQL. Develop from source or with the playground in `compose.yaml`.
- **Health check:** it declares a `HEALTHCHECK` on `/health`, used by `docker run` and Docker Compose. ECS uses the health check in the task definition instead.
- **Dependencies:** installed from `uv.lock`, so the same tag never picks up different versions; the build fails if `uv.lock` is out of date.
- **Hardening:** it runs as the unprivileged `canopus` user (uid 1000) and has no package managers (`apt`, `pip`), so nothing can be installed into a running container. To debug, use a separate image or `docker cp`.
- **Scanning:** every published image passes a Trivy scan for fixable HIGH and CRITICAL vulnerabilities on both architectures.

See [Deployment on AWS](deployment/aws.md) for an ECS setup.
