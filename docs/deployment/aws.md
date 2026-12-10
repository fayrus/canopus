# Deployment on AWS

The primary production setup runs Canopus as ECS tasks behind an Application Load Balancer, with key material in AWS Secrets Manager.

```mermaid
flowchart LR
    C["Your services"] -- HTTPS --> ALB["Application Load Balancer<br/>(TLS, health check on /health)"]
    ALB --> T1["Canopus task"]
    ALB --> T2["Canopus task"]
    T1 & T2 -- "keyring" --> SM["Secrets Manager<br/>canopus/keys/production"]
    T1 & T2 -- "rate-limit counters" --> R["Redis<br/>(ElastiCache)"]
```

## Task configuration

```bash
CANOPUS_STORAGE_BACKEND=aws_secrets
CANOPUS_AWS_SECRET_NAME=canopus/keys/production
CANOPUS_AWS_REGION=us-east-1
CANOPUS_API_KEY=...                      # from Secrets Manager via secrets[].valueFrom
CANOPUS_TRUSTED_PROXY_HOPS=1             # the ALB
CANOPUS_RATE_LIMIT_STORAGE_URI=redis://your-elasticache-endpoint:6379
```

Store `CANOPUS_API_KEY` and `CANOPUS_ROTATE_KEY` in a separate secret from the keyring, and inject them through the task definition's `secrets[].valueFrom`. Canopus reads them only at startup, so changing them requires new tasks.

For the first deployment only, add `CANOPUS_ALLOW_KEY_BOOTSTRAP=true`, then remove it. See [First deployment](../deployment.md#first-deployment).

## Credentials

boto3 resolves AWS credentials automatically:

- **ECS or EC2:** assign an IAM task or instance role; no extra configuration is needed.
- **Elsewhere:** set `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`.

## IAM permissions

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "secretsmanager:GetSecretValue",
        "secretsmanager:PutSecretValue",
        "secretsmanager:UpdateSecretVersionStage",
        "secretsmanager:CreateSecret"
      ],
      "Resource": "arn:aws:secretsmanager:<region>:<account>:secret:canopus/*"
    }
  ]
}
```

`UpdateSecretVersionStage` is required for `/rotate-key` and `/revoke-key`: they use it as a compare-and-swap to detect concurrent writes, because `PutSecretValue` alone has no conditional write. `CreateSecret` is only needed for the first deployment.

## Health check

Point the target group health check at `GET /health`. A task that can't refresh its keyring within `CANOPUS_KEY_MAX_STALENESS` returns `503`, so the load balancer takes it out of service while the others keep serving. The reload that triggers it can take up to 15 seconds during an outage, so a health check timeout of 5 seconds simply counts that attempt as a failure.

`/health` needs no authentication, so block it for traffic that comes through the listener. Add a listener rule, with a higher priority than the rule that forwards to Canopus, with a path condition of `/health` and a fixed-response action returning `404`. Target group health checks are sent by the load balancer directly to each task, not through listener rules, so they keep working. Do not rely on a header such as `User-Agent` for this: any client can set it. Also allow inbound traffic to the tasks only from the load balancer's security group.

## Key rotation schedule

Call `/rotate-key` on a schedule, for example from an EventBridge rule, to keep each AES-256-GCM key well under 2^32 encryptions. Rotation is disabled unless `CANOPUS_ROTATION_ENABLED=true`, and needs `CANOPUS_ROTATE_KEY`. Tasks pick up the new version within `CANOPUS_KEY_RELOAD_MIN_INTERVAL`, without restarting.

## Local emulator

`compose.yaml` runs the same `aws_secrets` setup against [Floci](https://floci.io), with no AWS account. See [Playground with an AWS emulator](../getting-started.md#playground-with-an-aws-emulator).

`CANOPUS_AWS_ENDPOINT_URL` points Canopus at the emulator. Leave it unset in production, so boto3 talks to real AWS. No `docker.sock` mount is needed; emulators only require it for Lambda or ECS container execution, which Canopus doesn't use.
