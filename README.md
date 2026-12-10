# Canopus

[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=fayrus_canopus&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=fayrus_canopus)
[![Security Rating](https://sonarcloud.io/api/project_badges/measure?project=fayrus_canopus&metric=security_rating)](https://sonarcloud.io/summary/new_code?id=fayrus_canopus)
[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=fayrus_canopus&metric=coverage)](https://sonarcloud.io/summary/new_code?id=fayrus_canopus)

Canopus is a lightweight encryption-as-a-service inspired by HashiCorp Vault. Your services send data to a small HTTP API and get back a ciphertext to store; later they send the ciphertext back and get the data. The keys never leave Canopus.

It supports key rotation and revocation without restarts, keeps keys in AWS Secrets Manager or a PostgreSQL or MySQL database, and runs as a container image behind a load balancer.

```bash
curl -s -X POST https://canopus.example.com/encrypt \
  -H 'X-Canopus-Token: your-api-key' -H 'Content-Type: application/json' \
  -d '{"plaintext": "4242 4242 4242 4242"}'
# {"status": "success", "data": {"ciphertext": "canopus:v0:g:q83vEjRW..."}}
```

---

## Documentation

**[canopus.fayr.us](https://canopus.fayr.us)**: getting started, API, configuration, how it works, storage backends, and deployment.

---

## License

[GNU Affero General Public License v3.0](LICENSE). If you run a modified version of Canopus as a network service, you must make its source code available to its users.
