# Changelog

All notable changes to this project will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-10

Initial release.

### Added

- HTTP API to encrypt and decrypt JSON values: strings, numbers, booleans, objects, and arrays.
- Versioned keys, with rotation and revocation through the API and no restarts.
- AES-256-GCM (default), Fernet, and AES-256-CBC + HMAC-SHA256.
- Key storage in AWS Secrets Manager, PostgreSQL, or MySQL.
- Health check, per-IP rate limits, and an audit log.
- Multi-architecture container image for `linux/amd64` and `linux/arm64`.
- Documentation at https://canopus.fayr.us.

[Unreleased]: https://github.com/fayrus/canopus/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/fayrus/canopus/releases/tag/v0.1.0
