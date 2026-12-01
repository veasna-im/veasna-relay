# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Opt-in test `deployed_relay_carries_traffic` checks a deployed relay end to end (`VEASNA_RELAY_TEST_URL`).

### Changed
- The Dockerfile cross-compiles natively for linux/amd64 and linux/arm64 (no CPU emulation needed).
- `tls.contact` is now optional for ACME (Let's Encrypt no longer requires an account e-mail).

## [0.1.0]

### Added
- First release: an iroh 1.5 relay with endpoint-ID access control (allowlist, denylist,
  open), a hot-reloaded endpoint list, connection caps, per-connection rate limits, TLS
  (ACME, manual, reloading), QUIC address discovery, `/healthz`, optional Prometheus
  metrics, a Docker image and a systemd unit.
