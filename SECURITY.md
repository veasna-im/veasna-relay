# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Report them privately through
GitHub's [private vulnerability reporting](https://github.com/veasna-im/veasna-relay/security/advisories/new)
for this repository.

Include what you found, how to reproduce it and the version (`veasna-relay --version`).
We aim to acknowledge reports within 3 working days and to agree on a disclosure date with
you once a fix is ready.

Problems in the underlying iroh relay protocol or implementation should also be reported
upstream to the [iroh project](https://github.com/n0-computer/iroh/security).

## Supported versions

Only the latest release gets security fixes while the project is below 1.0.

## Security model

- The relay forwards end-to-end encrypted iroh QUIC packets and cannot decrypt them.
- It does see client IP addresses, endpoint IDs (public keys), which endpoints talk to
  each other, and traffic volume. Operators should treat logs accordingly. veasna-relay's
  own logs show only short endpoint ID prefixes, at debug level.
- Access control admits or denies a client when it connects, based on the endpoint ID
  proven in the relay handshake. Changes to the list apply to new connections.
- `/healthz` exposes counters only and binds to localhost by default.
- An endpoint list that fails to parse is never applied; the previous list stays in force.
