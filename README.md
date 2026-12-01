# veasna-relay

A small, access-controlled [iroh](https://github.com/n0-computer/iroh) relay server for
Veasna apps and agents.

When two devices can't reach each other directly (NAT, firewalls, mobile networks), iroh
falls back to a relay that forwards their packets. Those packets are end-to-end encrypted
QUIC, so the relay **cannot read them**. It only sees which endpoint IDs talk to each other,
their IP addresses and how much traffic they send. `veasna-relay` wraps the upstream
[`iroh-relay`](https://crates.io/crates/iroh-relay) server with:

- **Access control by endpoint ID.** Allowlist (default), denylist, or open. Clients are
  identified by the Ed25519 key they prove in the relay handshake, so any iroh client works
  with no tokens or extra setup.
- **Hot-reloaded endpoint list.** It's a plain text file that is re-read when it changes and on
  `SIGHUP`. A broken file is ignored and the last good list kept, so a typo can't open
  the relay or lock everyone out.
- **Connection caps and rate limits.** You can set a total cap, a per-endpoint cap and a
  per-connection receive rate. Rate limits are mandatory in open mode.
- **TLS.** Let's Encrypt (ACME), a fixed certificate, or a certificate that a separate renewer
  (such as certbot) updates on disk. Optionally runs QUIC address discovery.
- **`/healthz`.** It reports counters only, never endpoint IDs, and binds to localhost by default.
  Optional Prometheus metrics come from iroh-relay.
- **Packaging.** A distroless Docker image, a hardened systemd unit and a single static-ish binary.

It speaks the standard iroh 1.5 relay protocol: clients add its URL to their relay map like
any other iroh relay.

## Quick start

```bash
cargo run --release -- --dev
```

This runs an **open** relay on `http://127.0.0.1:3340` over plain HTTP, rate limited, for
local testing only. Point an iroh endpoint at it:

```rust
let map = iroh::RelayMap::empty();
let url: iroh::RelayUrl = "http://127.0.0.1:3340".parse()?;
map.insert(url.clone(), std::sync::Arc::new(iroh_relay::RelayConfig::new(url, None)));
let ep = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
    .relay_mode(iroh::RelayMode::Custom(map))
    .bind()
    .await?;
```

## Running in production

1. Copy [`config.example.toml`](config.example.toml) to `/etc/veasna-relay/config.toml`.
2. Put the endpoint IDs allowed to use the relay in `/etc/veasna-relay/endpoints.txt`
   (see [`endpoints.example.txt`](endpoints.example.txt)). `veasna-relay endpoint-id <id>`
   checks and normalizes an ID.
3. Turn on `[tls]` with `cert_mode = "acme"`, your host name (for example `relay.example.com`)
   (a contact e-mail is optional), or run behind a TLS-terminating reverse proxy that supports
   WebSockets.
4. Check it: `veasna-relay --config /etc/veasna-relay/config.toml check-config`.
5. Start it with Docker or systemd (below). Clients use `https://relay.example.com/`.

Open these ports: `80/tcp` (HTTP, captive-portal probe, ACME), `443/tcp` (HTTPS) and, with
QUIC address discovery, `7842/udp`.

### Docker

```bash
docker build -t veasna-relay .
docker run -d --name veasna-relay \
  -p 80:80 -p 443:443 -p 7842:7842/udp \
  -v "$PWD/config:/etc/veasna-relay:ro" \
  -v veasna-relay-state:/var/lib/veasna-relay \
  veasna-relay
```

See [`docker-compose.example.yml`](docker-compose.example.yml). The image runs as a
non-root user and has a built-in `HEALTHCHECK` (`veasna-relay healthcheck`).

### systemd

```bash
sudo install -m 0755 target/release/veasna-relay /usr/local/bin/
sudo install -m 0644 packaging/systemd/veasna-relay.service /etc/systemd/system/
sudo systemctl enable --now veasna-relay
sudo systemctl reload veasna-relay   # re-read the endpoint list now
```

## Configuration

Every key is documented in [`config.example.toml`](config.example.toml). The essentials:

| Key | Default | Meaning |
| --- | --- | --- |
| `relay.http_bind` | `[::]:80` | Plain HTTP listener (the relay itself when `[tls]` is off) |
| `tls.cert_mode` | — | `acme`, `manual` or `reloading` |
| `access.mode` | `allowlist` | `allowlist`, `denylist` or `open` |
| `access.list_file` | — | Endpoint list file, hot-reloaded |
| `access.max_connections` | `10000` | Concurrent connections in total (`0` = unlimited) |
| `access.max_connections_per_endpoint` | `4` | Concurrent connections per endpoint ID |
| `limits.client_rx_bytes_per_second` | 2 MiB/s | Per-connection receive rate |
| `status.bind` | `127.0.0.1:9091` | `GET /healthz` |
| `status.metrics_bind` | off | Prometheus metrics |

Environment: `VEASNA_RELAY_CONFIG` (config path), `VEASNA_RELAY_LOG` (log filter, for example
`debug`), `VEASNA_RELAY_LOG_JSON=true` (JSON logs).

### What access control can and can't do

- A client is checked **when it connects**. Removing an endpoint from the list stops new
  connections. An existing connection lasts until it drops, so restart the relay to cut
  everyone off at once.
- An endpoint that isn't admitted can't receive traffic through this relay. Listed endpoints
  can only reach other endpoints connected to the same relay.
- Endpoint IDs are public keys, not secrets. The allowlist limits who can use your
  bandwidth. It doesn't make traffic more private: that comes from iroh's end-to-end
  encryption.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The tests start the relay on localhost and connect real iroh relay clients and iroh 1.5
endpoints, with direct paths turned off so traffic must go through the relay.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. Unless you explicitly state otherwise, any
contribution you submit for inclusion in this project, as defined in the Apache-2.0 license,
is dual licensed as above, without any additional terms or conditions.

Built on [`iroh-relay`](https://github.com/n0-computer/iroh) by n0, Inc. (MIT OR Apache-2.0).
