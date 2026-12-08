# The ImCloud relay protocol (`imcloud/relay/1`)

`veasna-relay` speaks two protocols:

1. **The standard iroh relay protocol**, unchanged. Any iroh 1.5 client can use the relay like
   any other iroh relay, and access control decides who may connect.
2. **The ImCloud relay protocol**, described here. It is optional (`[endpoint] enabled = true`)
   and open, so ImCloud apps, Veasna Messenger Lite and any other client can use it. A relay
   without it is still a plain relay.

This document is the reference for client authors. The server side is in
[`src/endpoint.rs`](src/endpoint.rs), with a small client (`KeepAlive`) that the tests use.

## Finding the endpoint

The relay runs an iroh endpoint of its own, reached **through the relay itself**. A client
learns about it in two ways:

- `GET https://HOST/imcloud/v1/caps` (with `[files] enabled`). When no `caps_json` file is
  configured, the relay serves:

  ```json
  {
    "v": 1,
    "features": ["keepalive"],
    "endpoint_id": "64 hex characters",
    "alpn": "imcloud/relay/1",
    "relay_url": "https://HOST/relay"
  }
  ```

- ImCloud's signed relay list (`/relays.json`), whose entries may carry `features`. Apps trust
  that list's signature, not the relay.

The client then connects with ALPN `imcloud/relay/1` to
`EndpointAddr { id: endpoint_id, addrs: [Relay(relay_url)] }`. iroh's TLS handshake proves the
endpoint id, so a client knows it reached this relay's endpoint and nothing else.

## Access

The endpoint admits exactly the clients the relay admits (`[access]`: allowlist, denylist or
open). A refused client can't reach it at all, since it can't use the relay. The relay's own
endpoint is always admitted to its relay. The relay closes:

- a connection it doesn't admit, with code `1`;
- a connection over `[endpoint] max_sessions`, with code `2`;
- a session that sends no frame for `idle_secs` (default 90 s).

## Framing

The client opens **one bidirectional stream** per session. Each frame is a 4-byte big-endian
length followed by a JSON object of at most 16 KiB with a string field `t`. Unknown fields are
ignored. A frame whose `t` the relay doesn't know is answered with
`{"t":"error","code":"unknown","message":"…"}` and the session goes on, so a newer client can
probe a relay for features.

## Version 1: keep-alive

iroh closes a connection to a relay that isn't the client's home relay after 60 s without
outgoing traffic (`RELAY_INACTIVE_CLEANUP_TIME` in iroh 1.5). Incoming traffic does not reset
that timer. A client that relies on this relay alone (no other server or agent to reach it)
keeps the relay connection alive by keeping a session open and pinging it.

| Direction | Frame | Meaning |
|---|---|---|
| client → relay | `{"t":"hello","v":1}` | First frame: the highest version the client speaks |
| relay → client | `{"t":"welcome","v":1,"features":["keepalive"],"ping_secs":25,"idle_secs":90}` | The version used, the features on, how often to ping, when an idle session closes |
| client → relay | `{"t":"ping","n":7}` | Keep-alive; send one every `ping_secs` |
| relay → client | `{"t":"pong","n":7}` | Echo of `n`; the client can time the round trip |
| relay → client | `{"t":"error","code":"…","message":"…"}` | A frame the relay didn't take; the session stays open |

A phone in the background still depends on its operating system: when the OS suspends the app,
the session ends and the relay closes it after `idle_secs`.

## Coming next

The same connection, and the same session, will carry more features. Each will be listed in
`features`, so clients can rely on one connection rather than several:

- **`mailbox`, the secured mailbox.** Offline mail held by the relay. **Only your contacts can
  leave you mail, the relay can't tell who your contacts are, and it is on by default.** Each
  contact holds an anonymous *pass*, a key derived from your identity and theirs. Your mailbox
  registration lists only the passes' public halves, which are random-looking keys. Each piece
  of mail is signed with a pass, and the relay accepts it only under a listed pass. Strangers
  can still send a contact request through a small request inbox with strict limits. Removing a
  contact drops their pass at your next registration. ImCloud's mailbox helpers already work
  this way, and the protocol will be specified here when it moves into veasna-relay.
- **`assist`.** A relay on a shop's or office's LAN that passes mail between visitors in one hop.

## Compatibility rules

- The iroh relay protocol is never changed. Clients that don't know this protocol use the relay
  as a plain relay.
- New features add frames and fields. A field a client doesn't know is ignored, and a frame the
  relay doesn't know gets an `unknown` error.
- A change that would break version-1 clients gets a new ALPN (`imcloud/relay/2`). The relay
  then offers both.
