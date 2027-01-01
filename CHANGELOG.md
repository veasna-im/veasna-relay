# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

- **Fewer needless wake-ups** (`wake_got`, PROTOCOL.md): a phone that reads its mail through a delegate was woken for mail it already had, and later wakes came ever more rarely. The delegate can now say which device got the mail. Only with `[endpoint.wake]` on; other clients see no change.

- **Limits grow with delegated mailboxes**: an endpoint that looks after several people's mailboxes (`delegate`) may ask more status questions and lookups a minute: 30 and 15 more for each mailbox in real use, up to 1,200 and 600 for an endpoint, with a limit per address. The answer to `delegate` says what applies (PROTOCOL.md). The numbers are defaults of `[endpoint.mailbox.delegate_limits]` (an older version refuses to start with that section, so remove it before going back). Everybody else has the same limits as before.

- **Less idle work with reputation on**: the clean-up every 30 s checked the signature of every stored score stamp again. It now looks only at the time each runs out; the signature was checked or made here when the stamp was stored. No change to the files or the protocol.

- **Signed settings** (`signed_settings`, PROTOCOL.md): a device can change who may leave it mail, who sees its status and its wake-up with a document it signed, handed over by any session, so it needs none of its own. The newest document counts, a removed device is refused, and whoever carries a document gains no right by it. The mailbox database gets optional fields only: an older version reads it and ignores them.

- **Wake-ups for sleeping phones** (`[endpoint.wake]`, off by default; PROTOCOL.md `push_wake`): a phone gives the relay a random code from a wake gateway, and when a contact leaves it a message, the relay asks that gateway to send an empty push. The relay calls only gateways listed in its configuration, wakes ever more rarely while nobody fetches, and never for control mail. Codes are kept in `wake.json` next to the mailbox (written only when something changed); the mailbox database is unchanged, so an older version can run again with it. **Going back to an older version:** remove `[endpoint.wake]` from the configuration first, because that version refuses to start with a section it doesn't know. Off: `push_wake` isn't offered and `wake_set` answers `unknown`.

- **Accepted mail survives a power cut**: until now writing an envelope to the disk was left to the operating system, so a power cut could take back the last seconds of accepted mail. Mail now also goes to a journal (`mail.journal` next to `mail_dir`), which is flushed before the sender is told that it is stored. Senders that arrive together share one flush. After a power cut the next start writes back what is missing. A journal is deleted once the envelope files are on the disk: after 10 minutes or 64 MiB, and at a normal stop. If the disk doesn't take it, the answer is `full`, not `ok`. No config or wire change, and the other files are as before: an older version ignores the journal.

- **Accepted mail survives a crash**: envelopes are written to disk when they are accepted, but the index is saved up to 30 s later, and the next start deleted every envelope the saved index didn't know. A start now takes those envelopes back, whatever the clock said when they came; expired mail, damaged files and mail for mailboxes that aren't registered are deleted as before. A mailbox that registers for the first time is saved at once (at most one such save every 5 s, however many register), and always before its first mail is accepted: such mail waits up to about 0.1 s and shares one save with others like it. A normal stop saves once more after the connections are closed, so an older version started next also finds the mail of the last moment. Mail numbers skip ahead by a million at every start, so a number given out before a crash is never used again (a client past it would not see the new mail). An envelope file that can't be read at the moment (its rights, the disk, too many open files) is kept: before, it was deleted like a damaged one, also while the relay was running. Its mail is handed out once the file can be read. Mail fetched but not acknowledged before a crash may be fetched a second time, with the same envelope id. No change to the files or the protocol: an older version reads the same data.

- **Shake is offered only when the relay knows its clients' addresses** (follow-up to #59): with `[endpoint.shake] enabled` but neither `[files] enabled` nor `[access] trust_forwarded_for`, everyone shared one per-IP limit, so one person could block shake for the whole relay. The relay now logs a warning at start and doesn't offer it. `config.example.toml` has a commented `[endpoint.shake]` block.

- **Relay load hint and signed-list busy redirects** (Phase 1.10, relay side): adds opt-in `[endpoint] advertise_load_hint` (default `false`; when enabled, `Welcome` carries additive `"load": 0 | 1 | 2` for `Normal`/`Elevated`/`Critical` pressure, absent = `0`, ignored by older clients) and opt-in `[endpoint] redirect_unregistered_when_busy` (default `false`; when enabled under `Critical` memory pressure, new/unregistered `Hello` frames receive `{"t":"error","code":"busy","retry_ms":5000,"try":[...]}` with `try` URLs taken strictly from the signed relay list in `reputation.relays`, never free text). Already-connected registered (`Tier0`/`Tier1`) sessions are never refused.

- **Adaptive idle session timeouts** (Phase 1.11): adds opt-in `[endpoint] adaptive_idle_timeouts` (default `false` = flat `idle_timeout_secs`), with `tier0_idle_timeout_secs` (default `60`, clamped `>= 60` = `2 * ping_secs + 10` for listed Tier 0 and registered/delegated Tier 1 sessions so one missed mobile ping never causes a reconnect storm even under memory pressure; `ping_secs = 25` unchanged) and `tier2_idle_timeout_secs` (default `10`, clamped `>= 5`, for unregistered Tier 2 sessions). Under `Elevated` or `Critical` memory pressure from `guardrails`, only unregistered `Tier2` tightens dynamically down to `5 s` on each read loop. No wire change.

- **Warm reputation peer sessions, off-lock snapshots, and lazy presence-mesh peer pings** (Phase 1.5): `reputation.rs` now reuses a warm `KeepAlive` peer session across `sync_secs` ticks instead of opening and closing a fresh QUIC+TLS connection every tick (with transparent retry-once reconnect and opt-in `[endpoint.reputation] max_peers_per_sync`, default `0` = all peers, to rotate a bounded peer subset per tick). Both `reputation.rs` and `stickers.rs` now clone under the mutex, serialize JSON and write snapshots outside the lock (re-marking dirty on write error), and run periodic upkeep/saves on `tokio::task::spawn_blocking`. `presence_mesh` gains opt-in `[endpoint.presence] idle_close_peer_secs` (default `0` = eager warm pings) so idle peer sessions open lazily on demand and close after the configured idle window. No wire change.

- **Presence mesh home-relay targeting, 15 s lookup cache, and forwarded-lookup budget** (Phase 1.4): `PresenceMesh::lookup` caches positive and negative answers for 15 s and remembers each mailbox's answering peer for 5 min (asking that single home peer first instead of broadcasting to all `N-1` peers, bounded to 4,096 entries each, exposed in `/stats`). Adds opt-in `[endpoint.presence] max_forwarded_lookups_per_min` (default `0` = off) so peer-forwarded lookups share a global budget and answer `rate_limited` ("try again in a minute") rather than empty/offline under overload. No wire change.

- **Pre-TLS handshake protection and TLS 1.3 session resumption** (Phase 1.3): adds `src/handshake_guard.rs` on the HTTPS front listener before any TLS/crypto work: opt-in per-IP (`handshake_per_ip_per_10s`, default `0`) and per-`/24`/`/48` subnet (`handshake_per_subnet_per_10s`, default `0`, CGNAT-safe) 10-second accept budgets (bounded to 16,384 keys, failing open with `map_overflow_total` counted), an opt-in concurrent in-flight TLS handshake semaphore (`max_inflight_handshakes`, default `0`, with an automatic per-IP cap of 8 so one IP cannot monopolize the pool, released as soon as the handshake finishes), a configurable handshake deadline (`tls_handshake_timeout_secs`, default `10`), and TLS 1.3 session tickets for WS reconnect resumption (`tls_session_tickets`, default `true`, no 0-RTT). Exposed in `/stats` under `handshake_guard`. No wire change.

- **Small-VPS (`n1`) memory & CPU guardrails** (Phase 1.2): switches the relay binary allocator to `mimalloc` (returns freed connection pages to the OS instead of holding peak RSS forever under glibc), caps Tokio `max_blocking_threads` to 8 (configurable under `[limits]`), applies per-connection `rustls` `set_buffer_limit` (`tls_buffer_limit_kib`, default 16 KiB) on the HTTPS front, and adds `src/guardrails.rs` with opt-in cgroup-aware cap auto-sizing (`auto_size_from_memory`, default `false`, also scaling `status_cache_max_entries` down from 100,000 to 4,096 on <= 2 GiB hosts), optional global in-flight byte cap (`max_inflight_mib`, default `0`), and opt-in memory-pressure feature shedding with hysteresis (`shed_under_pressure`, default `false`; `stickers` + non-caps `files` at 70%/60%, `presence_mesh` + `shake` at 85%/75%), all exposed in `/stats` under `guardrails`. No wire change.

- **Per-subsystem `/stats` breakdown and activity rates** (Phase 0.1): adds localhost `GET /stats` alongside `/healthz` (counts and estimated bytes only, no endpoint IDs or IP addresses) and extends admin `StatsNow` with additive `subsystems` (entries and estimated heap bytes for `access`, `mailbox`, `shake`, `rendezvous`, `reputation`, `stickers`, `presence_mesh`, and `files`), `sessions_by_tier` (`tier0`/`tier1`/`tier2`/`watching`), `rates` (rolling 10 s `handshakes_per_sec` and `redb` `fsyncs_per_sec` plus totals), and best-effort Linux `process` (`rss_bytes`, cgroup v1/v2 `memory_limit_bytes`). No wire or config change.

- **Mailbox store in an embedded database** (#60): only changed records are written, to `mailbox.redb` next to `state_file`, instead of the whole `mailbox.json` every 30 s. An existing `mailbox.json` is imported once and kept as `mailbox.json.migrated`. The relay refuses to start when the database or the old snapshot can't be opened, because starting with an empty index would delete the mail on disk. **Going back to an older version:** that version doesn't read `mailbox.redb`, and starting it without `mailbox.json` deletes all waiting mail; copy the mailbox directory before you upgrade and put that copy back.

- **Ephemeral cross-network shake matching** (`[endpoint.shake]`, off by default; `veasna-core` PROTOCOL.md §9.9): adds `src/shake.rs` (`ShakeHub`) and wires `shake` / `shake_wait` / `shake_matches` into `endpoint.rs` (`v >= 2` with session `challenge`). Keeps entries in memory only for 15 s (never logged or persisted), verifies the temporary endpoint's Ed25519 ownership signature outside the lock, requires an exact 5-char lowercase geohash `area`, indexes and wakes waiters per area, guards `waiting_conns` on drop, moves delivered tracking into `Entry`, limits waits to one per accepted shake, groups IPv6 by `/64`, and caps entries at 16/IP, 256/area, and 4,096 total. Disabled by default: omits `shake` from `features` and answers `unknown`.

- **Mailboxes nobody came back to go after 7 days, not 30** (ImCloud nokor #496): a registration never used after its first hour, holding no mail, is dropped after `unused_expiry_days` (default 7). Mailboxes made once (someone trying an app, an automated test) otherwise use up `max_mailboxes`, and a full relay refuses new people. Used mailboxes keep their 30 days, mail held keeps its mailbox, and whoever comes back registers again by itself. The relay also logs a warning, at most once an hour, from 80 % of `max_mailboxes`. No wire change.

- **Trace for a test period** (`[endpoint.trace]`, off by default): writes down what the relay did with each envelope (`put`, `refused` with the reason, `fetch`, `acked`, `watch_wake`) as JSON lines in two files only the relay's user can read, 48 h and 50 MiB at most. Only for sessions whose client asks for it with the new optional `trace: true` in `hello` (older relays ignore it); everyone else's are never written. Ids, times and the first 8 hex digits of the asking endpoint; never content, mailboxes, passes or addresses. Nothing is sent, clients can't see it, a full queue drops lines instead of slowing a session, and nothing is recorded after 2027-06-30. Turning it off deletes the files at the next start. Limits and flood protection are untouched.

- **Early Bird gets the badge mailbox limits** (ImCloud nokor PR 414, owner's call 2026-12-21): honour certificate bit 5 (Early Bird, 32) is now read, so its holders' mailboxes get the badge limits like the other badges. It gives no reputation base, endorsement weight or quota, and doesn't keep an `@@name` from being freed (`RANKED_BADGES`). Before this, relays ignored the bit.

- **Stickers** (`stickers`, veasna-core PROTOCOL.md §5.6.3, ImCloud nokor #335): relays keep P2P sticker packs for the people who publish them. A device that registered its mailbox publishes a signed pack document (`stk_put`) and its WebP files (`stk_file`, each checked against the pack); anyone reads them over HTTPS at `/stickers/p/<root>/<pack>` and `/stickers/f/<sha256>`. The relay signs a first-seen claim for each file, so a pack that copies someone's art shows who had it first. Packs stay 30 days after their last use, 5 a person, 2 GiB in all. On by default with the mailbox; `[endpoint.stickers] enabled = false` turns it off. The crate gains `stickers`. Additive: clients that don't use it see no change.

- **Delegations** (`delegate`, ImCloud nokor "Relay Link"): a device that registered its mailbox can sign a delegation (≤ 7 days, one relay, one mailbox, one delegate endpoint) so another endpoint, such as its LAN agent, may `fetch`, `wait` and acknowledge that mailbox, plus a new `watch` frame that waits on up to 256 mailboxes at once (`ready`). A delegate's fetch adds no `fetched` stamp; its acknowledgement does. `register` gains optional `revoke_delegates`. The crate gains `delegate`. Additive: clients that don't use it, including Veasna Messenger Lite, see no change (test `lite_keeps_working_with_a_delegate_on_the_same_mailbox`).

- The mailbox index (`mailbox.json`, tens of MB on a busy relay) is now written to disk as it is made instead of being built whole in memory first every 30 s, which kept tens of MB of heap in use (issue #47). Same file, no config change.

- Fix: relay memory grew about 75–90 MB a day while connections stayed flat (issue #47). The presence mesh and reputation sync each started their own client endpoint with the relay's key, so both connected to the peer relay under one endpoint id and kept knocking each other off it ("Another endpoint connected with the same endpoint id"). Packets sent toward the peer were then never freed, about 25,000 a day. Both now share one client endpoint. No config or wire change.

- Fix: idle connections on the HTTPS listener were never closed (issue #43). A client that opened a connection and never finished the TLS handshake held its socket for ever, and an upgraded `/relay` tunnel stayed open after the relay had ended the session if the client never closed its side. One relay grew from about 90 to 260 open sockets a day toward the 1024 limit. The handshake now has 10 s, and once one side of a tunnel closes the other gets 30 s. The relay also lifts its soft open-files limit to the hard limit at start (containers often start at 1024; the systemd unit already sets `LimitNOFILE`). No config or wire change.

- **Replaceable slotted control mail** (ImCloud nokor #242 Part B): `MailPass` in `put` gains an optional `slot` field (32 lowercase hex chars, derived by the sender via `derive_slot(pass_seed, type) = SHA-256("nokor-slot-v1" || pass_seed || type)[..16]`). For a listed contact pass with a valid `slot`, the relay replaces any held envelope in `(mailbox, pass_pub_hex, slot)` when `new.hlc_ms >= old.hlc_ms` (removing the replaced spool file and counting only the net quota delta), and refuses strictly older puts as `duplicate`. Additive and backwards-compatible: older relays ignore `slot`, and unslotted mail is unchanged.

- **Mailbox mail on disk** (ImCloud nokor #236): envelopes are kept one file each under `[endpoint.mailbox] mail_dir` (default `mail` next to `state_file`); memory and `mailbox.json` hold only the index (ids, sizes, expiry, stamps), so the relay's memory no longer grows with stored mail and the snapshot shrinks from the whole mail to its index. A snapshot from an older relay moves its envelopes to disk on start; files the index doesn't know are deleted, and an entry whose file is gone is dropped instead of being fetched empty. New `max_mib_per_mailbox` / `max_mail_per_mailbox` (defaults 32 MiB / 2000, as before). No wire change.

- **Online status** (`presence_beat`, `presence_status`; issue #34, ImCloud nokor #155): devices (or a LAN agent passing several on) send signed `beat`s (active 6 min, away 32 min, offline at once) without holding a session; `status` answers online / away / offline / recently for up to 64 people, by the person's `visibility` (`public`, `contacts` with a contact pass, `none`), set with the new optional `register` field. Mesh relays ask peers one hop and keep answers 30 s. Only devices registered here in the last 14 days may beat; "last seen" of a mailbox unused 14 days is forgotten. Flood protection: per-device and per-endpoint budgets, strikes, escalating blocks (an hour, a day, a week). The crate gains `status`.

- iroh, iroh-relay, iroh-base and iroh-dns 1.7. Wire compatible: the relay still accepts relay
  protocol v1/v2 from iroh 1.5 and 1.6 apps and v3 from 1.6+ apps. TLS now prefers the post-quantum X25519MLKEM768 (the
  `server` feature turns on `tls-ring-ml-kem`) and still accepts X25519 from older apps.
- Admin `invite` action is limited: 3 unused invites per admin at a time (32 per relay) and 6 per
  hour; more get `rate_limited` and are not audited. Stops apps that invite their own devices
  from filling the audit log with "invite" lines.

- Flood protection: a device that keeps reconnecting past the per-endpoint connection limit gets its refusal later each time: at once for the first 3 in a row, then held 2, 5, 10, 20 and at most 30 s, forgotten after 5 quiet minutes. iroh clients wait for the answer before trying again, so an old app looping on one key slows to about one try per endpoint every 30 s, on its own, with nothing to update on the device. At most 256 refusals are held at once; past that they go at once. Admitted connections are never delayed.

- Connection-limit refusals name the endpoint once a minute at info level (`endpoint keeps hitting the connection limit`, with live, total and refused counts).

- **Relay admin** (`[endpoint.admin]`, on by default; issue #25): whoever runs a relay links their own messenger app with `veasna-relay admin invite` (a one-time link and QR code, valid 15 minutes; only its hash is stored). The relay pins the app's endpoint key, which stays an admin until `veasna-relay admin revoke` or the app revokes itself. On any `imcloud/relay/1` session, admins get stats (connections, traffic, rate limiting, mailbox totals, refusals by reason, certificate expiry, uptime, version) with 24-hour and 30-day history kept in memory, each account's mail usage (root key, count, size, oldest mail, last seen, quota; never envelopes, senders or passes), and maintenance actions: clear or drop a mailbox, block or unblock an endpoint or an account, reload lists, prune, invite and revoke admins. Every redeem and action goes to an audit log. Everyone else gets `forbidden` for every `admin_` frame, and `admin` is never advertised. New CLI: `veasna-relay admin invite|list|revoke|audit`. The crate gains `admin` (shared frames and usage) and `Mailboxes::{usage, totals, clear_mailbox, drop_mailbox, block_root}` (refusal `blocked`).

- Fix: a mailbox holding large envelopes could never be fetched. A `fetch` answered with up to 200 envelopes however large, a frame of several MiB the relay then refused to send, so the session failed and the owner asked for the same first batch again for ever while new mail was refused as `full`. A `mail` answer now carries at most 768 KiB of envelopes (always at least one); the rest comes with the next fetch.

- Badge holders' mailboxes hold more: with `[endpoint.reputation]`, a mailbox whose owner holds an owner-signed badge certificate (or is an issuer key) holds up to 20,000 envelopes and 128 MiB instead of 2,000 and 32 MiB (`[endpoint.mailbox] badge_max_mail`, `badge_max_mib`). The relay checks the badge itself from the ledger at each registration. Storage only: per-hour and request-inbox limits stay the same for everyone.

- Fix: relays dialled their presence and reputation peers at `…/relay/relay` (iroh adds `/relay` to the URL itself), so peers written as `https://host/relay` never connected. Peer URLs now drop a final `/relay`.

- Presence mesh: debug log lines for lookups forwarded to and received from peer relays (`RUST_LOG=veasna_relay=debug`).

- Presence mesh (`presence_mesh`, ImCloud nokor #36, #37): with `[endpoint.presence] peers`, a relay forwards a contact's presence `lookup` (`hops: 1`, same signature) to its peers within 1.5 s and merges the answers. Devices carry `relay` (where they are online) and `home` (their iroh home relay, from the new optional `announce` field `home`). Peer sessions stay open; forwarded lookups from listed peers skip the per-endpoint budget. PROTOCOL.md also specifies two-relay hints for apps.

### Added
- **Presence** (feature `presence`, ImCloud nokor #22): a device that registered its mailbox may
  `announce` itself, and is then listed as online while its session lasts (90 s after its last
  frame, gone at once when the session ends or it hides). `lookup` tells the mailbox's own
  sessions and its contacts (signed with a contact pass the mailbox lists) which devices are
  online and their endpoints, so a sender dials one device straight away. Strangers get an empty
  answer. 60 lookups a minute per endpoint and per pass. In memory only. New frames `announce`,
  `announced`, `lookup`, `seen`; the crate gains `presence`.
- **Reputation** (feature `reputation`, `[endpoint.reputation]`, veasna-core PROTOCOL.md §2.7,
  ImCloud Issue #444): the relays of the signed list keep a ledger of endorsements, owner grants
  and flags, `@@username` certificates and witnesses, directory profiles, reports and identity
  moves.
  - They sync it with each other and sign each person's **score stamp**.
  - The first two listed relays are the name registrars (primary, backup); the others witness.
  - Member directory search with optional public thumbnails (128×128 WebP).
  - Limits follow the sender's level: relay file size, request-inbox messages per day and open
    intros.
  - Flood protection: per-client limits, blocks after invalid records, proof of work for new
    identities, load shedding, and sync only between listed relays.
  - New frames `rep_*`. The crate gains `reputation` (the record formats, checked against the
    published vectors) and `ledger`.
- **Intro messages with a limit per sender** (feature `intro`): a contact request may carry one
  intro message. The sender's home relay hands out **intro tickets**, at most 3 open per person
  (people with an intro waiting), each for one recipient and good for 7 days; a recipient's
  signed release frees a slot early. The recipient's relay keeps one waiting intro per sender per
  mailbox (`intro_pending`). New frames `intro_ticket`, `intro_open`, `intro_release`,
  `intro_done`, `put.intros`; `[endpoint.mailbox] intro_issuers`. Older clients and relays are
  unaffected: a relay without the feature takes an intro as a plain request.
- **Late copies of collected mail are duplicates**: `put` answers `duplicate` for an envelope
  its owner already fetched in the last 7 days (its `fetched` stamp is still kept), not only for
  mail held now. A copy that arrives after the owner has the mail, such as a Mini LAN Agent
  handing over mail it couldn't deliver (ImCloud relay hand-off) or a sender's retry, is no
  longer stored and fetched a second time, and the sender learns the mailbox already had it.
- **Rendezvous slots** (`[endpoint.rendezvous]`, protocol version 3, feature `rendezvous`,
  documented in `PROTOCOL.md`; ImCloud Issue #391): short-lived meeting points for pairing codes.
  `rdv_open` hands out a slot number from the configured range, `rdv_join` takes only the first
  join (a second one burns the slot), then `rdv_send` / `rdv_wait` pass opaque messages (a PAKE
  exchange) between the two sides and `rdv_close` ends it. Slots last 180 s, live in memory
  only, and are limited per client IP and endpoint plus a global join rate. Older clients and the
  iroh relay protocol are unaffected.
- **Client addresses for limits**: the built-in front replaces `X-Forwarded-For` / `X-Real-IP` on
  relay connections, and the relay notes each connected endpoint's address from it (`[access]
  trust_forwarded_for` for a proxy of your own).
- **Post-quantum mailbox registration** (ImCloud Issue #230): `register` may carry the device's
  ML-DSA-65 key and signature (`pq_key`, `pq_sig`, documented in `PROTOCOL.md`); the relay pins
  the key per device on first use and then refuses that device's registrations without it.
  Optional, so older clients keep working; `veasna_mailbox::pq` signs and checks it the way
  ImCloud's apps do. iroh relay behaviour is unchanged.
- **The secured mailbox** (`[endpoint.mailbox]`, protocol version 2, documented in
  `PROTOCOL.md`): offline mail that only the owner's contacts can leave, proven by anonymous
  contact passes, plus a small request inbox for strangers. `register` (device certificate and a
  signature bound to the relay and the session), `put`, `fetch`, `wait` (instant hand-over),
  `stamps`. Mail survives restarts (`state_file`, saved every 30 s and on shutdown). `assist =
  true` makes it a local assist relay where visitors' registrations last one hour.
- **Signed transit stamps**: the relay signs `held` and `fetched` with its endpoint key, returned
  with the mail and to senders on request.
- New open crate `veasna-mailbox` (`crates/veasna-mailbox`): passes, certificates, stamps, the
  store with its limits and the mailbox frames, with no networking so apps (also wasm) and
  ImCloud's Mini LAN Agent link the same code.
- Optional `[endpoint]` section: the relay runs an iroh endpoint of its own speaking the open
  ImCloud relay protocol `imcloud/relay/1` (documented in `PROTOCOL.md`). Version 1 carries
  keep-alive sessions (`hello` / `welcome`, `ping` / `pong` every 25 s, idle sessions closed
  after 90 s), so clients that rely on this relay alone stay reachable. The endpoint key is
  created on first start (`secret_key_file`); the endpoint admits exactly the clients the
  relay admits and is always admitted to its own relay. With `[files]` and no `caps_json`, the
  relay serves a generated `/imcloud/v1/caps` naming the endpoint.
- `[files] pkarr_upstream`: the relay reverse-proxies `/pkarr/*` to an address server
  (iroh-dns-server) itself, so a relay that terminates its own TLS needs no nginx or Caddy in
  front for `https://HOST/pkarr`. Request bodies over 4 KiB are refused, `X-Forwarded-For` /
  `X-Real-IP` are set to the client's address (replacing anything the client sent) and
  responses allow any origin.
- README section on the secured mailbox that comes next.

## [0.2.0] - 2026-12-07

### Added
- Standalone `[quic]` configuration section for QUIC address discovery (UDP 7842) that works
  both with `[tls]` (reusing its certificate) and without `[tls]` (loading and hot-reloading
  external PEM certificates such as certbot's via `reloading_resolver`). `[tls].quic_addr_discovery`
  remains supported as a backwards-compatible alias.
- `check-config` now validates TLS/QUIC certificates (presence, key match, TLS 1.3 support,
  server-auth EKU, validity window, and configured `hostnames` SAN coverage).
- `/healthz` now reports `quic: true/false` and per-source endpoint list counts (`list.sources`,
  counts only — never endpoint IDs or file paths).
- Optional `[files]` section to serve ImCloud's discovery JSON files (`/relays.json`,
  `/announcements.json`, `/imcloud/v1/caps`) directly from memory with `Content-Type: application/json`,
  `Access-Control-Allow-Origin: *`, `Cache-Control: max-age=300`, `ETag` / `If-None-Match` (304),
  hot-reload on change and `SIGHUP`, and last-good-copy fallback via a front HTTP/HTTPS router
  that preserves `/relay` WebSocket upgrades, `/ping`, `/generate_204`, and ACME TLS-ALPN-01.
- Multi-source endpoint lists: `access.list_dir` (merges all `*.txt` files with per-file
  last-good-copy fallback and drops removed files) and optional `access.list_url` (periodic
  HTTP(S) fetch with timeout, size cap, last-good-copy fallback, and optional Ed25519
  `X-Signature` verification via `access.list_url_pubkey`).
- Optional `iroh-dns-server` 1.6.0 service (`--profile dns`) in `docker-compose.example.yml`,
  plus nginx/Caddy `/pkarr` and discovery-file reverse-proxy documentation in `README.md`.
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
