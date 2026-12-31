//! Wake-ups for sleeping phones (feature `push_wake`, `PROTOCOL.md` § Wake-ups).
//!
//! A phone gives the relay a random **code** from a **wake gateway** (a Main Server that may send
//! through the phone maker's push service). When a contact leaves the phone a message, the relay
//! hands the code to that gateway, signed with the relay's key, and the gateway sends an empty push.
//! This module holds the rules without I/O: when a wake is due, and what it must never do.
//!
//! **It can't loop.** Only newly taken mail of kind `message`, under a pass the phone listed, makes a
//! wake due. A fetch, an acknowledgement, a sent wake or a renewed code never does, and mail that
//! nobody fetches wakes ever more rarely.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::hex;

/// Name in the `welcome` features.
pub const FEATURE: &str = "push_wake";
/// Name in the `welcome` features: a delegate may say what a device got from it ([`WakeGot`]).
pub const GOT_FEATURE: &str = "wake_got";
/// Most items in one `wake_got`.
pub const MAX_GOT: usize = 64;
/// Signature domain of a wake request.
pub const WAKE_DOMAIN: &[u8] = b"veasna-wake-v1\0";
/// Most codes in one request to a gateway.
pub const MAX_CODES: usize = 100;
/// Most passes a device may list. A longer list is refused, not cut: the device must know that not
/// everybody can wake it.
pub const MAX_WAKE_PASSES: usize = 1000;
/// Most devices of one mailbox that may be woken.
pub const MAX_DEVICES: usize = 4;
/// Most passes of all devices together (about 10 MB of memory). A device counts as one at least.
pub const MAX_ALL_PASSES: usize = 100_000;
/// The envelope kind a person sees. Read marks, reports and other control mail have other kinds.
pub const MESSAGE_KIND: &str = "message";

const MINUTE: i64 = 60_000;
/// A connected device has this long to say it got the mail; then it counts as asleep (a phone can
/// freeze an app and leave its connection open).
pub const ONLINE_GRACE_MS: i64 = 15_000;
/// A code that wasn't given again for this long is dropped, like an unused registration.
pub const KEEP_MS: i64 = 30 * 86_400_000;
/// A device that didn't give its code for this long makes room for a new one of the same mailbox. An
/// app in use gives it in every session, so this is an old phone or an app that was installed again.
const REPLACE_MS: i64 = 3 * RENEW_MS;
/// The same registration given again is written down at most this often: a phone gives it in every
/// session.
const RENEW_MS: i64 = 86_400_000;

/// Client → relay: `wake_set` for a mailbox registered in this session. An empty `code` withdraws.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WakeSet {
    pub mailbox: String,
    /// The gateway's address (`https://host`). The relay takes only gateways of its configuration.
    #[serde(default)]
    pub gateway: String,
    /// 32 random bytes (hex) the gateway made for this device and this relay.
    #[serde(default)]
    pub code: String,
    /// Public halves of the contact passes whose messages may wake (muted contacts are left out).
    #[serde(default)]
    pub passes: Vec<String>,
}

/// Delegate → relay: `wake_got`, what devices of the mailboxes delegated in this session got from it.
/// The delegate's own reading and acknowledging say nothing about a device: a computer may have the
/// mail while the phone sleeps.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WakeGot {
    pub items: Vec<GotItem>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GotItem {
    pub mailbox: String,
    /// The device's signing key (hex): one whose delegation this session showed.
    pub device: String,
    /// It has all mail up to this number.
    pub seq: u64,
}

/// Relay → gateway (`POST {gateway}/push/v1/wake`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WakeRequest {
    pub v: u32,
    /// The relay's endpoint id (hex); its key signs.
    pub relay: String,
    pub at_ms: i64,
    pub codes: Vec<String>,
    pub sig: String,
}

/// Gateway → relay: one result per code, in order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WakeAnswer {
    pub results: Vec<WakeResult>,
    /// For `later`: how long to wait.
    #[serde(default)]
    pub retry_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WakeResult {
    Sent,
    /// Over a limit now: ask again later.
    Later,
    /// The code doesn't work any more: drop it.
    Gone,
}

/// What a relay signs: `WAKE_DOMAIN ‖ relay id (32) ‖ at_ms (8 BE) ‖ SHA-256(gateway) (32) ‖ codes
/// (32 each)`. The gateway's address is in it, so one gateway can't reuse a request at another.
pub fn wake_msg(relay_id: &[u8; 32], at_ms: i64, gateway: &str, codes: &[[u8; 32]]) -> Vec<u8> {
    let mut m = WAKE_DOMAIN.to_vec();
    m.extend_from_slice(relay_id);
    m.extend_from_slice(&at_ms.to_be_bytes());
    m.extend_from_slice(&Sha256::digest(gateway.as_bytes()));
    for c in codes {
        m.extend_from_slice(c);
    }
    m
}

/// A signed request for these codes, or `None` when one isn't 32 bytes of hex.
pub fn sign_request(seed: &[u8; 32], at_ms: i64, gateway: &str, codes: &[String]) -> Option<WakeRequest> {
    let raw: Option<Vec<[u8; 32]>> = codes.iter().map(|c| hex::decode_array::<32>(c)).collect();
    let relay = crate::ed::public(seed);
    let sig = crate::ed::sign(seed, &wake_msg(&relay, at_ms, gateway, &raw?));
    Some(WakeRequest {
        v: 1,
        relay: hex::encode(&relay),
        at_ms,
        codes: codes.to_vec(),
        sig: hex::encode(&sig),
    })
}

/// One device's code, as kept between restarts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WakeReg {
    pub gateway: String,
    pub code: String,
    pub passes: HashSet<String>,
    pub renewed_ms: i64,
    /// The gateway sent a wake for this device before, so its codes aren't made up.
    #[serde(default)]
    pub proven: bool,
    /// Mail it still has to be woken for; only filled in what [`Wakes::export`] gives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub due_seq: Option<u64>,
}

impl WakeReg {
    /// Its share of [`MAX_ALL_PASSES`].
    fn cost(&self) -> usize {
        self.passes.len().max(1)
    }
}

/// (mailbox tag, device signing key), both hex.
pub type DeviceKey = (String, String);

/// A wake to send now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DueWake {
    pub device: DeviceKey,
    pub gateway: String,
    pub code: String,
    /// The newest mail it is for.
    pub seq: u64,
}

#[derive(Debug, Clone, Copy)]
struct Pending {
    seq: u64,
    since_ms: i64,
    ready_ms: i64,
}

#[derive(Debug, Default)]
struct Device {
    reg: Option<WakeReg>,
    pending: Option<Pending>,
    /// The cursor of the device's last fetch: it has everything up to here.
    seen_seq: u64,
    /// Wakes sent since the device last fetched.
    unanswered: u32,
    last_wake_ms: i64,
    /// The gateway couldn't send its wake yet. Kept over a restart.
    waiting: bool,
    /// Its wake is on the way to the gateway, for mail up to here.
    sending: Option<u64>,
    /// Sessions the device has open.
    sessions: HashSet<u64>,
    /// Sessions of delegates that read for the device.
    helpers: HashSet<u64>,
}

/// Least time from one wake to the next, by how many the device hasn't answered.
fn gap_ms(unanswered: u32) -> i64 {
    match unanswered {
        0 | 1 => MINUTE,
        2 => 5 * MINUTE,
        3 => 30 * MINUTE,
        _ => 60 * MINUTE,
    }
}

/// The devices that may be woken, and what is due.
#[derive(Debug, Default)]
pub struct Wakes {
    /// In order, so the devices of one mailbox are found without a look at all others.
    devices: BTreeMap<DeviceKey, Device>,
    /// Devices with mail to wake for.
    pending: BTreeSet<DeviceKey>,
    dirty: bool,
}

impl Wakes {
    /// Restores what [`Wakes::export`] or [`Wakes::export_all`] gave. Phones that were connected have a
    /// moment to come back and fetch before a wake goes out.
    pub fn restore(regs: Vec<(String, String, WakeReg)>, now: i64) -> Self {
        let mut w = Wakes::default();
        for (tag, dev, mut reg) in regs {
            let key = (tag, dev);
            let due = reg.due_seq.take();
            let d = w.devices.entry(key.clone()).or_default();
            d.reg = Some(reg);
            if let Some(seq) = due {
                d.waiting = true;
                d.pending = Some(Pending {
                    seq,
                    since_ms: now,
                    ready_ms: now + ONLINE_GRACE_MS,
                });
                w.pending.insert(key);
            }
        }
        w
    }

    /// The codes to keep, when they changed since the last call.
    pub fn export(&mut self) -> Option<Vec<(String, String, WakeReg)>> {
        std::mem::take(&mut self.dirty).then(|| self.list(|d| d.waiting))
    }

    /// Everything, also wakes that are due soon or on their way: for a stop. While running they aren't
    /// written down, or every message would write the file.
    pub fn export_all(&mut self) -> Vec<(String, String, WakeReg)> {
        self.dirty = false;
        self.list(|_| true)
    }

    fn list(&self, with_due: impl Fn(&Device) -> bool) -> Vec<(String, String, WakeReg)> {
        let regs = self.devices.iter().filter_map(|((t, d), v)| {
            let mut r = v.reg.clone()?;
            r.due_seq = with_due(v)
                .then(|| v.pending.map(|p| p.seq).max(v.sending))
                .flatten();
            Some((t.clone(), d.clone(), r))
        });
        regs.collect()
    }

    /// Saving failed: the next [`Wakes::export`] gives everything again.
    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    /// Devices with a code.
    pub fn count(&self) -> usize {
        self.devices.values().filter(|d| d.reg.is_some()).count()
    }

    /// The devices of one mailbox.
    fn of(&self, tag: &str) -> impl Iterator<Item = (&DeviceKey, &Device)> {
        let from = (tag.to_string(), String::new());
        self.devices.range(from..).take_while(move |((t, _), _)| t == tag)
    }

    /// Makes room for a registration that costs `cost` when all together are `over` the limit, or
    /// changes nothing and says `false`. Anybody can hand in made-up codes, so what no gateway ever
    /// confirmed gives way, the largest first; to another unconfirmed one only when it is larger.
    fn make_room(&mut self, key: &DeviceKey, cost: usize, mut over: usize, proven: bool) -> bool {
        let mut can: Vec<(usize, &DeviceKey)> = self
            .devices
            .iter()
            .filter_map(|(k, d)| Some((k, d.reg.as_ref()?)))
            .filter(|(k, r)| *k != key && !r.proven && (proven || r.cost() > cost))
            .map(|(k, r)| (r.cost(), k))
            .collect();
        can.sort_unstable_by(|a, b| b.cmp(a));
        let mut out = Vec::new();
        for (c, k) in can {
            if over == 0 {
                break;
            }
            over = over.saturating_sub(c);
            out.push(k.clone());
        }
        if over > 0 {
            return false;
        }
        for k in out {
            self.forget(&k);
        }
        true
    }

    /// Ends a device's registration.
    fn forget(&mut self, key: &DeviceKey) {
        self.pending.remove(key);
        if let Some(d) = self.devices.get_mut(key) {
            self.dirty |= d.reg.take().is_some();
            (d.pending, d.waiting) = (None, false);
        }
    }

    /// The device gave a code (or withdrew it with an empty one). `false`: not taken.
    pub fn set(&mut self, tag: &str, device: &str, ask: &WakeSet, now: i64) -> bool {
        let key = (tag.to_string(), device.to_string());
        if ask.code.trim().is_empty() {
            if let Some(d) = self.devices.get_mut(&key) {
                self.dirty |= d.reg.take().is_some();
                (d.pending, d.waiting) = (None, false);
            }
            self.pending.remove(&key);
            return true;
        }
        let Some(code) = hex::key32(&ask.code) else {
            return false;
        };
        let mut reg = WakeReg {
            gateway: ask.gateway.clone(),
            code,
            passes: ask.passes.iter().filter_map(|p| hex::key32(p)).collect(),
            renewed_ms: now,
            proven: false,
            due_seq: None,
        };
        let (mut devices, mut total) = (0, reg.cost());
        let mut oldest: Option<(i64, DeviceKey)> = None;
        for ((t, dev), r) in self
            .devices
            .iter()
            .filter_map(|(k, d)| Some((k, d.reg.as_ref()?)))
        {
            if (t.as_str(), dev.as_str()) == (tag, device) {
                continue;
            }
            // Codes are random, so somebody else's code is a stolen one: it must not wake its owner
            // for mail to another mailbox.
            if r.code == reg.code {
                return false;
            }
            if t == tag {
                devices += 1;
                if oldest.as_ref().is_none_or(|(at, _)| r.renewed_ms < *at) {
                    oldest = Some((r.renewed_ms, (t.clone(), dev.clone())));
                }
            }
            total += r.cost();
        }
        if ask.passes.len() > MAX_WAKE_PASSES {
            return false;
        }
        let replaced = match oldest {
            _ if devices < MAX_DEVICES => None,
            Some((at, old)) if now - at >= REPLACE_MS => Some(old),
            _ => return false,
        };
        if let Some(r) = replaced.as_ref().and_then(|k| self.devices.get(k)?.reg.as_ref()) {
            total -= r.cost();
        }
        let before = self.devices.get(&key).and_then(|d| d.reg.as_ref());
        reg.proven = before.is_some_and(|r| r.proven);
        let over = total.saturating_sub(MAX_ALL_PASSES);
        if over > 0 && !self.make_room(&key, reg.cost(), over, reg.proven) {
            return false;
        }
        if let Some(old) = replaced {
            self.forget(&old);
        }
        let kept = &mut self.devices.entry(key).or_default().reg;
        let same = kept.as_ref().is_some_and(|r| {
            now - r.renewed_ms < RENEW_MS
                && (&r.gateway, &r.code, &r.passes) == (&reg.gateway, &reg.code, &reg.passes)
        });
        if !same {
            *kept = Some(reg);
            self.dirty = true;
        }
        true
    }

    /// The device opened a session (registered its mailbox in it).
    pub fn online(&mut self, tag: &str, device: &str, session: u64) {
        let key = (tag.to_string(), device.to_string());
        self.devices.entry(key).or_default().sessions.insert(session);
    }

    /// A delegate of the device showed its delegation in a session: a wake waits a moment, as for a
    /// connected device, so that the delegate can hand the mail over first.
    pub fn helped(&mut self, tag: &str, device: &str, session: u64) {
        let key = (tag.to_string(), device.to_string());
        self.devices.entry(key).or_default().helpers.insert(session);
    }

    pub fn session_ended(&mut self, session: u64) {
        self.devices.retain(|_, d| {
            d.sessions.remove(&session);
            d.helpers.remove(&session);
            d.reg.is_some() || !d.sessions.is_empty() || !d.helpers.is_empty()
        });
    }

    /// The device asked for mail after `since_seq`, so it has everything up to there.
    pub fn fetched(&mut self, tag: &str, device: &str, since_seq: u64) {
        let key = (tag.to_string(), device.to_string());
        let Some(d) = self.devices.get_mut(&key) else {
            return;
        };
        d.seen_seq = since_seq;
        d.unanswered = 0;
        d.sending = d.sending.filter(|seq| *seq > since_seq);
        if d.pending.is_some_and(|p| p.seq <= since_seq) {
            d.pending = None;
            self.pending.remove(&key);
            self.dirty |= std::mem::take(&mut d.waiting);
        }
    }

    /// A delegate says that the device got everything up to `seq` from it. Only news counts: the same
    /// again must not end the pauses of a phone that doesn't answer.
    pub fn got(&mut self, tag: &str, device: &str, seq: u64) {
        let key = (tag.to_string(), device.to_string());
        if self.devices.get(&key).is_some_and(|d| seq > d.seen_seq) {
            self.fetched(tag, device, seq);
        }
    }

    /// Whether some device wants to be woken for mail under this pass, so its signature is worth
    /// checking.
    pub fn wants(&self, tag: &str, pass_pub: &str) -> bool {
        self.of(tag)
            .any(|(_, d)| d.reg.as_ref().is_some_and(|r| r.passes.contains(pass_pub)))
    }

    /// The relay took mail `seq` for `tag` under the (checked) pass `pass_pub`. `delay_ms`: a random
    /// wait, so the time of a wake doesn't give away the time of the message exactly.
    pub fn took_mail(&mut self, tag: &str, pass_pub: &str, kind: &str, seq: u64, delay_ms: i64, now: i64) {
        if kind != MESSAGE_KIND {
            return;
        }
        let from = (tag.to_string(), String::new());
        for (key, d) in self.devices.range_mut(from..).take_while(|((t, _), _)| t == tag) {
            // It may have fetched the mail already: this is called after the mail was taken.
            if d.seen_seq >= seq || !d.reg.as_ref().is_some_and(|r| r.passes.contains(pass_pub)) {
                continue;
            }
            match &mut d.pending {
                // Joins the wake that is already due.
                Some(p) => p.seq = p.seq.max(seq),
                None => {
                    d.pending = Some(Pending {
                        seq,
                        since_ms: now,
                        ready_ms: now + delay_ms.max(0),
                    });
                    self.pending.insert(key.clone());
                }
            }
        }
    }

    /// Mail for `tag` is back after a crash. Its file doesn't say under which pass it came, so every
    /// device of the mailbox that has a code is woken once, after a moment to come back by itself.
    pub fn mail_came_back(&mut self, tag: &str, seq: u64, now: i64) {
        let from = (tag.to_string(), String::new());
        for (key, d) in self.devices.range_mut(from..).take_while(|((t, _), _)| t == tag) {
            if d.reg.is_none() {
                continue;
            }
            let p = d.pending.get_or_insert(Pending {
                seq,
                since_ms: now,
                ready_ms: now + ONLINE_GRACE_MS,
            });
            p.seq = p.seq.max(seq);
            self.pending.insert(key.clone());
        }
    }

    /// Takes the wakes to send now. Each must be answered with [`Wakes::answered`].
    pub fn take_due(&mut self, now: i64) -> Vec<DueWake> {
        let mut out = Vec::new();
        for key in &self.pending {
            let Some(d) = self.devices.get_mut(key) else {
                continue;
            };
            let (Some(p), Some(reg)) = (&mut d.pending, &d.reg) else {
                continue;
            };
            // The clock was set back: times that lie ahead would hold wakes up for as long.
            if now < p.since_ms {
                p.ready_ms = now + (p.ready_ms - p.since_ms).max(0);
                p.since_ms = now;
            }
            d.last_wake_ms = d.last_wake_ms.min(now);
            let p = *p;
            let connected = !d.sessions.is_empty() || !d.helpers.is_empty();
            let awake = connected && now - p.since_ms < ONLINE_GRACE_MS;
            if awake || now < p.ready_ms || now - d.last_wake_ms < gap_ms(d.unanswered) {
                continue;
            }
            d.pending = None;
            d.sending = Some(p.seq);
            out.push(DueWake {
                device: key.clone(),
                gateway: reg.gateway.clone(),
                code: reg.code.clone(),
                seq: p.seq,
            });
        }
        for w in &out {
            self.pending.remove(&w.device);
        }
        out
    }

    /// What the gateway said about a wake. `later` and an unreachable gateway keep it due, unless
    /// the device fetched the mail meanwhile.
    pub fn answered(&mut self, wake: &DueWake, result: WakeResult, retry_ms: i64, now: i64) {
        let Some(d) = self.devices.get_mut(&wake.device) else {
            return;
        };
        d.sending = None;
        // The device gave another code meanwhile: this answer is about the old one.
        let same = d.reg.as_ref().is_some_and(|r| r.code == wake.code);
        match result {
            WakeResult::Sent => {
                d.last_wake_ms = now;
                self.dirty |= std::mem::take(&mut d.waiting);
                if let Some(r) = d.reg.as_mut().filter(|r| same && !r.proven) {
                    r.proven = true;
                    self.dirty = true;
                }
                // Already fetched while the wake was on its way: nothing is unanswered.
                if d.seen_seq < wake.seq {
                    d.unanswered = d.unanswered.saturating_add(1);
                }
            }
            WakeResult::Later if same && d.seen_seq < wake.seq => {
                let ready_ms = now + retry_ms.clamp(MINUTE, 60 * MINUTE);
                let p = d.pending.get_or_insert(Pending {
                    seq: wake.seq,
                    since_ms: now,
                    ready_ms,
                });
                p.seq = p.seq.max(wake.seq);
                // Counted from now, also for the check of a clock that was set back.
                (p.since_ms, p.ready_ms) = (p.since_ms.min(now), p.ready_ms.max(ready_ms));
                self.dirty |= !std::mem::replace(&mut d.waiting, true);
                self.pending.insert(wake.device.clone());
            }
            WakeResult::Gone if same => {
                (d.reg, d.pending, d.waiting) = (None, None, false);
                self.pending.remove(&wake.device);
                self.dirty = true;
            }
            WakeResult::Later | WakeResult::Gone => {}
        }
    }

    /// Drops codes that weren't given again for [`KEEP_MS`].
    pub fn prune(&mut self, now: i64) {
        // A delegate's session can last for months and doesn't keep the code of a phone that is gone.
        let old = |d: &Device| {
            d.sessions.is_empty() && d.reg.as_ref().is_some_and(|r| now - r.renewed_ms >= KEEP_MS)
        };
        let gone: Vec<DeviceKey> = (self.devices.iter())
            .filter(|(_, d)| old(d))
            .map(|(k, _)| k.clone())
            .collect();
        for k in &gone {
            self.forget(k);
        }
        self.devices
            .retain(|_, d| d.reg.is_some() || !d.sessions.is_empty() || !d.helpers.is_empty());
    }
}

#[cfg(test)]
mod tests;
