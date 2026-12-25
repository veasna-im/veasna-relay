//! Rendezvous slots (`imcloud/relay/1` version 3, feature `rendezvous`): a short-lived meeting
//! point where two apps that share a short code find each other.
//!
//! One app opens a slot and gets its number (a few digits it reads out with a secret of its own).
//! The other app joins that slot. The relay then passes opaque messages between the two (a PAKE
//! exchange and sealed contact cards); it never learns the secret, so it can't read or swap what
//! they send. A slot takes **one** join ever: a second join, or a join after the slot closed or
//! expired, is refused with `no_such_slot`. Slots live in memory only.
//!
//! Limits: opens and joins per client IP (the address the relay saw when the client connected)
//! and per endpoint, plus a cap on joins per minute in all, so nobody can scan the slots.

use std::{
    collections::{HashMap, VecDeque},
    sync::Mutex,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::config::RendezvousSection;

/// Protocol version that adds rendezvous frames.
pub const RENDEZVOUS_VERSION: u32 = 3;
/// Largest message (the base64 text) passed between the two sides.
pub const MAX_MSG_CHARS: usize = 6 * 1024;
/// Most messages each side may send through one slot.
pub const MAX_MSGS_PER_SIDE: u8 = 8;
/// Longest `rdv_wait`.
pub const MAX_WAIT_MS: u64 = 30_000;

/// Rendezvous frames (client → relay and relay → client).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum RdvFrame {
    /// Client → relay: open a slot (closes this session's earlier one).
    RdvOpen {},
    /// Relay → client: the slot and how long it lasts.
    RdvSlot { slot: u32, expires_secs: u64 },
    /// Client → relay: join a slot someone read out.
    RdvJoin { slot: u32 },
    /// Relay → client: joined; the other side is told.
    RdvJoined { slot: u32 },
    /// Client → relay: pass `data` (base64) to the other side.
    RdvSend { slot: u32, data: String },
    /// Client → relay: wait up to `wait_ms` for the other side: its messages, a close, or (when
    /// `joined` is false, i.e. the client hasn't seen one yet) a join.
    RdvWait {
        slot: u32,
        #[serde(default)]
        wait_ms: u64,
        #[serde(default)]
        joined: bool,
    },
    /// Relay → client: what arrived. `joined` = someone joined (always true for the joiner);
    /// `closed` = the slot is gone (`done`, `timeout`, `left`, `wrong_code`, …).
    RdvData {
        slot: u32,
        joined: bool,
        items: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        closed: Option<String>,
    },
    /// Client → relay: close the slot (`reason`: `done`, `wrong_code`, `cancel`).
    RdvClose {
        slot: u32,
        #[serde(default)]
        reason: String,
    },
    /// Relay → client: taken.
    RdvOk { slot: u32 },
}

/// Which side of a slot a session holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Creator,
    Joiner,
}

#[derive(Debug)]
struct Slot {
    creator: u64,
    joiner: Option<u64>,
    expires: Instant,
    to_creator: VecDeque<String>,
    to_joiner: VecDeque<String>,
    sent_creator: u8,
    sent_joiner: u8,
    closed: Option<String>,
}

#[derive(Debug, Default)]
struct Window {
    start: Option<Instant>,
    n: u32,
}

impl Window {
    /// Counts one; false when the window already holds `max`.
    fn hit(&mut self, now: Instant, len: Duration, max: u32) -> bool {
        if self.start.is_none_or(|s| now.duration_since(s) >= len) {
            self.start = Some(now);
            self.n = 0;
        }
        if self.n >= max {
            return false;
        }
        self.n += 1;
        true
    }
}

/// Why a frame was refused (the `error` code and message).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(pub &'static str, pub &'static str);

const NO_SUCH_SLOT: Refused = Refused("no_such_slot", "no open slot with that number");
const RATE_LIMITED: Refused = Refused("rate_limited", "too many tries; wait a few minutes");

#[derive(Debug, Default)]
struct State {
    slots: HashMap<u32, Slot>,
    opens: HashMap<String, Window>,
    joins: HashMap<String, Window>,
    joins_all: Window,
}

/// All rendezvous slots of this relay.
#[derive(Debug)]
pub struct Rendezvous {
    first: u32,
    last: u32,
    ttl: Duration,
    window: Duration,
    opens_per_client: u32,
    joins_per_client: u32,
    joins_per_minute: u32,
    state: Mutex<State>,
    /// Woken on every change, so waiting sessions answer at once.
    pub changed: Notify,
}

impl Rendezvous {
    /// Entry counts and estimated heap bytes held in memory.
    pub fn mem_stats(&self) -> crate::subsystem_stats::RendezvousMemStats {
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let slots = st.slots.len();
        let queued_bytes: u64 = st
            .slots
            .values()
            .map(|s| {
                s.to_creator.iter().map(|m| m.len() as u64).sum::<u64>()
                    + s.to_joiner.iter().map(|m| m.len() as u64).sum::<u64>()
                    + 256
            })
            .sum();
        let rate_entries = st.opens.len() + st.joins.len();
        let estimated_bytes = queued_bytes.saturating_add((rate_entries as u64).saturating_mul(96));
        crate::subsystem_stats::RendezvousMemStats {
            slots,
            rate_entries,
            estimated_bytes,
        }
    }

    pub fn new(cfg: &RendezvousSection) -> Self {
        let (first, last) = cfg.slot_range().unwrap_or((0, 999));
        Rendezvous {
            first,
            last,
            ttl: Duration::from_secs(cfg.ttl_secs.clamp(30, 600)),
            window: Duration::from_secs(cfg.limit_window_secs.max(1)),
            opens_per_client: cfg.opens_per_client.max(1),
            joins_per_client: cfg.joins_per_client.max(1),
            joins_per_minute: cfg.joins_per_minute.max(1),
            state: Mutex::new(State::default()),
            changed: Notify::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The slot range (first, last), as `"000-449"` in the relay list.
    pub fn range(&self) -> (u32, u32) {
        (self.first, self.last)
    }

    /// Slots open or waiting to expire.
    pub fn count(&self) -> usize {
        self.lock().slots.len()
    }

    fn prune(&self, s: &mut State, now: Instant) {
        s.slots.retain(|_, v| v.expires > now);
        if s.opens.len() > 10_000 {
            s.opens
                .retain(|_, w| w.start.is_some_and(|t| now.duration_since(t) < self.window));
        }
        if s.joins.len() > 10_000 {
            s.joins
                .retain(|_, w| w.start.is_some_and(|t| now.duration_since(t) < self.window));
        }
    }

    /// Opens a slot for `session`. `clients` are the rate-limit keys (its IP and endpoint id).
    pub fn open(&self, session: u64, clients: &[String]) -> Result<RdvFrame, Refused> {
        let now = Instant::now();
        let mut s = self.lock();
        self.prune(&mut s, now);
        for c in clients {
            if !s
                .opens
                .entry(c.clone())
                .or_default()
                .hit(now, self.window, self.opens_per_client)
            {
                return Err(RATE_LIMITED);
            }
        }
        // One open slot per session: a new open closes the earlier one.
        for v in s.slots.values_mut() {
            if v.creator == session && v.closed.is_none() {
                v.closed = Some("cancel".into());
            }
        }
        let size = (self.last - self.first + 1) as usize;
        if s.slots.len() >= size {
            return Err(Refused(
                "full",
                "every slot of this relay is taken; try again soon",
            ));
        }
        // A random free number; a slot stays taken until it expires, even once closed, so a
        // code read out a minute ago never reaches someone else.
        let mut slot = self.first + (rand_u32() % size as u32);
        while s.slots.contains_key(&slot) {
            slot = if slot == self.last { self.first } else { slot + 1 };
        }
        s.slots.insert(
            slot,
            Slot {
                creator: session,
                joiner: None,
                expires: now + self.ttl,
                to_creator: VecDeque::new(),
                to_joiner: VecDeque::new(),
                sent_creator: 0,
                sent_joiner: 0,
                closed: None,
            },
        );
        Ok(RdvFrame::RdvSlot {
            slot,
            expires_secs: self.ttl.as_secs(),
        })
    }

    /// Joins `slot` for `session`: only the first join of an open slot is taken.
    pub fn join(&self, session: u64, slot: u32, clients: &[String]) -> Result<RdvFrame, Refused> {
        let now = Instant::now();
        let r = {
            let mut s = self.lock();
            self.prune(&mut s, now);
            if !s
                .joins_all
                .hit(now, Duration::from_secs(60), self.joins_per_minute)
            {
                return Err(RATE_LIMITED);
            }
            for c in clients {
                if !s
                    .joins
                    .entry(c.clone())
                    .or_default()
                    .hit(now, self.window, self.joins_per_client)
                {
                    return Err(RATE_LIMITED);
                }
            }
            match s.slots.get_mut(&slot) {
                Some(v) if v.closed.is_none() && v.joiner.is_none() && v.creator != session => {
                    v.joiner = Some(session);
                    Ok(RdvFrame::RdvJoined { slot })
                }
                // A second join burns the slot, so a guesser racing the real joiner gets nothing.
                Some(v) if v.closed.is_none() && v.joiner.is_some() && v.joiner != Some(session) => {
                    v.closed = Some("second_join".into());
                    Err(NO_SUCH_SLOT)
                }
                _ => Err(NO_SUCH_SLOT),
            }
        };
        self.changed.notify_waiters();
        r
    }

    fn side(v: &Slot, session: u64) -> Option<Side> {
        if v.creator == session {
            Some(Side::Creator)
        } else if v.joiner == Some(session) {
            Some(Side::Joiner)
        } else {
            None
        }
    }

    /// Passes `data` to the other side.
    pub fn send(&self, session: u64, slot: u32, data: String) -> Result<RdvFrame, Refused> {
        if data.is_empty() || data.len() > MAX_MSG_CHARS {
            return Err(Refused("invalid", "message empty or too large"));
        }
        {
            let mut s = self.lock();
            let v = s.slots.get_mut(&slot).ok_or(NO_SUCH_SLOT)?;
            let side = Self::side(v, session).ok_or(NO_SUCH_SLOT)?;
            if v.closed.is_some() || v.expires <= Instant::now() || v.joiner.is_none() {
                return Err(NO_SUCH_SLOT);
            }
            let (sent, q) = match side {
                Side::Creator => (&mut v.sent_creator, &mut v.to_joiner),
                Side::Joiner => (&mut v.sent_joiner, &mut v.to_creator),
            };
            if *sent >= MAX_MSGS_PER_SIDE {
                return Err(Refused("invalid", "too many messages in this slot"));
            }
            *sent += 1;
            q.push_back(data);
        }
        self.changed.notify_waiters();
        Ok(RdvFrame::RdvOk { slot })
    }

    /// Takes what is waiting for `session` (without waiting).
    pub fn take(&self, session: u64, slot: u32) -> Result<RdvFrame, Refused> {
        let now = Instant::now();
        let mut s = self.lock();
        let v = s.slots.get_mut(&slot).ok_or(NO_SUCH_SLOT)?;
        let side = Self::side(v, session).ok_or(NO_SUCH_SLOT)?;
        if v.closed.is_none() && v.expires <= now {
            v.closed = Some("timeout".into());
        }
        let items: Vec<String> = match side {
            Side::Creator => v.to_creator.drain(..).collect(),
            Side::Joiner => v.to_joiner.drain(..).collect(),
        };
        Ok(RdvFrame::RdvData {
            slot,
            joined: v.joiner.is_some(),
            items,
            closed: v.closed.clone(),
        })
    }

    /// Closes the slot (either side). The number stays taken until it would have expired.
    pub fn close(&self, session: u64, slot: u32, reason: &str) -> Result<RdvFrame, Refused> {
        {
            let mut s = self.lock();
            let v = s.slots.get_mut(&slot).ok_or(NO_SUCH_SLOT)?;
            Self::side(v, session).ok_or(NO_SUCH_SLOT)?;
            if v.closed.is_none() {
                let r = match reason {
                    "done" | "wrong_code" | "cancel" => reason,
                    _ => "cancel",
                };
                v.closed = Some(r.into());
            }
        }
        self.changed.notify_waiters();
        Ok(RdvFrame::RdvOk { slot })
    }

    /// A session ended: its slots close (`left`).
    pub fn session_ended(&self, session: u64) {
        let mut any = false;
        {
            let mut s = self.lock();
            for v in s.slots.values_mut() {
                if v.closed.is_none() && (v.creator == session || v.joiner == Some(session)) {
                    v.closed = Some("left".into());
                    any = true;
                }
            }
        }
        if any {
            self.changed.notify_waiters();
        }
    }
}

fn rand_u32() -> u32 {
    let b = iroh::SecretKey::generate().to_bytes();
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rdv(slots: &str) -> Rendezvous {
        Rendezvous::new(&RendezvousSection {
            enabled: true,
            slots: slots.into(),
            ..Default::default()
        })
    }

    fn slot_of(f: RdvFrame) -> u32 {
        match f {
            RdvFrame::RdvSlot { slot, .. } => slot,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn one_join_then_messages_both_ways_then_close() {
        let r = rdv("450-899");
        let slot = slot_of(r.open(1, &["a".into()]).unwrap());
        assert!((450..=899).contains(&slot));
        // Nothing to send before a join.
        assert_eq!(r.send(1, slot, "x".into()), Err(NO_SUCH_SLOT));
        assert_eq!(r.join(2, slot, &["b".into()]), Ok(RdvFrame::RdvJoined { slot }));
        r.send(1, slot, "hello".into()).unwrap();
        r.send(2, slot, "hi".into()).unwrap();
        assert_eq!(
            r.take(2, slot).unwrap(),
            RdvFrame::RdvData {
                slot,
                joined: true,
                items: vec!["hello".into()],
                closed: None
            }
        );
        assert_eq!(
            r.take(1, slot).unwrap(),
            RdvFrame::RdvData {
                slot,
                joined: true,
                items: vec!["hi".into()],
                closed: None
            }
        );
        // A third session can't read or write it.
        assert_eq!(r.take(3, slot), Err(NO_SUCH_SLOT));
        assert_eq!(r.send(3, slot, "x".into()), Err(NO_SUCH_SLOT));
        r.close(1, slot, "done").unwrap();
        assert!(matches!(r.take(2, slot).unwrap(), RdvFrame::RdvData { closed: Some(c), .. } if c == "done"));
        // Closed: no more joins, and the number isn't handed out again while it would be live.
        assert_eq!(r.join(4, slot, &["d".into()]), Err(NO_SUCH_SLOT));
        assert_eq!(r.count(), 1);
    }

    #[test]
    fn a_second_join_burns_the_slot() {
        let r = rdv("0-999");
        let slot = slot_of(r.open(1, &["a".into()]).unwrap());
        r.join(2, slot, &["b".into()]).unwrap();
        assert_eq!(r.join(3, slot, &["c".into()]), Err(NO_SUCH_SLOT));
        assert!(
            matches!(r.take(1, slot).unwrap(), RdvFrame::RdvData { closed: Some(c), .. } if c == "second_join")
        );
        // The creator can't join its own slot.
        let s2 = slot_of(r.open(5, &["e".into()]).unwrap());
        assert_eq!(r.join(5, s2, &["e".into()]), Err(NO_SUCH_SLOT));
    }

    #[test]
    fn limits_stop_scanning() {
        let r = rdv("0-999");
        // Joins per client (default 10 per window).
        let mut refused = 0;
        for slot in 0..30 {
            if r.join(9, slot, &["ip:1.2.3.4".into()]) == Err(RATE_LIMITED) {
                refused += 1;
            }
        }
        assert_eq!(refused, 20);
        // Opens per client (default 5 per window).
        for i in 0..5 {
            r.open(100 + i, &["ip:5.6.7.8".into()]).unwrap();
        }
        assert_eq!(r.open(200, &["ip:5.6.7.8".into()]), Err(RATE_LIMITED));
    }

    #[test]
    fn leaving_closes_and_full_is_reported() {
        let r = rdv("7-8");
        let a = slot_of(r.open(1, &["a".into()]).unwrap());
        let b = slot_of(r.open(2, &["b".into()]).unwrap());
        assert_ne!(a, b);
        assert_eq!(r.open(3, &["c".into()]).unwrap_err().0, "full");
        r.session_ended(1);
        assert!(matches!(r.take(1, a).unwrap(), RdvFrame::RdvData { closed: Some(c), .. } if c == "left"));
        // A new open by the same session cancels its earlier slot.
        r.join(4, b, &["d".into()]).unwrap();
        assert!(r.open(2, &["b2".into()]).is_err()); // still full (numbers held until expiry)
        assert!(matches!(r.take(4, b).unwrap(), RdvFrame::RdvData { closed: Some(c), .. } if c == "cancel"));
    }
}
