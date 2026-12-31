//! Incremental change tracking and split persistence types for [`crate::store::Mailboxes`].
//!
//! Keeps large, rarely-changing post-quantum device keys (`pq_keys`) separate from frequently
//! updated mailbox metadata and mail rows so a relay backed by an embedded database writes only
//! what actually changed instead of rewriting the whole store every 30 s (veasna-relay#60).

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::{
    stamp::TransitStamp,
    store::{Counter, Mail, Mailbox, OpenTicket},
};

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

/// Everything in [`Mailbox`] except `pq_keys`, stored separately so routine `last_seen_ms` /
/// `last_online_ms` updates never rewrite kilobytes of static ML-DSA-65 public keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailboxMeta {
    pub root_hex: String,
    pub registered_ms: i64,
    pub last_seen_ms: i64,
    pub secured: bool,
    #[serde(default)]
    pub passes: HashSet<String>,
    #[serde(default)]
    pub visitor: bool,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub devices: HashMap<String, i64>,
    #[serde(default)]
    pub visibility: crate::status::Visibility,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub last_online_ms: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub delegations_from_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings_at: Option<(i64, String)>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub wake_at: HashMap<String, i64>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub removed: HashMap<String, i64>,
}

impl Mailbox {
    /// Copies the metadata fields without `pq_keys`.
    pub fn meta(&self) -> MailboxMeta {
        MailboxMeta {
            root_hex: self.root_hex.clone(),
            registered_ms: self.registered_ms,
            last_seen_ms: self.last_seen_ms,
            secured: self.secured,
            passes: self.passes.clone(),
            visitor: self.visitor,
            devices: self.devices.clone(),
            visibility: self.visibility,
            last_online_ms: self.last_online_ms,
            delegations_from_ms: self.delegations_from_ms,
            settings_at: self.settings_at.clone(),
            wake_at: self.wake_at.clone(),
            removed: self.removed.clone(),
        }
    }

    /// Reconstructs a [`Mailbox`] from its metadata and separately stored `pq_keys`.
    pub fn from_parts(meta: MailboxMeta, pq_keys: HashMap<String, String>) -> Self {
        Mailbox {
            root_hex: meta.root_hex,
            registered_ms: meta.registered_ms,
            last_seen_ms: meta.last_seen_ms,
            secured: meta.secured,
            passes: meta.passes,
            visitor: meta.visitor,
            pq_keys,
            devices: meta.devices,
            visibility: meta.visibility,
            last_online_ms: meta.last_online_ms,
            delegations_from_ms: meta.delegations_from_ms,
            settings_at: meta.settings_at,
            wake_at: meta.wake_at,
            removed: meta.removed,
        }
    }
}

/// Small store-wide metadata persisted as one record when it changes.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoreMeta {
    pub next_seq: u64,
    #[serde(default, skip_serializing_if = "HashSet::is_empty")]
    pub badged: HashSet<String>,
    #[serde(default, skip_serializing_if = "HashSet::is_empty")]
    pub blocked_roots: HashSet<String>,
}

/// Persisted transit stamps for a fetched/expired envelope: `(keep_until_ms, stamps)`.
pub type OldStampEntry = (i64, Vec<TransitStamp>);

/// Changes accumulated since the last [`crate::store::Mailboxes::take_delta`].
/// `None` values represent deletions.
#[derive(Debug, Clone, Default)]
pub struct StoreDelta {
    /// This is the whole store: records it doesn't list were deleted.
    pub full: bool,
    /// `None` deletes both the mailbox row and all of its `pq_keys`.
    pub boxes: Vec<(String, Option<MailboxMeta>)>,
    /// Newly pinned `(mailbox_tag, device_sign_hex, pq_key_hex)` entries.
    pub pq_keys: Vec<(String, String, String)>,
    pub mail: Vec<(String, u64, Option<Mail>)>,
    pub old_stamps: Vec<(String, Option<OldStampEntry>)>,
    pub counters: Vec<(String, Option<Counter>)>,
    pub tickets: Vec<(String, Option<Vec<OpenTicket>>)>,
    pub intros_waiting: Vec<(String, Option<(String, i64)>)>,
    pub used_tickets: Vec<(String, Option<i64>)>,
    pub meta: Option<StoreMeta>,
}

impl StoreDelta {
    pub fn is_empty(&self) -> bool {
        !self.full
            && self.boxes.is_empty()
            && self.pq_keys.is_empty()
            && self.mail.is_empty()
            && self.old_stamps.is_empty()
            && self.counters.is_empty()
            && self.tickets.is_empty()
            && self.intros_waiting.is_empty()
            && self.used_tickets.is_empty()
            && self.meta.is_none()
    }
}

/// Full state loaded from an embedded database on startup.
#[derive(Debug, Clone, Default)]
pub struct PersistedStore {
    pub boxes: HashMap<String, MailboxMeta>,
    pub pq_keys: HashMap<String, HashMap<String, String>>,
    pub mail: HashMap<String, BTreeMap<u64, Mail>>,
    pub old_stamps: HashMap<String, OldStampEntry>,
    pub counters: HashMap<String, Counter>,
    pub tickets: HashMap<String, Vec<OpenTicket>>,
    pub intros_waiting: HashMap<String, (String, i64)>,
    pub used_tickets: HashMap<String, i64>,
    pub meta: StoreMeta,
}

/// Dirty-key set kept in memory by [`crate::store::Mailboxes`].
#[derive(Debug, Clone, Default)]
pub(crate) struct DirtySet {
    pub full: bool,
    pub boxes: HashSet<String>,
    pub pq_keys: HashSet<(String, String)>,
    pub mail: HashSet<(String, u64)>,
    pub old_stamps: HashSet<String>,
    pub counters: HashSet<String>,
    pub tickets: HashSet<String>,
    pub intros_waiting: HashSet<String>,
    pub used_tickets: HashSet<String>,
    pub meta: bool,
}

impl DirtySet {
    pub(crate) fn clear(&mut self) {
        self.full = false;
        self.boxes.clear();
        self.pq_keys.clear();
        self.mail.clear();
        self.old_stamps.clear();
        self.counters.clear();
        self.tickets.clear();
        self.intros_waiting.clear();
        self.used_tickets.clear();
        self.meta = false;
    }
}
