//! Embedded `redb` persistence for [`veasna_mailbox::Mailboxes`] (veasna-relay#60).
//!
//! Replaces rewriting the entire `mailbox.json` every 30 s with incremental B-tree updates:
//! - Static ML-DSA-65 device keys live in their own `pq_keys` table as raw bytes and are written
//!   only when first pinned (or range-deleted when a mailbox is removed).
//! - Routine `last_seen_ms` / `last_online_ms` / mail changes touch only the changed rows.
//! - On first start after upgrading from `mailbox.json`, the JSON snapshot is imported in one
//!   transaction and renamed to `mailbox.json.migrated`.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use redb::{Database, ReadableTable, TableDefinition, WriteTransaction};
use veasna_mailbox::{
    Limits, MailboxMeta, Mailboxes, PersistedStore, StoreDelta, StoreMeta, hex as mhex,
    stamp::TransitStamp,
    store::{Counter, Mail, OpenTicket},
};

const SCHEMA_VERSION: u32 = 1;
/// Page cache. The store itself is in memory, so reads after start are rare (redb's default is 1 GiB).
const CACHE_BYTES: usize = 16 * 1024 * 1024;

const MAILBOXES: TableDefinition<&str, &[u8]> = TableDefinition::new("mailboxes");
const PQ_KEYS: TableDefinition<(&str, &str), &[u8]> = TableDefinition::new("pq_keys");
const MAIL: TableDefinition<(&str, u64), &[u8]> = TableDefinition::new("mail");
const OLD_STAMPS: TableDefinition<&str, &[u8]> = TableDefinition::new("old_stamps");
const COUNTERS: TableDefinition<&str, &[u8]> = TableDefinition::new("counters");
const TICKETS: TableDefinition<&str, &[u8]> = TableDefinition::new("tickets");
const INTROS_WAITING: TableDefinition<&str, &[u8]> = TableDefinition::new("intros_waiting");
const USED_TICKETS: TableDefinition<&str, i64> = TableDefinition::new("used_tickets");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");

const KEY_SCHEMA: &str = "schema_version";
const KEY_META: &str = "store_meta";

/// Derives the `redb` file path next to a configured `state_file` (e.g. `mailbox.json` →
/// `mailbox.redb`, or `foo.redb` → `foo.redb`).
pub fn db_path_for(state_file: &Path) -> PathBuf {
    if state_file.extension().is_some_and(|e| e == "redb") {
        state_file.to_path_buf()
    } else {
        state_file.with_extension("redb")
    }
}

/// Embedded database handle backing one [`Mailboxes`] store.
pub struct MailboxDb {
    db: Database,
    path: PathBuf,
    fsyncs: crate::subsystem_stats::RateCounter,
}

impl MailboxDb {
    /// Opens the database derived from `state_file`, migrating a legacy `mailbox.json` on first
    /// boot if present. Returns the open database handle and the loaded in-memory store.
    pub fn open(state_file: &Path, limits: Limits) -> Result<(Self, Mailboxes)> {
        let path = db_path_for(state_file);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).with_context(|| format!("create dir {}", dir.display()))?;
        }
        let db = Database::builder()
            .set_cache_size(CACHE_BYTES)
            .create(&path)
            .with_context(|| format!("open mailbox db {}", path.display()))?;
        let handle = MailboxDb {
            db,
            path,
            fsyncs: crate::subsystem_stats::RateCounter::new(),
        };
        if handle.is_initialized()? {
            let store = handle.load_all(limits)?;
            return Ok((handle, store));
        }
        let store = handle.init_or_migrate(state_file, limits)?;
        Ok((handle, store))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Cumulative redb write commits and rolling per-second rate.
    pub fn fsync_stats(&self) -> (u64, f64) {
        (self.fsyncs.total(), self.fsyncs.per_sec())
    }

    fn is_initialized(&self) -> Result<bool> {
        let rtx = self.db.begin_read()?;
        let Ok(table) = rtx.open_table(META) else {
            return Ok(false);
        };
        Ok(table.get(KEY_SCHEMA)?.is_some())
    }

    fn init_or_migrate(&self, state_file: &Path, limits: Limits) -> Result<Mailboxes> {
        // An unreadable snapshot is an error, never an empty store: the envelopes on disk that an
        // empty index doesn't know would be deleted.
        let store = if state_file != self.path && state_file.exists() {
            let bytes = std::fs::read(state_file)
                .with_context(|| format!("read mailbox snapshot {}", state_file.display()))?;
            Mailboxes::restore(&bytes, limits)
                .with_context(|| format!("mailbox snapshot {} is damaged", state_file.display()))?
        } else {
            Mailboxes::new(limits)
        };
        let full = store.export_full();
        let wtx = self.db.begin_write()?;
        init_tables(&wtx)?;
        apply_delta(&wtx, &full)?;
        {
            let mut meta = wtx.open_table(META)?;
            meta.insert(KEY_SCHEMA, SCHEMA_VERSION.to_le_bytes().as_slice())?;
        }
        wtx.commit()?;
        self.fsyncs.record();

        if state_file != self.path && state_file.exists() {
            let migrated = state_file.with_extension("json.migrated");
            if let Err(e) = std::fs::rename(state_file, &migrated) {
                tracing::warn!(
                    from = %state_file.display(),
                    to = %migrated.display(),
                    "mailbox: migrated to redb but could not rename legacy file: {e}"
                );
            } else {
                tracing::info!(
                    mailboxes = store.mailbox_count(),
                    mail = store.mail_count(),
                    from = %state_file.display(),
                    to = %self.path.display(),
                    "migrated mailbox snapshot to redb"
                );
            }
        }
        Ok(store)
    }

    /// Commits only the changed records in one ACID write transaction.
    pub fn apply(&self, delta: &StoreDelta) -> Result<()> {
        if delta.is_empty() {
            return Ok(());
        }
        let wtx = self.db.begin_write()?;
        if delta.full {
            clear_tables(&wtx)?;
        }
        apply_delta(&wtx, delta)?;
        wtx.commit()?;
        self.fsyncs.record();
        Ok(())
    }

    fn load_all(&self, limits: Limits) -> Result<Mailboxes> {
        let rtx = self.db.begin_read()?;
        let mut p = PersistedStore::default();
        load_boxes(&rtx, &mut p)?;
        load_pq_keys(&rtx, &mut p)?;
        load_mail(&rtx, &mut p)?;
        load_aux(&rtx, &mut p)?;
        load_meta(&rtx, &mut p)?;
        Ok(Mailboxes::from_persisted(limits, p))
    }
}

fn init_tables(wtx: &WriteTransaction) -> Result<()> {
    let _ = wtx.open_table(MAILBOXES)?;
    let _ = wtx.open_table(PQ_KEYS)?;
    let _ = wtx.open_table(MAIL)?;
    let _ = wtx.open_table(OLD_STAMPS)?;
    let _ = wtx.open_table(COUNTERS)?;
    let _ = wtx.open_table(TICKETS)?;
    let _ = wtx.open_table(INTROS_WAITING)?;
    let _ = wtx.open_table(USED_TICKETS)?;
    let _ = wtx.open_table(META)?;
    Ok(())
}

/// Empties the data tables before a full export, so rows deleted in memory don't come back.
fn clear_tables(wtx: &WriteTransaction) -> Result<()> {
    wtx.delete_table(MAILBOXES)?;
    wtx.delete_table(PQ_KEYS)?;
    wtx.delete_table(MAIL)?;
    wtx.delete_table(OLD_STAMPS)?;
    wtx.delete_table(COUNTERS)?;
    wtx.delete_table(TICKETS)?;
    wtx.delete_table(INTROS_WAITING)?;
    wtx.delete_table(USED_TICKETS)?;
    init_tables(wtx)
}

fn apply_delta(wtx: &WriteTransaction, delta: &StoreDelta) -> Result<()> {
    if !delta.boxes.is_empty() || !delta.pq_keys.is_empty() {
        apply_boxes_and_pq(wtx, delta)?;
    }
    if !delta.mail.is_empty() {
        let mut t = wtx.open_table(MAIL)?;
        for (tag, seq, m) in &delta.mail {
            match m {
                Some(item) => {
                    let bytes = serde_json::to_vec(item)?;
                    t.insert((tag.as_str(), *seq), bytes.as_slice())?;
                }
                None => {
                    t.remove((tag.as_str(), *seq))?;
                }
            }
        }
    }
    apply_aux(wtx, delta)?;
    if let Some(meta) = &delta.meta {
        let mut t = wtx.open_table(META)?;
        let bytes = serde_json::to_vec(meta)?;
        t.insert(KEY_META, bytes.as_slice())?;
    }
    Ok(())
}

fn apply_boxes_and_pq(wtx: &WriteTransaction, delta: &StoreDelta) -> Result<()> {
    let mut boxes = wtx.open_table(MAILBOXES)?;
    let mut pq = wtx.open_table(PQ_KEYS)?;
    for (tag, meta) in &delta.boxes {
        match meta {
            Some(m) => {
                let bytes = serde_json::to_vec(m)?;
                boxes.insert(tag.as_str(), bytes.as_slice())?;
            }
            None => {
                boxes.remove(tag.as_str())?;
                // Drop every ML-DSA key belonging to the removed mailbox.
                let start = (tag.as_str(), "");
                let end = (tag.as_str(), "\u{10ffff}");
                pq.retain_in(start..=end, |_, _| false)?;
            }
        }
    }
    for (tag, dev, key_hex) in &delta.pq_keys {
        // Store decoded bytes (1,952 B vs 3,904 hex chars); fall back to UTF-8 if non-hex.
        if let Some(raw) = mhex::decode(key_hex) {
            pq.insert((tag.as_str(), dev.as_str()), raw.as_slice())?;
        } else {
            pq.insert((tag.as_str(), dev.as_str()), key_hex.as_bytes())?;
        }
    }
    Ok(())
}

fn apply_aux(wtx: &WriteTransaction, delta: &StoreDelta) -> Result<()> {
    if !delta.old_stamps.is_empty() {
        let mut t = wtx.open_table(OLD_STAMPS)?;
        for (id, st) in &delta.old_stamps {
            match st {
                Some(v) => {
                    let bytes = serde_json::to_vec(v)?;
                    t.insert(id.as_str(), bytes.as_slice())?;
                }
                None => {
                    t.remove(id.as_str())?;
                }
            }
        }
    }
    if !delta.counters.is_empty() {
        let mut t = wtx.open_table(COUNTERS)?;
        for (k, c) in &delta.counters {
            match c {
                Some(v) => {
                    let bytes = serde_json::to_vec(v)?;
                    t.insert(k.as_str(), bytes.as_slice())?;
                }
                None => {
                    t.remove(k.as_str())?;
                }
            }
        }
    }
    if !delta.tickets.is_empty() {
        let mut t = wtx.open_table(TICKETS)?;
        for (tag, list) in &delta.tickets {
            match list {
                Some(v) => {
                    let bytes = serde_json::to_vec(v)?;
                    t.insert(tag.as_str(), bytes.as_slice())?;
                }
                None => {
                    t.remove(tag.as_str())?;
                }
            }
        }
    }
    if !delta.intros_waiting.is_empty() {
        let mut t = wtx.open_table(INTROS_WAITING)?;
        for (k, v) in &delta.intros_waiting {
            match v {
                Some(val) => {
                    let bytes = serde_json::to_vec(val)?;
                    t.insert(k.as_str(), bytes.as_slice())?;
                }
                None => {
                    t.remove(k.as_str())?;
                }
            }
        }
    }
    if !delta.used_tickets.is_empty() {
        let mut t = wtx.open_table(USED_TICKETS)?;
        for (h, until) in &delta.used_tickets {
            match until {
                Some(u) => {
                    t.insert(h.as_str(), *u)?;
                }
                None => {
                    t.remove(h.as_str())?;
                }
            }
        }
    }
    Ok(())
}

fn load_boxes(rtx: &redb::ReadTransaction, out: &mut PersistedStore) -> Result<()> {
    let t = rtx.open_table(MAILBOXES)?;
    for row in t.iter()? {
        let (k, v) = row?;
        let tag = k.value().to_string();
        match serde_json::from_slice::<MailboxMeta>(v.value()) {
            Ok(meta) => {
                out.boxes.insert(tag, meta);
            }
            Err(e) => tracing::warn!(tag, "mailbox db: skipping corrupt mailbox row: {e}"),
        }
    }
    Ok(())
}

fn load_pq_keys(rtx: &redb::ReadTransaction, out: &mut PersistedStore) -> Result<()> {
    let t = rtx.open_table(PQ_KEYS)?;
    for row in t.iter()? {
        let (k, v) = row?;
        let (tag, dev) = k.value();
        let key_hex = mhex::encode(v.value());
        out.pq_keys
            .entry(tag.to_string())
            .or_default()
            .insert(dev.to_string(), key_hex);
    }
    Ok(())
}

fn load_mail(rtx: &redb::ReadTransaction, out: &mut PersistedStore) -> Result<()> {
    let t = rtx.open_table(MAIL)?;
    for row in t.iter()? {
        let (k, v) = row?;
        let (tag, seq) = k.value();
        match serde_json::from_slice::<Mail>(v.value()) {
            Ok(m) => {
                out.mail.entry(tag.to_string()).or_default().insert(seq, m);
            }
            Err(e) => tracing::warn!(tag, seq, "mailbox db: skipping corrupt mail row: {e}"),
        }
    }
    Ok(())
}

fn load_aux(rtx: &redb::ReadTransaction, out: &mut PersistedStore) -> Result<()> {
    let t = rtx.open_table(OLD_STAMPS)?;
    for row in t.iter()? {
        let (k, v) = row?;
        if let Ok(st) = serde_json::from_slice::<(i64, Vec<TransitStamp>)>(v.value()) {
            out.old_stamps.insert(k.value().to_string(), st);
        }
    }
    let t = rtx.open_table(COUNTERS)?;
    for row in t.iter()? {
        let (k, v) = row?;
        if let Ok(c) = serde_json::from_slice::<Counter>(v.value()) {
            out.counters.insert(k.value().to_string(), c);
        }
    }
    let t = rtx.open_table(TICKETS)?;
    for row in t.iter()? {
        let (k, v) = row?;
        if let Ok(list) = serde_json::from_slice::<Vec<OpenTicket>>(v.value()) {
            out.tickets.insert(k.value().to_string(), list);
        }
    }
    let t = rtx.open_table(INTROS_WAITING)?;
    for row in t.iter()? {
        let (k, v) = row?;
        if let Ok(val) = serde_json::from_slice::<(String, i64)>(v.value()) {
            out.intros_waiting.insert(k.value().to_string(), val);
        }
    }
    let t = rtx.open_table(USED_TICKETS)?;
    for row in t.iter()? {
        let (k, v) = row?;
        out.used_tickets.insert(k.value().to_string(), v.value());
    }
    Ok(())
}

fn load_meta(rtx: &redb::ReadTransaction, out: &mut PersistedStore) -> Result<()> {
    let t = rtx.open_table(META)?;
    if let Some(v) = t.get(KEY_META)? {
        out.meta = serde_json::from_slice::<StoreMeta>(v.value()).unwrap_or_default();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use veasna_mailbox::{
        MailPass,
        cert::sign_device_cert,
        ed,
        pass::{derive_pass_seed, pass_public},
        stamp::SeedSigner,
        status::Visibility,
    };

    fn make_cert(root_seed: [u8; 32], dev_seed: [u8; 32], now: i64) -> veasna_mailbox::DeviceCert {
        let dev_pub = ed::public(&dev_seed);
        let raw = sign_device_cert(&root_seed, &dev_pub, &[0u8; 32], 1, now - 1_000, now + 86_400_000);
        veasna_mailbox::verify_device_cert(&raw, now).expect("valid cert")
    }

    fn fake_pq_key(seed: u8) -> String {
        mhex::encode(&[seed; 1952])
    }

    #[test]
    fn roundtrip_all_tables_and_deletions() {
        let dir = tempfile::tempdir().unwrap();
        let state_file = dir.path().join("mailbox.json");
        let now = 1_700_000_000_000i64;
        let signer = SeedSigner([9u8; 32]);

        let (db, mut store) = MailboxDb::open(&state_file, Limits::default()).unwrap();
        assert_eq!(db.path(), dir.path().join("mailbox.redb"));

        let c1 = make_cert([1u8; 32], [11u8; 32], now);
        let c2 = make_cert([2u8; 32], [22u8; 32], now);
        let pass_seed = derive_pass_seed(&[1u8; 32], &[3u8; 32]);
        let pass_pub_hex = mhex::encode(&pass_public(&pass_seed));
        let pq1 = fake_pq_key(0xaa);
        let pq2 = fake_pq_key(0xbb);

        let r1 = store
            .register_pq(
                &c1,
                Some(&pq1),
                Some(std::slice::from_ref(&pass_pub_hex)),
                false,
                now,
            )
            .unwrap();
        let r2 = store.register_pq(&c2, Some(&pq2), None, false, now).unwrap();

        store.set_badge(&r1.mailbox_hex, true);
        store.set_visibility(&r1.mailbox_hex, Visibility::Contacts);
        store.note_online(&r1.mailbox_hex, now);
        store.revoke_delegations(&r1.mailbox_hex, now + 5);

        let env_id = mhex::encode(&[0x42u8; 32]);
        let env = serde_json::json!({
            "id": env_id,
            "mailbox_tag": r1.mailbox_hex,
            "body": "sealed"
        });
        let pass = MailPass::new(&pass_seed, &env_id).unwrap();
        let outcome = store.put(env, Some(&pass), "sender1", Some(&signer), now + 10);
        assert!(matches!(outcome, veasna_mailbox::PutOutcome::Accepted { .. }));

        let blocked_root = mhex::encode(&[0x77u8; 32]);
        assert!(store.block_root(&blocked_root));

        let delta = store.take_delta();
        assert!(!delta.is_empty());
        db.apply(&delta).unwrap();
        assert!(store.take_delta().is_empty());

        // Fetch and ack: removes mail and populates old_stamps.
        let (items, _) = store
            .fetch(&r1.mailbox_hex, 0, 10, &[], Some(&signer), now + 20)
            .unwrap();
        assert_eq!(items.len(), 1);
        let _ = store
            .fetch(
                &r1.mailbox_hex,
                0,
                10,
                std::slice::from_ref(&env_id),
                Some(&signer),
                now + 30,
            )
            .unwrap();
        // Drop second mailbox (must also delete its pq_key from PQ_KEYS).
        assert!(store.drop_mailbox(&r2.mailbox_hex));

        let delta2 = store.take_delta();
        db.apply(&delta2).unwrap();
        drop(db);

        // Reopen and verify full state fidelity.
        let (_db2, loaded) = MailboxDb::open(&state_file, Limits::default()).unwrap();
        assert_eq!(loaded.mailbox_count(), 1);
        assert_eq!(loaded.mail_count(), 0);
        assert!(loaded.has_badge(&r1.mailbox_hex));
        assert_eq!(loaded.blocked_roots(), vec![blocked_root]);
        let b1 = loaded.mailbox(&r1.mailbox_hex).expect("mailbox 1");
        assert_eq!(b1.visibility, Visibility::Contacts);
        assert_eq!(b1.last_online_ms, now);
        assert_eq!(b1.delegations_from_ms, now + 5);
        assert_eq!(b1.pq_keys.get(&mhex::encode(&c1.device_sign_pub)), Some(&pq1));
        assert!(loaded.mailbox(&r2.mailbox_hex).is_none());
        assert!(!loaded.stamps(&[env_id]).is_empty());
    }

    #[test]
    fn migrates_legacy_mailbox_json_once() {
        let dir = tempfile::tempdir().unwrap();
        let state_file = dir.path().join("mailbox.json");
        let now = 1_700_000_000_000i64;

        let mut legacy = Mailboxes::new(Limits::default());
        let c1 = make_cert([5u8; 32], [55u8; 32], now);
        let pq1 = fake_pq_key(0xcc);
        let r1 = legacy.register_pq(&c1, Some(&pq1), None, false, now).unwrap();
        legacy.set_badge(&r1.mailbox_hex, true);
        std::fs::write(&state_file, legacy.snapshot()).unwrap();

        let (db, loaded) = MailboxDb::open(&state_file, Limits::default()).unwrap();
        assert!(!state_file.exists());
        assert!(state_file.with_extension("json.migrated").exists());
        assert_eq!(loaded.mailbox_count(), 1);
        assert!(loaded.has_badge(&r1.mailbox_hex));
        assert_eq!(
            loaded
                .mailbox(&r1.mailbox_hex)
                .unwrap()
                .pq_keys
                .get(&mhex::encode(&c1.device_sign_pub)),
            Some(&pq1)
        );
        drop(db);

        // Second open loads straight from redb.
        let (_db2, loaded2) = MailboxDb::open(&state_file, Limits::default()).unwrap();
        assert_eq!(loaded2.mailbox_count(), 1);
        assert_eq!(
            loaded2
                .mailbox(&r1.mailbox_hex)
                .unwrap()
                .pq_keys
                .get(&mhex::encode(&c1.device_sign_pub)),
            Some(&pq1)
        );
    }

    #[test]
    fn routine_fetch_and_online_do_not_rewrite_pq_keys() {
        let dir = tempfile::tempdir().unwrap();
        let state_file = dir.path().join("mailbox.json");
        let now = 1_700_000_000_000i64;
        let (db, mut store) = MailboxDb::open(&state_file, Limits::default()).unwrap();

        let mut first_tag = String::new();
        for i in 0u8..100 {
            let c = make_cert([i.wrapping_add(10); 32], [i.wrapping_add(120); 32], now);
            let pq = fake_pq_key(i);
            let r = store.register_pq(&c, Some(&pq), None, false, now).unwrap();
            if i == 0 {
                first_tag = r.mailbox_hex;
            }
        }
        db.apply(&store.take_delta()).unwrap();

        // Empty fetch + note_online on a single mailbox should only dirty that one box,
        // and zero pq_keys.
        let _ = store.fetch(&first_tag, 0, 10, &[], None, now + 60_000).unwrap();
        store.note_online(&first_tag, now + 60_000);
        let delta = store.take_delta();
        assert_eq!(delta.boxes.len(), 1);
        assert!(delta.pq_keys.is_empty());
        assert!(delta.mail.is_empty());
        db.apply(&delta).unwrap();
        drop(db);

        let (_db2, loaded) = MailboxDb::open(&state_file, Limits::default()).unwrap();
        assert_eq!(loaded.mailbox_count(), 100);
        assert_eq!(loaded.mailbox(&first_tag).unwrap().last_online_ms, now + 60_000);
    }

    #[test]
    fn full_save_after_a_failed_commit_keeps_deletions() {
        let dir = tempfile::tempdir().unwrap();
        let state_file = dir.path().join("mailbox.json");
        let now = 1_700_000_000_000i64;
        let (db, mut store) = MailboxDb::open(&state_file, Limits::default()).unwrap();
        let gone = make_cert([1u8; 32], [11u8; 32], now);
        let kept = make_cert([2u8; 32], [22u8; 32], now);
        let gone = store
            .register_pq(&gone, Some(&fake_pq_key(1)), None, false, now)
            .unwrap();
        let kept = store
            .register_pq(&kept, Some(&fake_pq_key(2)), None, false, now)
            .unwrap();
        db.apply(&store.take_delta()).unwrap();

        // The commit that would have deleted the row fails: its delta is lost.
        assert!(store.drop_mailbox(&gone.mailbox_hex));
        let _lost = store.take_delta();
        store.mark_all_dirty();
        db.apply(&store.take_delta()).unwrap();
        drop(db);

        let (_db, loaded) = MailboxDb::open(&state_file, Limits::default()).unwrap();
        assert!(loaded.mailbox(&gone.mailbox_hex).is_none());
        assert_eq!(loaded.mailbox(&kept.mailbox_hex).unwrap().pq_keys.len(), 1);
    }

    #[test]
    fn damaged_snapshot_is_an_error_and_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let state_file = dir.path().join("mailbox.json");
        std::fs::write(&state_file, b"{ not a snapshot").unwrap();
        assert!(MailboxDb::open(&state_file, Limits::default()).is_err());
        // Still an error on the next start, with the file untouched.
        assert!(MailboxDb::open(&state_file, Limits::default()).is_err());
        assert_eq!(std::fs::read(&state_file).unwrap(), b"{ not a snapshot");
    }
}
