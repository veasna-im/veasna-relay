//! `[endpoint.wake]`: asks a gateway to wake a sleeping phone when a contact left it a message
//! (feature `push_wake`, `PROTOCOL.md` § Wake-ups). **Off by default.**
//!
//! The rules are in [`veasna_mailbox::wake`]; this is the part with a clock, a file and a network.
//! A relay calls **only the gateways in its configuration**: a client names one of them and can't
//! make the relay call any other address. Codes are kept in `wake.json` next to the mailbox (mode
//! 0600), so a phone that sleeps through a restart can still be woken. Codes, mailboxes and devices
//! are never logged.

use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use iroh::SecretKey;
use veasna_mailbox::wake::{self, DueWake, WakeAnswer, WakeReg, WakeResult, WakeSet, Wakes};

use crate::{config::WakeSection, endpoint::now_ms};

/// Path on the gateway.
pub const PATH: &str = "/push/v1/wake";
const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ANSWER: usize = 64 * 1024;
/// A wake waits up to this long, at random, before it is sent.
const MAX_DELAY_MS: i64 = 3_000;
/// Wait after a failed call to a gateway: this, doubled each time up to an hour.
const FIRST_RETRY_MS: i64 = 60_000;
const LAST_RETRY_MS: i64 = 3_600_000;
/// The codes are written down at most this often, and a long file more rarely ([`SAVE_BYTES_PER_SEC`]).
const SAVE_EVERY_MS: i64 = 30_000;
/// Changes make the relay write no more than this on average, whatever clients do.
const SAVE_BYTES_PER_SEC: i64 = 4096;

/// Wakes since start (no per-device numbers).
#[derive(Debug, Default)]
pub struct WakeCounters {
    pub sent: AtomicU64,
    pub later: AtomicU64,
    pub gone: AtomicU64,
    /// Calls to a gateway that failed.
    pub failed: AtomicU64,
}

pub struct WakeHub {
    rules: Mutex<Wakes>,
    gateways: Vec<String>,
    state_file: PathBuf,
    seed: [u8; 32],
    client: reqwest::Client,
    /// Gateways that failed: (failures in a row, not before).
    resting: Mutex<HashMap<String, (u32, Instant)>>,
    saving: Mutex<()>,
    pub counters: WakeCounters,
}

fn save_wait_ms(bytes: usize) -> i64 {
    (bytes as i64 * 1000 / SAVE_BYTES_PER_SEC).max(SAVE_EVERY_MS)
}

fn millis(ms: i64) -> Duration {
    Duration::from_millis(ms.max(0) as u64)
}

/// `https://host/` and `https://host` are the same gateway.
fn gateway_name(url: &str) -> String {
    url.trim().trim_end_matches('/').to_string()
}

impl WakeHub {
    /// `None` when the section is off, or its file can't be used (the relay runs without wakes).
    pub fn open(cfg: &WakeSection, mailbox_file: &Path, key: &SecretKey) -> Option<Arc<Self>> {
        if !cfg.enabled {
            return None;
        }
        match Self::try_open(cfg, mailbox_file, key) {
            Ok(h) => {
                tracing::info!(
                    gateways = h.gateways.len(),
                    devices = h.rules().count(),
                    "wake-ups on"
                );
                Some(Arc::new(h))
            }
            Err(e) => {
                tracing::warn!("wake-ups off: {e:#}");
                None
            }
        }
    }

    fn try_open(cfg: &WakeSection, mailbox_file: &Path, key: &SecretKey) -> Result<Self> {
        let state_file = cfg
            .state_file
            .clone()
            .unwrap_or_else(|| mailbox_file.with_file_name("wake.json"));
        let regs: Vec<(String, String, WakeReg)> = match std::fs::read(&state_file) {
            Ok(raw) => match serde_json::from_slice(&raw) {
                Ok(regs) => regs,
                // Damaged: phones give their codes again, so start without them.
                Err(e) => {
                    let aside = state_file.with_extension("json.bad");
                    tracing::warn!("{} is damaged, set aside: {e}", state_file.display());
                    std::fs::rename(&state_file, aside)?;
                    Vec::new()
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", state_file.display())),
        };
        let gateways: Vec<String> = cfg.gateways.iter().map(|g| gateway_name(g)).collect();
        let kept = regs.len();
        // The operator took a gateway off the list: it isn't called again, and its codes go.
        let regs: Vec<_> = regs
            .into_iter()
            .filter(|(_, _, r)| gateways.contains(&r.gateway))
            .collect();
        let dropped = kept - regs.len();
        let mut rules = Wakes::restore(regs, now_ms());
        if dropped > 0 {
            tracing::info!(
                dropped,
                "wake-ups: codes of gateways that aren't configured any more"
            );
            rules.mark_dirty();
        }
        Ok(WakeHub {
            rules: Mutex::new(rules),
            gateways,
            state_file,
            seed: key.to_bytes(),
            // No redirects: a gateway can't send the relay on to another address.
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(TIMEOUT)
                .build()?,
            resting: Mutex::new(HashMap::new()),
            saving: Mutex::new(()),
            counters: WakeCounters::default(),
        })
    }

    pub(crate) fn rules(&self) -> MutexGuard<'_, Wakes> {
        self.rules.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn resting(&self) -> MutexGuard<'_, HashMap<String, (u32, Instant)>> {
        self.resting.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Answers `wake_set` of a device that registered `ask.mailbox` in its session.
    pub(crate) fn set(&self, device: &str, mut ask: WakeSet) -> serde_json::Value {
        ask.gateway = gateway_name(&ask.gateway);
        let tag = ask.mailbox.trim().to_lowercase();
        let withdraw = ask.code.trim().is_empty();
        let state = |on: bool, reason: &str| serde_json::json!({"t": "wake_state", "mailbox": tag, "on": on, "reason": reason});
        if !withdraw && !self.gateways.contains(&ask.gateway) {
            return state(false, "gateway");
        }
        match self.rules().set(&tag, device, &ask, now_ms()) {
            true => state(!withdraw, ""),
            false => state(false, "invalid"),
        }
    }

    /// Mail was taken under a pass whose signature was checked.
    pub(crate) fn took_mail(&self, tag: &str, pass_pub: &str, kind: &str, seq: u64) {
        let random = SecretKey::generate().to_bytes();
        let delay = i64::from(u16::from_le_bytes([random[0], random[1]])) % MAX_DELAY_MS;
        self.rules().took_mail(tag, pass_pub, kind, seq, delay, now_ms());
    }

    /// Messages taken back after a crash.
    pub(crate) fn came_back(&self, mail: &[(String, u64)]) {
        let mut rules = self.rules();
        for (tag, seq) in mail {
            rules.mail_came_back(tag, *seq, now_ms());
        }
    }

    /// Sends what is due and keeps the file up to date, until aborted.
    pub(crate) fn spawn(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let me = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut save_at = Instant::now() + millis(SAVE_EVERY_MS);
            loop {
                tick.tick().await;
                me.send_due(now_ms()).await;
                if Instant::now() >= save_at {
                    me.rules().prune(now_ms());
                    let hub = me.clone();
                    let bytes = tokio::task::spawn_blocking(move || hub.save()).await;
                    if let Err(e) = &bytes {
                        tracing::warn!("saving wake-up codes failed: {e}");
                    }
                    save_at = Instant::now() + millis(save_wait_ms(bytes.unwrap_or(0)));
                }
            }
        })
    }

    async fn send_due(&self, now: i64) {
        let due = self.rules().take_due(now);
        let mut by_gateway: BTreeMap<String, Vec<DueWake>> = BTreeMap::new();
        for w in due {
            by_gateway.entry(w.gateway.clone()).or_default().push(w);
        }
        for (gateway, wakes) in by_gateway {
            for chunk in wakes.chunks(wake::MAX_CODES) {
                self.send(&gateway, chunk).await;
            }
        }
    }

    async fn send(&self, gateway: &str, wakes: &[DueWake]) {
        let rest = self
            .resting()
            .get(gateway)
            .map(|(_, until)| until.saturating_duration_since(Instant::now()).as_millis() as i64)
            .unwrap_or(0);
        if rest > 0 {
            return self.put_back(wakes, rest);
        }
        match self.call(gateway, wakes).await {
            Ok(a) => {
                self.resting().remove(gateway);
                let now = now_ms();
                let mut rules = self.rules();
                for (w, r) in wakes.iter().zip(a.results) {
                    let counter = match r {
                        WakeResult::Sent => &self.counters.sent,
                        WakeResult::Later => &self.counters.later,
                        WakeResult::Gone => &self.counters.gone,
                    };
                    counter.fetch_add(1, Ordering::Relaxed);
                    rules.answered(w, r, a.retry_ms, now);
                }
            }
            Err(e) => {
                self.counters.failed.fetch_add(1, Ordering::Relaxed);
                let wait = {
                    let mut resting = self.resting();
                    let r = resting.entry(gateway.to_string()).or_insert((0, Instant::now()));
                    let wait = (FIRST_RETRY_MS << r.0.min(6)).min(LAST_RETRY_MS);
                    *r = (r.0.saturating_add(1), Instant::now() + millis(wait));
                    wait
                };
                tracing::warn!(gateway, wait_secs = wait / 1000, "wake-up gateway: {e:#}");
                self.put_back(wakes, wait);
            }
        }
    }

    fn put_back(&self, wakes: &[DueWake], wait_ms: i64) {
        let now = now_ms();
        let mut rules = self.rules();
        for w in wakes {
            rules.answered(w, WakeResult::Later, wait_ms, now);
        }
    }

    async fn call(&self, gateway: &str, wakes: &[DueWake]) -> Result<WakeAnswer> {
        let codes: Vec<String> = wakes.iter().map(|w| w.code.clone()).collect();
        let req = wake::sign_request(&self.seed, now_ms(), gateway, &codes).context("bad code")?;
        let mut resp = self
            .client
            .post(format!("{gateway}{PATH}"))
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&req)?)
            .send()
            .await
            // The address is the operator's own setting; nothing of a client is in the error.
            .context("cannot reach it")?;
        if !resp.status().is_success() {
            bail!("answered HTTP {}", resp.status());
        }
        let mut body = Vec::new();
        while let Some(c) = resp.chunk().await? {
            if body.len() + c.len() > MAX_ANSWER {
                bail!("answer too long");
            }
            body.extend_from_slice(&c);
        }
        let a: WakeAnswer = serde_json::from_slice(&body).context("not a wake answer")?;
        if a.results.len() != wakes.len() {
            bail!("{} results for {} codes", a.results.len(), wakes.len());
        }
        Ok(a)
    }

    /// Writes the codes when they changed; returns how many bytes.
    fn save(&self) -> usize {
        self.save_with(|r| r.export())
    }

    /// For a stop: with the wakes that weren't sent yet.
    pub fn save_all(&self) {
        self.save_with(|r| Some(r.export_all()));
    }

    fn save_with(&self, regs: impl FnOnce(&mut Wakes) -> Option<Vec<(String, String, WakeReg)>>) -> usize {
        // One at a time: at a stop the regular save may still be writing.
        let _one = self.saving.lock().unwrap_or_else(|p| p.into_inner());
        let Some(regs) = regs(&mut self.rules()) else {
            return 0;
        };
        self.write(&regs).unwrap_or_else(|e| {
            tracing::warn!("cannot save {}: {e:#}", self.state_file.display());
            self.rules().mark_dirty();
            0
        })
    }

    fn write(&self, regs: &[(String, String, WakeReg)]) -> Result<usize> {
        let tmp = self.state_file.with_extension("json.tmp");
        // Left by a crash while saving; `write_private` only makes new files.
        if let Err(e) = std::fs::remove_file(&tmp)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(e.into());
        }
        let text = serde_json::to_string(regs)?;
        crate::endpoint::write_private(&tmp, &text)?;
        // On the disk before it takes the old one's place, or a power cut leaves half a file.
        std::fs::OpenOptions::new().append(true).open(&tmp)?.sync_all()?;
        std::fs::rename(&tmp, &self.state_file)?;
        Ok(text.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_file_is_written_rarely() {
        assert_eq!(save_wait_ms(0), SAVE_EVERY_MS);
        assert_eq!(save_wait_ms(50_000), SAVE_EVERY_MS, "a small relay");
        assert!(save_wait_ms(7_000_000) > 25 * 60_000, "a full one");
    }
}
