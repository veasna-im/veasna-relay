//! Loads the endpoint list and reloads it when the file changes or on SIGHUP.
//!
//! A list that fails to parse is never applied: the relay keeps the last good list, so a typo
//! can neither open the relay up nor lock everyone out.

use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use iroh_base::EndpointId;
use serde::Serialize;
use tokio::task::JoinHandle;

use crate::access::{EndpointList, parse_endpoint_id, parse_list};

/// Where the list comes from.
#[derive(Debug, Clone)]
pub struct ListSource {
    pub file: Option<PathBuf>,
    pub inline: Vec<String>,
}

impl ListSource {
    /// Reads the file (if any) and merges the inline entries.
    pub fn load(&self) -> Result<HashSet<EndpointId>> {
        let mut ids = match &self.file {
            Some(path) => {
                let text = std::fs::read_to_string(path)
                    .with_context(|| format!("cannot read endpoint list {}", path.display()))?;
                parse_list(&text).with_context(|| format!("in {}", path.display()))?
            }
            None => HashSet::new(),
        };
        for raw in &self.inline {
            ids.insert(parse_endpoint_id(raw).context("in access.endpoints")?);
        }
        Ok(ids)
    }
}

/// Reload counters exposed on `/healthz`.
#[derive(Debug, Default)]
pub struct ReloadStats {
    last_loaded_unix: AtomicU64,
    reloads: AtomicU64,
    failures: AtomicU64,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct ReloadSnapshot {
    pub last_loaded_unix: u64,
    pub reloads: u64,
    pub reload_failures: u64,
}

impl ReloadStats {
    pub fn snapshot(&self) -> ReloadSnapshot {
        ReloadSnapshot {
            last_loaded_unix: self.last_loaded_unix.load(Ordering::Relaxed),
            reloads: self.reloads.load(Ordering::Relaxed),
            reload_failures: self.failures.load(Ordering::Relaxed),
        }
    }

    pub fn mark_loaded(&self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.last_loaded_unix.store(now, Ordering::Relaxed);
    }
}

/// Reloads `source` into `list` now. Keeps the old list on error.
pub fn reload_once(source: &ListSource, list: &EndpointList, stats: &ReloadStats) -> Result<usize> {
    match source.load() {
        Ok(ids) => {
            let n = ids.len();
            list.replace(ids);
            stats.reloads.fetch_add(1, Ordering::Relaxed);
            stats.mark_loaded();
            Ok(n)
        }
        Err(e) => {
            stats.failures.fetch_add(1, Ordering::Relaxed);
            Err(e)
        }
    }
}

fn fingerprint(path: &Path) -> Option<(SystemTime, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.modified().ok()?, meta.len()))
}

/// Spawns the background reloader. Returns `None` when there is nothing to watch.
pub fn spawn_reloader(
    source: ListSource,
    list: Arc<EndpointList>,
    stats: Arc<ReloadStats>,
    interval: Duration,
) -> Option<JoinHandle<()>> {
    let path = source.file.clone()?;
    Some(tokio::spawn(async move {
        let mut last = fingerprint(&path);
        #[cfg(unix)]
        let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
        let poll = !interval.is_zero();
        let mut ticker = tokio::time::interval(if poll { interval } else { Duration::from_secs(3600) });
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            #[cfg(unix)]
            let forced = {
                let hup_fut = async {
                    match hup.as_mut() {
                        Some(s) => s.recv().await,
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    _ = ticker.tick() => false,
                    _ = hup_fut => true,
                }
            };
            #[cfg(not(unix))]
            let forced = {
                ticker.tick().await;
                false
            };
            if !forced && !poll {
                continue;
            }
            let now = fingerprint(&path);
            if !forced && now == last {
                continue;
            }
            last = now;
            match reload_once(&source, &list, &stats) {
                Ok(n) => tracing::info!(entries = n, forced, "endpoint list reloaded"),
                Err(e) => tracing::error!("endpoint list not reloaded, keeping the previous one: {e:#}"),
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use iroh_base::SecretKey;

    use super::*;

    #[test]
    fn bad_reload_keeps_old_list() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("endpoints.txt");
        let a = SecretKey::generate().public();
        std::fs::write(&path, format!("{a}\n")).unwrap();
        let source = ListSource {
            file: Some(path.clone()),
            inline: vec![],
        };
        let list = EndpointList::default();
        let stats = ReloadStats::default();
        assert_eq!(reload_once(&source, &list, &stats).unwrap(), 1);
        std::fs::write(&path, "garbage\n").unwrap();
        assert!(reload_once(&source, &list, &stats).is_err());
        assert!(list.contains(&a));
        let s = stats.snapshot();
        assert_eq!((s.reloads, s.reload_failures), (1, 1));
    }

    #[test]
    fn inline_and_file_merge() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("endpoints.txt");
        let a = SecretKey::generate().public();
        let b = SecretKey::generate().public();
        std::fs::write(&path, format!("{a}\n")).unwrap();
        let source = ListSource {
            file: Some(path),
            inline: vec![b.to_string()],
        };
        let ids = source.load().unwrap();
        assert!(ids.contains(&a) && ids.contains(&b));
    }
}
