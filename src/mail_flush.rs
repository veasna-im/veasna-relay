//! Mail is flushed to the disk before its sender hears "stored", so a power cut can't take it back.
//!
//! The envelope file alone is enough: a start takes files that the saved index doesn't know back into
//! it (`Mailboxes::open_spool`). Senders that arrive together share one round of flushes: while one
//! round runs, the next one collects.

use std::{
    collections::HashSet,
    fs::File,
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use tokio::sync::oneshot;

struct Waiting {
    files: Vec<PathBuf>,
    done: oneshot::Sender<bool>,
}

#[derive(Default)]
pub struct MailFlush {
    waiting: Mutex<Vec<Waiting>>,
    /// Held by the caller whose round runs.
    round: tokio::sync::Mutex<()>,
    /// Folders whose own entry is on the disk since this start.
    known_dirs: Arc<Mutex<HashSet<PathBuf>>>,
}

impl MailFlush {
    /// Returns when the files are on the disk; `false` when the disk didn't take them.
    pub async fn flush(&self, files: Vec<PathBuf>) -> bool {
        if files.is_empty() {
            return true;
        }
        let (done, mut mine) = oneshot::channel();
        self.lock().push(Waiting { files, done });
        let _round = self.round.lock().await;
        // Taken along by the round before?
        if let Ok(ok) = mine.try_recv() {
            return ok;
        }
        let batch = std::mem::take(&mut *self.lock());
        let known = self.known_dirs.clone();
        // It answers everybody itself, also when the session that started it is gone.
        let work = tokio::task::spawn_blocking(move || {
            let mut dirs = HashSet::new();
            let flushed: Vec<bool> = batch
                .iter()
                .map(|w| w.files.iter().all(|f| logged(flush_file(f, &mut dirs), f)))
                .collect();
            let mut known = known.lock().unwrap_or_else(|p| p.into_inner());
            let dirs_ok = dirs.iter().all(|d| logged(flush_dir(d, &mut known), d));
            for (w, ok) in batch.into_iter().zip(flushed) {
                // A sender that is gone needs no answer.
                let _ = w.done.send(ok && dirs_ok);
            }
        });
        if let Err(e) = work.await {
            tracing::warn!("mail flush task failed: {e}");
        }
        mine.await.unwrap_or(false)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Waiting>> {
        self.waiting.lock().unwrap_or_else(|p| p.into_inner())
    }
}

fn logged(r: io::Result<()>, path: &Path) -> bool {
    if let Err(e) = &r {
        tracing::warn!("cannot flush {}: {e}", path.display());
    }
    r.is_ok()
}

fn flush_file(file: &Path, dirs: &mut HashSet<PathBuf>) -> io::Result<()> {
    // Windows flushes only a file that is open for writing.
    match File::options().write(true).open(file) {
        Ok(f) => f.sync_all()?,
        // Collected or replaced in the meantime.
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    }
    dirs.extend(file.parent().map(Path::to_path_buf));
    Ok(())
}

/// A file's name is on the disk only once its folder is, and a new folder's only once its parent is.
fn flush_dir(dir: &Path, known: &mut HashSet<PathBuf>) -> io::Result<()> {
    // Windows can't open a folder like a file; there the file system keeps the names itself.
    if cfg!(unix) {
        File::open(dir)?.sync_all()?;
        if !known.contains(dir) {
            if let Some(parent) = dir.parent() {
                File::open(parent)?.sync_all()?;
            }
            known.insert(dir.to_path_buf());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mail(root: &Path, name: &str) -> PathBuf {
        let dir = root.join(&name[..2]);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(name);
        std::fs::write(&file, b"{}").unwrap();
        file
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn everybody_gets_an_answer() {
        let root = tempfile::tempdir().unwrap();
        let flush = Arc::new(MailFlush::default());
        let tasks: Vec<_> = (0..100)
            .map(|i| {
                let (flush, file) = (flush.clone(), mail(root.path(), &format!("{i:03}.json")));
                tokio::spawn(async move { flush.flush(vec![file]).await })
            })
            .collect();
        for t in tasks {
            assert!(t.await.unwrap());
        }
        assert!(flush.lock().is_empty());
    }

    #[tokio::test]
    async fn a_collected_mail_is_fine_and_a_failing_disk_is_told() {
        let root = tempfile::tempdir().unwrap();
        let flush = MailFlush::default();
        assert!(flush.flush(Vec::new()).await);
        assert!(flush.flush(vec![root.path().join("aa/gone.json")]).await);
        // A folder can't be opened for writing on any system, whoever runs the test.
        let file = mail(root.path(), "aa.json");
        let bad = root.path().join("bb.json");
        std::fs::create_dir(&bad).unwrap();
        assert!(!flush.flush(vec![bad]).await);
        assert!(flush.flush(vec![file]).await, "the next round isn't affected");
    }

    /// A session that ends while its round runs must not leave the others without an answer.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_sender_that_leaves_holds_nobody_up() {
        let root = tempfile::tempdir().unwrap();
        let flush = Arc::new(MailFlush::default());
        for i in 0..50 {
            let (a, b) = (flush.clone(), flush.clone());
            let (fa, fb) = (
                mail(root.path(), &format!("{i:02}a.json")),
                mail(root.path(), &format!("{i:02}b.json")),
            );
            let leaves = tokio::spawn(async move { a.flush(vec![fa]).await });
            let stays = tokio::spawn(async move { b.flush(vec![fb]).await });
            tokio::task::yield_now().await;
            leaves.abort();
            let ok = tokio::time::timeout(std::time::Duration::from_secs(10), stays).await;
            assert!(ok.expect("no answer").unwrap());
        }
    }
}
