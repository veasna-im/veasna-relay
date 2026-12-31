//! Accepted mail is on the disk before its sender hears "stored", so a power cut can't take it back.
//!
//! Envelopes are files of their own, and flushing each of them costs the disk several writes. So mail
//! goes to one **journal** as well: a round appends everything that waits and flushes once. While one
//! round runs, the next one collects. The envelope files reach the disk whenever the system writes
//! them; once a journal is large or old, a new one begins, the envelope files of the old one are flushed
//! in the background (most are on the disk by then, which costs nothing), and it is deleted.
//!
//! - **Start after a power cut:** [`MailFlush::open`] writes back envelope files that are missing or
//!   broken, before the store reads the folder.
//! - **After a crash of the relay alone** the system still has every file, so nothing is written back
//!   (the journal names the system's run it belongs to).
//! - **An older version** doesn't know the journals and needs none: the envelope files are as before.

use std::{
    fs::File,
    io::{self, ErrorKind, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, UNIX_EPOCH},
};

use sha2::{Digest, Sha256};
use tokio::sync::oneshot;

/// A new journal begins when this one is larger or older.
const MAX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_AGE: Duration = Duration::from_secs(600);
/// A normal stop spends at most this long on the envelope files.
const STOP_WAIT: Duration = Duration::from_secs(5);
/// After a failed clean-up, the next try waits this long.
const RETRY: Duration = Duration::from_secs(60);
const MAGIC: &[u8] = b"veasna-mail-journal-v1\n";
/// Largest record believed when reading (an envelope is far smaller).
const MAX_RECORD: usize = 64 * 1024 * 1024;

struct Waiting {
    files: Vec<PathBuf>,
    done: oneshot::Sender<bool>,
}

pub struct MailFlush {
    waiting: Mutex<Vec<Waiting>>,
    /// Held by the caller whose round runs.
    round: tokio::sync::Mutex<()>,
    journal: Arc<Mutex<Journal>>,
}

/// An envelope found in a journal.
struct Record {
    id: String,
    /// The envelope file's own time: when the mail came.
    at_ms: u64,
    bytes: Vec<u8>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Replayed {
    /// Envelope files written back.
    pub restored: usize,
    /// Journals read.
    pub journals: usize,
}

impl MailFlush {
    /// Opens the journals beside the envelope folder `mail` and writes back what a power cut took.
    /// `collected`: mail that was handed out already, which stays away.
    ///
    /// Nothing here stops the relay from starting: a damaged journal counts up to its last whole
    /// record, and one that can't be read or written back now stays for the next start.
    pub fn open(mail: &Path, collected: impl Fn(&str) -> bool) -> (Self, Replayed) {
        Self::open_in(mail, &system_run(), collected)
    }

    fn open_in(mail: &Path, run: &str, collected: impl Fn(&str) -> bool) -> (Self, Replayed) {
        let mut name = mail.file_name().unwrap_or_default().to_os_string();
        name.push(".journal");
        let dir = mail.with_file_name(name);
        let made = std::fs::create_dir_all(&dir).and_then(|()| std::fs::create_dir_all(mail));
        let old = made.and_then(|()| journals(&dir)).unwrap_or_else(|e| {
            // Accepting mail fails too, and says so, until this is put right.
            tracing::warn!("cannot use the mail journals in {}: {e}", dir.display());
            Vec::new()
        });
        let next = old.iter().filter_map(|p| number(p)).max().unwrap_or(0) + 1;
        let mut done = Replayed::default();
        let mut retired = Vec::new();
        for path in old {
            match replay(&path, mail, run, &collected) {
                Ok(n) => {
                    done.journals += 1;
                    done.restored += n;
                    // It goes once the envelope files are on the disk.
                    retired.push(path);
                }
                Err(e) => tracing::warn!("{}: {e}; it stays for the next start", path.display()),
            }
        }
        let journal = Journal {
            next,
            dir,
            mail: mail.to_path_buf(),
            run: run.to_string(),
            current: None,
            retired,
            retry_at: None,
        };
        let me = Self {
            waiting: Default::default(),
            round: Default::default(),
            journal: Arc::new(Mutex::new(journal)),
        };
        (me, done)
    }

    /// Returns when the mail in these envelope files is on the disk; `false` when the disk didn't take it.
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
        let journal = self.journal.clone();
        // It answers everybody itself, also when the session that started it is gone.
        let work = tokio::task::spawn_blocking(move || {
            let files: Vec<&PathBuf> = batch.iter().flat_map(|w| &w.files).collect();
            let r = guard(&journal).append(&files);
            if let Err(e) = &r {
                tracing::warn!("cannot write accepted mail to the journal: {e}");
            }
            for w in batch {
                // A sender that is gone needs no answer.
                let _ = w.done.send(r.is_ok());
            }
        });
        if let Err(e) = work.await {
            tracing::warn!("mail flush task failed: {e}");
        }
        mine.await.unwrap_or(false)
    }

    /// Deletes journals that aren't needed any more, first beginning a new one when the present one is
    /// large or old (`stop`, before a normal stop: in any case, but for a few seconds at most; what is
    /// left goes at the next start). Blocks; senders don't wait for it.
    pub fn tidy(&self, stop: bool) {
        let until = stop.then(|| Instant::now() + STOP_WAIT);
        let (mail, old) = {
            let mut j = guard(&self.journal);
            let due = |c: &Open| stop || c.bytes > MAX_BYTES || c.since.elapsed() > MAX_AGE;
            if j.current.as_ref().is_some_and(due) {
                j.retire();
            }
            if !stop && j.retry_at.is_some_and(|t| Instant::now() < t) {
                return;
            }
            (j.mail.clone(), j.retired.clone())
        };
        for path in old {
            // Mail was in its file before it was in the journal.
            let r = flush_files_of(&path, &mail, until).and_then(|()| match std::fs::remove_file(&path) {
                Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            });
            let mut j = guard(&self.journal);
            match r {
                Ok(()) => j.retired.retain(|p| *p != path),
                // The others still go, so one bad file doesn't keep them all.
                Err(e) => {
                    tracing::warn!("a mail journal stays for now: {e}");
                    j.retry_at = Some(Instant::now() + RETRY);
                }
            }
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Waiting>> {
        guard(&self.waiting)
    }
}

fn guard<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

struct Open {
    file: File,
    path: PathBuf,
    bytes: u64,
    since: Instant,
}

struct Journal {
    dir: PathBuf,
    mail: PathBuf,
    run: String,
    next: u64,
    current: Option<Open>,
    /// Full ones, until the envelope files are on the disk.
    retired: Vec<PathBuf>,
    retry_at: Option<Instant>,
}

impl Journal {
    fn append(&mut self, files: &[&PathBuf]) -> io::Result<()> {
        let mut out = Vec::new();
        for f in files {
            match read_envelope(f) {
                Ok(r) => r.write_to(&mut out),
                // Collected or replaced in the meantime.
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        if out.is_empty() {
            return Ok(());
        }
        let r = self.write(&out);
        if r.is_err() {
            // Whatever is in it now, nothing more goes behind it.
            self.retire();
        }
        r
    }

    fn write(&mut self, out: &[u8]) -> io::Result<()> {
        if self.current.is_none() {
            let path = self.dir.join(format!("{:010}.log", self.next));
            self.next += 1;
            let mut file = File::options().create_new(true).write(true).open(&path)?;
            let head = [MAGIC, self.run.as_bytes(), b"\n"].concat();
            let written = file.write_all(&head).and_then(|()| flush_dir(&self.dir));
            let bytes = head.len() as u64;
            self.current = Some(Open {
                file,
                path,
                bytes,
                since: Instant::now(),
            });
            written?;
        }
        let c = self.current.as_mut().expect("opened above");
        c.file.write_all(out)?;
        c.file.sync_data()?;
        c.bytes += out.len() as u64;
        Ok(())
    }

    fn retire(&mut self) {
        self.retired.extend(self.current.take().map(|c| c.path));
    }
}

impl Record {
    /// `length (4 BE) ‖ body ‖ SHA-256 of the body`, body = `id (64 hex) ‖ time in ms (8 BE) ‖ envelope`.
    fn write_to(&self, out: &mut Vec<u8>) {
        let mut body = self.id.clone().into_bytes();
        body.extend_from_slice(&self.at_ms.to_be_bytes());
        body.extend_from_slice(&self.bytes);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&body);
        out.extend_from_slice(&Sha256::digest(&body));
    }

    /// The next whole record; `None` at the end, or where the power went away. A disk that can't read
    /// is an error, not an end: there may be more mail behind it.
    fn read_from(r: &mut impl Read) -> io::Result<Option<Self>> {
        let mut len = [0u8; 4];
        if !filled(r, &mut len)? {
            return Ok(None);
        }
        let len = u32::from_be_bytes(len) as usize;
        if !(72..=MAX_RECORD).contains(&len) {
            return Ok(None);
        }
        let mut body = Vec::new();
        r.take(len as u64).read_to_end(&mut body)?;
        let mut sum = [0u8; 32];
        if !filled(r, &mut sum)? || body.len() != len || Sha256::digest(&body)[..] != sum {
            return Ok(None);
        }
        Ok(Self::from_body(body))
    }

    fn from_body(mut body: Vec<u8>) -> Option<Self> {
        let id = String::from_utf8(body[..64].to_vec()).ok()?;
        if !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        Some(Self {
            id,
            at_ms: u64::from_be_bytes(body[64..72].try_into().ok()?),
            bytes: body.split_off(72),
        })
    }
}

impl Record {
    fn file_in(&self, mail: &Path) -> PathBuf {
        mail.join(&self.id[..2]).join(format!("{}.json", self.id))
    }
}

fn read_envelope(file: &Path) -> io::Result<Record> {
    let bytes = std::fs::read(file)?;
    let id = file
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_string();
    if id.len() != 64 {
        return Err(io::Error::other(format!(
            "not an envelope file: {}",
            file.display()
        )));
    }
    let time = std::fs::metadata(file)?.modified()?;
    let at_ms = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    Ok(Record { id, at_ms, bytes })
}

/// Writes back what the journal has and the envelope folder lost.
fn replay(path: &Path, mail: &Path, run: &str, collected: &impl Fn(&str) -> bool) -> io::Result<usize> {
    let Some((mut r, written_in)) = open_journal(path)? else {
        return Ok(0);
    };
    // The system still runs, so it has every file: only the relay ended.
    if !run.is_empty() && written_in == run {
        return Ok(0);
    }
    let mut restored = 0;
    while let Some(m) = Record::read_from(&mut r)? {
        let file = m.file_in(mail);
        if collected(&m.id) || std::fs::read(&file).is_ok_and(|b| b == m.bytes) {
            continue;
        }
        std::fs::create_dir_all(mail.join(&m.id[..2]))?;
        let tmp = file.with_extension("json.tmp");
        std::fs::write(&tmp, &m.bytes)?;
        let time = UNIX_EPOCH + Duration::from_millis(m.at_ms);
        File::options().write(true).open(&tmp)?.set_modified(time)?;
        std::fs::rename(&tmp, &file)?;
        restored += 1;
    }
    Ok(restored)
}

fn number(p: &Path) -> Option<u64> {
    p.file_name()?.to_str()?.strip_suffix(".log")?.parse().ok()
}

/// The journals in `dir`, oldest first.
fn journals(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir)? {
        out.push(e?.path());
    }
    out.retain(|p| number(p).is_some());
    out.sort_by_key(|p| number(p));
    Ok(out)
}

/// Names the time since the system started; empty where that isn't known (then journals are always read,
/// and mail collected shortly before a crash is offered once more).
fn system_run() -> String {
    let id = if cfg!(target_os = "macos") {
        std::process::Command::new("/usr/sbin/sysctl")
            .args(["-n", "kern.bootsessionuuid"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
    } else {
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
    };
    id.map(|s| s.trim().to_string()).unwrap_or_default()
}

/// A new file's name is on the disk only once its folder is.
fn flush_dir(dir: &Path) -> io::Result<()> {
    // Windows can't open a folder like a file; there the file system keeps the names itself.
    if cfg!(unix) {
        File::open(dir)?.sync_all()?;
        if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
            File::open(parent)?.sync_all()?;
        }
    }
    Ok(())
}

/// Flushes the envelope files whose mail is in this journal.
fn flush_files_of(journal: &Path, mail: &Path, until: Option<Instant>) -> io::Result<()> {
    let Some((mut r, _)) = open_journal(journal)? else {
        return Ok(());
    };
    let mut dirs = std::collections::HashSet::new();
    while let Some(m) = Record::read_from(&mut r)? {
        if until.is_some_and(|t| Instant::now() > t) {
            return Err(io::Error::other("no time left before the stop"));
        }
        // Windows flushes only a file that is open for writing.
        match File::options().write(true).open(m.file_in(mail)) {
            Ok(f) => f.sync_all()?,
            // Collected or replaced.
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        }
        dirs.extend(m.file_in(mail).parent().map(Path::to_path_buf));
    }
    dirs.iter().try_for_each(|d| flush_dir(d))
}

/// Fills `buf`; `false` when the file ends before that.
fn filled(r: &mut impl Read, buf: &mut [u8]) -> io::Result<bool> {
    match r.read_exact(buf) {
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => Ok(false),
        r => r.map(|()| true),
    }
}

/// A journal behind its head, and the system's run it was written in. `None`: the power went away
/// before its first mail.
fn open_journal(path: &Path) -> io::Result<Option<(io::BufReader<File>, String)>> {
    let mut r = io::BufReader::new(File::open(path)?);
    let mut head = vec![0u8; MAGIC.len()];
    if !filled(&mut r, &mut head)? || head != MAGIC {
        return Ok(None);
    }
    let mut run = Vec::new();
    io::BufRead::read_until(&mut r, b'\n', &mut run)?;
    Ok(Some((r, String::from_utf8_lossy(&run).trim().to_string())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: usize) -> String {
        format!("{n:064x}").chars().rev().collect()
    }

    fn mail(root: &Path, n: usize) -> PathBuf {
        let dir = root.join("mail").join(&id(n)[..2]);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(format!("{}.json", id(n)));
        std::fs::write(&file, format!("{{\"n\":{n}}}")).unwrap();
        file
    }

    fn open(root: &Path, run: &str) -> (MailFlush, Replayed) {
        MailFlush::open_in(&root.join("mail"), run, |_| false)
    }

    fn logs(root: &Path) -> Vec<PathBuf> {
        journals(&root.join("mail.journal")).unwrap()
    }

    #[tokio::test]
    async fn a_power_cut_takes_no_accepted_mail_and_a_crash_writes_nothing_back() {
        let root = tempfile::tempdir().unwrap();
        let (flush, _) = open(root.path(), "run1");
        let files: Vec<_> = (0..4).map(|n| mail(root.path(), n)).collect();
        let time = std::fs::metadata(&files[0]).unwrap().modified().unwrap();
        for f in &files {
            assert!(flush.flush(vec![f.clone()]).await);
        }
        drop(flush);
        // The power cut: one file never reached the disk, one is empty, one was collected, one is fine.
        std::fs::remove_file(&files[0]).unwrap();
        std::fs::write(&files[1], b"").unwrap();
        std::fs::remove_file(&files[2]).unwrap();
        // The relay alone had ended: files that are gone were collected.
        assert_eq!(
            open(root.path(), "run1").1,
            Replayed {
                restored: 0,
                journals: 1
            }
        );
        // What was being written at the end is half there.
        let log = logs(root.path()).remove(0);
        let mut f = File::options().append(true).open(&log).unwrap();
        f.write_all(&[0, 0, 1, 0, 7, 7]).unwrap();
        let gone = id(2);
        let (flush, did) = MailFlush::open_in(&root.path().join("mail"), "run2", |i| i == gone);
        assert_eq!(
            did,
            Replayed {
                restored: 2,
                journals: 1
            }
        );
        assert_eq!(std::fs::read(&files[0]).unwrap(), b"{\"n\":0}");
        assert_eq!(std::fs::read(&files[1]).unwrap(), b"{\"n\":1}");
        assert!(!files[2].exists());
        let back = std::fs::metadata(&files[0]).unwrap().modified().unwrap();
        assert!(
            time.duration_since(back).unwrap_or_default() < Duration::from_millis(2),
            "its own time"
        );
        // The old journal goes, new mail has its own, and a normal stop leaves none.
        assert!(flush.flush(vec![mail(root.path(), 9)]).await);
        assert_eq!(logs(root.path()).len(), 2);
        flush.tidy(false);
        assert_eq!(logs(root.path()).len(), 1);
        flush.tidy(true);
        assert!(logs(root.path()).is_empty());
    }

    struct NoDisk;
    impl Read for NoDisk {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("can't read"))
        }
    }

    /// Whatever is wrong with a journal, the relay starts, and mail before the damage comes back.
    #[tokio::test]
    async fn a_damaged_journal_counts_up_to_the_damage() {
        let root = tempfile::tempdir().unwrap();
        let (flush, _) = open(root.path(), "run1");
        let files: Vec<_> = (0..3).map(|n| mail(root.path(), n)).collect();
        let mut ends = Vec::new();
        for f in &files {
            assert!(flush.flush(vec![f.clone()]).await);
            ends.push(std::fs::metadata(&logs(root.path())[0]).unwrap().len() as usize);
        }
        drop(flush);
        let log = logs(root.path()).remove(0);
        let whole = std::fs::read(&log).unwrap();
        let restored = |bytes: &[u8]| {
            for f in &files {
                let _ = std::fs::remove_file(f);
            }
            std::fs::write(&log, bytes).unwrap();
            open(root.path(), "run2").1.restored
        };
        // Cut off anywhere.
        for len in 0..=whole.len() {
            let want = ends.iter().filter(|e| **e <= len).count();
            assert_eq!(restored(&whole[..len]), want, "cut at {len}");
        }
        // One byte wrong anywhere in the second mail, or nothing but zeros after the first.
        for at in ends[0]..ends[1] {
            let mut bytes = whole.clone();
            bytes[at] ^= 0x41;
            assert_eq!(restored(&bytes), 1, "byte {at}");
        }
        // The disk can't read on: not the end, so the journal must stay.
        let mut failing = std::io::Cursor::new(&whole[..ends[0]]).chain(NoDisk);
        failing.read_exact(&mut vec![0; MAGIC.len() + 5]).unwrap();
        assert!(Record::read_from(&mut failing).unwrap().is_some());
        assert!(Record::read_from(&mut failing).is_err());
        let mut zeros = whole.clone();
        zeros[ends[0]..].fill(0);
        assert_eq!(restored(&zeros), 1);
        // Not a file at all.
        std::fs::remove_file(&log).unwrap();
        std::fs::create_dir(&log).unwrap();
        let (flush, did) = open(root.path(), "run2");
        assert_eq!(did, Replayed::default());
        assert!(flush.flush(vec![mail(root.path(), 7)]).await, "new mail is taken");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn everybody_gets_an_answer() {
        let root = tempfile::tempdir().unwrap();
        let flush = Arc::new(open(root.path(), "").0);
        let tasks: Vec<_> = (0..100)
            .map(|i| {
                let (flush, file) = (flush.clone(), mail(root.path(), i));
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
        let flush = open(root.path(), "").0;
        assert!(flush.flush(Vec::new()).await);
        assert!(flush.flush(vec![root.path().join("mail/aa/gone.json")]).await);
        // The journal's folder is gone, whoever runs the test.
        let file = mail(root.path(), 1);
        let dir = root.path().join("mail.journal");
        std::fs::remove_dir(&dir).unwrap();
        assert!(!flush.flush(vec![file.clone()]).await);
        std::fs::create_dir(&dir).unwrap();
        assert!(flush.flush(vec![file]).await, "the next round isn't affected");
    }

    /// A session that ends while its round runs must not leave the others without an answer.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_sender_that_leaves_holds_nobody_up() {
        let root = tempfile::tempdir().unwrap();
        let flush = Arc::new(open(root.path(), "").0);
        for i in 0..50 {
            let (a, b) = (flush.clone(), flush.clone());
            let (fa, fb) = (mail(root.path(), i), mail(root.path(), 100 + i));
            let leaves = tokio::spawn(async move { a.flush(vec![fa]).await });
            let stays = tokio::spawn(async move { b.flush(vec![fb]).await });
            tokio::task::yield_now().await;
            leaves.abort();
            let ok = tokio::time::timeout(std::time::Duration::from_secs(10), stays).await;
            assert!(ok.expect("no answer").unwrap());
        }
    }
}
