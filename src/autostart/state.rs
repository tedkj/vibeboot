//! State files (prefs.json, seen.json, journal.json): small JSON files kept by the family's
//! prefs rules (VIBEWARE.md). Missing or garbled means defaults, but a garbled file is never
//! written over: the first save keeps it aside as `<name>.broken` (replacing an older copy;
//! VibeBackup BA-3), and the window says so (a file that turns garbled while the window is open
//! too: `take_garbled`). A file that is there but cannot be read right now is never overwritten
//! ("start blind": the changes wait in memory and the file is read again before every save). The
//! window's changes are kept as changes, not as a merged value: every write reads the file afresh
//! and puts the unwritten changes onto what it read, so another instance's changes stay, even
//! when this window started on defaults because the file could not be read then (R2-TRACE-1,
//! R2-SCAN-1). Writes happen off the UI thread, whole or not at all.
//!
//! A `locked` store (journal.json: the window and VibeBoot-cli.exe may both write it, F17) takes
//! the journal's lock across processes (`crate::store_lock`) around every read-change-write, so
//! a companion's write and this window's never interleave and a change chosen from the file (an
//! id) is chosen from the file as it is then. Lock held by another for the whole wait: nothing is
//! written and the changes wait, as for a file that cannot be read now (`change_unless_busy`
//! takes its change back instead). No lock can be made there (a read-only stick, a share): the
//! window writes as it always did. A companion writes such a file only through
//! `store_lock::update_locked`, never through this store.
//!
//! The app's `prefs` module is this one (one mechanism for every state file).

use serde::Serialize;
use serde::de::DeserializeOwned;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

/// One change of this window's to the prefs (set a field, remember an entry), applied onto the
/// newest prefs right before each write.
pub type Change<T> = Arc<dyn Fn(&mut T) + Send + Sync>;

pub struct Store<T> {
    path: PathBuf,
    /// This window's changes that are not in the file yet, oldest first.
    changes: Arc<Mutex<Vec<Change<T>>>>,
    /// This window's prefs as last loaded or written: what the changes go onto when the file is
    /// missing or garbled.
    own: Arc<Mutex<T>>,
    write: Arc<Mutex<()>>,
    /// `load` found the file garbled.
    broken: Arc<AtomicBool>,
    /// The garbled file `load` found (told at start); cleared once a good file is written.
    noted: Arc<AtomicBool>,
    /// A garbled file was kept aside and the good one not written yet.
    aside: Arc<AtomicBool>,
    /// A garbled file was kept aside and replaced that nobody has told the user about yet.
    garbled_new: Arc<AtomicBool>,
    /// `locked`: every write takes the journal's lock across processes first.
    locked: bool,
}

impl<T> Clone for Store<T> {
    fn clone(&self) -> Self {
        Store {
            path: self.path.clone(),
            changes: self.changes.clone(),
            own: self.own.clone(),
            write: self.write.clone(),
            broken: self.broken.clone(),
            noted: self.noted.clone(),
            aside: self.aside.clone(),
            garbled_new: self.garbled_new.clone(),
            locked: self.locked,
        }
    }
}

/// A lock that a panic elsewhere does not turn into a second one (the test rigs flush in Drop).
fn lock<X>(m: &Mutex<X>) -> MutexGuard<'_, X> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Where a garbled file is kept: `prefs.json.broken`.
pub fn broken_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".broken");
    path.with_file_name(name)
}

/// Defaults when the file is missing or garbled; an error when it is there but unreadable now.
pub fn read<T: DeserializeOwned + Default>(path: &Path) -> std::io::Result<T> {
    match std::fs::read_to_string(path) {
        Ok(t) => Ok(serde_json::from_str(&t).unwrap_or_default()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.kind() == std::io::ErrorKind::InvalidData => Ok(T::default()),
        Err(e) => Err(e),
    }
}

/// Whole or not at all: a crash or a power cut mid-write leaves the old file. The temp file sits
/// beside the target and is this process's own (named by its id, and made create-new), so
/// neither a second instance writing at the same moment nor a file of the user's that happens to
/// have its name is ever written into or removed: a name already taken moves on to the next.
/// It is on the disk (`sync_all`, FlushFileBuffers) before it takes the name, so a power cut
/// right after cannot leave the name on zeros (FS10), and it is removed on every error. std's
/// rename replaces with POSIX semantics on NTFS: a reader holding the file open (another
/// instance, a scanner) does not block it, where MoveFileExW is refused. The new file takes the
/// folder's attributes and ACL, as before.
pub fn write_atomic(path: &Path, body: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let pid = std::process::id();
    let mut n = 0;
    let (tmp, mut file) = loop {
        let tmp = path.with_extension(if n == 0 { format!("{pid}.tmp") } else { format!("{pid}-{n}.tmp") });
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(f) => break (tmp, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 20 => n += 1,
            Err(e) => return Err(e),
        }
    };
    let r = file.write_all(body).and_then(|_| file.sync_all());
    drop(file);
    let r = r.and_then(|_| std::fs::rename(&tmp, path));
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

impl<T: Serialize + DeserializeOwned + Default + Clone + PartialEq + Send + 'static> Store<T> {
    pub fn new(path: PathBuf) -> Store<T> {
        Store {
            path,
            changes: Default::default(),
            own: Default::default(),
            write: Default::default(),
            broken: Default::default(),
            noted: Default::default(),
            aside: Default::default(),
            garbled_new: Default::default(),
            locked: false,
        }
    }

    /// A file another process writes too (journal.json, F17): every write of this store takes the
    /// journal's lock across processes first (`store_lock::for_window`).
    pub fn locked(self) -> Store<T> {
        Store { locked: true, ..self }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The prefs, defaults when missing, garbled or unreadable now. Reads only; a garbled file
    /// is noted (`broken`) and kept aside by the first write.
    pub fn load(&self) -> T {
        let v = match self.read_now() {
            Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|_| {
                self.broken.store(true, Ordering::Relaxed);
                self.noted.store(true, Ordering::SeqCst);
                T::default()
            }),
            Err(_) => T::default(),
        };
        *lock(&self.own) = v.clone();
        v
    }

    /// The file's bytes, read without the lock. A companion puts a `locked` store's file in place
    /// through a handle that keeps the new file to itself for a moment after the rename, so a
    /// sharing violation there is read again after short pauses (about 100 ms in all) before it
    /// counts as "cannot be read now"; any other store reads once, as always.
    fn read_now(&self) -> std::io::Result<Vec<u8>> {
        let mut pauses = [2u64, 4, 8, 16, 30, 40].into_iter();
        loop {
            match std::fs::read(&self.path) {
                Err(e) if self.locked && e.raw_os_error() == Some(32) => match pauses.next() {
                    Some(ms) => std::thread::sleep(std::time::Duration::from_millis(ms)),
                    None => return Err(e),
                },
                r => return r,
            }
        }
    }

    /// Whether the file is there but cannot be read right now, with `read_now`'s retry (a
    /// companion's rename is not "cannot be read", LOCK-N-5).
    pub fn unreadable_now(&self) -> bool {
        matches!(self.read_now(), Err(e) if e.kind() != std::io::ErrorKind::NotFound)
    }

    /// `load` found the file garbled (the window tells the user).
    pub fn broken(&self) -> bool {
        self.broken.load(Ordering::Relaxed)
    }

    /// Whether a garbled file was kept aside and replaced since this was last asked (not the one
    /// `load` found at start, which the window tells by `broken`): the window says so once.
    pub fn take_garbled(&self) -> bool {
        self.garbled_new.swap(false, Ordering::SeqCst)
    }

    /// One change of this window's: kept until it is in the file, and written now (`flush`). Call
    /// it off the UI thread (it reads the file). True when every change is in the file now.
    pub fn change(&self, f: Change<T>) -> bool {
        lock(&self.changes).push(f);
        self.flush();
        self.unwritten() == 0
    }

    /// One change that must be in the file before the caller acts on what it records (a journal
    /// record "pending", F17): written now with whatever else waits. Err(Blocked): the journal's
    /// lock stayed taken (or stuck) for the whole wait, or a file not the app's sits at its name:
    /// the change is taken back out (it never lands later) and nothing was written. Otherwise as
    /// `change`: Ok(true) when every change is in the file now, Ok(false) when they wait in memory
    /// (a file that cannot be read or written now, a read-only stick).
    pub fn change_unless_busy(&self, f: Change<T>) -> Result<bool, crate::store_lock::Blocked> {
        let _w = lock(&self.write);
        lock(&self.changes).push(f.clone());
        if let Err(busy) = self.write_changes(crate::store_lock::WINDOW_WAIT) {
            lock(&self.changes).retain(|c| !Arc::ptr_eq(c, &f));
            return Err(busy);
        }
        Ok(self.unwritten() == 0)
    }

    /// Changes not in the file yet (a read-only stick keeps them all, in memory).
    pub fn unwritten(&self) -> usize {
        lock(&self.changes).len()
    }

    /// The value as this window has it: the file as last read or written, with the changes that
    /// are not in it yet (what a read-only stick or a blind start still knows).
    pub fn current(&self) -> T {
        let mut v = lock(&self.own).clone();
        for f in lock(&self.changes).iter() {
            f(&mut v);
        }
        v
    }

    /// Write the unwritten changes: read the file afresh, put every change onto it in order,
    /// write the result, and only then forget the changes. While the file cannot be read nothing
    /// is written and the changes wait for the next write (one still waiting at exit is lost:
    /// never this window's defaults over a file it could not read). A garbled file is kept aside
    /// first (never written over), and a garbled or missing one is replaced by this window's
    /// own prefs with the changes. A `locked` store does all of it holding the journal's lock;
    /// while another writer holds it (the whole wait) nothing is written and the changes wait.
    pub fn flush(&self) {
        let _w = lock(&self.write);
        let _ = self.write_changes(crate::store_lock::WINDOW_WAIT);
    }

    /// `flush` at exit: a `locked` store waits for the journal's lock at most
    /// `store_lock::EXIT_WAIT`, so the exit's two seconds still hold the other state files'
    /// writes (LOCK-N-4).
    pub fn flush_at_exit(&self) {
        let _w = lock(&self.write);
        let _ = self.write_changes(crate::store_lock::EXIT_WAIT);
    }

    /// `flush` under the write lock, waiting at most `wait` for the journal's lock. Err(Blocked)
    /// only when no lock could be held for a reason that is not lasting (`store_lock::Blocked`):
    /// every other way it ends (written, or waiting for a file that cannot be read or written now)
    /// is Ok.
    fn write_changes(&self, wait: std::time::Duration) -> Result<(), crate::store_lock::Blocked> {
        let n = lock(&self.changes).len();
        if n == 0 {
            return Ok(());
        }
        // Held until this returns: the read below, the changes and the write are one step for
        // every other writer of the file.
        let _held = if self.locked { crate::store_lock::for_window_within(&self.path, wait)? } else { None };
        let base = match std::fs::read(&self.path) {
            Ok(b) => match serde_json::from_slice::<T>(&b) {
                Ok(v) => Some(v),
                // Garbled: kept aside (replacing an older copy), never written over.
                Err(_) if std::fs::rename(&self.path, broken_path(&self.path)).is_ok() => {
                    self.aside.store(true, Ordering::SeqCst);
                    Some(lock(&self.own).clone())
                }
                Err(_) => None,
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(lock(&self.own).clone()),
            Err(_) => None,
        };
        let Some(mut v) = base else { return Ok(()) };
        let todo: Vec<Change<T>> = lock(&self.changes)[..n].to_vec();
        for f in &todo {
            f(&mut v);
        }
        let ok = serde_json::to_vec_pretty(&v).map(|b| write_atomic(&self.path, &b).is_ok()).unwrap_or(false);
        if ok {
            lock(&self.changes).drain(..n);
            *lock(&self.own) = v;
            // Kept aside and replaced: now it is true to say so (unless it is the one told at start).
            if self.aside.swap(false, Ordering::SeqCst) && !self.noted.load(Ordering::SeqCst) {
                self.garbled_new.store(true, Ordering::SeqCst);
            }
            self.noted.store(false, Ordering::SeqCst);
        }
        Ok(())
    }
}
