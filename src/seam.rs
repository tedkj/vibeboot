//! Live checks only (`dev-hooks`, never in a shipped build: lib.rs declares this module under the
//! feature alone, and tests/pe.rs pins that the plain exe holds neither variable's name). A seam
//! that moves VibeBoot-cli.exe's DIRECT routes off the real startup entries, so a reviewer can run
//! the real exe end to end (`plan`, `apply`, `undo`) without touching what starts with this PC:
//!
//! - `VIBEBOOT_DEV_HKCU=<name>` (letters, digits, `_` and `-`, at most 64): every read and write of
//!   this user's Run, RunOnce and policy Run keys and of the StartupApproved keys goes to
//!   `HKCU\Software\VibeWareDev\<name>\<the same path>` instead. Windows never reads that key, so
//!   an entry planted there never starts.
//! - `VIBEBOOT_DEV_STARTUP=<folder>` (absolute): the user's Startup folder is that folder.
//!
//! With either variable set the seam is on, and then: a redirected key whose variable is missing
//! or not a plain name answers an error (never the real key); the user's Startup folder without
//! its variable is not there; scheduled tasks are not read at all (none listed, none found, so no
//! task is ever planned or switched: tasks have no live seam, only the fakes); every write that is
//! not to a redirected key is refused (a service's start type, a task's switch, anything under
//! HKLM or elsewhere in HKCU). Everything else (HKLM's Run keys, the common Startup folder, the
//! services and drivers, signatures) is read as the command line reads it anyway: read-only.

use crate::autostart::pc::{Account, DirItem, FileBytes, FileFacts, Lnk, Pc, RegKey, Service, ServiceList, TaskRaw};
use crate::autostart::{FileKey, Hive, SignInfo};
use std::path::{Path, PathBuf};

/// The variable naming the dev registry root under `HKCU\Software\VibeWareDev`.
pub const HKCU_VAR: &str = "VIBEBOOT_DEV_HKCU";
/// The variable naming the folder that stands in for the user's Startup folder.
pub const STARTUP_VAR: &str = "VIBEBOOT_DEV_STARTUP";

/// Where the redirected keys go: `Software\VibeWareDev\<name>\` and then the real path.
pub const DEV_ROOT: &str = r"Software\VibeWareDev";

/// This user's keys the seam redirects (by prefix, any case): Run (RunOnce, RunServices… start
/// with it too), the StartupApproved switches, the policy Run key.
const REDIRECTED: [&str; 3] = [r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"];

/// What every refused write and every redirected read without its root answers.
pub const REFUSED: &str = "the dev seam refuses this (VIBEBOOT_DEV_HKCU covers this user's Run and StartupApproved keys only)";

/// `P` with this user's direct routes moved to the dev root and the scratch Startup folder.
pub struct Seam<P> {
    pc: P,
    /// The dev root's name, when the variable holds a plain one.
    root: Option<String>,
    startup: Option<PathBuf>,
}

/// This PC behind the seam (when a variable is set) and the real gate, read-only: what
/// VibeBoot-cli.exe's readers read and its writer's `direct::Direct` wraps. None: no seam.
pub fn system() -> Option<crate::readonly::ReadOnly<Seam<crate::autostart::sys::SystemPc>>> {
    Seam::from_env(crate::autostart::sys::SystemPc).map(|s| crate::readonly::ReadOnly::new(s, Box::new(crate::readonly::engine_gate)))
}

/// Whether a seam variable is set without `VIBEBOOT_DEV_HOME`: then the plans and the journal
/// would be the real ones while the changes go to the dev root, so every command refuses.
pub fn without_home() -> bool {
    (std::env::var_os(HKCU_VAR).is_some() || std::env::var_os(STARTUP_VAR).is_some()) && std::env::var_os("VIBEBOOT_DEV_HOME").is_none()
}

/// A plain dev root name: 1 to 64 of `A-Z a-z 0-9 _ -`.
pub fn plain_root(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

impl<P: Pc> Seam<P> {
    /// The seam over `pc` from these values (`from_env` reads them); None when neither is set.
    pub fn with(pc: P, hkcu: Option<String>, startup: Option<PathBuf>) -> Option<Seam<P>> {
        if hkcu.is_none() && startup.is_none() {
            return None;
        }
        Some(Seam { pc, root: hkcu.filter(|r| plain_root(r)), startup: startup.filter(|p| p.is_absolute()) })
    }

    /// The seam over `pc` as the two variables say; None (no seam) when neither is set.
    pub fn from_env(pc: P) -> Option<Seam<P>> {
        let hkcu = std::env::var_os(HKCU_VAR).map(|v| v.to_string_lossy().into_owned());
        let startup = std::env::var_os(STARTUP_VAR).map(PathBuf::from);
        Seam::with(pc, hkcu, startup)
    }

    /// The PC inside (tests read the scripted PC through it).
    pub fn inner(&self) -> &P {
        &self.pc
    }

    /// Where a read or write of `path` under `hive` goes: the same path (not redirected), the
    /// path under the dev root, or the refusal (a redirected key with no plain root).
    fn place(&self, hive: Hive, path: &str) -> Result<Option<String>, String> {
        let low = path.to_ascii_lowercase();
        if hive != Hive::User || !REDIRECTED.iter().any(|r| low.starts_with(&r.to_ascii_lowercase())) {
            return Ok(None);
        }
        match &self.root {
            Some(r) => Ok(Some(format!(r"{DEV_ROOT}\{r}\{path}"))),
            None => Err(REFUSED.into()),
        }
    }
}

impl<P: Pc> Pc for Seam<P> {
    fn reg_key(&self, hive: Hive, path: &str) -> Result<Option<RegKey>, String> {
        match self.place(hive, path)? {
            Some(p) => self.pc.reg_key(hive, &p),
            None => self.pc.reg_key(hive, path),
        }
    }
    fn reg_value(&self, hive: Hive, path: &str, name: &[u16]) -> Result<Option<(u32, Vec<u8>)>, String> {
        match self.place(hive, path)? {
            Some(p) => self.pc.reg_value(hive, &p, name),
            None => self.pc.reg_value(hive, path, name),
        }
    }
    fn reg_last_write(&self, hive: Hive, path: &str) -> Result<Option<u64>, String> {
        match self.place(hive, path)? {
            Some(p) => self.pc.reg_last_write(hive, &p),
            None => self.pc.reg_last_write(hive, path),
        }
    }
    fn reg_set_binary(&self, hive: Hive, path: &str, name: &[u16], data: &[u8]) -> Result<(), String> {
        // Only a redirected key is ever written; anything else is refused before the PC inside.
        match self.place(hive, path)? {
            Some(p) => self.pc.reg_set_binary(hive, &p, name, data),
            None => Err(REFUSED.into()),
        }
    }
    fn startup_folder(&self, common: bool) -> Option<PathBuf> {
        if common { self.pc.startup_folder(true) } else { self.startup.clone() }
    }
    fn list_dir(&self, dir: &Path) -> Result<Option<Vec<DirItem>>, String> {
        self.pc.list_dir(dir)
    }
    fn lnk(&self, path: &Path) -> Result<Lnk, String> {
        self.pc.lnk(path)
    }
    fn file(&self, path: &Path) -> FileFacts {
        self.pc.file(path)
    }
    fn file_bytes(&self, path: &Path) -> Result<Option<FileBytes>, String> {
        self.pc.file_bytes(path)
    }
    fn exists(&self, path: &Path) -> bool {
        self.pc.exists(path)
    }
    fn services(&self) -> Result<ServiceList, String> {
        self.pc.services()
    }
    fn service(&self, name: &str) -> Result<Option<Service>, String> {
        self.pc.service(name)
    }
    fn set_service_start(&self, _: &str, _: u32, _: bool) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn tasks(&self) -> Result<(Vec<TaskRaw>, Vec<String>), String> {
        // No task is read under the seam: none can be planned or switched live.
        Ok((Vec::new(), Vec::new()))
    }
    fn task(&self, _: &str) -> Result<Option<TaskRaw>, String> {
        Ok(None)
    }
    fn set_task_enabled(&self, _: &str, _: bool) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn sign(&self, path: &Path) -> (SignInfo, Option<FileKey>) {
        self.pc.sign(path)
    }
    fn env(&self, name: &str) -> Option<String> {
        self.pc.env(name)
    }
    fn sys_dirs(&self) -> Vec<PathBuf> {
        self.pc.sys_dirs()
    }
    fn machine_guid(&self) -> Option<String> {
        self.pc.machine_guid()
    }
    fn account(&self) -> Account {
        self.pc.account()
    }
    fn now(&self) -> u64 {
        self.pc.now()
    }
    fn local_to_unix(&self, y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> Option<i64> {
        self.pc.local_to_unix(y, mo, d, h, mi, s)
    }
}
