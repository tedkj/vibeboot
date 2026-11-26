//! The PC as VibeBoot-cli.exe's writer sees it (`apply`, `undo`): every read is the read-only
//! wrapper's (`readonly::ReadOnly`: each read of a file or folder by its name judged first, so
//! nothing off this PC or behind a link is opened), and of the inner PC's three writes exactly the
//! direct routes of ONE batch pass, nothing else:
//!
//! - a StartupApproved value under HKCU (`Run` for this user's Run values, `StartupFolder` for
//!   files in this user's Startup folder), only for a value name the batch lists, only 12 bytes
//!   (Task Manager's form, the window's switch);
//! - a scheduled task's Enabled flag, only for a task path the batch lists (this user's own tasks,
//!   the window's direct route: `changes::route`; and from an elevated shell, the tasks the
//!   window's helper would switch);
//! - from a shell the person already elevated only (`cli/elevated.rs`, the helper's own job run in
//!   that process: the writer lists these names only then): a StartupApproved value under HKLM
//!   (`Run`, `Run32`, `StartupFolder`) for a value name the batch lists, 12 bytes; a service's start
//!   type for a service name the batch lists, and that service's own VibeBoot note
//!   (`VibeBootSwitchedOff` in its key: 5 bytes, or cleared). Nothing else under HKLM, ever.
//!
//! The switch itself is the window's (`switch::apply` / `switch::undo`, each with its fresh read,
//! its checks right before the write and its read back); this wrapper is the second fence: a bug
//! upstream can never turn into a write the batch did not plan.

use crate::autostart::pc::{Account, DirItem, FileBytes, FileFacts, Lnk, Pc, RegKey, Service, ServiceList, TaskRaw};
use crate::autostart::{FileKey, Hive, SignInfo, approved};
use crate::readonly::ReadOnly;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// What every write outside the batch answers.
pub const REFUSED: &str = "the command line may not make this change";

/// What one batch may write.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Allow {
    /// HKCU StartupApproved values: the key (`Run` or `StartupFolder`) and the exact value name.
    pub approved: Vec<(approved::Sub, Vec<u16>)>,
    /// Task paths, exactly.
    pub tasks: Vec<String>,
    /// HKLM StartupApproved values (`Run`, `Run32` or `StartupFolder`) and the exact value name:
    /// listed only from an elevated shell.
    pub machine: Vec<(approved::Sub, Vec<u16>)>,
    /// Service names, exactly (their start type and their own note): listed only from an
    /// elevated shell.
    pub services: Vec<String>,
}

impl Allow {
    /// Nothing at all.
    pub fn none() -> Allow {
        Allow::default()
    }
}

/// The read-only PC with one batch's writes let through.
pub struct Direct<P> {
    ro: Arc<ReadOnly<P>>,
    allow: Allow,
}

impl<P: Pc> Direct<P> {
    pub fn new(ro: Arc<ReadOnly<P>>, allow: Allow) -> Direct<P> {
        Direct { ro, allow }
    }

    /// A StartupApproved write the batch lists, 12 bytes: under HKCU the `Run` or `StartupFolder`
    /// key exactly (any case, as the registry names keys) and a listed value name; under HKLM a
    /// listed machine-wide key and value name (an elevated shell's batch only).
    fn approved_ok(&self, hive: Hive, path: &str, name: &[u16], data: &[u8]) -> bool {
        let listed = |subs: &[(approved::Sub, Vec<u16>)], user: bool| subs.iter().any(|(sub, n)| (!user || matches!(sub, approved::Sub::Run | approved::Sub::StartupFolder)) && path.eq_ignore_ascii_case(&sub.path()) && n.as_slice() == name);
        data.len() == 12
            && match hive {
                Hive::User => listed(&self.allow.approved, true),
                Hive::Machine => listed(&self.allow.machine, false),
                Hive::Users => false,
            }
    }

    /// A listed service's own note (`services::keep_off_note` / `clear_off_note`): that service's
    /// key exactly, the note's name, its 5 bytes or none.
    fn note_ok(&self, hive: Hive, path: &str, name: &[u16], data: &[u8]) -> bool {
        let note: Vec<u16> = crate::autostart::services::OFF_NOTE.encode_utf16().collect();
        hive == Hive::Machine && name == note.as_slice() && matches!(data.len(), 0 | 5) && self.allow.services.iter().any(|s| path.eq_ignore_ascii_case(&format!(r"{}\{s}", crate::autostart::services::SERVICES_KEY)))
    }
}

/// This PC behind the real gate, with one batch's writes let through: the writer's one real PC.
pub fn system(allow: Allow) -> Direct<crate::autostart::sys::SystemPc> {
    Direct::new(Arc::new(crate::readonly::system()), allow)
}

impl<P: Pc> Pc for Direct<P> {
    fn reg_key(&self, hive: Hive, path: &str) -> Result<Option<RegKey>, String> {
        self.ro.reg_key(hive, path)
    }
    fn reg_value(&self, hive: Hive, path: &str, name: &[u16]) -> Result<Option<(u32, Vec<u8>)>, String> {
        self.ro.reg_value(hive, path, name)
    }
    fn reg_last_write(&self, hive: Hive, path: &str) -> Result<Option<u64>, String> {
        self.ro.reg_last_write(hive, path)
    }
    fn reg_set_binary(&self, hive: Hive, path: &str, name: &[u16], data: &[u8]) -> Result<(), String> {
        if !(self.approved_ok(hive, path, name, data) || self.note_ok(hive, path, name, data)) {
            return Err(REFUSED.into());
        }
        self.ro.inner().reg_set_binary(hive, path, name, data)
    }
    fn startup_folder(&self, common: bool) -> Option<PathBuf> {
        self.ro.startup_folder(common)
    }
    fn list_dir(&self, dir: &Path) -> Result<Option<Vec<DirItem>>, String> {
        self.ro.list_dir(dir)
    }
    fn lnk(&self, path: &Path) -> Result<Lnk, String> {
        self.ro.lnk(path)
    }
    fn file(&self, path: &Path) -> FileFacts {
        self.ro.file(path)
    }
    fn file_bytes(&self, path: &Path) -> Result<Option<FileBytes>, String> {
        self.ro.file_bytes(path)
    }
    fn exists(&self, path: &Path) -> bool {
        self.ro.exists(path)
    }
    fn services(&self) -> Result<ServiceList, String> {
        self.ro.services()
    }
    fn service(&self, name: &str) -> Result<Option<Service>, String> {
        self.ro.service(name)
    }
    fn set_service_start(&self, name: &str, start: u32, delayed: bool) -> Result<(), String> {
        if !self.allow.services.iter().any(|s| s == name) {
            return Err(REFUSED.into());
        }
        self.ro.inner().set_service_start(name, start, delayed)
    }
    fn tasks(&self) -> Result<(Vec<TaskRaw>, Vec<String>), String> {
        self.ro.tasks()
    }
    fn task(&self, path: &str) -> Result<Option<TaskRaw>, String> {
        self.ro.task(path)
    }
    fn set_task_enabled(&self, path: &str, on: bool) -> Result<(), String> {
        if !self.allow.tasks.iter().any(|t| t == path) {
            return Err(REFUSED.into());
        }
        self.ro.inner().set_task_enabled(path, on)
    }
    fn sign(&self, path: &Path) -> (SignInfo, Option<FileKey>) {
        self.ro.sign(path)
    }
    fn env(&self, name: &str) -> Option<String> {
        self.ro.env(name)
    }
    fn sys_dirs(&self) -> Vec<PathBuf> {
        self.ro.sys_dirs()
    }
    fn machine_guid(&self) -> Option<String> {
        self.ro.machine_guid()
    }
    fn account(&self) -> Account {
        self.ro.account()
    }
    fn now(&self) -> u64 {
        self.ro.now()
    }
    fn local_to_unix(&self, y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> Option<i64> {
        self.ro.local_to_unix(y, mo, d, h, mi, s)
    }
}
