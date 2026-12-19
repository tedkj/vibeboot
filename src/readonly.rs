//! The PC, read-only: every read of the scanner's `Pc` handed to the PC inside, every write
//! refused before it can reach it, and every read of a file or folder BY ITS NAME judged first
//! (`Gate`). The command line's PC (VibeBoot-cli.exe, `cli`): `list` and `history` read through
//! it alone, so nothing they call changes the PC. The inner PC's three writes (a StartupApproved
//! value, a service's start type, a task's Enabled flag) are refused here; `apply` and `undo`
//! make them only through `direct::Direct`, which lets one batch's own switches through, and the
//! admin helper's job in an elevated shell. The window never uses it. VibeScamCheck's
//! `machine/readonly.rs` is the model (the two apps share `autostart` word for word); this one
//! also judges each path before the PC inside opens it.
//!
//! The gate (`engine_gate`, the real one): a path that is not a file on a local disk of this PC
//! (`sys::not_local`: a share, WebDAV, a device or volume path, a mapped network drive, a
//! relative name) is never opened, stat'ed or version-read: Windows would contact that server
//! with this account's sign-in (`off_machine`). On a local disk, the path is walked from its
//! drive down, each step looked at as itself (`symlink_metadata`: never followed), and a step
//! that is a link of any kind (a symbolic link, a junction, a mount point) refuses the path
//! (`link`), as does a cloud file's placeholder (`online_only`: reading it downloads it) and a
//! step that cannot be looked at (`unknown_folder`). A name ending in a dot or a space is
//! refused outright (`odd_name`). The PC inside is then handed exactly the verbatim path the walk
//! judged (`Checked::as_path()`), never the text as written, so Windows normalises nothing in
//! between. So the PC inside never follows a planted link to another machine. Unlike the window,
//! a startup folder redirected to a share is not read either: the command line reads nothing off
//! this PC.

use crate::autostart::pc::{Account, DirItem, FileBytes, FileFacts, Lnk, Pc, RegKey, Service, ServiceList, TaskRaw};
use crate::autostart::{FileKey, FileState, Hive, SignInfo, Signer};
use crate::cli_guard as guard;
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

/// What every write answers.
pub const REFUSED: &str = "the command line changes nothing";

/// How a read the gate refused reads to the scanner, followed by the gate's code word (`code_of`
/// turns it back into the word).
pub const NOT_OPENED: &str = "not opened by VibeBoot's command line: ";

/// The gate's code words: why a path was not opened (the guard's path words among them).
pub const CODES: &[&str] = &["off_machine", "relative", "link", "online_only", "odd_name", "not_a_path", "device", "verbatim_share", "server_form", "unknown_server", "stream", "link_elsewhere", "unknown_folder"];

/// Judges a path before the PC inside opens it by its name: Ok with the very path the PC inside
/// is then handed (the real gate's: the verbatim form it judged, so Windows normalises nothing
/// between the look and the open), or the code word (one of `CODES`) why not.
pub type Gate = Box<dyn Fn(&Path) -> Result<PathBuf, &'static str> + Send + Sync>;

/// The refusal's text for the scanner.
pub fn not_opened(code: &str) -> String {
    format!("{NOT_OPENED}{code}")
}

/// The code word of a text `not_opened` made (anywhere in it: the scanner wraps reasons in its
/// own words), or None for any other text.
pub fn code_of(why: &str) -> Option<&'static str> {
    let at = why.find(NOT_OPENED)? + NOT_OPENED.len();
    let rest = &why[at..];
    let word: String = rest.chars().take_while(|c| c.is_ascii_lowercase() || *c == '_').collect();
    CODES.iter().copied().find(|c| *c == word)
}

/// `P`, its writes refused and its reads by name judged by `gate` first.
pub struct ReadOnly<P> {
    pc: P,
    gate: Gate,
}

impl<P: Pc> ReadOnly<P> {
    pub fn new(pc: P, gate: Gate) -> ReadOnly<P> {
        ReadOnly { pc, gate }
    }

    /// The PC inside (the tests read their scripted PC's counters through it).
    pub fn inner(&self) -> &P {
        &self.pc
    }

    /// The path the PC inside is handed for a read of `path` by its name, or the refusal's text.
    fn judged(&self, path: &Path) -> Result<PathBuf, String> {
        (self.gate)(path).map_err(not_opened)
    }
}

/// This PC, read-only, behind the real gate. The one place the command line names the real PC.
pub fn system() -> ReadOnly<crate::autostart::sys::SystemPc> {
    ReadOnly::new(crate::autostart::sys::SystemPc, Box::new(engine_gate))
}

impl<P: Pc> Pc for ReadOnly<P> {
    fn reg_key(&self, hive: Hive, path: &str) -> Result<Option<RegKey>, String> {
        self.pc.reg_key(hive, path)
    }
    fn reg_value(&self, hive: Hive, path: &str, name: &[u16]) -> Result<Option<(u32, Vec<u8>)>, String> {
        self.pc.reg_value(hive, path, name)
    }
    fn reg_last_write(&self, hive: Hive, path: &str) -> Result<Option<u64>, String> {
        self.pc.reg_last_write(hive, path)
    }
    fn reg_set_binary(&self, _: Hive, _: &str, _: &[u16], _: &[u8]) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn startup_folder(&self, common: bool) -> Option<PathBuf> {
        // Where Windows says it is (asked without touching it: KF_FLAG_DONT_VERIFY); listing it
        // is the gated read.
        self.pc.startup_folder(common)
    }
    fn list_dir(&self, dir: &Path) -> Result<Option<Vec<DirItem>>, String> {
        self.pc.list_dir(&self.judged(dir)?)
    }
    fn lnk(&self, path: &Path) -> Result<Lnk, String> {
        self.pc.lnk(&self.judged(path)?)
    }
    fn file(&self, path: &Path) -> FileFacts {
        match self.judged(path) {
            Err(why) => FileFacts { state: FileState::Unknown(why), ..FileFacts::default() },
            Ok(p) => self.pc.file(&p),
        }
    }
    fn file_bytes(&self, path: &Path) -> Result<Option<FileBytes>, String> {
        self.pc.file_bytes(&self.judged(path)?)
    }
    fn exists(&self, path: &Path) -> bool {
        // Unsure is false (the scanner's rule): a path not opened is not there for it.
        self.judged(path).is_ok_and(|p| self.pc.exists(&p))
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
        self.pc.tasks()
    }
    fn task(&self, path: &str) -> Result<Option<TaskRaw>, String> {
        self.pc.task(path)
    }
    fn set_task_enabled(&self, _: &str, _: bool) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn sign(&self, path: &Path) -> (SignInfo, Option<FileKey>) {
        match self.judged(path) {
            Err(why) => (SignInfo { signer: Signer::Unknown(why), company: None }, None),
            Ok(p) => self.pc.sign(&p),
        }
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

// ---------- the real gate ----------

/// FILE_ATTRIBUTE_OFFLINE, RECALL_ON_OPEN, RECALL_ON_DATA_ACCESS: a cloud file's placeholder (or
/// an archived file) whose open or read fetches it from elsewhere.
const ONLINE_ONLY: u32 = 0x1000 | 0x4_0000 | 0x40_0000;

/// What each step of a path walked so far turned out to be (a process-wide cache: one call's
/// paths share most of their folders).
static STEPS: Mutex<Option<HashMap<PathBuf, Option<&'static str>>>> = Mutex::new(None);

/// The real gate (see the module's head): text first (`not_local`, then the family's path rule),
/// then the walk from the drive down, nothing followed. What it hands back is the verbatim form
/// it judged (`Checked::as_path()`), and that is what the PC inside opens: Windows normalises an
/// ordinary path when it opens it (a folder name's trailing dot or space dropped), so the text as
/// written may lead elsewhere than the path judged. A name ending in a dot or a space,
/// or a `.` or `..` step, is refused outright (`odd_name`): no file Windows makes is named so.
pub fn engine_gate(path: &Path) -> Result<PathBuf, &'static str> {
    if !path.is_absolute() {
        return Err("relative");
    }
    if crate::autostart::sys::not_local(path) {
        return Err("off_machine");
    }
    // A local drive path: the path rule's text test (devices, streams), then its verbatim form.
    let c = guard::check_path(path, Path::new(r"C:\"), &guard::NoPlaces).map_err(|r| r.word())?;
    if odd(path) || odd(c.as_path()) {
        return Err("odd_name");
    }
    match walk(c.as_path(), &|p| std::fs::symlink_metadata(p).map(|m| look(&m))) {
        Some(code) => Err(code),
        None => Ok(c.as_path().to_path_buf()),
    }
}

/// Whether a path has a step Windows would change or resolve when it opens the path as text: a
/// name ending in a dot or a space (both dropped), or a `.` or `..` step.
fn odd(p: &Path) -> bool {
    p.components().any(|c| match c {
        Component::CurDir | Component::ParentDir => true,
        Component::Normal(n) => {
            let n = n.to_string_lossy();
            n.ends_with('.') || n.ends_with(' ')
        }
        Component::Prefix(_) | Component::RootDir => false,
    })
}

/// What one step is, by its own metadata (never followed): a link, a placeholder, or fine.
fn look(m: &std::fs::Metadata) -> Option<&'static str> {
    use std::os::windows::fs::MetadataExt;
    if m.file_type().is_symlink() {
        Some("link")
    } else if m.file_attributes() & ONLINE_ONLY != 0 {
        Some("online_only")
    } else {
        None
    }
}

/// Each step of `full` (a verbatim drive path) from the drive down, looked at by `at` (Ok: the
/// step's verdict; Err: it could not be looked at): the first refusal, or None. A step that is
/// not there ends the walk (nothing below it can be opened either: the PC inside says missing).
/// A step that cannot be looked at for any other reason is a refusal (`unknown_folder`): a folder
/// whose attributes this account may not read can still be passed through, and its owner can
/// arrange that on a folder of his own (two deny entries), so it may be a link.
pub fn walk(full: &Path, at: &dyn Fn(&Path) -> std::io::Result<Option<&'static str>>) -> Option<&'static str> {
    let mut cur = PathBuf::new();
    for part in full.components() {
        cur.push(part.as_os_str());
        if !matches!(part, Component::Normal(_)) {
            continue;
        }
        let known = STEPS.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|m| m.get(&cur).copied());
        let verdict = match known {
            Some(v) => v,
            None => match at(&cur) {
                Ok(v) => {
                    STEPS.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashMap::new).insert(cur.clone(), v);
                    v
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
                Err(_) => return Some("unknown_folder"),
            },
        };
        if verdict.is_some() {
            return verdict;
        }
    }
    None
}

// ---------- who is on this PC ----------

/// `ProfileList`, where Windows lists the accounts that have a profile on this PC.
pub const PROFILE_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

/// A SID of a person's account: a local or domain user (`S-1-5-21-`) or an Entra account
/// (`S-1-12-1-`); never a service, virtual or built-in account (VibeScamCheck's `person_sid`).
pub fn person_sid(sid: &str) -> bool {
    let s = sid.trim().to_ascii_uppercase();
    s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-1-")
}

/// The leaf names of the profile folders of the people Windows lists (`ProfileList`), as the
/// masker learns them: never from outside text. Read-only registry calls.
pub fn profile_folders(pc: &dyn Pc) -> Vec<String> {
    profile_folders_of(pc, subkeys(PROFILE_LIST))
}

/// `profile_folders` for these `ProfileList` subkeys (the SIDs; the tests' scripted list): only a
/// person's (`person_sid`: a virtual service account's profile folder is named after
/// the service, which masking it would hide), at most 1000.
pub fn profile_folders_of(pc: &dyn Pc, sids: Vec<String>) -> Vec<String> {
    let name: Vec<u16> = "ProfileImagePath".encode_utf16().collect();
    let mut out = Vec::new();
    for sid in sids.into_iter().filter(|s| person_sid(s)).take(1000) {
        let key = format!(r"{PROFILE_LIST}\{sid}");
        let Some(p) = pc.reg_value(Hive::Machine, &key, &name).ok().flatten().and_then(|(k, d)| crate::autostart::pc::reg_text(k, &d)) else { continue };
        let p = crate::autostart::cmdline::expand(p.trim(), &|v| pc.env(v));
        if let Some(leaf) = p.trim_end_matches(['\\', '/']).rsplit(['\\', '/']).next().filter(|l| !l.is_empty()) {
            out.push(leaf.to_string());
        }
    }
    out
}

/// The names of a key's subkeys under HKLM (64-bit view), read-only; empty when it cannot be read.
fn subkeys(path: &str) -> Vec<String> {
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE, KEY_ENUMERATE_SUB_KEYS, KEY_WOW64_64KEY, RegCloseKey, RegEnumKeyExW, RegOpenKeyExW};
    let w: Vec<u16> = path.encode_utf16().chain([0]).collect();
    let mut k: HKEY = std::ptr::null_mut();
    // SAFETY: a NUL-terminated path; the handle is ours and closed below.
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, w.as_ptr(), 0, KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY, &mut k) } != ERROR_SUCCESS {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut buf = vec![0u16; 256];
    for i in 0..1000u32 {
        let mut len = buf.len() as u32;
        // SAFETY: a name buffer and its size in units; nothing else asked for.
        let r = unsafe { RegEnumKeyExW(k, i, buf.as_mut_ptr(), &mut len, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
        match r {
            ERROR_SUCCESS => out.push(String::from_utf16_lossy(&buf[..len as usize])),
            // A subkey name over 255 units is no SID: skipped.
            ERROR_MORE_DATA => {}
            _ => break,
        }
    }
    // SAFETY: opened above, closed once.
    unsafe { RegCloseKey(k) };
    out
}
