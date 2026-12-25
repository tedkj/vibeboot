//! VibeBoot-cli.exe's writer: `plan off|on <key>...`, `apply <plan id>`, `undo <batch> | --record
//! <id>` (the family's contract 2 and its writer rules). It switches this user's own entries
//! exactly as the window's switch does, and nothing else:
//!
//! - ROUTES: the window's direct routes (`changes::route` answering `Direct`: this user's Run key
//!   and Startup folder through Windows' own StartupApproved switch under HKCU, this user's own
//!   logon tasks through their Enabled flag). What the window sends to its admin helper (HKLM Run
//!   and Run32, the common Startup folder, other tasks, services) is done ONLY from a shell the
//!   person already elevated (the owner's direction of 2026-11-25), by the helper's own
//!   job run in this process (`elevated.rs`: the helper's request codec and `Job::act`, its
//!   admin-only records of task switch-offs included); unelevated it is planned as `needs_admin`
//!   and never done. The command line never raises its rights and has no route to the helper's
//!   process or pipe. The PC the writer changes is `direct::Direct`: the read-only PC with exactly
//!   one batch's switches let through.
//! - KEYS ARE ROUTES: every `<key>` selects an entry of a FRESH scan (the one `list` prints), by its
//!   exact key or by its index (`n3`) bound to the listing it came from (`--list <list id>`: the
//!   id hashes every key read, in order, keyed with this PC's and this account's ids so it says
//!   nothing about a masked name to anyone without them). Typed text never reaches a registry or
//!   task call: the switch acts on the entry's own identity as the scan read it.
//! - OFF and ON are the window's switch (window parity, the owner's direction of 2026-11-25): any
//!   entry the window lets the person switch, the command line switches the same way
//!   (`changes::route`, as the window's `flip`), the engine's own refusals kept (Windows' own
//!   entries, an unchecked signer, off-only entries). A switch-on that undoes VibeBoot's own
//!   journaled switch-off of that very entry, while it is exactly as that record left it, is made
//!   as the Journal Undo is (`basis: undo`, `switch::undo`, the record marked undone).
//! - A task is this user's own for the direct route only by its principal's SID (`own_by_sid`); one
//!   the engine calls this user's by a bare account name goes the helper's way (elevated shell).
//! - THE STATE IS BOUND: a plan saves, per row, what the row was planned on: the switch request
//!   (bound to the entry's definition, as every switch of the window is) and the live state it saw
//!   (`Live`: a Run value's type and data and its StartupApproved value; a Startup file's identity,
//!   size and time and its StartupApproved value; a task's Enabled flag and a hash of its
//!   definition). `apply` trusts nothing in the plan file: it scans afresh, plans each row again by
//!   the same rules and switches a row only when its fresh plan is the saved one and its live state
//!   is identical (else `changed`, or the rule's own word); rows are independent (`partial`).
//! - THE JOURNAL: one batch per command (`cli-<time>-<random>`), all its pending records written in
//!   ONE `store_lock::update_locked` (on disk before any change; a batch whose records cannot be
//!   written first changes nothing), the outcomes in one more. The records are the window's
//!   (`journal::Record`, with `Owner`), so the window's Undo takes a command-line batch back and
//!   `undo` takes a window session back. Pending records of programs that have ended are settled
//!   at the START of `plan`, `apply` and `undo`, in their own write, by what is there
//!   (`settle_first`, `Journal::settle_orphan` re-decided under the lock), and the journal is read
//!   again before any rule judges it.
//! - A plan is applied once: `<id>.applied` in VibeBoot's own plans folder (claimed before the
//!   journal, started before the first change, done after), `<id>.lock` held while it runs. A plan
//!   expires 24 hours after it was made; plan files go after 30 days.

use super::elevated::{self, Job};
use super::{APP, Masker, STATE_CAP, Scanned, Services, StateFile, data_word, escape_hidden, read_state, scan_pc, why_code, why_not_word, window_files};
use crate::autostart::def::{self, Def, Fresh};
use crate::autostart::journal::{self, Journal, Owner, Record, Status};
use crate::autostart::pc::Pc;
use crate::autostart::switch::{self, Request};
use crate::autostart::{Entry, FileKey, FileState, Ident, Location, approved};
use crate::changes::{self, Route};
use crate::cli_core::{self as core, Failure, J, Outcome, Usage};
use crate::cli_guard as guard;
use crate::direct::Allow;
use crate::groups::{Facts, Group};
use crate::store_lock;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The most keys one plan takes (the window's helper takes 64 items a run too): a writer is not a
/// loop tool.
pub const MAX_KEYS: usize = 64;
/// How long a plan may be applied after it was made.
const PLAN_VALID_MS: i64 = 24 * 3_600_000;
/// Plan files and their marks older than this go (by the time in their id).
const PLAN_KEEP_MS: i64 = 30 * 86_400_000;
/// The most bytes of a plan file read.
const PLAN_CAP: u64 = 1 << 20;
/// The plan file's own format.
const PLAN_FORMAT: u32 = 1;
/// The longest key taken, in characters (a task's path is at most 1024 units).
const KEY_MAX: usize = 2100;
/// The words a pending record settled by the command line carries (after them, the window's).
pub const SETTLED_BY: &str = "settled by VibeBoot-cli.exe";

// ---------- the line ----------

/// An entry as given to `plan`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Given {
    /// `n<k>`: the k-th key (from 1) of the listing named by `--list`.
    Index(usize),
    Key(String),
}

/// `plan`'s line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanArgs {
    pub on: bool,
    pub keys: Vec<Given>,
    pub list: Option<String>,
    pub private: bool,
}

/// What `undo` takes back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UndoTarget {
    Batch(String),
    Record(String),
}

fn hex_n(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A plan id: 16 lowercase hex digits (checked before it goes near the file system).
pub fn is_plan_id(s: &str) -> bool {
    hex_n(s, 16, 16)
}

/// A batch id as the window's sessions (`<time>-<8 hex>`) and the command line's batches
/// (`cli-<time>-<8 hex>`) are written.
pub fn is_batch_id(s: &str) -> bool {
    let s = s.strip_prefix("cli-").unwrap_or(s);
    s.split_once('-').is_some_and(|(a, b)| hex_n(a, 1, 16) && hex_n(b, 8, 8))
}

/// A record id: the window's (`<time>-<8 hex>`) or the command line's (its batch, `-` and two
/// digits).
pub fn is_record_id(s: &str) -> bool {
    is_batch_id(s) || s.rsplit_once('-').is_some_and(|(b, n)| s.starts_with("cli-") && is_batch_id(b) && n.len() == 2 && n.bytes().all(|c| c.is_ascii_digit()))
}

/// `n<k>`, k from 1, no leading zero, at most six digits.
fn index_number(s: &str) -> Option<usize> {
    let d = s.strip_prefix('n')?;
    (!d.is_empty() && d.len() <= 6 && !d.starts_with('0') && d.bytes().all(|b| b.is_ascii_digit())).then(|| d.parse().ok()).flatten()
}

/// `plan`'s line as VibeBoot takes it (`prepare`): at most 64 keys, none twice, an index only with
/// `--list`, a list id of 16 hex digits.
pub fn plan_args(p: &core::Parsed) -> Result<PlanArgs, Usage> {
    let on = p.args.first().is_some_and(|d| d == "on");
    if p.args.len().saturating_sub(1) > MAX_KEYS {
        return Err(core::usage(&APP, Some("plan"), "plan takes at most 64 keys.", None));
    }
    let mut keys = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for k in 1..p.args.len() {
        let s = p.arg_str(k)?.unwrap_or_default();
        let raw = p.args.get(k).map(|a| a.as_os_str());
        if s.chars().count() > KEY_MAX {
            return Err(core::usage(&APP, Some("plan"), "A key is at most 2100 characters.", raw));
        }
        if !seen.insert(s.to_string()) {
            return Err(core::usage(&APP, Some("plan"), "A key is given twice.", raw));
        }
        keys.push(match index_number(s) {
            Some(i) => Given::Index(i),
            None => Given::Key(s.to_string()),
        });
    }
    let list = p.str("--list")?.map(str::to_string);
    if let Some(l) = &list
        && !hex_n(l, 16, 16)
    {
        return Err(core::usage(&APP, Some("plan"), "--list takes the list_id list printed (16 hex digits).", p.text("--list")));
    }
    if list.is_none() && keys.iter().any(|g| matches!(g, Given::Index(_))) {
        return Err(core::usage(&APP, Some("plan"), "An index (n1, n2, ...) goes with --list, the list_id of the listing it came from.", None));
    }
    Ok(PlanArgs { on, keys, list, private: p.flag("--private") })
}

/// `undo`'s line: a batch id or `--record` with a record id (the table makes it exactly one).
pub fn undo_target(p: &core::Parsed) -> Result<UndoTarget, Usage> {
    if let Some(b) = p.arg_str(0)? {
        if !is_batch_id(b) {
            return Err(core::usage(&APP, Some("undo"), "undo takes a batch id as apply or history printed it (like cli-6ad91c40-0a1b2c3d).", p.args.first().map(|a| a.as_os_str())));
        }
        return Ok(UndoTarget::Batch(b.to_string()));
    }
    let r = p.str("--record")?.unwrap_or_default();
    if !is_record_id(r) {
        return Err(core::usage(&APP, Some("undo"), "--record takes a record id as history printed it.", p.text("--record")));
    }
    Ok(UndoTarget::Record(r.to_string()))
}

// ---------- the listing's indexes and id ----------

/// Every key a scan read (rows without one aside), sorted and once each: what `n1`, `n2` … name.
pub fn key_order(entries: &[Entry]) -> Vec<String> {
    let mut v: Vec<String> = entries.iter().filter(|e| !e.anonymous()).map(|e| e.key.clone()).collect();
    v.sort();
    v.dedup();
    v
}

/// The index `list` prints for a key.
pub fn index_of(order: &[String], key: &str) -> Option<String> {
    order.binary_search_by(|k| k.as_str().cmp(key)).ok().map(|i| format!("n{}", i + 1))
}

/// A listing's id: the first 8 bytes of SHA-256 over every key in order, keyed with this PC's
/// MachineGuid and this account's SID (neither is ever in a document), each part with its length.
/// So two listings with the same entries have the same id, any change of a key or of the set
/// changes it, and the id cannot be used to test a guess at an account name that a key hides
/// without those two ids (no id an outside reader can tie to a masked value).
pub fn list_id(guid: &str, sid: &str, order: &[String]) -> String {
    let mut h = def::Sha256::new();
    let mut put = |b: &[u8]| {
        h.update(&(b.len() as u64).to_le_bytes());
        h.update(b);
    };
    put(b"vibeboot-list-1");
    put(guid.as_bytes());
    put(sid.as_bytes());
    for k in order {
        put(k.as_bytes());
    }
    hex(&h.finish()[..8])
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------- the live state a row is bound to ----------

/// A registry value as read: its type and its bytes (hex).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Raw {
    pub value_type: u32,
    pub bytes: String,
}

/// What a direct route's entry looked like (the state a plan row is bound to).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Live {
    /// This user's Run value: its type and data, and its StartupApproved value (None: none).
    RunValue { value_type: u32, value: String, approved: Option<Raw> },
    /// A file in this user's Startup folder: its identity (volume serial, file id), size, last
    /// write, and its StartupApproved value.
    StartupFile { serial: u64, id: String, size: u64, written: u64, approved: Option<Raw> },
    /// A task (this user's own, or from an elevated shell any the helper switches): its Enabled
    /// flag and the SHA-256 of its definition (its XML).
    Task { enabled: bool, definition: String },
    /// A service (elevated shell only): its start type, its delayed flag, and the SHA-256 of what
    /// it runs and as whom (its ImagePath and account, each with its length).
    Service { start: u32, delayed: bool, definition: String },
}

/// The entry's StartupApproved value under its own hive (HKCU for this user's, HKLM for
/// everyone's).
fn approved_raw(pc: &dyn Pc, loc: Location, name: &[u16]) -> Result<Option<Raw>, String> {
    let (hive, sub) = loc.approved().ok_or("no switch")?;
    Ok(crate::autostart::pc::value(pc, hive, &sub.path(), name)?.map(|(k, b)| Raw { value_type: k, bytes: hex(&b) }))
}

/// The live state of an entry with a switch now; None: it is gone; Err: it could not be read.
pub fn live(pc: &dyn Pc, loc: Location, ident: &Ident) -> Result<Option<Live>, String> {
    match (loc, ident) {
        (Location::RunUser | Location::RunMachine | Location::RunMachine32, Ident::Value { name }) => {
            let (hive, path) = loc.reg().ok_or("no key")?;
            let Some((kind, data)) = crate::autostart::pc::value(pc, hive, path, name)? else { return Ok(None) };
            Ok(Some(Live::RunValue { value_type: kind, value: hex(&data), approved: approved_raw(pc, loc, name)? }))
        }
        (Location::StartupUser | Location::StartupCommon, Ident::File { name, .. }) => {
            let path = switch::startup_path(pc, loc, name).ok_or("not a startup file name")?;
            let f = pc.file(&path);
            match f.state {
                FileState::Present => {}
                FileState::Missing | FileState::NoTarget => return Ok(None),
                FileState::Unknown(w) => return Err(w),
            }
            let k = f.key.filter(FileKey::usable).ok_or("its identity could not be read")?;
            Ok(Some(Live::StartupFile { serial: k.serial, id: hex(&k.id), size: k.size, written: k.written, approved: approved_raw(pc, loc, name)? }))
        }
        (Location::LogonTask, Ident::Task { path }) => Ok(pc.task(path)?.map(|t| {
            let mut h = def::Sha256::new();
            h.update(t.xml.as_bytes());
            Live::Task { enabled: t.enabled, definition: hex(&h.finish()) }
        })),
        (Location::Service, Ident::Service { name }) => Ok(pc.service(name)?.map(|s| {
            let mut h = def::Sha256::new();
            for part in [s.binary.as_bytes(), s.account.as_bytes()] {
                h.update(&(part.len() as u64).to_le_bytes());
                h.update(part);
            }
            Live::Service { start: s.start, delayed: s.delayed, definition: hex(&h.finish()) }
        })),
        _ => Err("not a route the command line switches".into()),
    }
}

// ---------- judging a row: the same rules at plan and at apply ----------

/// What a row comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RowResult {
    Change,
    Already,
    NeedsAdmin,
    NotFound,
    Refused,
}

impl RowResult {
    pub fn word(self) -> &'static str {
        match self {
            RowResult::Change => "change",
            RowResult::Already => "already",
            RowResult::NeedsAdmin => "needs_admin",
            RowResult::NotFound => "not_found",
            RowResult::Refused => "refused",
        }
    }
}

/// A row judged: what it comes to and why, and for a change the switch, the reading it is bound
/// to (the record keeps both bindings), the live state, what a switch-on rests on, and the
/// helper's job when the change is the helper's (made in-process from an elevated shell).
#[derive(Clone, Debug, PartialEq)]
pub struct Judged {
    pub result: RowResult,
    pub why: Option<&'static str>,
    pub req: Option<Request>,
    pub read: Option<Fresh>,
    pub live: Option<Live>,
    pub basis: Option<&'static str>,
    pub undo_of: Option<String>,
    pub job: Option<Job>,
}

impl Judged {
    fn no(result: RowResult, why: &'static str) -> Judged {
        Judged { result, why: Some(why), req: None, read: None, live: None, basis: None, undo_of: None, job: None }
    }
}

/// Whether a journal record names its own entry: its key is the key of its own location and
/// identity (a record whose key names one entry and whose identity another is never acted on).
pub fn sound_record(r: &Record) -> bool {
    crate::autostart::entry_key(r.location, &r.ident) == r.key
}

/// Why a record cannot be undone, as history says it (None: it can): the journal's own rule, and
/// `unsound` for a record that names one entry and changed another, which undo refuses and the
/// window shows with no Undo. One rule for history's records, its batches and its count.
pub fn why_not(j: &Journal, r: &Record) -> Option<&'static str> {
    match j.can_undo(&r.id) {
        Err(n) => Some(why_not_word(n)),
        Ok(_) if !sound_record(r) => Some("unsound"),
        Ok(_) => None,
    }
}

/// The journal record a switch-on of `e` undoes (`basis: undo`, made as the Journal Undo is), or
/// why there is none (then the switch-on is the window's plain switch): this PC's newest done record of the entry must be
/// sound and name this very entry (its location and identity, not only its key), be VibeBoot's own
/// switch-off (no undo itself), still be undoable by the journal's rule, and the entry's data now
/// must be exactly what that record wrote. Its Undo request and the reading the window's Journal
/// Undo binds (`undo_items`). A journal shared by accounts (a portable copy) is no ground at all.
fn undo_basis(e: &Entry, j: Option<&Journal>, guid: &str, shared: bool) -> Result<(String, Request, Fresh), &'static str> {
    if shared {
        return Err("shared_journal");
    }
    let Some(j) = j else { return Err("journal_unreadable") };
    let Some(r) = j.newest_first(guid).into_iter().find(|r| r.key == e.key && r.status == Status::Done) else { return Err("no_record") };
    if !sound_record(r) || r.location != e.location || r.ident != e.ident {
        return Err("unsound");
    }
    if r.undo_of.is_some() || r.new.on() != Some(false) {
        return Err("no_record");
    }
    if e.data.as_ref() != Some(&r.new) {
        return Err("not_as_left");
    }
    let req = j.undo_request(&r.id).map_err(|_| "not_undoable")?;
    let read = Fresh { def: r.def.unwrap_or(req.def), core: r.core.unwrap_or(req.def), off_only: None };
    // The whole entry as that record left it, not only its switch: an Undo is bound
    // to the definition (what it runs) the record kept, so one whose command was rewritten since
    // would be refused at apply (changed). It is the window's plain switch then.
    if changes::reading(e).map(|now| now.def) != Some(read.def) {
        return Err("not_as_left");
    }
    Ok((r.id.clone(), req, read))
}

/// Whether a task is this account's own BY ITS SID (the companion's route; the engine's
/// `scan::own_task` also takes a bare account name): its definition's principal is exactly this
/// account's SID and it does not run with the highest privileges.
pub fn own_by_sid(pc: &dyn Pc, ident: &Ident, sid: &str) -> bool {
    let Ident::Task { path } = ident else { return false };
    let Ok(Some(t)) = pc.task(path) else { return false };
    let Ok(d) = crate::autostart::taskxml::parse(&t.xml) else { return false };
    !sid.trim().is_empty() && d.user.as_deref().is_some_and(|u| u.trim().eq_ignore_ascii_case(sid.trim())) && !d.run_level.as_deref().is_some_and(|l| l.eq_ignore_ascii_case("HighestAvailable"))
}

/// What judging a row needs beside the row: the PC it reads, now (FILETIME, for Task Manager's
/// bytes), the journal as it stands after this command settled its orphans (None: it cannot be
/// read, so no switch-on is made as an undo), this PC's MachineGuid, this account's SID, whether
/// the journal is shared by accounts (a portable copy), and whether the shell is elevated (the
/// helper's routes are done in-process then, else `needs_admin`).
#[derive(Clone, Copy)]
pub struct Rules<'a> {
    pub pc: &'a dyn Pc,
    pub now_ft: u64,
    pub journal: Option<&'a Journal>,
    pub guid: &'a str,
    pub sid: &'a str,
    pub shared: bool,
    pub elevated: bool,
}

/// One row by the rules (the same at plan and at apply): already that way; no route (the window's
/// reason); the window's direct route (a task counts as this user's own only by its principal's
/// SID), a switch-on made as the undo of VibeBoot's own switch-off when there is one
/// (`undo_basis`), else as the window's plain switch; the helper's routes (`needs_admin`
/// unelevated; from an elevated shell the helper's job, a service switched back on to what the
/// journal or its own note recorded, as the window's `flip`); then the live state it is bound to.
pub fn judge(rules: &Rules, e: &Entry, f: &Facts, on: bool) -> Judged {
    let Rules { pc, now_ft, journal: j, guid, sid, shared, elevated } = *rules;
    if e.anonymous() {
        return Judged::no(RowResult::Refused, "no_switch");
    }
    if e.switch.on() == Some(on) {
        return Judged::no(RowResult::Already, "already");
    }
    let (req, job) = match changes::route(e, f, on, now_ft) {
        Route::Admin(job, req) => (req, Some(job)),
        Route::Not(_) => {
            let why = super::no_route_why(e, f, on);
            return Judged::no(if why == "already" { RowResult::Already } else { RowResult::Refused }, why);
        }
        Route::Direct(req) => {
            // The window's direct routes; this user's own task by its SID only. A task the engine
            // calls this user's by a bare account name is the helper's (`task-set`) here.
            let own_task = e.location == Location::LogonTask && e.task.as_ref().is_some_and(|t| t.own) && own_by_sid(pc, &e.ident, sid);
            let direct = matches!(e.location, Location::RunUser | Location::StartupUser) || own_task;
            (req, if direct { None } else { elevated::job_for(e.location, false) })
        }
    };
    if job.is_some() && !elevated {
        return Judged::no(RowResult::NeedsAdmin, "needs_admin");
    }
    if req.def == switch::UNBOUND {
        return Judged::no(RowResult::Refused, "not_read_in_time");
    }
    let Some(reading) = changes::reading(e) else { return Judged::no(RowResult::Refused, "unreadable") };
    let (req, read, basis, undo_of) = match (on, job) {
        // The direct route's switch-on: the undo of VibeBoot's own switch-off when there is one.
        (true, None) => match undo_basis(e, j, guid, shared) {
            Ok((id, ureq, uread)) => (ureq, uread, Some("undo"), Some(id)),
            Err(_) => (req, reading, None, None),
        },
        // A service switched back on goes back to what the journal recorded (its delayed flag
        // included), else to what VibeBoot's note in its key says: the window's `flip`.
        (true, Some(_)) => {
            let mut req = req;
            if let switch::Data::ServiceStart { start: 2, .. } = req.new {
                if let Some(back) = j.and_then(|j| j.recorded_before(guid, &e.key, &req.old)) {
                    req.new = back;
                } else if let Some(delayed) = e.service.as_ref().and_then(|s| s.was_delayed) {
                    req.new = switch::Data::ServiceStart { start: 2, delayed };
                }
            }
            (req, reading, None, None)
        }
        (false, _) => (req, reading, None, None),
    };
    let live = match live(pc, e.location, &e.ident) {
        Ok(Some(l)) => l,
        Ok(None) => return Judged::no(RowResult::Refused, "gone"),
        Err(_) => return Judged::no(RowResult::Refused, "unreadable"),
    };
    Judged { result: RowResult::Change, why: None, req: Some(req), read: Some(read), live: Some(live), basis, undo_of, job }
}

// ---------- the plan file ----------

/// A row as the plan file keeps it: the exact key and everything apply compares.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Row {
    /// The entry's exact key; for a key not found, the text given.
    pub key: String,
    /// The index given (`n3`), if any.
    pub index: Option<String>,
    pub location: Option<Location>,
    /// The entry's cleaned name (the journal record's), when found.
    pub name: String,
    pub result: RowResult,
    pub why: Option<String>,
    pub req: Option<Request>,
    pub def: Option<Def>,
    pub core: Option<Def>,
    pub off_only: Option<String>,
    pub live: Option<Live>,
    pub basis: Option<String>,
    pub undo_of: Option<String>,
    /// The entry's switch data when planned (shown as `from` for a row that is no change).
    pub data: Option<switch::Data>,
    /// The helper's job (its name) for a change made in-process from an elevated shell; None for
    /// the window's direct route (and in a plan file of an older build).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
}

/// A plan as the plans folder keeps it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PlanFile {
    pub app: String,
    pub format: u32,
    pub id: String,
    /// Made, ms since 1970.
    pub made_ms: i64,
    /// The MachineGuid and the account's SID it was made on and for.
    pub pc: String,
    pub account: String,
    pub on: bool,
    pub list: Option<String>,
    pub rows: Vec<Row>,
}

/// A plan file as this build writes it: its own id, at most 64 rows, every change row whole (its
/// switch well formed, at its location, with its bindings and its live state), every location a
/// direct route's for a change, or the helper's job for that location (an elevated shell's plan),
/// and every row's why one of `ITEM_WHY_VALUES` (a code, never text).
/// Anything else is not taken. (Apply judges every row again anyway: an elevated row of a plan
/// applied unelevated is `needs_admin`.)
fn sound(p: &PlanFile, id: &str) -> bool {
    p.app == APP.name
        && p.format == PLAN_FORMAT
        && p.id == id
        && plan_time(id) == Some(p.made_ms)
        && p.rows.len() <= MAX_KEYS
        // A row's why is one of the declared codes, never text (it is shown as it is).
        && p.rows.iter().all(|r| r.why.as_deref().is_none_or(|w| super::ITEM_WHY_VALUES.contains(&w)))
        && p.rows.iter().all(|r| {
            let place = |l: Location| match r.job.as_deref() {
                None => matches!(l, Location::RunUser | Location::StartupUser | Location::LogonTask),
                Some(name) => Job::from_name(name).is_some_and(|j| elevated::job_for(l, false) == Some(j)),
            };
            r.result != RowResult::Change || matches!((&r.req, r.location, &r.def, &r.core, &r.live), (Some(q), Some(l), Some(_), Some(_), Some(_)) if q.location == l && switch::well_formed(q).is_ok() && place(l))
        })
}

/// The time a plan id was made at (ms since 1970): its first 11 hex digits.
fn plan_time(id: &str) -> Option<i64> {
    i64::from_str_radix(id.get(..11)?, 16).ok()
}

fn random32() -> u32 {
    use windows_sys::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};
    let mut b = [0u8; 4];
    // SAFETY: a 4-byte buffer and its length; the system's preferred generator, no handle.
    let ok = unsafe { BCryptGenRandom(std::ptr::null_mut(), b.as_mut_ptr(), 4, BCRYPT_USE_SYSTEM_PREFERRED_RNG) } == 0;
    if ok {
        u32::from_le_bytes(b)
    } else {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
        t ^ Owner::me().map_or(0, |o| o.pid)
    }
}

/// A new plan id: the time (ms, 11 hex digits) and 5 random hex digits.
fn new_plan_id(now_ms: i64) -> String {
    format!("{:011x}{:05x}", now_ms.max(0), random32() & 0xF_FFFF)
}

/// A new batch id, as the window's session ids (`<unix seconds>-<8 hex>`) with `cli-` before.
fn new_batch_id(now_s: i64) -> String {
    format!("cli-{:x}-{:08x}", now_s.max(0), random32())
}

/// The plans folder, held as itself (`own_folder`: walked from the drive down, no link taken).
fn plans_folder(svc: &Services, make: bool) -> Result<guard::OwnFolder, guard::WalkRefusal> {
    guard::own_folder(svc.local_data(), &["plans"], make)
}

fn plans_refused(r: guard::WalkRefusal) -> Failure {
    Failure::refused("VibeBoot's plans folder could not be reached as itself, so nothing was done.", "plans_folder").with_detail(r.word())
}

/// Plan files, marks and leftover locks over 30 days old (by the time in their id), and the held
/// writer's temporary files over a day old, deleted by the folder's handle (`OwnFolder::prune`:
/// plain files only, each judged again through its own handle).
fn prune_plans(plans: &guard::OwnFolder, now_ms: i64) {
    let cutoff = now_ms - PLAN_KEEP_MS;
    let old = |n: &OsStr| {
        n.to_str().and_then(|n| n.strip_suffix(".json").or_else(|| n.strip_suffix(".applied")).or_else(|| n.strip_suffix(".lock"))).filter(|id| is_plan_id(id)).and_then(plan_time).is_some_and(|t| t < cutoff)
    };
    let _ = plans.prune(&old, Duration::ZERO);
    let temp = |n: &OsStr| n.to_str().is_some_and(|s| s.len() == 17 && s.starts_with('~') && s.ends_with(".tmp") && s[1..13].bytes().all(|b| b.is_ascii_hexdigit()));
    let _ = plans.prune(&temp, Duration::from_secs(86_400));
}

// ---------- shared pieces ----------

/// The window's journal as it stands (read-only, capped): Some (an empty one when there is none
/// yet), None when it is there but cannot be read as one.
fn journal_now(svc: &Services) -> Option<Journal> {
    match read_state::<Journal>(svc, &svc.local_data().join("journal.json")) {
        StateFile::Read(j) => Some(j),
        StateFile::Missing => Some(Journal::default()),
        StateFile::Unreadable => None,
    }
}

fn journal_damaged() -> Failure {
    Failure::refused("The journal cannot be read as one, so nothing was changed: the window repairs it.", "journal_damaged")
}

/// The journal could not take the batch's pending records: nothing was changed.
fn journal_refusal(r: store_lock::Refused<&'static str>) -> Failure {
    match r {
        store_lock::Refused::Busy | store_lock::Refused::Declined(_) => Failure::new("busy", "The journal is held by VibeBoot's window or another VibeBoot program, so nothing was changed; try again."),
        store_lock::Refused::Damaged => journal_damaged(),
        store_lock::Refused::Unavailable(w) | store_lock::Refused::Unreadable(w) | store_lock::Refused::Unwritten(w) => {
            Failure::refused("The journal could not take the records that are written before a change, so nothing was changed.", "journal_unwritable").with_detail(w)
        }
    }
}

/// A pending record whose program has ended (or that names none: written before owners were
/// kept): cut short, to be settled.
pub fn interrupted(r: &Record) -> bool {
    r.status == Status::Pending && r.owner.as_ref().is_none_or(Owner::gone)
}

/// Who made a batch, by its id.
pub fn by_word(session: &str) -> &'static str {
    if session.starts_with("cli-") { "command_line" } else { "window" }
}

/// This PC's pending records whose program has ended, settled by what is there now (the window's
/// rule, `journal::settle`; one that cannot be read stays pending), in one step of bounded waits.
/// `settle_orphan` decides again under the lock on the file as it is then.
fn orphans(j: &Journal, guid: &str, pc: &dyn Pc) -> Vec<Record> {
    crate::autostart::sys::step(|| {
        j.pending(guid)
            .into_iter()
            .filter(|r| interrupted(r))
            .filter_map(|r| {
                let (status, note) = journal::settle(r, switch::read(pc, r.location, &r.ident))?;
                Some(Record { status, settled: Some(note.replace("settled at start", SETTLED_BY)), owner: None, ..r.clone() })
            })
            .collect()
    })
}

/// `orphans` read through the writer's PC with no write let through (`Allow::none`).
fn orphans_now(svc: &Services, j: &Journal, guid: &str) -> Vec<Record> {
    orphans(j, guid, &*(svc.direct)(Allow::none()))
}

/// The first step of `plan`, `apply` and `undo`: this PC's pending records whose program has
/// ended are settled by what is there now, in their own write of the journal (only when there is
/// one to settle; `settle_orphan` decides again under the lock), and then the journal is read
/// again, so every rule after this (`can_undo`, the switch-on's undo basis, an undo's pending
/// check) judges the settled journal. Ok: how many were settled, and the journal as it is now
/// (None: there but not readable as one). Err: the settle could not be written (busy, not
/// writable); nothing was changed.
fn settle_first(svc: &Services, guid: &str) -> Result<(usize, Option<Journal>), Failure> {
    let Some(j) = journal_now(svc) else { return Ok((0, None)) };
    let settled = orphans_now(svc, &j, guid);
    if settled.is_empty() {
        return Ok((0, Some(j)));
    }
    let n = store_lock::update_locked::<Journal, usize, &'static str>(&svc.local_data().join("journal.json"), store_lock::COMPANION_WAIT, STATE_CAP, |j| Ok(settled.iter().filter(|s| j.settle_orphan((*s).clone(), &Owner::gone)).count()))
        .map_err(journal_refusal)?;
    Ok((n, journal_now(svc)))
}

/// One command's batch: its id, its time (unix seconds) and this PC's MachineGuid.
struct Batch<'a> {
    id: &'a str,
    now_s: i64,
    guid: &'a str,
}

impl Batch<'_> {
    /// Its `n`-th record (from 1: `<batch>-NN`), pending, owned by this process.
    fn record(&self, n: usize, key: &str, name: &str, req: &Request, read: &Fresh, undo_of: Option<String>) -> Record {
        pending(format!("{}-{n:02}", self.id), self, key, name, req, read, undo_of)
    }
}

fn pending(id: String, b: &Batch, key: &str, name: &str, req: &Request, read: &Fresh, undo_of: Option<String>) -> Record {
    Record {
        id,
        time: b.now_s,
        pc: b.guid.to_string(),
        session: b.id.to_string(),
        location: req.location,
        key: key.to_string(),
        name: name.to_string(),
        ident: req.ident.clone(),
        def: Some(read.def),
        core: Some(read.core),
        def_v: def::VERSION,
        off_only: read.off_only.clone(),
        old: req.old.clone(),
        new: req.new.clone(),
        status: Status::Pending,
        undo_of,
        settled: None,
        owner: Owner::me(),
    }
}

/// The batch's pending records in ONE write of the journal, on disk before this returns.
fn write_pending(svc: &Services, batch: &str, recs: &[Record]) -> Result<(), Failure> {
    store_lock::update_locked::<Journal, (), &'static str>(&svc.local_data().join("journal.json"), store_lock::COMPANION_WAIT, STATE_CAP, |j| {
        // A batch id is fresh (time and 32 random bits); one met again is refused, never merged.
        if j.records.iter().any(|r| r.session == batch) {
            return Err("collision");
        }
        for r in recs {
            j.upsert(r.clone());
        }
        Ok(())
    })
    .map_err(journal_refusal)
}

/// The batch's outcomes in one more write (no owner kept once a record is no longer pending).
/// False: they could not be written; the records stay pending, naming this process, and are
/// settled by what is there once it has ended.
fn write_outcomes(svc: &Services, recs: &[Record]) -> bool {
    store_lock::update_locked::<Journal, (), ()>(&svc.local_data().join("journal.json"), store_lock::COMPANION_WAIT, STATE_CAP, |j| {
        for r in recs {
            j.upsert(Record { owner: None, ..r.clone() });
        }
        Ok(())
    })
    .is_ok()
}

fn status_of(o: &switch::Outcome) -> Status {
    match o {
        switch::Outcome::Done => Status::Done,
        switch::Outcome::Refused(w) => Status::Refused(w.clone()),
        switch::Outcome::Failed(w) => Status::Failed(w.clone()),
    }
}

/// The writes one batch may make: each change's StartupApproved value or task, exactly; and only
/// for the helper's rows of an elevated shell (`machine`: their own requests, never the direct
/// ones), each HKLM StartupApproved value and service, exactly.
fn allow_of(reqs: &[&Request], machine: &[&Request]) -> Allow {
    let mut a = Allow::none();
    for r in reqs {
        match (r.location, &r.ident) {
            (Location::RunUser, Ident::Value { name }) => a.approved.push((approved::Sub::Run, name.clone())),
            (Location::StartupUser, Ident::File { name, .. }) => a.approved.push((approved::Sub::StartupFolder, name.clone())),
            (Location::LogonTask, Ident::Task { path }) => a.tasks.push(path.clone()),
            _ => {}
        }
    }
    for r in machine {
        match (r.location, &r.ident) {
            (Location::RunMachine, Ident::Value { name }) => a.machine.push((approved::Sub::Run, name.clone())),
            (Location::RunMachine32, Ident::Value { name }) => a.machine.push((approved::Sub::Run32, name.clone())),
            (Location::StartupCommon, Ident::File { name, .. }) => a.machine.push((approved::Sub::StartupFolder, name.clone())),
            (Location::Service, Ident::Service { name }) => a.services.push(name.clone()),
            (Location::LogonTask, Ident::Task { path }) => a.tasks.push(path.clone()),
            _ => {}
        }
    }
    a
}

/// The change itself, as the window makes it: a direct change as the window's `Ctx::act` (a
/// Journal Undo through `switch::undo`, any other through `switch::apply`); a helper's change is
/// never made here one by one (`act_batch` runs those by job, as the helper does).
fn act(pc: &dyn Pc, req: &Request, undo: bool) -> switch::Outcome {
    if undo { switch::for_undo(switch::undo(pc, req)) } else { switch::apply(pc, req) }
}

/// One item of a batch about to be made: its request, whether it is an Undo, and the helper's job
/// when it is the helper's (an elevated shell's row).
struct Item<'a> {
    req: &'a Request,
    undo: bool,
    job: Option<Job>,
}

/// A batch's changes made in the window's order, one outcome per item in the items' order: the
/// direct changes first, one by one (the window's `Ctx::run`), then the helper's in its job order
/// (startup entries, tasks, services: `changes::Queue::jobs`), each job's items through the
/// helper's own work (`elevated::run`: its request codec and `Job::act`, records in `kept`), an
/// Undo's outcome in an Undo's words as the window words it. `first` runs after the first change
/// (the dev pause).
fn act_batch(pc: &dyn Pc, kept: &elevated::Kept, items: &[Item], first: &dyn Fn()) -> Vec<switch::Outcome> {
    let mut out: Vec<Option<switch::Outcome>> = vec![None; items.len()];
    let mut made = 0usize;
    for (k, it) in items.iter().enumerate().filter(|(_, it)| it.job.is_none()) {
        out[k] = Some(act(pc, it.req, it.undo));
        made += 1;
        if made == 1 {
            first();
        }
    }
    let mut jobs: Vec<Job> = items.iter().filter_map(|it| it.job).collect();
    jobs.sort_by_key(|j| elevated::rank(*j));
    jobs.dedup();
    for job in jobs {
        let at: Vec<usize> = (0..items.len()).filter(|&k| items[k].job == Some(job)).collect();
        for chunk in at.chunks(elevated::MAX_ITEMS) {
            let reqs: Vec<Request> = chunk.iter().map(|&k| items[k].req.clone()).collect();
            for (&k, o) in chunk.iter().zip(elevated::run(job, pc, &**kept, &reqs)) {
                out[k] = Some(if items[k].undo { switch::for_undo(o) } else { o });
                made += 1;
                if made == 1 {
                    first();
                }
            }
        }
    }
    out.into_iter().map(|o| o.unwrap_or_else(|| switch::Outcome::Refused(elevated::NOT_TAKEN.into()))).collect()
}

/// Live checks only: stay at a step a while (`VIBEBOOT_DEV_PAUSE=pending|change`), after saying
/// so by a file in the data folder, so a script can kill the process right there. Never shipped.
#[cfg(feature = "dev-hooks")]
fn dev_pause(svc: &Services, at: &str) {
    if std::env::var("VIBEBOOT_DEV_PAUSE").as_deref() == Ok(at) {
        if let Ok(f) = guard::own_folder(svc.local_data(), &[], false) {
            let _ = f.write(&format!("dev-paused-{at}"), b"", true);
        }
        std::thread::sleep(Duration::from_secs(30));
    }
}

#[cfg(not(feature = "dev-hooks"))]
fn dev_pause(_: &Services, _: &str) {}

/// An entry's place in one scan: the entry and its facts (its signer as the scan read it).
fn facts_at(sc: &Scanned, i: usize) -> Facts {
    Facts::of(&sc.entries[i], sc.sign[i].clone(), false)
}

/// The fresh scan the writer works on (as `list`'s, with its deadline).
fn scan_now(svc: &Services, pc: &Arc<dyn Pc>, guid: &str) -> Scanned {
    let files = window_files(svc, guid, &pc.account().sid);
    scan_pc(pc.clone(), files.switched_off, Instant::now() + Duration::from_millis(svc.deadline_ms))
}

/// A key's location by its tag (`RunUser|…`).
fn location_of(key: &str) -> Option<Location> {
    let tag = key.split('|').next()?;
    Location::ALL.into_iter().find(|l| l.tag() == tag)
}

/// One item of a document: the entry masked as list masks it.
fn item_head(mk: &Masker, key: Option<&str>, name: &str, loc: Option<Location>) -> Vec<(&'static str, J)> {
    let (k, masked, escaped) = match key {
        Some(k) => {
            let (a, b, c) = mk.key(k);
            (J::from(a), J::from(b), J::from(c))
        }
        None => (J::Null, J::Bool(false), J::Bool(false)),
    };
    vec![
        ("key", k),
        ("key_masked", masked),
        ("key_escaped", escaped),
        ("name", if name.is_empty() { J::Null } else { J::from(mk.val(name, super::NAME_CAP)) }),
        ("location", J::from(loc.map(|l| l.tag()))),
        ("group", J::from(loc.map(|l| super::group_word(Group::of(l))))),
    ]
}

fn obj(pairs: Vec<(&str, J)>) -> J {
    J::obj(pairs)
}

/// How a planned change is made: `direct` (the window's own switch) or `elevated` (the window's
/// admin helper's job, done in this elevated shell's process).
fn route_word(by_job: bool) -> &'static str {
    if by_job { "elevated" } else { "direct" }
}

// ---------- plan ----------

/// What a plan row shows beside the plan file's row: the entry's command line as list shows it
/// (and whether it was cut), and why a switch-on is no undo (`not_undo`).
type RowShown = (Option<(String, bool)>, Option<&'static str>);

pub fn plan_cmd(a: &PlanArgs, svc: &Services) -> Outcome<J> {
    let pc = (svc.pc)();
    let guid = pc.machine_guid().unwrap_or_else(|| "unknown-pc".into());
    let account = pc.account();
    // Records a killed command left are settled first, so `plan on` judges the settled journal.
    // A plan changes nothing, so a journal held by the window or another VibeBoot
    // program (busy) does not refuse it: it plans on the journal as it stands and says how many
    // such records it left pending (`unsettled`; apply settles them first and judges every row
    // again).
    let (settled_n, unsettled, journal) = match settle_first(svc, &guid) {
        Ok((n, j)) => (n, 0, j),
        Err(f) if f.code == "busy" => {
            let j = journal_now(svc);
            let left = j.as_ref().map_or(0, |j| orphans_now(svc, j, &guid).len());
            (0, left, j)
        }
        Err(f) => return Outcome::fail(f),
    };
    let sc = scan_now(svc, &pc, &guid);
    let order = key_order(&sc.entries);
    if let Some(l) = &a.list
        && *l != list_id(&guid, &account.sid, &order)
    {
        return Outcome::fail(Failure::new("changed", "The entries are not exactly that listing's any more, so its indexes were not taken; nothing was planned.").with_state("list_changed"));
    }
    let now_ms = (svc.now_ms)();
    let now_ft = pc.now();
    let mut rows: Vec<Row> = Vec::new();
    // Per row, for the document only (never the plan file): the entry's command line as list
    // shows it (the same masker), and why a switch-on is not the undo of VibeBoot's own
    // switch-off when there is a record of one (`not_as_left`, its command rewritten
    // since, say), so the caller sees WHAT it switches on.
    let mk = Masker::new(a.private, &account, &(svc.profiles)(&*pc));
    let mut shown: Vec<RowShown> = Vec::new();
    let mut taken: BTreeSet<usize> = BTreeSet::new();
    for g in &a.keys {
        let (index, key) = match g {
            Given::Index(i) => (Some(format!("n{i}")), order.get(i - 1).cloned()),
            Given::Key(k) => (None, Some(k.clone())),
        };
        let at = key.as_deref().and_then(|k| sc.entries.iter().position(|e| !e.anonymous() && (e.key == k || escape_hidden(&e.key).0 == k)));
        let blank = |result, why: &str, key: String, loc| Row { key, index: index.clone(), location: loc, name: String::new(), result, why: Some(why.into()), req: None, def: None, core: None, off_only: None, live: None, basis: None, undo_of: None, data: None, job: None };
        let Some(i) = at else {
            let k = key.unwrap_or_default();
            let loc = location_of(&k);
            let why = if k.contains(crate::cli_mask::MASK) {
                "masked"
            } else if loc.is_some_and(|l| sc.late.contains(&l)) {
                "timed_out"
            } else {
                "not_found"
            };
            rows.push(blank(RowResult::NotFound, why, k, loc));
            shown.push((None, None));
            continue;
        };
        let e = &sc.entries[i];
        let command = (!e.raw.trim().is_empty()).then(|| mk.command(&e.raw));
        if !taken.insert(i) {
            rows.push(Row { name: e.name.clone(), ..blank(RowResult::Refused, "duplicate", e.key.clone(), Some(e.location)) });
            shown.push((command, None));
            continue;
        }
        let rules = Rules { pc: &*pc, now_ft, journal: journal.as_ref(), guid: &guid, sid: &account.sid, shared: svc.setup.portable.is_some(), elevated: svc.elevated == Some(true) };
        let jd = judge(&rules, e, &facts_at(&sc, i), a.on);
        let not_undo = match (&jd.result, jd.basis, jd.job) {
            (RowResult::Change, None, None) if a.on => undo_basis(e, journal.as_ref(), &guid, rules.shared).err().filter(|w| *w != "no_record"),
            _ => None,
        };
        shown.push((command, not_undo));
        rows.push(Row {
            key: e.key.clone(),
            index: index.clone(),
            location: Some(e.location),
            name: e.name.clone(),
            result: jd.result,
            why: jd.why.map(str::to_string),
            req: jd.req,
            def: jd.read.as_ref().map(|r| r.def),
            core: jd.read.as_ref().map(|r| r.core),
            off_only: jd.read.and_then(|r| r.off_only),
            live: jd.live,
            basis: jd.basis.map(str::to_string),
            undo_of: jd.undo_of,
            data: e.data.clone(),
            job: jd.job.map(|j| j.name().to_string()),
        });
    }
    // A fresh portable copy has no VibeBoot-data yet: made right before the plans folder.
    if let Err(f) = svc.data_root(true) {
        return Outcome::fail(f);
    }
    let plans = match plans_folder(svc, true) {
        Ok(p) => p,
        Err(r) => return Outcome::fail(plans_refused(r)),
    };
    prune_plans(&plans, now_ms);
    let id = new_plan_id(now_ms);
    let file = PlanFile { app: APP.name.into(), format: PLAN_FORMAT, id: id.clone(), made_ms: now_ms, pc: guid, account: account.sid.clone(), on: a.on, list: a.list.clone(), rows };
    let body = match serde_json::to_vec_pretty(&file) {
        Ok(b) if b.len() as u64 <= PLAN_CAP => b,
        _ => return Outcome::fail(Failure::new("io", "The plan could not be saved.")),
    };
    // A plan with any machine-wide row (only an elevated shell plans one) is bound in
    // the helper's admin-only store before its file is saved: the elevated apply takes only a plan
    // whose exact bytes were bound, so no program of the account can write one it would take.
    if file.rows.iter().any(|r| r.job.is_some())
        && let Err(e) = elevated::bind_plan(&(svc.kept)(), &id, &body, now_ms / 1000)
    {
        return Outcome::fail(Failure::refused("The plan's machine-wide rows could not be bound in VibeBoot's administrator-only records, so nothing was planned.", "plan_unbound").with_detail(crate::autostart::text::clean_max(&e, 200)));
    }
    // Written whole by the held folder's writer, never replacing (the id is new).
    if let Err(e) = plans.write(&format!("{id}.json"), &body, false) {
        return Outcome::fail(Failure::new("io", "The plan could not be saved.").with_path(plans.path()).with_detail(e.word()));
    }
    // The plan file's place as the data folder names it, its profile folder masked as every path.
    let shown_file = mk.text(&svc.local_data().join("plans").join(format!("{id}.json")).to_string_lossy());
    let count = |r: RowResult| file.rows.iter().filter(|x| x.result == r).count();
    let ready = !file.rows.is_empty() && file.rows.iter().all(|r| r.result == RowResult::Change);
    let items: Vec<J> = file
        .rows
        .iter()
        .zip(&shown)
        .map(|(r, (command, not_undo))| {
            let found = r.result != RowResult::NotFound;
            let mut v = vec![("index", J::from(r.index.clone()))];
            v.extend(item_head(&mk, (found || r.index.is_none()).then_some(r.key.as_str()), &r.name, r.location));
            let (from, to) = match &r.req {
                Some(q) => (Some(data_word(&q.old)), Some(data_word(&q.new))),
                None => (r.data.as_ref().map(data_word), None),
            };
            v.extend([
                ("from", J::from(from)),
                ("to", J::from(to)),
                ("result", J::from(r.result.word())),
                ("why", J::from(r.why.clone())),
                ("route", J::from((r.result == RowResult::Change).then(|| route_word(r.job.is_some())))),
                ("basis", J::from(r.basis.clone())),
                ("undo_of", J::from(r.undo_of.clone())),
                ("not_undo", J::from(*not_undo)),
                ("command", J::from(command.as_ref().map(|c| c.0.clone()))),
                ("command_cut", command.as_ref().map_or(J::Null, |c| J::Bool(c.1))),
            ]);
            obj(v)
        })
        .collect();
    let change = count(RowResult::Change);
    let n = file.rows.len();
    let mut summary = if change == n {
        format!("Planned: {change} of {n} {} to switch {}.", if n == 1 { "entry" } else { "entries" }, if a.on { "on" } else { "off" })
    } else {
        format!("Planned: {change} of {n} {} to switch {}; the rest will not be switched (see items).", if n == 1 { "entry" } else { "entries" }, if a.on { "on" } else { "off" })
    };
    summary.push_str(" Nothing was changed: apply makes the plan's changes.");
    if unsettled > 0 {
        summary.push_str(&format!(" {unsettled} journal {} a stopped VibeBoot program left pending could not be settled first (the journal was held), so the plan judged the journal as it stands; apply settles {} and judges every row again.", if unsettled == 1 { "record" } else { "records" }, if unsettled == 1 { "it" } else { "them" }));
    }
    let partial = !sc.late.is_empty() || sc.unsigned_left > 0;
    if partial {
        summary = format!("The reading stopped at its deadline, so the plan may miss entries. {summary}");
    }
    let made = svc.iso(now_ms / 1000);
    let expires = svc.iso((now_ms + PLAN_VALID_MS) / 1000);
    let mut result = J::result(
        summary,
        vec![(
            "plan",
            obj(vec![
                ("id", J::from(id.clone())),
                ("file", J::from(shown_file)),
                ("made", J::from(made)),
                ("expires", J::from(expires)),
                ("direction", J::from(if a.on { "on" } else { "off" })),
                ("ready", J::from(ready)),
                (
                    "counts",
                    obj(vec![
                        ("change", J::from(change)),
                        ("already", J::from(count(RowResult::Already))),
                        ("needs_admin", J::from(count(RowResult::NeedsAdmin))),
                        ("not_found", J::from(count(RowResult::NotFound))),
                        ("refused", J::from(count(RowResult::Refused))),
                    ]),
                ),
                ("items", J::Arr(items)),
            ]),
        )],
    );
    result.set("settled", settled_n);
    result.set("unsettled", unsettled);
    result.set("withheld", core::withheld(a.private, super::HISTORY_WITHHELD));
    if partial {
        let f = Failure::new("partial", "The reading stopped at its deadline; the plan holds what was read by then.").with_state("deadline");
        return Outcome { result: Some(result), error: Some(f) };
    }
    Outcome::ok(result)
}

// ---------- apply ----------

/// A plan's applied mark, `<id>.applied` in the plans folder: `{"state": "claimed"|"started"|
/// "done", "batch": <id>}`, written whole by the held folder's writer, with `<id>.lock` held while
/// the apply runs (a second apply of the plan meanwhile: `busy`, state running). A mark that ends
/// before anything was journaled is removed (the plan stays applicable); once its batch's pending
/// records are in the journal it stays. When a mark is there: `claimed` whose batch the journal
/// does not hold never journaled anything and is claimed again; anything else (started, done, a
/// claimed batch the journal holds, a mark that cannot be read) is a plan applied.
struct Claim {
    _lock: guard::Lock,
    plans: guard::OwnFolder,
    mark: String,
    batch: String,
    keep: bool,
}

impl Drop for Claim {
    fn drop(&mut self) {
        if !self.keep {
            let _ = guard::delete_at(self.plans.held(), OsStr::new(&self.mark));
        }
    }
}

impl Claim {
    fn set(&self, state: &str) -> Result<(), guard::AtError> {
        let body = serde_json::to_vec_pretty(&serde_json::json!({ "state": state, "batch": self.batch })).unwrap_or_default();
        self.plans.write(&self.mark, &body, true)
    }
}

fn claim(plans: guard::OwnFolder, id: &str, batch: &str, j: &Journal) -> Result<Claim, Failure> {
    let busy = || Failure::new("busy", "Another apply of this plan is running, so nothing was changed.").with_state("running");
    let lock = match plans.lock(&format!("{id}.lock")) {
        Ok(l) => l,
        Err(guard::AtError::Busy) => return Err(busy()),
        Err(e) => return Err(Failure::refused("The plan's lock file could not be taken as VibeBoot's own, so nothing was changed.", "plans_folder").with_detail(e.word())),
    };
    let mark = format!("{id}.applied");
    let fresh = match plans.read_capped(&mark, 4096) {
        Err(guard::ReadRefusal::Missing) => true,
        Ok(bytes) => {
            let v = serde_json::from_slice::<serde_json::Value>(&bytes).ok();
            let field = |k: &str| v.as_ref().and_then(|v| v.get(k)).and_then(|s| s.as_str()).map(str::to_string);
            match (field("state").as_deref(), field("batch")) {
                (Some("claimed"), Some(b)) if is_batch_id(&b) && !j.records.iter().any(|r| r.session == b) => false,
                // The mark is in a folder any program of the account can write: its batch is said
                // only when it has the form of a batch id, never as any other text.
                (_, b) => {
                    let f = Failure::refused("This plan was applied already: a plan is applied once. Make a new plan.", "done");
                    return Err(match b.filter(|b| is_batch_id(b)) {
                        Some(b) => f.with_detail(b),
                        None => f,
                    });
                }
            }
        }
        Err(_) => return Err(Failure::refused("This plan was applied already: a plan is applied once. Make a new plan.", "done")),
    };
    // Kept until written: a mark that is not this claim's is never removed.
    let mut c = Claim { _lock: lock, plans, mark, batch: batch.to_string(), keep: true };
    let body = serde_json::to_vec_pretty(&serde_json::json!({ "state": "claimed", "batch": batch })).unwrap_or_default();
    match c.plans.write(&c.mark, &body, !fresh) {
        Ok(()) => {
            c.keep = false;
            Ok(c)
        }
        Err(guard::AtError::Exists) => Err(busy()),
        Err(e) => Err(Failure::new("io", "The plan could not be marked as applied, so nothing was changed.").with_detail(e.word())),
    }
}

/// Whether a fresh judgement of a row is the saved one: both a change, the same switch (its
/// location, entry, binding, old data and direction; an Undo's and a service's exactly), the same
/// reading, the same live state, the same ground for a switch-on, the same route (direct, or the
/// same helper job).
fn same(row: &Row, fresh: &Judged) -> bool {
    let exact = row.undo_of.is_some() || row.location == Some(Location::Service);
    let reqs = match (&row.req, &fresh.req) {
        (Some(a), Some(b)) => a.location == b.location && a.ident == b.ident && a.def == b.def && a.old == b.old && a.new.on() == b.new.on() && (!exact || a.new == b.new),
        _ => false,
    };
    let read = fresh.read.as_ref().is_some_and(|r| Some(r.def) == row.def && Some(r.core) == row.core && r.off_only == row.off_only);
    let job = row.job.as_deref() == fresh.job.map(Job::name);
    row.result == RowResult::Change && fresh.result == RowResult::Change && reqs && read && row.live == fresh.live && row.basis.as_deref() == fresh.basis && row.undo_of == fresh.undo_of && job
}

/// One row of an apply or undo, as made.
struct Done {
    /// A row that was to change something (a planned change, a record to undo); else a row that
    /// changes nothing (already so, not found, the admin helper's, the window's): `unchanged`.
    change: bool,
    key: Option<String>,
    name: String,
    location: Option<Location>,
    from: Option<&'static str>,
    to: Option<&'static str>,
    done: bool,
    observed: Option<&'static str>,
    why: Option<String>,
    record: Option<String>,
    of: Option<String>,
}

/// The start type may already have changed when setting delayed start failed.
/// A refusal never reached the write, so only check attempted changes.
fn incomplete_service(pc: &dyn Pc, rec: &Record, outcome: &switch::Outcome) -> Option<&'static str> {
    if rec.location != Location::Service || !matches!(outcome, switch::Outcome::Failed(_)) {
        return None;
    }
    match switch::read(pc, rec.location, &rec.ident) {
        Ok((data, true)) => (data != rec.old).then(|| data_word(&data)),
        _ => Some("unknown"),
    }
}

fn done_json(d: &Done, mk: &Masker, undo: bool) -> J {
    let mut v = Vec::new();
    if undo {
        v.push(("record", J::from(d.of.clone())));
    }
    v.extend(item_head(mk, d.key.as_deref(), &d.name, d.location));
    if let Some(observed) = d.observed {
        v.push(("observed", J::from(observed)));
    }
    v.extend([("from", J::from(d.from)), ("to", J::from(d.to)), ("result", J::from(if d.done { "done" } else if d.change { "not_done" } else { "unchanged" })), ("why", J::from(d.why.clone())), (if undo { "undo_record" } else { "record" }, J::from(d.record.clone()))]);
    obj(v)
}

/// What a batch of changes came to: done rows first in the summary, then the change rows not
/// done, then the rows that changed nothing; the error only for change rows not done (`partial`
/// with some done; `changed` or `refused` with none). A batch with no change row at all is
/// refused by the rows' own reason.
fn finish(what: &str, rows: &[Done], outcomes_written: bool) -> (String, Option<Failure>) {
    let n_entries = |n: usize| if n == 1 { "1 entry".to_string() } else { format!("{n} entries") };
    let verb = if what == "undo" { "put back" } else { "switched" };
    let changes: Vec<&Done> = rows.iter().filter(|d| d.change).collect();
    let done = changes.iter().filter(|d| d.done).count();
    let not = changes.len() - done;
    let same = rows.len() - changes.len();
    let incomplete = changes.iter().any(|d| d.observed.is_some());
    let mut s = match (done, not) {
        (d, n) if incomplete => format!("{} {verb} in full. {} incomplete. See items for the service settings read back.", n_entries(d), n_entries(n)),
        (0, 0) => format!("Nothing was {verb}: no row was a change to make (see items)."),
        (d, 0) => format!("{} {verb}.", n_entries(d)),
        (0, n) => format!("Nothing was {verb}: {} not done (see items).", n_entries(n)),
        (d, n) => format!("{} {verb}; {} not done (see items).", n_entries(d), n_entries(n)),
    };
    if same > 0 && !changes.is_empty() {
        s.push_str(&format!(" {} unchanged (already so, or not the command line's to change).", n_entries(same)));
    }
    if !outcomes_written {
        s.push_str(" The journal could not take the outcomes: its records stay pending and are settled by what is there.");
        return (s, Some(Failure::new("partial", "The changes were made as said, but their outcomes could not be written to the journal.").with_state("outcome_unwritten")));
    }
    let judged: Vec<&Done> = if changes.is_empty() { rows.iter().collect() } else { changes.clone() };
    let err = match (done, not) {
        _ if incomplete => Some(Failure::new("partial", "A service change did not finish. See items for its current setting.")),
        (d, 0) if d > 0 => None,
        (d, _) if d > 0 => Some(Failure::new("partial", "Some changes were made and some were not (see items).")),
        _ => {
            let whys: BTreeSet<&str> = judged.iter().filter_map(|d| d.why.as_deref()).collect();
            if !whys.is_empty() && whys.iter().all(|w| matches!(*w, "changed" | "gone" | "changed_elsewhere")) {
                Some(Failure::new("changed", "Nothing was done: every row changed since (see items)."))
            } else {
                let state = match whys.iter().copied().collect::<Vec<_>>().as_slice() {
                    ["needs_admin"] => "needs_admin",
                    _ => "not_done",
                };
                Some(Failure::refused("Nothing was done (see items).", state))
            }
        }
    };
    (s, err)
}

/// `{ done, not_done, unchanged }` of a batch's rows.
fn counts_of(out: &[Done]) -> J {
    let n = |f: &dyn Fn(&Done) -> bool| J::from(out.iter().filter(|d| f(d)).count());
    obj(vec![("done", n(&|d| d.done)), ("not_done", n(&|d| d.change && !d.done)), ("unchanged", n(&|d| !d.change))])
}

/// An elevated apply's refusal of a plan whose file is not exactly the one an elevated plan bound.
fn unbound(e: &str) -> Failure {
    Failure::refused("That plan's machine-wide rows are not the ones an elevated plan bound in VibeBoot's administrator-only records (the file was changed, or never bound), so nothing was changed.", "plan_unbound").with_detail(crate::autostart::text::clean_max(e, 200))
}

pub fn apply_cmd(id: &str, private: bool, svc: &Services) -> Outcome<J> {
    let now_ms = (svc.now_ms)();
    let gone = || Failure::new("not_found", "There is no plan with that id: it was never made here, or it is older than 30 days.");
    let plans = match plans_folder(svc, false) {
        Ok(p) => p,
        Err(guard::WalkRefusal::Missing { .. }) => return Outcome::fail(gone()),
        Err(r) => return Outcome::fail(plans_refused(r)),
    };
    let bytes = match plans.read_capped(&format!("{id}.json"), PLAN_CAP) {
        Ok(b) => b,
        Err(guard::ReadRefusal::Missing) => return Outcome::fail(gone()),
        Err(r) => return Outcome::fail(Failure::refused("The plan file is not a file VibeBoot can read as its own, so nothing was changed.", "plan_damaged").with_detail(r.word())),
    };
    let plan = match serde_json::from_slice::<PlanFile>(&bytes) {
        Ok(p) if sound(&p, id) => p,
        _ => return Outcome::fail(Failure::refused("That plan is damaged or was changed by hand, so nothing was changed.", "plan_damaged")),
    };
    // The time is the plan id's own (`sound` holds the file's to it).
    let made = plan_time(id).unwrap_or(0);
    if made + PLAN_VALID_MS < now_ms || made > now_ms + 300_000 {
        return Outcome::fail(Failure::refused("That plan has expired (a plan is applied within 24 hours of being made). Make a new plan.", "expired"));
    }
    let pc = (svc.pc)();
    let guid = pc.machine_guid().unwrap_or_else(|| "unknown-pc".into());
    let account = pc.account();
    if plan.pc != guid {
        return Outcome::fail(Failure::refused("That plan was made on another PC, so nothing was changed.", "other_pc"));
    }
    if plan.account != account.sid {
        return Outcome::fail(Failure::refused("That plan was made by another account, so nothing was changed.", "other_account"));
    }
    // Records a killed command left are settled first; every rule after judges the settled journal.
    let (settled_n, j0) = match settle_first(svc, &guid) {
        Ok((n, Some(j))) => (n, j),
        Ok((_, None)) => return Outcome::fail(journal_damaged()),
        Err(f) => return Outcome::fail(f),
    };
    let now_s = now_ms / 1000;
    let batch = new_batch_id(now_s);
    let mut claim = match claim(plans, id, &batch, &j0) {
        Ok(c) => c,
        Err(f) => return Outcome::fail(f),
    };
    // A machine-wide row comes ONLY from a plan an elevated `plan` bound in the
    // helper's admin-only store, by these exact bytes (the one buffer read above); the binding is
    // taken (consumed) below, in an elevated shell, after the rows are judged again (that only
    // reads) and the batch's pending records are in the journal, before anything is changed: a
    // plan none of whose rows is still a change spends no binding, and neither does one whose
    // records the journal would not take (busy), so each stays applicable as its claim does. A plan without such
    // rows is re-judged without the elevated routes whatever the shell is, so no row of it can
    // become machine-wide.
    let bound = plan.rows.iter().any(|r| r.job.is_some());
    let elevated_rows = bound && svc.elevated == Some(true);
    // The binding is CHECKED here, before the PC is read or any row judged (nothing consumed): a
    // plan nobody bound is `plan_unbound` and none of its text reaches the document.
    if elevated_rows && let Err(e) = elevated::check_plan(&(svc.kept)(), id, &bytes, now_ms / 1000) {
        return Outcome::fail(unbound(&e));
    }
    // Every row read and planned again by the same rules, on a fresh scan.
    let sc = scan_now(svc, &pc, &guid);
    let now_ft = pc.now();
    struct Go {
        row: usize,
        req: Request,
        read: Fresh,
        /// The fresh entry's key and name: what the journal record shows.
        key: String,
        name: String,
        /// The helper's job (an elevated shell's row), None for a direct one.
        job: Option<Job>,
    }
    let mut out: Vec<Done> = Vec::new();
    let mut go: Vec<Go> = Vec::new();
    let mut slot: Vec<usize> = Vec::new();
    for (n, row) in plan.rows.iter().enumerate() {
        // Every shown field from the FRESH entry (never the plan file's text): its name, place
        // and switch; a row whose entry is not there now shows its key only.
        let at = sc.entries.iter().position(|e| !e.anonymous() && e.key == row.key);
        let fresh_e = at.map(|i| &sc.entries[i]);
        let base = Done {
            change: row.result == RowResult::Change,
            key: Some(fresh_e.map_or_else(|| row.key.clone(), |e| e.key.clone())),
            name: fresh_e.map(|e| e.name.clone()).unwrap_or_default(),
            location: fresh_e.map(|e| e.location).or(row.location),
            from: None,
            to: None,
            done: false,
            observed: None,
            why: row.why.clone(),
            record: None,
            of: None,
        };
        if row.result != RowResult::Change {
            out.push(Done { from: fresh_e.and_then(|e| e.data.as_ref()).map(data_word), ..base });
            continue;
        }
        let Some(i) = at else {
            let why = if row.location.is_some_and(|l| sc.late.contains(&l)) { "timed_out" } else { "gone" };
            out.push(Done { why: Some(why.into()), ..base });
            continue;
        };
        let e = &sc.entries[i];
        let rules = Rules { pc: &*pc, now_ft, journal: Some(&j0), guid: &guid, sid: &account.sid, shared: svc.setup.portable.is_some(), elevated: elevated_rows };
        let fresh = judge(&rules, e, &facts_at(&sc, i), plan.on);
        let q = row.req.as_ref().expect("a sound plan's change row has its switch");
        let shown = Done { from: Some(data_word(&q.old)), to: Some(data_word(&q.new)), ..base };
        if !same(row, &fresh) {
            let why = if fresh.result == RowResult::Change { "changed" } else { fresh.why.unwrap_or("changed") };
            out.push(Done { why: Some(why.into()), ..shown });
            continue;
        }
        let (Some(req), Some(read)) = (fresh.req, fresh.read) else {
            out.push(Done { why: Some("changed".into()), ..shown });
            continue;
        };
        slot.push(out.len());
        out.push(Done { why: None, ..shown });
        go.push(Go { row: n, req, read, key: e.key.clone(), name: e.name.clone(), job: fresh.job });
    }
    let mk = Masker::new(private, &account, &(svc.profiles)(&*pc));
    let mut written = true;
    if !go.is_empty() {
        // The batch's records, all in one write, on disk before any change.
        let b = Batch { id: &batch, now_s, guid: &guid };
        let recs: Vec<Record> = go.iter().enumerate().map(|(k, g)| b.record(k + 1, &g.key, &g.name, &g.req, &g.read, plan.rows[g.row].undo_of.clone())).collect();
        if let Err(f) = write_pending(svc, &batch, &recs) {
            return Outcome::fail(f);
        }
        // The binding, taken only when something is to be done and its records are in the
        // journal: a journal that is busy just now leaves the plan as it was, to be applied again.
        // Nothing is changed before it; a binding gone in between leaves the records refused.
        if elevated_rows && let Err(e) = elevated::take_plan(&(svc.kept)(), id, &bytes, now_ms / 1000) {
            let refused: Vec<Record> = recs.iter().map(|r| Record { status: Status::Refused("not made: its plan was no longer the one an elevated plan bound".into()), ..r.clone() }).collect();
            let _ = write_outcomes(svc, &refused);
            return Outcome::fail(unbound(&e));
        }
        claim.keep = true;
        if claim.set("started").is_err() {
            // Nothing was changed: the batch's records say so (refused), and the plan stays used.
            let refused: Vec<Record> = recs.iter().map(|r| Record { status: Status::Refused("not made: its plan could not be marked as started".into()), ..r.clone() }).collect();
            let _ = write_outcomes(svc, &refused);
            return Outcome::fail(Failure::new("io", "The plan could not be marked as applied, so nothing was changed."));
        }
        dev_pause(svc, "pending");
        let reqs: Vec<&Request> = go.iter().filter(|g| g.job.is_none()).map(|g| &g.req).collect();
        let machine: Vec<&Request> = go.iter().filter(|g| g.job.is_some()).map(|g| &g.req).collect();
        let direct = (svc.direct)(allow_of(&reqs, &machine));
        let todo: Vec<Item> = go.iter().map(|g| Item { req: &g.req, undo: plan.rows[g.row].undo_of.is_some(), job: g.job }).collect();
        let outcomes = act_batch(&*direct, &(svc.kept)(), &todo, &|| dev_pause(svc, "change"));
        let mut finished: Vec<Record> = Vec::new();
        for (k, (rec, o)) in recs.iter().zip(outcomes).enumerate() {
            let d = &mut out[slot[k]];
            d.record = Some(rec.id.clone());
            d.done = o == switch::Outcome::Done;
            d.observed = incomplete_service(&*direct, rec, &o);
            d.why = match &o {
                switch::Outcome::Done => None,
                switch::Outcome::Refused(w) | switch::Outcome::Failed(w) => Some(why_code(w).to_string()),
            };
            finished.push(Record { status: status_of(&o), ..rec.clone() });
        }
        written = write_outcomes(svc, &finished);
        let _ = claim.set("done");
    }
    let (summary, err) = finish("apply", &out, written);
    let counts = counts_of(&out);
    let items: Vec<J> = out.iter().map(|d| done_json(d, &mk, false)).collect();
    let mut result = J::result(summary, vec![("applied", obj(vec![("plan", J::from(id)), ("batch", J::from(if go.is_empty() { None } else { Some(batch.clone()) })), ("counts", counts), ("items", J::Arr(items))]))]);
    result.set("settled", settled_n);
    result.set("withheld", core::withheld(private, super::HISTORY_WITHHELD));
    Outcome { result: Some(result), error: err }
}

// ---------- undo ----------

pub fn undo_cmd(target: &UndoTarget, private: bool, svc: &Services) -> Outcome<J> {
    let now_ms = (svc.now_ms)();
    let now_s = now_ms / 1000;
    let pc = (svc.pc)();
    let guid = pc.machine_guid().unwrap_or_else(|| "unknown-pc".into());
    let account = pc.account();
    // Records a killed command left (an apply's, or an undo's own) are settled first, so
    // `can_undo` judges the settled journal: a batch cut short can be undone right away.
    let (settled_n, j) = match settle_first(svc, &guid) {
        Ok((n, Some(j))) => (n, j),
        Ok((_, None)) => return Outcome::fail(journal_damaged()),
        Err(f) => return Outcome::fail(f),
    };
    let (of, picked): (String, Vec<&Record>) = match target {
        UndoTarget::Batch(b) => (b.clone(), j.newest_first(&guid).into_iter().filter(|r| r.session == *b).collect()),
        UndoTarget::Record(id) => (id.clone(), j.get(id).filter(|r| r.pc == guid).into_iter().collect()),
    };
    if picked.is_empty() {
        return Outcome::fail(Failure::new("not_found", "There is no such batch or record in this PC's journal."));
    }
    let mut left: Vec<J> = Vec::new();
    let mut todo: Vec<&Record> = Vec::new();
    for r in &picked {
        match j.can_undo(&r.id) {
            Ok(_) => todo.push(r),
            Err(n) => left.push(obj(vec![("record", J::from(super::tx(&r.id, 100))), ("why_not", J::from(why_not_word(n)))])),
        }
    }
    if let UndoTarget::Record(_) = target
        && todo.is_empty()
    {
        let why = left.first().and_then(|l| l.get("why_not")).cloned().unwrap_or(J::Null);
        return Outcome::fail(Failure::refused("That record cannot be undone (its reason in items).", "not_undoable").with_items(vec![why]));
    }
    if todo.len() > MAX_KEYS {
        return Outcome::fail(Failure::refused("That batch has more than 64 changes to undo: undo them by --record, at most 64 at a time.", "too_many"));
    }
    let batch = new_batch_id(now_s);
    let elevated_shell = svc.elevated == Some(true);
    let kept = (svc.kept)();
    let mut marks: Vec<Option<String>> = Vec::new();
    let mut out: Vec<Done> = Vec::new();
    let mut go: Vec<(usize, Request, Fresh, &Record, Option<Job>)> = Vec::new();
    for r in &todo {
        let base = Done { change: true, key: Some(r.key.clone()), name: r.name.clone(), location: Some(r.location), from: Some(data_word(&r.new)), to: Some(data_word(&r.old)), done: false, observed: None, why: None, record: None, of: Some(r.id.clone()) };
        // A record whose key is not its own identity's names two entries: never acted on.
        if !sound_record(r) {
            out.push(Done { why: Some("unsound".into()), ..base });
            continue;
        }
        // The window's `undo_items`: direct for this user's own entries, else the helper's job
        // for the record's place (a task's is task-undo), done in-process from an elevated shell
        // only, else needs_admin.
        // A task's Undo is direct only for this user's own task, told by the task itself as it is
        // now (its principal's SID), whether or not it is still a startup entry. One that is gone
        // is said so here, by no route: neither needs_admin nor the administrator's evidence
        // speaks for a task that is not there. Only an elevated shell can tell: Windows may answer
        // "not found" for a task hidden from the account too, so unelevated it is needs_admin.
        let own_task = match &r.ident {
            Ident::Task { path } if r.location == Location::LogonTask => {
                if elevated_shell && matches!(pc.task(path), Ok(None)) {
                    out.push(Done { why: Some("gone".into()), ..base });
                    continue;
                }
                own_by_sid(&*pc, &r.ident, &account.sid)
            }
            _ => false,
        };
        let direct = matches!(r.location, Location::RunUser | Location::StartupUser) || own_task;
        let job = if direct { None } else { elevated::job_for(r.location, true) };
        if !direct && (job.is_none() || !elevated_shell) {
            out.push(Done { why: Some("needs_admin".into()), ..base });
            continue;
        }
        let Ok(req) = j.undo_request(&r.id) else {
            out.push(Done { why: Some("changed".into()), ..base });
            continue;
        };
        // A machine-wide undo rests on admin-side evidence, never on the journal's word
        // (any program of the account can write the journal): else no_record, nothing done.
        let mark = match job.map(|jb| elevated::evidence(&*pc, &kept, jb, &req, elevated::now())) {
            Some(Err(why)) => {
                out.push(Done { why: Some(why.into()), ..base });
                continue;
            }
            Some(Ok(m)) => m,
            None => None,
        };
        // An Undo's own record keeps the change's bindings as they were (the window's rule).
        let read = Fresh { def: r.def.unwrap_or(req.def), core: r.core.unwrap_or(req.def), off_only: None };
        go.push((out.len(), req, read, *r, job));
        marks.push(mark);
        out.push(base);
    }
    let mk = Masker::new(private, &account, &(svc.profiles)(&*pc));
    let mut written = true;
    if !go.is_empty() {
        let b = Batch { id: &batch, now_s, guid: &guid };
        let recs: Vec<Record> = go.iter().enumerate().map(|(k, (_, req, read, r, _))| b.record(k + 1, &r.key, &r.name, req, read, Some(r.id.clone()))).collect();
        if let Err(f) = write_pending(svc, &batch, &recs) {
            return Outcome::fail(f);
        }
        dev_pause(svc, "pending");
        let reqs: Vec<&Request> = go.iter().filter(|g| g.4.is_none()).map(|g| &g.1).collect();
        let machine: Vec<&Request> = go.iter().filter(|g| g.4.is_some()).map(|g| &g.1).collect();
        let direct = (svc.direct)(allow_of(&reqs, &machine));
        let todo: Vec<Item> = go.iter().map(|g| Item { req: &g.1, undo: true, job: g.4 }).collect();
        let outcomes = act_batch(&*direct, &kept, &todo, &|| dev_pause(svc, "change"));
        let mut finished: Vec<Record> = Vec::new();
        for (k, (rec, o)) in recs.iter().zip(outcomes).enumerate() {
            // A startup record the undo rested on is used once (a task's is marked by the
            // helper's own `undo_on`).
            if o == switch::Outcome::Done
                && let Some(name) = &marks[k]
            {
                elevated::used(&kept, name, elevated::now());
            }
            let slot = &go[k].0;
            let d = &mut out[*slot];
            d.record = Some(rec.id.clone());
            d.done = o == switch::Outcome::Done;
            d.observed = incomplete_service(&*direct, rec, &o);
            d.why = match &o {
                switch::Outcome::Done => None,
                switch::Outcome::Refused(w) | switch::Outcome::Failed(w) => Some(why_code(w).to_string()),
            };
            finished.push(Record { status: status_of(&o), ..rec.clone() });
        }
        written = write_outcomes(svc, &finished);
    }
    let (summary, err) = finish("undo", &out, written);
    let counts = counts_of(&out);
    let items: Vec<J> = out.iter().map(|d| done_json(d, &mk, true)).collect();
    let mut result = J::result(
        summary,
        vec![(
            "undo",
            obj(vec![("of", J::from(super::tx(&of, 100))), ("batch", J::from(if go.is_empty() { None } else { Some(batch.clone()) })), ("counts", counts), ("items", J::Arr(items)), ("left_alone", J::Arr(left))]),
        )],
    );
    result.set("settled", settled_n);
    result.set("withheld", core::withheld(private, super::HISTORY_WITHHELD));
    // Nothing undoable at all in a batch: said as nothing done.
    let err = match err {
        _ if out.is_empty() => Some(Failure::refused("Nothing in that batch can be undone (see left_alone).", "not_undoable")),
        e => e,
    };
    Outcome { result: Some(result), error: err }
}

// ---------- list --mark-seen: the look the window records ----------

/// What recording a look came to (`list --mark-seen`): recorded, or why not (a code).
pub type Look = Result<(), &'static str>;

/// Record this listing as a look at this PC, as every window scan does (`record_seen`:
/// `Seen::record`, or `record_full` when every task was read, as an elevated shell reads them):
/// every entry found and the places that answered (those that failed left out), at `now` (unix
/// seconds), by `account` (its SID: this user's own places are kept apart by account). A place
/// may have been read only in part (`seen::in_part`). Only for a listing that is complete
/// (`partial`: none); seen.json is written only under its lock across processes
/// (`store_lock::update_locked`: read afresh, changed, written whole; the window's seen store
/// takes the same lock), and a garbled one is refused, never repaired (`damaged`: the window
/// keeps it aside on its next save).
pub fn record_look(svc: &Services, guid: &str, account: &str, now: i64, entries: &[Entry], answered: &[Location], every_task: bool) -> Look {
    let keys: Vec<String> = entries.iter().filter(|e| !e.anonymous()).map(|e| e.key.clone()).collect();
    let in_part = crate::autostart::seen::in_part(answered, entries);
    let full = every_task && answered.contains(&Location::LogonTask);
    // A fresh portable copy has no VibeBoot-data yet: made first, so the lock can be taken.
    if svc.data_root(true).is_err() {
        return Err("unwritable");
    }
    store_lock::update_locked::<crate::autostart::seen::Seen, (), ()>(&svc.local_data().join("seen.json"), store_lock::COMPANION_WAIT, STATE_CAP, |s| {
        if full { s.record_full(guid, account, now, &keys, answered, &in_part) } else { s.record(guid, account, now, &keys, answered, &in_part) }
        Ok(())
    })
    .map_err(|r| match r {
        store_lock::Refused::Busy | store_lock::Refused::Declined(()) => "busy",
        store_lock::Refused::Damaged => "damaged",
        _ => "unwritable",
    })
}

// ---------- history's batches ----------

/// This PC's batches, newest first (the order of their newest record): who made each, when, how
/// many records, how many done, how many undo can still take back.
pub fn batches_json(mine: &[&Record], j: &Journal, svc: &Services) -> Vec<J> {
    let mut order: Vec<&str> = Vec::new();
    for r in mine {
        if !order.contains(&r.session.as_str()) {
            order.push(&r.session);
        }
    }
    order
        .into_iter()
        .map(|b| {
            let rs: Vec<&&Record> = mine.iter().filter(|r| r.session == b).collect();
            obj(vec![
                ("id", J::from(super::tx(b, 100))),
                ("by", J::from(by_word(b))),
                ("time", J::from(rs.first().and_then(|r| svc.iso(r.time)))),
                ("records", J::from(rs.len())),
                ("done", J::from(rs.iter().filter(|r| r.status == Status::Done).count())),
                ("can_undo", J::from(rs.iter().filter(|r| why_not(j, r).is_none()).count())),
            ])
        })
        .collect()
}

/// Where a plan's file is, for tests and the document.
#[allow(dead_code)]
pub fn plan_path(svc: &Services, id: &str) -> PathBuf {
    svc.local_data().join("plans").join(format!("{id}.json"))
}
