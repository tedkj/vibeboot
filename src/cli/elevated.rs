//! VibeBoot-cli.exe's machine-wide changes, from a shell the person ALREADY elevated (LOOSEN Q5,
//! the owner's direction of 2026-11-25: what the window does through its admin helper, the
//! command line does in that shell's own process). Nothing here raises rights, starts a program or
//! reaches the helper's pipe: the token is admin already or this is never called (the writer asks
//! `Services::elevated`; unelevated, every such row stays `needs_admin`).
//!
//! The work is the helper's own, word for word: each job's items go through the helper's request
//! codec (`helper::encode_request` then `helper::decode_request`: the very checks the helper runs on
//! what it is sent, `switch::well_formed` and "a change for this job" included), and each item is
//! done by `Job::act`, the function the helper's own loop calls: `switch::apply` (its fresh read and
//! definition check right before the write), a task's switch-off recorded in the helper's
//! admin-only records (`records::keep_off`, `HKLM\SOFTWARE\VibeBoot`), a task's Undo that switches
//! it back on through `records::undo_on` (the Windows-own lock lifted only by such a record, never
//! by the journal's word). The PC it acts on is the writer's `direct::Direct` with exactly the
//! batch's names let through, so a bug upstream still cannot write anything the plan did not name.
//! The journal records are written by the writer around this, as for every change (F17).

use crate::autostart::pc::Pc;
use crate::autostart::switch::{Outcome, Request};
use crate::helper;
pub use crate::helper::{Job, MAX_ITEMS};
use std::sync::Arc;

/// The store the helper keeps its own records of task switch-offs in.
pub type Kept = Arc<dyn crate::records::Store>;

/// The real one: `HKLM\SOFTWARE\VibeBoot`, made and checked as the helper makes and checks it
/// (owner Administrators, a DACL of SYSTEM and Administrators only). A dev-hooks build keeps them
/// in memory instead: a live check never writes under HKLM (its seam refuses every machine-wide
/// write anyway).
pub fn kept() -> Kept {
    #[cfg(not(feature = "dev-hooks"))]
    let k: Kept = Arc::new(crate::records::Hklm);
    #[cfg(feature = "dev-hooks")]
    let k: Kept = Arc::new(crate::records::Memory::default());
    k
}

/// What a request the helper's codec does not take answers (none of the writer's should: its rows
/// are the window's own requests).
pub const NOT_TAKEN: &str = "not a change the administrator step takes";

/// One job's items, done as the helper does them once it has read its request: through the
/// request codec, then `Job::act` per item, in order. One outcome per item.
pub fn run(job: Job, pc: &dyn Pc, kept: &dyn crate::records::Store, reqs: &[Request]) -> Vec<Outcome> {
    let refused = || vec![Outcome::Refused(NOT_TAKEN.into()); reqs.len()];
    let Ok(bytes) = helper::encode_request(0, job, reqs) else { return refused() };
    match helper::decode_request(&bytes, job) {
        Ok((_, items)) if items.len() == reqs.len() => items.iter().map(|r| job.act(pc, kept, r)).collect(),
        _ => refused(),
    }
}

/// The SHA-256 of a plan file's exact bytes (lower-case hex): what binds it.
pub fn plan_sha(bytes: &[u8]) -> String {
    let mut h = crate::autostart::def::Sha256::new();
    h.update(bytes);
    h.finish().iter().map(|b| format!("{b:02x}")).collect()
}

/// BOOTP-N-1: an elevated `plan` with any machine-wide row binds its file in the helper's
/// admin-only store (`records::bind_plan`: the plan's id, the SHA-256 of these exact bytes, the
/// time), so no program of the account can write a plan an elevated `apply` would take.
pub fn bind_plan(kept: &Kept, plan: &str, bytes: &[u8], now: i64) -> Result<(), String> {
    crate::records::bind_plan(&**kept, plan, &plan_sha(bytes), now)
}

/// BOOTP-N-1: an elevated `apply` of a plan with any machine-wide row takes (consumes) that
/// binding, matched to the bytes it read; Err: the plan is not the one an elevated `plan` saved.
pub fn take_plan(kept: &Kept, plan: &str, bytes: &[u8], now: i64) -> Result<(), String> {
    crate::records::take_plan(&**kept, plan, &plan_sha(bytes), now)
}

/// The same match as `take_plan` with nothing consumed (`records::check_plan`): an elevated
/// `apply` asks it before it reads the PC or judges a row, so an unbound plan is `plan_unbound`
/// before any of its text could reach the document.
pub fn check_plan(kept: &Kept, plan: &str, bytes: &[u8], now: i64) -> Result<(), String> {
    crate::records::check_plan(&**kept, plan, &plan_sha(bytes), now).map(|_| ())
}

/// BOOTP-N-2: the admin-side evidence an elevated undo of a machine-wide record needs (the journal
/// is in a folder any program of the account can write: its word alone never changes anything
/// machine-wide). Only an undo that switches something back ON has any: an all-users startup
/// entry or a task, the helper's own kept record of switching that very entry off (same entry,
/// same definition, not used, within its life: `records::check_undo`); a service, VibeBoot's own
/// note in its key (HKLM, admin-only) saying it was switched to Manual from exactly the start the
/// undo puts back. Anything else (an undo that would switch a machine-wide entry off) has none.
/// Ok(Some(name)): the startup record to mark used once the undo is done.
pub fn evidence(pc: &dyn Pc, kept: &Kept, job: Job, undo: &Request, now: i64) -> Result<Option<String>, &'static str> {
    use crate::autostart::switch::Data;
    match (job, &undo.ident, &undo.new) {
        (Job::TaskUndo, _, _) => crate::records::check_undo(&**kept, undo, now).map(|_| None).map_err(|_| "no_record"),
        (Job::StartupSet, _, _) => crate::records::check_undo(&**kept, undo, now).map(|(name, _)| Some(name)).map_err(|_| "no_record"),
        (Job::ServiceStart, crate::autostart::Ident::Service { name }, Data::ServiceStart { start: 2, delayed }) if matches!(undo.old, Data::ServiceStart { start: 3, .. }) => match crate::autostart::services::switched_off_note(pc, name) {
            Some(d) if d == *delayed => Ok(None),
            _ => Err("no_record"),
        },
        _ => Err("no_record"),
    }
}

/// Mark a startup record used once its undo is done (as `records::undo_on` does a task's).
pub fn used(kept: &Kept, name: &str, now: i64) {
    if let Ok(list) = kept.list()
        && let Some((_, b)) = list.into_iter().find(|(n, _)| n == name)
        && let Some(r) = crate::records::decode(&b)
    {
        let _ = crate::records::mark_used(&**kept, name, &r, now);
    }
}

/// Now, unix seconds, as the helper's records count it.
pub fn now() -> i64 {
    crate::records::now()
}

/// The job a change of `loc` goes to (the window's queue: `Job::for_location`), or an Undo's
/// (`Job::for_undo`: a task's is the helper's task-undo).
pub fn job_for(loc: crate::autostart::Location, undo: bool) -> Option<Job> {
    if undo { Job::for_undo(loc) } else { Job::for_location(loc) }
}

/// The order the window's queue runs its jobs in (`changes::Queue::jobs`): startup entries, then
/// tasks, then services.
pub fn rank(job: Job) -> u8 {
    match job {
        Job::StartupSet => 0,
        Job::TaskSet | Job::TaskUndo => 1,
        Job::ServiceStart => 2,
        Job::ScanTasks => 3,
    }
}
