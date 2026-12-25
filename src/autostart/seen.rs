//! First seen: `seen.json` (a state file, `state::Store`), per PC (MachineGuid: one stick serves
//! many PCs), entry key to first and last seen. "New since the last look" marks the entries the
//! previous look at this PC did not have: the look is the newest scan of an earlier run of the
//! app (rescans in one sitting compare with the same baseline). Only locations the previous look
//! read count: an entry from a location that could not be read then is not "new" now. An entry
//! that went away and came back is new again: what counts is whether the newest read of its
//! location had it, not whether any look ever did, and its first-seen date starts over. An
//! account's own places (its Run keys, its Startup folder, its view of the tasks) are kept apart
//! by account: another account's look at the same PC says nothing about them. Pure.

use super::{DateFact, DateKind, Entry, Hive, Location};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The most entries remembered per PC (the oldest last-seen go first).
pub const MAX_ENTRIES: usize = 5_000;

/// The most PCs remembered: a stick goes from customer to customer, and each PC's
/// list is that customer's. The PCs looked at longest ago go first, told by the order of the
/// looks, never by a PC's clock (as ScamCheck's `kept::MAX_PCS`). A hundred keeps "new since
/// the last look" for return visits.
pub const MAX_PCS: usize = 100;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Seen {
    pub pcs: BTreeMap<String, PcSeen>,
    /// The PCs by their last look, the newest first, at most `MAX_PCS`. A PC it does not name
    /// (from a file written before it was kept) is older than every PC it names: such PCs go
    /// all together once it holds `MAX_PCS`, never some of them.
    pub recent: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PcSeen {
    /// Unix seconds of this PC's newest look.
    pub last_look: i64,
    /// The locations that look read (`Location::tag`).
    pub answered: Vec<String>,
    /// Entry key to (first seen, last seen), Unix seconds.
    pub entries: BTreeMap<String, (i64, i64)>,
    /// Location tag to the first look that read it (at the latest): an entry first seen after
    /// it was not there then.
    pub read_since: BTreeMap<String, i64>,
    /// Location tag to the newest look that read it: an entry last seen before it was not there
    /// then (it went away). A tag without a time (a file from before this was kept) says nothing.
    pub read_last: BTreeMap<String, i64>,
    /// The tasks the account's own view listed at a look that did not read every task: the
    /// others were seen only by looks that read every task (hidden from the account).
    pub in_view: BTreeSet<String>,
}

/// Whether a place is an account's own (`tag@SID` in this file): this user's Run keys and
/// Startup folder, its view of the tasks, and the reads of every task beside that view.
fn per_account(tag: &str) -> bool {
    tag == FULL_TASKS || Location::ALL.into_iter().any(|l| l.tag() == tag && (matches!(l, Location::StartupUser | Location::LogonTask) || l.reg().is_some_and(|(h, _)| h == Hive::User)))
}

/// A place's tag, or an entry key, as `account`'s own when the place is per account.
fn own(stored: &str, account: &str) -> String {
    let (tag, rest) = stored.split_once('|').map_or((stored, None), |(t, r)| (t, Some(r)));
    match rest {
        _ if !per_account(tag) => stored.to_string(),
        Some(r) => format!("{tag}@{account}|{r}"),
        None => format!("{tag}@{account}"),
    }
}

/// A stored tag or key as `account` reads it: its own without the account, one of no account
/// as it is, another account's None.
fn as_read(stored: &str, account: &str) -> Option<String> {
    let (tag, rest) = stored.split_once('|').map_or((stored, None), |(t, r)| (t, Some(r)));
    let tag = match tag.split_once('@') {
        Some((t, a)) if a == account => t,
        Some(_) => return None,
        None => tag,
    };
    Some(rest.map_or_else(|| tag.to_string(), |r| format!("{tag}|{r}")))
}

/// The places among `answered` that were read only in part: one with a row that could not be read
/// (a walk cut short ends in one too), and the drivers when the services' answer is missing: they
/// are one list, and what of it could not be read is said of the services alone.
pub fn in_part(answered: &[Location], entries: &[Entry]) -> Vec<Location> {
    let cut = |l: Location| (l == Location::Driver && !answered.contains(&Location::Service)) || entries.iter().any(|e| e.location == l && e.anonymous());
    answered.iter().copied().filter(|l| cut(*l)).collect()
}

impl PcSeen {
    /// Whether an entry last seen at `last` was there at the newest read of its location (the
    /// part of `key` before `|`). A task only a look that read every task lists is not in the
    /// account's own looks after it, so it is judged by those looks alone: there when last seen
    /// at or after their newest whole read, or when no such read has a time (a file from before
    /// they were kept, which says nothing, as for any place) or no such look was ever recorded
    /// (a file 0.2.5 wrote kept no view, and a window it ran as administrator recorded the
    /// hidden tasks as the view's). A task the account's own view listed is judged by that view.
    fn there(&self, key: &str, last: i64) -> bool {
        let tag = key.split('|').next().unwrap_or_default();
        if self.read_last.get(tag).is_none_or(|&read| last >= read) {
            return true;
        }
        let (place, account) = tag.split_once('@').map_or((tag, None), |(t, a)| (t, Some(a)));
        let full = account.map_or_else(|| FULL_TASKS.to_string(), |a| format!("{FULL_TASKS}@{a}"));
        place == Location::LogonTask.tag() && !self.in_view.contains(key) && self.read_last.get(&full).is_none_or(|&r| last >= r)
    }

    /// An older file's per-account places, kept with no account, become `account`'s: the
    /// account that reads them first.
    fn claim(&mut self, account: &str) {
        let old = |s: &str| per_account(s.split('|').next().unwrap_or_default());
        for k in self.entries.keys().filter(|k| old(k)).cloned().collect::<Vec<_>>() {
            if let Some(v) = self.entries.remove(&k) {
                let e = self.entries.entry(own(&k, account)).or_insert(v);
                *e = (e.0.min(v.0), e.1.max(v.1));
            }
        }
        for a in &mut self.answered {
            if old(a) {
                *a = own(a, account);
            }
        }
        self.answered.sort();
        self.answered.dedup();
        for (times, keep) in [(&mut self.read_since, i64::min as fn(i64, i64) -> i64), (&mut self.read_last, i64::max)] {
            for t in times.keys().filter(|t| old(t)).cloned().collect::<Vec<_>>() {
                if let Some(v) = times.remove(&t) {
                    let e = times.entry(own(&t, account)).or_insert(v);
                    *e = keep(*e, v);
                }
            }
        }
    }
}

/// What a scan is compared with: this PC's previous look.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Baseline {
    pub last_look: Option<i64>,
    pub known: BTreeSet<String>,
    pub answered: BTreeSet<String>,
    pub first: BTreeMap<String, i64>,
    pub read_since: BTreeMap<String, i64>,
    /// The tasks the account's own view listed at a look that did not read every task.
    pub in_view: BTreeSet<String>,
}

impl Baseline {
    /// New since the last look: there was one, it read this location, and did not have the key.
    pub fn is_new(&self, key: &str, loc: Location) -> bool {
        self.last_look.is_some() && self.answered.contains(loc.tag()) && !self.known.contains(key)
    }

    /// When the entry was first seen on this PC (None: never before).
    pub fn first_seen(&self, key: &str) -> Option<i64> {
        self.first.get(key).copied()
    }

    /// What this app's own looks say about when an entry came (for `dates::added`): Appeared
    /// when a look before the one that first saw it read its location (first seen at that look;
    /// `now` for one new at this look); KnownSince when it was there at the first look that read
    /// its location (it is at least that old, nothing more). None for an entry this PC's looks
    /// say nothing about.
    pub fn evidence(&self, key: &str, loc: Location, now: i64) -> Option<DateFact> {
        self.evidence_in(key, loc.tag(), now)
    }

    /// `evidence` for a task only a Full scan reads (one hidden from this account): judged by
    /// the Full scans' own reads (`FULL_TASKS`), not by this account's view of the tasks. The
    /// first Full scan on a PC says nothing about when such a task came: its own dates
    /// (registration, task file) do.
    pub fn evidence_hidden(&self, key: &str, now: i64) -> Option<DateFact> {
        self.evidence_in(key, FULL_TASKS, now)
    }

    /// `evidence` for a look that read every task (a Full scan's, or any made as administrator):
    /// a task the account's own view never listed is judged by `evidence_hidden`, also when an
    /// earlier look that read every task gave it a first-seen date. A task known on a PC that no
    /// such look ever read was in the view (an older file kept no view).
    pub fn evidence_every_task(&self, key: &str, loc: Location, now: i64) -> Option<DateFact> {
        let hidden = loc == Location::LogonTask && !self.in_view.contains(key) && (!self.first.contains_key(key) || self.answered.contains(FULL_TASKS));
        if hidden { self.evidence_hidden(key, now) } else { self.evidence(key, loc, now) }
    }

    fn evidence_in(&self, key: &str, tag: &str, now: i64) -> Option<DateFact> {
        match self.first.get(key) {
            Some(&first) => {
                let appeared = self.read_since.get(tag).is_some_and(|&r| r < first);
                Some(DateFact { kind: if appeared { DateKind::Appeared } else { DateKind::KnownSince }, at: first })
            }
            None => (self.last_look.is_some() && self.answered.contains(tag) && !self.known.contains(key)).then_some(DateFact { kind: DateKind::Appeared, at: now }),
        }
    }
}

/// The tag a Full scan's read of every task (hidden ones included) is recorded under, beside the
/// locations' tags.
pub const FULL_TASKS: &str = "LogonTaskFull";

impl Seen {
    /// This PC's previous look as `account` (its SID) sees it (empty for a PC never seen, or no
    /// PC id): the machine's places, and this account's own. An entry that was gone at the
    /// newest read of its location is not known: found again, it is new.
    pub fn baseline(&self, pc: &str, account: &str) -> Baseline {
        let Some(p) = self.pcs.get(pc) else { return Baseline::default() };
        let mut p = p.clone();
        p.claim(account);
        let there: Vec<(String, i64)> = p.entries.iter().filter(|(k, v)| p.there(k, v.1)).filter_map(|(k, v)| Some((as_read(k, account)?, v.0))).collect();
        Baseline {
            last_look: (p.last_look > 0).then_some(p.last_look),
            known: there.iter().map(|(k, _)| k.clone()).collect(),
            answered: p.answered.iter().filter_map(|t| as_read(t, account)).collect(),
            first: there.into_iter().collect(),
            read_since: p.read_since.iter().filter_map(|(t, &r)| Some((as_read(t, account)?, r))).collect(),
            in_view: p.in_view.iter().filter_map(|k| as_read(k, account)).collect(),
        }
    }

    /// A look at `pc` by `account` (its SID) at `now`: every entry it found, the locations it
    /// read, and those it read only in part (`in_part`: a row that could not be read, a walk
    /// cut short), which say what was there but never what went away.
    pub fn record(&mut self, pc: &str, account: &str, now: i64, found: &[String], answered: &[Location], in_part: &[Location]) {
        self.look(pc, account, now, found, answered, in_part, false);
    }

    /// `record` for a look that read every task (a Full scan, or a look made as administrator):
    /// its read of every task counts as `FULL_TASKS` too.
    pub fn record_full(&mut self, pc: &str, account: &str, now: i64, found: &[String], answered: &[Location], in_part: &[Location]) {
        self.look(pc, account, now, found, answered, in_part, true);
    }

    #[allow(clippy::too_many_arguments)]
    fn look(&mut self, pc: &str, account: &str, now: i64, found: &[String], answered: &[Location], in_part: &[Location], every_task: bool) {
        let tags = |ls: &[Location]| -> Vec<String> {
            let mut t: Vec<&str> = ls.iter().map(|l| l.tag()).collect();
            if every_task && ls.contains(&Location::LogonTask) {
                t.push(FULL_TASKS);
            }
            t.into_iter().map(|t| own(t, account)).collect()
        };
        let (answered, in_part) = (tags(answered), tags(in_part));
        let stored: Vec<String> = found.iter().map(|k| own(k, account)).collect();
        let p = self.pcs.entry(pc.to_string()).or_default();
        p.claim(account);
        let before = (p.last_look > 0).then_some(p.last_look);
        // Judged by the reads before this look: an entry that was gone and is back.
        // Borrow the original keys here so the account-specific ones can move into entries.
        let back: BTreeSet<&String> = found.iter().zip(&stored)
            .filter(|&(_, k)| p.entries.get(k).is_some_and(|v| !p.there(k, v.1)))
            .map(|(key, _)| key)
            .collect();
        for l in &answered {
            // A location an older file says was read, with no time: at the latest the last look.
            let was = if p.answered.iter().any(|a| a == l) { before.unwrap_or(now) } else { now };
            let r = p.read_since.entry(l.clone()).or_insert(was);
            *r = (*r).min(now);
            // A place read only in part does not say what went away.
            if !in_part.contains(l) {
                p.read_last.insert(l.clone(), now);
            }
        }
        p.last_look = p.last_look.max(now);
        let mut tags: BTreeSet<String> = p.answered.iter().cloned().collect();
        tags.extend(answered.iter().cloned());
        p.answered = tags.into_iter().collect();
        let task = format!("{}@", Location::LogonTask.tag());
        for (key, mut k) in found.iter().zip(stored) {
            if !every_task && k.starts_with(&task) {
                p.in_view.insert(k.clone());
            }
            // Do not keep any spare capacity from formatting an account's key.
            k.shrink_to_fit();
            let e = p.entries.entry(k).or_insert((now, now));
            // Back after being away: first seen now, not at its first life.
            e.0 = if back.contains(key) { now } else { e.0.min(now) };
            e.1 = e.1.max(now);
        }
        if p.entries.len() > MAX_ENTRIES {
            // Only the first entry to keep matters. Break ties by the stored key as before,
            // borrowing all but that one key while finding the cutoff.
            let mut by_last: Vec<_> = p.entries.iter().map(|(k, v)| (v.1, k)).collect();
            let excess = by_last.len() - MAX_ENTRIES;
            let (time, key) = *by_last.select_nth_unstable(excess).1;
            let cutoff = key.clone();
            drop(by_last);
            p.entries.retain(|k, v| (v.1, k) >= (time, &cutoff));
        }
        let entries = &p.entries;
        p.in_view.retain(|k| entries.contains_key(k));
        self.recent.retain(|x| x != pc);
        self.recent.insert(0, pc.to_string());
        self.recent.truncate(MAX_PCS);
        if self.recent.len() == MAX_PCS {
            let recent = &self.recent;
            self.pcs.retain(|k, _| recent.contains(k));
        }
    }
}
