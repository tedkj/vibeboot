//! Copy report / Save report: plain text, English, every entry (the window's filters and folds
//! aside) with its location, command, signer, dates and state; footer "VibeBoot <version>". Every
//! text from outside is cleaned (bidi and invisible characters gone).

use crate::autostart::{DateFact, Entry, FileState, Signer, Switch, dates, switch, text};
use crate::groups::{self, Facts, Group};

/// What the report says about the scan as a whole.
pub struct Head<'a> {
    pub scanned: &'a str,
    pub summary: &'a str,
    /// Locations that could not be read, as the window says them.
    pub failed: Vec<String>,
    pub notes: Vec<String>,
}

pub fn date_line(d: &DateFact, offset: &dyn Fn(i64) -> i64) -> String {
    format!("{} {}", d.kind.words(), dates::day_text(d.at + offset(d.at)))
}

pub fn signer_words(f: &Facts) -> String {
    match f.sign.as_ref().map(|s| &s.signer) {
        None => "not checked".into(),
        Some(Signer::Microsoft) => "Microsoft".into(),
        Some(Signer::SignedBy(n)) => format!("signed by {}", text::clean(n)),
        Some(Signer::NotSigned) => "not signed".into(),
        Some(Signer::Broken(w)) => format!("signature broken ({w})"),
        Some(Signer::Missing) => "file missing".into(),
        Some(Signer::Unknown(w)) => format!("unknown ({w})"),
    }
}

pub fn state_words(s: &Switch) -> String {
    match s {
        Switch::On => "on".into(),
        Switch::Off { .. } => "off".into(),
        Switch::Unknown(w) => format!("unknown: {w}"),
        Switch::Fixed(_) => "no switch".into(),
    }
}

pub fn file_words(f: &FileState) -> String {
    match f {
        FileState::Present => "there".into(),
        FileState::Missing => "missing".into(),
        FileState::Unknown(w) => format!("unknown ({w})"),
        FileState::NoTarget => "none".into(),
    }
}

/// A command line as it may leave the window (Copy report, Save report): its SHAPE by the
/// family's default-deny masker (`cli_mask::mask`: the program, option names, plain local paths
/// and small numbers kept, every other value one mark), judged on the text exactly as stored and
/// cleaned only after (the marks are plain text). The detail panel shows the line as it is: the
/// person opened it on purpose, to see what runs.
pub fn command_shape(raw: &str) -> String {
    text::clean(&crate::cli_mask::mask(raw, false).line)
}

/// What a Windows program is handed (`Facts::launched`: "runs X through Y") as it may leave the
/// window (the report): X as the masker shows one argument (kept when it is a plain local path,
/// else one mark), Y (a Windows program's file name) as it is. Any other such text (what a COM
/// handler loads, the scanner's notes) as `secrets_hidden` shows it.
pub fn through_shape(t: &str) -> String {
    if let Some(rest) = t.strip_prefix("runs ")
        && let Some(at) = rest.rfind(" through ")
    {
        let x = crate::cli_mask::mask(&format!("\"{}\"", rest[..at].replace('"', "")), false).line;
        return text::clean(&format!("runs {} through {}", x.trim_matches('"'), &rest[at + " through ".len()..]));
    }
    secrets_hidden(t)
}

/// A text as stored (never cleaned first), as the report gives it: as it is unless the masker's
/// secret-only reading (`cli_mask::mask_secrets`) finds a secret in it (a token in a web address,
/// a password option), then as that reading shows it; cleaned after.
pub fn secrets_hidden(t: &str) -> String {
    let m = crate::cli_mask::mask_secrets(t, false);
    text::clean(if m.masked == 0 { t } else { &m.line })
}

/// The report's head line when it left out a part of some text (`marked`), in the family's words
/// (VibeScamCheck's sheet says the same of its sheet).
pub const LEFT_OUT: &str = "••• stands for a part of a command line or another text left out of this report; the window shows it.";

/// `shown` (a masked form of `held`), noting in `left` whether it holds a mark `held` did not.
fn marked(left: &mut bool, held: &str, shown: String) -> String {
    if shown.matches(crate::cli_mask::MASK).count() > held.matches(crate::cli_mask::MASK).count() {
        *left = true;
    }
    shown
}

/// An entry's command as the report gives it: its shape (`command_shape`), except a COM handler's
/// line, which is VibeBoot's own words about the handler (`COM handler {CLSID}, handed to ...`), not
/// a command line: that one without what looks like a secret (`secrets_hidden`).
fn out_command(left: &mut bool, raw: &str) -> String {
    let shown = if raw.starts_with("COM handler ") { secrets_hidden(raw) } else { command_shape(raw) };
    marked(left, raw, shown)
}

/// Other outside text of an entry (its name, place, target, account, switch, note) as the report
/// gives it: without what looks like a secret (`secrets_hidden`: judged on the text as held,
/// cleaned after).
fn out_text(left: &mut bool, held: &str) -> String {
    marked(left, held, secrets_hidden(held))
}

pub fn build(head: &Head, entries: &[Entry], facts: &[Facts], offset: &dyn Fn(i64) -> i64) -> String {
    let mut out = String::new();
    out.push_str("VibeBoot report\n");
    out.push_str(&format!("Scanned {}\n", head.scanned));
    out.push_str(&format!("{}\n", head.summary));
    for f in &head.failed {
        out.push_str(&format!("Could not be read: {}\n", text::clean(f)));
    }
    for n in &head.notes {
        out.push_str(&format!("{}\n", text::clean(n)));
    }
    // Where the line that explains `•••` goes, once the entries show whether any was written.
    let head_end = out.len();
    let mut left = false;
    let order = groups::order(entries, facts);
    for g in Group::ALL {
        let mine: Vec<usize> = order.iter().copied().filter(|&i| Group::of(entries[i].location) == g).collect();
        out.push_str(&format!("\n== {} ({}) ==\n", g.title(), mine.len()));
        for i in mine {
            let (e, f) = (&entries[i], &facts[i]);
            out.push_str(&format!("\n[{}] {}\n", state_words(&e.switch), out_text(&mut left, &e.name)));
            out.push_str(&format!("  Location: {} · {}\n", e.location.label(), out_text(&mut left, &e.place)));
            // Command lines leave the window as their shape (`command_shape`).
            if !e.raw.is_empty() {
                out.push_str(&format!("  Command: {}\n", out_command(&mut left, &e.raw)));
            }
            if !e.expanded.is_empty() && e.expanded != e.raw {
                out.push_str(&format!("  Expanded: {}\n", out_command(&mut left, &e.expanded)));
            }
            if let Some(t) = &e.target {
                out.push_str(&format!("  Target: {} ({})\n", out_text(&mut left, &t.to_string_lossy()), file_words(&e.file)));
            }
            let mut sig = signer_words(f);
            if let Some(c) = f.sign.as_ref().and_then(|s| s.company.as_deref()) {
                sig.push_str(&format!(" · says it is from {}", text::clean(c)));
            }
            out.push_str(&format!("  Signer: {sig}\n"));
            let mut flags: Vec<String> = Vec::new();
            if e.script {
                flags.push("runs a script or command".into());
            }
            if e.hidden {
                flags.push("hidden command".into());
            }
            if f.inline {
                flags.push("a command written into the entry (the signer is its interpreter's)".into());
            }
            if let Some(t) = f.launched() {
                flags.push(format!("{} (the signer is its program's)", marked(&mut left, t, through_shape(t))));
            }
            if f.new {
                flags.push("new since the last look".into());
            }
            if e.unread.is_some() {
                flags.push("could not be read".into());
            }
            if !flags.is_empty() {
                out.push_str(&format!("  Flags: {}\n", flags.join(", ")));
            }
            let added = match dates::added(&e.dates) {
                Some(d) if dates::weak(&d) => format!("not known, key changed {} ({})", dates::day_text(d.at + offset(d.at)), if d.kind == crate::autostart::DateKind::ServiceChanged { "an update or a switch changes it too" } else { "shared by every value in the key" }),
                Some(d) => date_line(&d, offset),
                None => "not known".into(),
            };
            out.push_str(&format!("  Added: {added}\n"));
            if !e.dates.is_empty() {
                let d: Vec<String> = e.dates.iter().map(|d| date_line(d, offset)).collect();
                out.push_str(&format!("  Dates: {}\n", d.join("; ")));
            }
            if let Some(a) = &e.account {
                out.push_str(&format!("  Account: {}\n", out_text(&mut left, a)));
            }
            if let Some(t) = &e.task {
                if !t.when.is_empty() {
                    out.push_str(&format!("  Runs: {}\n", t.when));
                }
                let last = t.last_run.map(|r| dates::time_text(r + offset(r))).unwrap_or_else(|| "never".into());
                out.push_str(&format!("  Last run: {last} · result: {}\n", text::clean(&t.last_result)));
            }
            if let Some(s) = &e.service {
                out.push_str(&format!("  Start type: {} · {}\n", switch::start_words(s.start, s.delayed), s.state));
            }
            if let Switch::Fixed(w) | Switch::Unknown(w) = &e.switch {
                out.push_str(&format!("  Switch: {}\n", out_text(&mut left, w)));
            }
            if let Some(n) = &e.note {
                out.push_str(&format!("  Note: {}\n", out_text(&mut left, n)));
            }
        }
    }
    if left {
        out.insert_str(head_end, &format!("{LEFT_OUT}\n"));
    }
    out.push_str(&format!("\nVibeBoot {}\n", crate::VERSION));
    out
}
