use crate::config::{Config, RuntimeUnknowns};
use crate::scan::Report;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub use crate::scan::Kickback;

const STALE_AFTER: Duration = Duration::from_secs(24 * 60 * 60);

pub fn state_dir() -> Option<PathBuf> {
    let home = std::env::var("HOME").ok().filter(|h| !h.is_empty())?;
    Some(PathBuf::from(home).join(".claude/cmd-guard-state"))
}

pub fn decide(report: &mut Report, cfg: &Config, command: &str, session: Option<&str>) {
    if let Some(dir) = state_dir() {
        decide_in(&dir, report, cfg, command, session);
    }
}

pub fn decide_in(dir: &Path, report: &mut Report, cfg: &Config, command: &str, session: Option<&str>) {
    if !applies(report, cfg) {
        return;
    }
    let Some(session) = session.filter(|s| valid_session(s)) else {
        return;
    };
    let file = dir.join(session);
    let key = fingerprint(command);
    let seen = std::fs::read_to_string(&file).is_ok_and(|t| t.lines().any(|l| l == key));
    if seen {
        report.kickback = Some(Kickback::Retried);
        return;
    }
    if record(dir, &file, &key).is_ok() {
        report.kickback = Some(Kickback::Sent);
    }
}

pub fn applies(report: &Report, cfg: &Config) -> bool {
    cfg.runtime_unknowns == RuntimeUnknowns::Kickback && report.runtime_only()
}

pub fn message(report: &Report) -> String {
    let mut out = String::from(
        "claude-cmd-guard: not run - parts of this command are only known at runtime, so the guard cannot check them:",
    );
    for r in report.reasons() {
        out.push_str(&format!("\n  • {r}"));
    }
    out.push_str(
        "\nRewrite it with literal values: run any lookups (`$(…)`, variables filled from command output) as a \
         separate command first, then use the results literally. If it can't reasonably be written without runtime \
         values (e.g. a loop over many lookup results), resubmit it unchanged and the user will be asked.",
    );
    out
}

fn valid_session(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn fingerprint(command: &str) -> String {
    let mut h = DefaultHasher::new();
    command.split_whitespace().collect::<Vec<_>>().join(" ").hash(&mut h);
    format!("{:016x}", h.finish())
}

fn record(dir: &Path, file: &Path, key: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    prune(dir);
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(file)?;
    writeln!(f, "{key}")
}

fn prune(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let now = SystemTime::now();
    for e in entries.flatten() {
        let stale = e
            .metadata()
            .and_then(|m| m.modified())
            .is_ok_and(|t| now.duration_since(t).is_ok_and(|age| age > STALE_AFTER));
        if stale {
            let _ = std::fs::remove_file(e.path());
        }
    }
}
