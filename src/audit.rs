use crate::config::{Action, Config};
use crate::scan::{Finding, Kickback, Report};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn expand_tilde(p: &str) -> PathBuf {
    match p.strip_prefix("~/") {
        Some(rest) => match std::env::var("HOME") {
            Ok(home) => PathBuf::from(home).join(rest),
            Err(_) => PathBuf::from(p),
        },
        None => PathBuf::from(p),
    }
}

/// Howard Hinnant's `civil_from_days`, so a timestamp needs no date crate.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn iso8601(epoch: u64) -> String {
    let days = (epoch / 86_400) as i64;
    let secs = epoch % 86_400;
    let (y, mo, d) = civil_from_days(days);
    format!(
        "{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Name fragments that mark an assignment as carrying a credential. Matched
/// case-insensitively against the key, so `REDIS_URL=` and `db_password=` both
/// hit while `AWS_PROFILE=acme` stays readable for analysis.
const SENSITIVE_KEY_PARTS: &[&str] = &[
    "PASSWORD", "PASSWD", "SECRET", "TOKEN", "APIKEY", "API_KEY", "PRIVATE_KEY",
    "CREDENTIAL", "AUTH", "URL", "URI", "DSN", "CONNECTION", "SESSION",
];

/// Mask a credential embedded in a URL's userinfo, wherever it appears.
fn mask_url_password(tok: &str) -> Option<String> {
    let (scheme, rest) = tok.split_once("://")?;
    let (userinfo, host) = rest.split_once('@')?;
    if !userinfo.contains(':') {
        return None;
    }
    let user = userinfo.split(':').next().unwrap_or("");
    Some(format!("{scheme}://{user}:<redacted>@{host}"))
}

/// Targeted masking for the raw command line. Blanket-masking every `KEY=value`
/// would gut the log's usefulness (`NS=my-namespace`, `AWS_PROFILE=x`), so
/// only credential-shaped keys and URLs carrying a password are touched.
fn mask_inline_secret(tok: &str) -> String {
    if let Some((k, v)) = tok.split_once('=')
        && !v.is_empty()
    {
        let upper = k.trim_start_matches('-').to_ascii_uppercase();
        if SENSITIVE_KEY_PARTS.iter().any(|p| upper.contains(p)) {
            return format!("{k}=<redacted>");
        }
        if let Some(masked) = mask_url_password(v) {
            return format!("{k}={masked}");
        }
        return tok.to_string();
    }
    mask_url_password(tok).unwrap_or_else(|| tok.to_string())
}

/// Blank out the value following a secret-bearing flag, then sweep the rest for
/// inline credentials. The log is a plain file that outlives the session, so
/// neither `--secret-string hunter2` nor `REDIS_URL=redis://u:pw@h` may survive
/// in it just because the command was worth recording.
fn redact(command: &str, flags: &[String]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut redact_next = false;
    for tok in command.split_whitespace() {
        if redact_next {
            out.push("<redacted>".into());
            redact_next = false;
            continue;
        }
        match tok.split_once('=') {
            Some((k, _)) if flags.iter().any(|f| f == k) => {
                out.push(format!("{k}=<redacted>"));
            }
            _ => {
                if flags.iter().any(|f| f == tok) {
                    redact_next = true;
                    out.push(tok.to_string());
                } else {
                    out.push(mask_inline_secret(tok));
                }
            }
        }
    }
    out.join(" ")
}

#[doc(hidden)]
pub fn redact_for_test(command: &str, flags: &[String]) -> String {
    redact(command, flags)
}

#[doc(hidden)]
pub fn mask_operand_for_test(tok: &str) -> String {
    mask_operand(tok)
}

/// Belt and braces on top of the operand scan: an operand that carries its own
/// value (`heroku config:set REDIS_URL=redis://u:p@h`) or embeds credentials in
/// a URL keeps its shape in the log but loses the secret.
fn mask_operand(tok: &str) -> String {
    // `KEY=anything` loses the whole value: it is the shape config values take,
    // and keeping any of it is not worth the risk.
    if let Some((k, v)) = tok.split_once('=')
        && !v.is_empty()
    {
        return format!("{k}=<redacted>");
    }
    mask_url_password(tok).unwrap_or_else(|| tok.to_string())
}

fn finding_json(f: &Finding) -> serde_json::Value {
    match f {
        Finding::Guarded { name, action, chain, subcommand, matched, sql, runtime, .. } => {
            let mut v = serde_json::json!({
                "kind": "guarded",
                "tool": name,
                "subcommand": subcommand.iter().map(|t| mask_operand(t)).collect::<Vec<_>>(),
                "matched": matched,
                "action": action.as_str(),
                "chain": chain,
                "runtime": runtime,
            });
            if let Some(note) = sql {
                v["sql"] = serde_json::json!({
                    "verdict": note.verdict,
                    "statements": note.statements,
                    "blockers": note.blockers,
                });
            }
            v
        }
        Finding::Unresolved { what, action, runtime } => serde_json::json!({
            "kind": "unresolved",
            "what": what,
            "action": action.as_str(),
            "runtime": runtime,
        }),
    }
}

/// One JSONL record per decision. Failures are swallowed: an unwritable log
/// must never turn into a blocked tool call.
pub fn write(cfg: &Config, report: &Report, command: &str, payload: &serde_json::Value) {
    let Some(path) = cfg.log_path.as_deref() else {
        return;
    };
    if report.findings.is_empty() {
        return;
    }
    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let record = serde_json::json!({
        "ts": iso8601(epoch),
        "epoch": epoch,
        "decision": match report.kickback {
            Some(Kickback::Sent) => "kickback",
            _ => report.action().map(Action::as_str).unwrap_or("defer"),
        },
        "kickback_retry": report.kickback == Some(Kickback::Retried),
        "findings": report.findings.iter().map(finding_json).collect::<Vec<_>>(),
        "unvetted": report.unvetted,
        "llm": report.llm.as_ref().map(|r| r.describe()),
        "command": redact(command, &cfg.log_redact_flags),
        "cwd": payload.get("cwd").and_then(|v| v.as_str()),
        "session": payload.get("session_id").and_then(|v| v.as_str()),
    });

    let path = expand_tilde(path);
    let _ = OpenOptions::new()
        .create(true)
        .append(true)
        .mode_0600()
        .open(&path)
        .and_then(|mut f| writeln!(f, "{record}"));
}

/// `OpenOptions::mode` is Unix-only; this keeps the call site tidy.
trait Mode0600 {
    fn mode_0600(&mut self) -> &mut Self;
}
impl Mode0600 for OpenOptions {
    #[cfg(unix)]
    fn mode_0600(&mut self) -> &mut Self {
        use std::os::unix::fs::OpenOptionsExt;
        self.mode(0o600)
    }
    #[cfg(not(unix))]
    fn mode_0600(&mut self) -> &mut Self {
        self
    }
}

#[derive(Default)]
struct Stats {
    decisions: BTreeMap<String, usize>,
    asked: BTreeMap<String, usize>,
    allowed: BTreeMap<String, usize>,
    matched_rules: BTreeMap<String, usize>,
    unvetted: BTreeMap<String, usize>,
    unresolved: BTreeMap<String, usize>,
    sql_upgrades: BTreeMap<String, usize>,
    sql_blockers: BTreeMap<String, usize>,
    sql_denied: BTreeMap<String, usize>,
    kickbacks: BTreeMap<String, usize>,
    kickbacks_sent: usize,
    kickback_retries: usize,
    total: usize,
    first: Option<String>,
    last: Option<String>,
}

fn tally(stats: &mut Stats, rec: &serde_json::Value) {
    stats.total += 1;
    let ts = rec.get("ts").and_then(|v| v.as_str()).unwrap_or("");
    if stats.first.is_none() {
        stats.first = Some(ts.to_string());
    }
    stats.last = Some(ts.to_string());

    let decision = rec.get("decision").and_then(|v| v.as_str()).unwrap_or("?");
    *stats.decisions.entry(decision.to_string()).or_default() += 1;
    if rec.get("kickback_retry").and_then(|v| v.as_bool()) == Some(true) {
        stats.kickback_retries += 1;
    }
    if decision == "kickback" {
        stats.kickbacks_sent += 1;
        for f in rec.get("findings").and_then(|v| v.as_array()).into_iter().flatten() {
            let cause = match f.get("runtime") {
                Some(serde_json::Value::String(s)) => Some(s.as_str()),
                Some(serde_json::Value::Bool(true)) => f.get("what").and_then(|v| v.as_str()),
                _ => None,
            };
            if let Some(c) = cause {
                *stats.kickbacks.entry(c.to_string()).or_default() += 1;
            }
        }
    }

    for c in rec.get("unvetted").and_then(|v| v.as_array()).into_iter().flatten() {
        if let Some(s) = c.as_str() {
            *stats.unvetted.entry(s.to_string()).or_default() += 1;
        }
    }
    for f in rec.get("findings").and_then(|v| v.as_array()).into_iter().flatten() {
        if f.get("kind").and_then(|v| v.as_str()) == Some("unresolved") {
            if let Some(w) = f.get("what").and_then(|v| v.as_str()) {
                *stats.unresolved.entry(w.to_string()).or_default() += 1;
            }
            continue;
        }
        let tool = f.get("tool").and_then(|v| v.as_str()).unwrap_or("?");
        let sub: Vec<&str> = f
            .get("subcommand")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
            .unwrap_or_default();
        let label = if sub.is_empty() {
            tool.to_string()
        } else {
            format!("{tool} {}", sub.join(" "))
        };
        match f.get("action").and_then(|v| v.as_str()) {
            Some("ask") | Some("deny") => *stats.asked.entry(label.clone()).or_default() += 1,
            Some("allow") => *stats.allowed.entry(label.clone()).or_default() += 1,
            _ => {}
        }
        if let Some(m) = f.get("matched").and_then(|v| v.as_str()) {
            *stats.matched_rules.entry(format!("{tool}: {m}")).or_default() += 1;
        }
        if let Some(sql) = f.get("sql") {
            let verdict = sql.get("verdict").and_then(|v| v.as_str()).unwrap_or_default();
            let action = f.get("action").and_then(|v| v.as_str()).unwrap_or_default();
            let blockers = sql.get("blockers").and_then(|v| v.as_array()).into_iter().flatten().filter_map(|b| b.as_str());
            match (verdict, action) {
                ("read-only", "allow") => *stats.sql_upgrades.entry(label.clone()).or_default() += 1,
                ("denied", _) => {
                    for b in blockers {
                        *stats.sql_denied.entry(b.to_string()).or_default() += 1;
                    }
                }
                ("read-only", _) => {}
                _ => {
                    for b in blockers {
                        *stats.sql_blockers.entry(b.to_string()).or_default() += 1;
                    }
                }
            }
        }
    }
}

fn top(map: &BTreeMap<String, usize>, n: usize) -> Vec<(&String, usize)> {
    let mut v: Vec<_> = map.iter().map(|(k, c)| (k, *c)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    v.truncate(n);
    v
}

pub fn report(cfg: &Config) -> Result<(), String> {
    let Some(path) = cfg.log_path.as_deref() else {
        return Err("no log_path configured in cmd-guard.toml".into());
    };
    let path = expand_tilde(path);
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;

    let mut stats = Stats::default();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        if let Ok(rec) = serde_json::from_str::<serde_json::Value>(line) {
            tally(&mut stats, &rec);
        }
    }
    if stats.total == 0 {
        println!("{} is empty - no decisions recorded yet.", path.display());
        return Ok(());
    }

    println!("{}", path.display());
    println!(
        "{} decisions, {} .. {}\n",
        stats.total,
        stats.first.as_deref().unwrap_or("?"),
        stats.last.as_deref().unwrap_or("?")
    );

    println!("decisions");
    for (k, v) in top(&stats.decisions, 10) {
        println!("  {v:>6}  {k}");
    }

    if !stats.asked.is_empty() {
        println!("\nmost-prompted subcommands  (candidates for `allow`)");
        for (k, v) in top(&stats.asked, 15) {
            println!("  {v:>6}  {k}");
        }
    }

    if !stats.allowed.is_empty() {
        println!("\nauto-approved  (audit these)");
        for (k, v) in top(&stats.allowed, 15) {
            println!("  {v:>6}  {k}");
        }
    }

    let mut dead: Vec<String> = Vec::new();
    for g in cfg.guarded.values() {
        for rule in g.allow.iter().chain(&g.ask).chain(&g.deny) {
            let key = format!("{}: {rule}", g.name);
            if !stats.matched_rules.contains_key(&key) {
                dead.push(key);
            }
        }
    }
    if !dead.is_empty() {
        dead.sort();
        println!("\nrules that never matched  (dead weight, or simply unused so far)");
        for d in dead {
            println!("          {d}");
        }
    }

    if !stats.unvetted.is_empty() {
        println!("\nblocked an outright allow  (candidates for `benign_commands`)");
        for (k, v) in top(&stats.unvetted, 15) {
            println!("  {v:>6}  {k}");
        }
    }

    for (title, map) in [
        ("sql read-only upgrades  (audit these)", &stats.sql_upgrades),
        ("sql blockers  (candidates for `sql_functions`, or real writes)", &stats.sql_blockers),
        ("sql denied statements", &stats.sql_denied),
    ] {
        if !map.is_empty() {
            println!("\n{title}");
            for (k, v) in top(map, 15) {
                println!("  {v:>6}  {k}");
            }
        }
    }

    if stats.kickbacks_sent > 0 {
        println!(
            "\nkicked back for runtime values  ({} sent, {} resubmitted unchanged - {:.0}%)",
            stats.kickbacks_sent,
            stats.kickback_retries,
            100.0 * stats.kickback_retries as f64 / stats.kickbacks_sent as f64
        );
        for (k, v) in top(&stats.kickbacks, 10) {
            println!("  {v:>6}  {k}");
        }
    }

    if !stats.unresolved.is_empty() {
        println!("\nunresolvable  (fail-closed prompts)");
        for (k, v) in top(&stats.unresolved, 10) {
            println!("  {v:>6}  {k}");
        }
    }
    Ok(())
}
