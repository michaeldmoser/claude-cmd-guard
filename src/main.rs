use claude_cmd_guard::{audit, config, kickback, llm, scan, stamp};
use config::Action;
use std::io::Read;
use std::process::ExitCode;

const USAGE: &str = "\
claude-cmd-guard - Claude Code PreToolUse hook for guarded CLI invocations

  (no args)          read hook JSON on stdin, emit a permission decision
  --check <command>  scan one command and report what it would decide
  --doctor           show the active config and where it came from
  --report           summarise the decision log to help refine the rules
  --stamp-worktree   git post-checkout hook: mark a new worktree with the
                     Claude Code session that created it
  --help
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--help" | "-h") => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some("--doctor") => doctor(),
        Some("--stamp-worktree") => stamp_worktree(args.get(1).map(String::as_str)),
        Some("--report") => match audit::report(&config::load(None).config) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        },
        Some("--check") => match args.get(1) {
            Some(cmd) => check(cmd),
            None => {
                eprintln!("--check needs a command");
                ExitCode::from(2)
            }
        },
        _ => hook(),
    }
}

fn stamp_worktree(previous_head: Option<&str>) -> ExitCode {
    let git_dir = std::process::Command::new("git")
        .args(["rev-parse", "--absolute-git-dir"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok());
    if let (Some(dir), Some(head)) = (git_dir, previous_head) {
        let session = std::env::var("CLAUDE_CODE_SESSION_ID").ok();
        stamp::write(std::path::Path::new(dir.trim()), head, session.as_deref());
    }
    ExitCode::SUCCESS
}

fn doctor() -> ExitCode {
    let loaded = config::load(None);
    let path = std::env::var("CLAUDE_CMD_GUARD_CONFIG")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let p = format!("{}/.claude/cmd-guard.toml", std::env::var("HOME").ok()?);
            std::path::Path::new(&p).exists().then_some(p)
        })
        .unwrap_or_else(|| "<built-in defaults>".to_string());

    println!("config source : {path}");
    println!(
        "decision log  : {}",
        loaded.config.log_path.as_deref().unwrap_or("<disabled>")
    );
    println!("fail_closed   : {}", loaded.config.fail_closed);
    println!("unresolved    : {}", loaded.config.unresolved_action.as_str());
    println!("runtime values: {}", loaded.config.runtime_unknowns.as_str());
    let mut guarded: Vec<_> = loaded.config.guarded.values().collect();
    guarded.sort_by(|a, b| a.name.cmp(&b.name));
    println!("guarded       :");
    for g in guarded {
        println!(
            "  {:<10} default={:<5} allow={} ask={} deny={} sql={}",
            g.name,
            g.action.unwrap_or(Action::Ask).as_str(),
            g.allow.len(),
            g.ask.len(),
            g.deny.len(),
            g.sql.len()
        );
        for (label, list) in [
            ("allow", &g.allow),
            ("ask", &g.ask),
            ("deny", &g.deny),
            ("safe_paths", &g.safe_paths),
            ("path_flags", &g.path_flags),
        ] {
            if !list.is_empty() {
                println!("               {label}: {}", list.join(", "));
            }
        }
        if g.owned_worktrees {
            println!("               owned_worktrees: true");
        }
    }
    let mut wrappers: Vec<_> = loaded.config.wrappers.keys().cloned().collect();
    wrappers.sort();
    println!("wrappers      : {}", wrappers.join(", "));
    let mut shells: Vec<_> = loaded.config.shells.keys().cloned().collect();
    shells.sort();
    println!("shells        : {}", shells.join(", "));
    for w in &loaded.warnings {
        eprintln!("warning: {w}");
    }
    if loaded.warnings.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn check(command: &str) -> ExitCode {
    let cwd = std::env::current_dir().ok().map(|p| p.display().to_string());
    let loaded = config::load(cwd.as_deref());
    for w in &loaded.warnings {
        eprintln!("warning: {w}");
    }
    let session = std::env::var("CLAUDE_CODE_SESSION_ID").ok();
    let mut report = scan::scan_session(command, &loaded.config, cwd.as_deref(), session.as_deref());
    llm::review(&mut report, &loaded.config, command);
    match (report.action(), report.withheld()) {
        (Some(_), _) if kickback::applies(&report, &loaded.config) => {
            println!("{}", format_reasons("kickback", &report.reasons()))
        }
        (Some(action), _) => println!("{}", format_reasons(action.as_str(), &report.reasons())),
        (None, Some(why)) => println!("defer: {why}"),
        (None, None) if !report.findings.is_empty() => {
            println!("{}", format_reasons("defer", &report.reasons()))
        }
        (None, None) => println!("defer: nothing guarded"),
    }
    if let Some(review) = &report.llm {
        println!("{}", review.describe());
    }
    ExitCode::SUCCESS
}

fn format_reasons(label: &str, reasons: &[String]) -> String {
    match reasons {
        [one] => format!("{label}: {one}"),
        many => std::iter::once(format!("{label}:"))
            .chain(many.iter().map(|r| format!("  • {r}")))
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

fn hook() -> ExitCode {
    let mut input = String::new();
    if std::io::stdin().read_to_string(&mut input).is_err() {
        return ExitCode::SUCCESS;
    }
    let Ok(payload) = serde_json::from_str::<serde_json::Value>(&input) else {
        return ExitCode::SUCCESS;
    };

    if payload.get("tool_name").and_then(|v| v.as_str()) != Some("Bash") {
        return ExitCode::SUCCESS;
    }
    let Some(command) = payload.pointer("/tool_input/command").and_then(|v| v.as_str()) else {
        return ExitCode::SUCCESS;
    };

    let cwd = payload.get("cwd").and_then(|v| v.as_str());
    let loaded = config::load(cwd);
    let session = payload.get("session_id").and_then(|v| v.as_str());
    let mut report = scan::scan_session(command, &loaded.config, cwd, session);
    llm::review(&mut report, &loaded.config, command);
    kickback::decide(&mut report, &loaded.config, command, session);
    audit::write(&loaded.config, &report, command, &payload);

    let Some(action) = report.action() else {
        for w in &loaded.warnings {
            eprintln!("claude-cmd-guard: {w}");
        }
        // Surface a broken config as a non-blocking hook error rather than
        // letting the hook silently protect less than it is configured to.
        return if loaded.warnings.is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    };

    let (action, mut reason) = match report.kickback {
        Some(scan::Kickback::Sent) => (Action::Deny, kickback::message(&report)),
        Some(scan::Kickback::Retried) => (
            action,
            format_reasons("claude-cmd-guard (resubmitted unchanged after a runtime-values kickback)", &report.reasons()),
        ),
        None => (action, format_reasons("claude-cmd-guard", &report.reasons())),
    };
    if !loaded.warnings.is_empty() {
        reason.push_str(&format!("\nconfig: {}", loaded.warnings.join("; ")));
    }

    let out = serde_json::json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": action.as_str(),
            "permissionDecisionReason": reason,
        }
    });
    println!("{out}");
    ExitCode::SUCCESS
}
