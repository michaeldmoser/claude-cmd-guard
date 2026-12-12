use crate::config::{Action, Config};
use std::collections::HashMap;
use tree_sitter::{Node, Parser};

/// Bounds re-entry through nested `bash -c "bash -c \"…\""` payloads.
const MAX_DEPTH: usize = 8;

/// Values of variables assigned earlier in the same script. Resolving these is
/// what keeps `RK=/path/to/tool; $RK run` from being reported as unknowable —
/// the overwhelmingly common shape in real command lines.
type Env = HashMap<String, String>;

/// How many leading operands are collected for subcommand matching. Deeper
/// than any real CLI needs (`aws s3api list-objects` is two).
const MAX_SUBCOMMAND_DEPTH: usize = 4;

/// Bounds the body rescans a `for` loop can cost. Past this the loop is left
/// unresolved, which is only the behaviour it had before binding existed.
const MAX_LOOP_VALUES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    Guarded {
        name: String,
        action: Action,
        chain: Vec<String>,
        reason: Option<String>,
        subcommand: Vec<String>,
        matched: Option<String>,
        sql: Option<SqlNote>,
        runtime: Option<String>,
    },
    Unresolved {
        what: String,
        action: Action,
        runtime: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlNote {
    pub target: Action,
    pub verdict: String,
    pub statements: Vec<String>,
    pub blockers: Vec<String>,
}

impl Finding {
    pub fn action(&self) -> Action {
        match self {
            Finding::Guarded { action, .. } | Finding::Unresolved { action, .. } => *action,
        }
    }

    pub fn runtime_cause(&self) -> Option<&str> {
        match self {
            Finding::Guarded { runtime, .. } => runtime.as_deref(),
            Finding::Unresolved { what, runtime: true, .. } => Some(what),
            Finding::Unresolved { .. } => None,
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Finding::Guarded { name, chain, reason, subcommand, matched, action, sql, runtime } => {
                let invocation = if subcommand.is_empty() {
                    format!("`{name}`")
                } else {
                    format!("`{} {}`", name, subcommand.join(" "))
                };
                let mut s = if chain.len() > 1 {
                    format!("{invocation} invoked via {}", chain.join(" -> "))
                } else {
                    format!("{invocation} invoked")
                };
                let verb = |a: Action| match a {
                    Action::Allow => "allowed",
                    Action::Defer => "deferred",
                    Action::Ask => "asked",
                    Action::Deny => "denied",
                };
                let overruled = sql.as_ref().filter(|n| n.target != *action);
                match (matched, overruled) {
                    (Some(p), Some(n)) => s.push_str(&format!(" - rule `{p}` {}", verb(n.target))),
                    (Some(p), None) => s.push_str(&format!(" - {} by rule `{p}`", verb(*action))),
                    (None, _) => s.push_str(" - no subcommand rule matched"),
                }
                if let Some(note) = sql {
                    s.push_str(&format!(" - sql {}", note.verdict));
                    if !note.blockers.is_empty() {
                        s.push_str(&format!(": {}", note.blockers.join(", ")));
                    }
                    if overruled.is_some() {
                        s.push_str(&format!(" -> {}", verb(*action)));
                    }
                }
                if let Some(cause) = runtime {
                    s.push_str(&format!(" - {cause}"));
                }
                if let Some(r) = reason {
                    s.push_str(&format!(" ({r})"));
                }
                s
            }
            Finding::Unresolved { what, .. } => {
                format!("cannot statically resolve what runs: {what}")
            }
        }
    }
}

/// Glob a single token, where `*` matches any run of characters.
fn glob_token(pattern: &str, text: &str) -> bool {
    if !pattern.contains('*') {
        return pattern == text;
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    let Some((first, tail)) = parts.split_first() else {
        return true;
    };
    let Some(mut rest) = text.strip_prefix(first) else {
        return false;
    };
    let Some((last, middles)) = tail.split_last() else {
        return true;
    };
    for mid in middles {
        match rest.find(mid) {
            Some(i) => rest = &rest[i + mid.len()..],
            None => return false,
        }
    }
    rest.len() >= last.len() && rest.ends_with(last)
}

/// Match a whitespace-separated pattern against the leading operands. The
/// pattern matches a prefix, so `get` covers `kubectl get pods -o yaml`.
pub fn subcommand_matches(pattern: &str, path: &[String]) -> bool {
    let tokens: Vec<&str> = pattern.split_whitespace().collect();
    if tokens.is_empty() || tokens.len() > path.len() {
        return false;
    }
    tokens.iter().zip(path).all(|(p, t)| glob_token(p, t))
}

/// The leading non-flag operands of a guarded invocation.
///
/// Global flags may precede the subcommand (`aws --region eu-west-1 ec2 …`),
/// but once the subcommand words have started, the next flag ends them —
/// everything after that is a flag value or a positional argument. Without
/// that rule `aws secretsmanager put-secret-value --secret-string hunter2`
/// would treat `hunter2` as part of the subcommand, which both mismatches the
/// rules and drags the secret into the decision log.
///
/// Collection also stops at the first operand whose value is only known at
/// runtime, so an unknowable subcommand yields a short path that no `allow`
/// pattern can match.
fn subcommand_path(rest: &[Token], value_flags: &[String]) -> (Vec<String>, Option<usize>) {
    let mut path = Vec::new();
    let mut i = 0;
    while i < rest.len() && path.len() < MAX_SUBCOMMAND_DEPTH {
        let Some(text) = rest[i].as_deref() else {
            return (path, Some(i));
        };
        if text == "--" {
            i += 1;
            continue;
        }
        if text.starts_with('-') && text.len() > 1 {
            if !path.is_empty() {
                break;
            }
            // `--flag=value` carries its value, so only the split form consumes
            // the next token.
            if !text.contains('=') && value_flags.iter().any(|f| f == text) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        path.push(text.to_string());
        i += 1;
    }
    (path, None)
}

/// Deny beats ask beats allow, so a narrow deny can carve an exception out of
/// a broad allow. Falling through to the tool's own default is what makes an
/// unknown subcommand safe by construction.
fn resolve_subcommand(
    g: &crate::config::Guarded,
    path: &[String],
    template: Option<&Template>,
) -> (Action, Option<String>) {
    for (patterns, action) in [
        (&g.deny, Action::Deny),
        (&g.ask, Action::Ask),
        (&g.allow, Action::Allow),
    ] {
        let must = action == Action::Allow;
        if let Some(p) = patterns.iter().find(|p| pattern_fits(p, path, template, must)) {
            return (action, Some(p.clone()));
        }
    }
    (g.action.unwrap_or(Action::Ask), None)
}

/// A single shell token, or `None` when its value is only known at runtime.
type Token = Option<String>;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Lit(String),
    Dyn,
}

type Template = Vec<Part>;

#[derive(Debug, Clone, Default)]
struct Word {
    shape: Option<Template>,
    dashed: bool,
    assigns: bool,
    bare: bool,
}

impl Word {
    fn looks_like_flag(&self, token: &Token) -> bool {
        match token.as_deref() {
            Some(t) => t.starts_with('-') && t.len() > 1,
            None => self.dashed,
        }
    }
}

fn operand_escalation(g: &crate::config::Guarded, rest: &[Token], words: &[Word]) -> Option<(String, bool)> {
    if g.ask_operands.is_empty() {
        return None;
    }
    let mut positional = Vec::new();
    let mut after_ddash = false;
    let mut i = 0;
    while i < rest.len() {
        let word = words.get(i).cloned().unwrap_or_default();
        if !after_ddash && rest[i].as_deref() == Some("--") {
            after_ddash = true;
        } else if !after_ddash && word.looks_like_flag(&rest[i]) {
            if rest[i].as_deref().is_some_and(|t| !t.contains('=') && g.value_flags.iter().any(|f| f == t)) {
                i += 1;
            }
        } else {
            positional.push(i);
        }
        i += 1;
    }
    g.ask_operands.iter().find_map(|rule| {
        let n = rule.subcommand.split_whitespace().count();
        let path = positional
            .iter()
            .take(n)
            .map(|&i| rest[i].clone())
            .collect::<Option<Vec<String>>>()?;
        if path.len() < n || !subcommand_matches(&rule.subcommand, &path) {
            return None;
        }
        positional.iter().skip(n).find_map(|&i| {
            let shape = words.get(i).and_then(|w| w.shape.as_ref());
            let hit = match (rest[i].as_deref(), shape) {
                (Some(t), _) => rule.operands.iter().any(|p| glob_token(p, t)),
                (None, Some(s)) => rule.operands.iter().any(|p| template_may_match(p, s)),
                (None, None) => true,
            };
            let shown = rest[i].clone().unwrap_or_else(|| shape.map_or_else(|| "…".to_string(), render_template));
            hit.then(|| (format!("{shown} on {}", rule.subcommand), rest[i].is_none()))
        })
    })
}

fn pattern_fits(pattern: &str, path: &[String], template: Option<&Template>, must: bool) -> bool {
    let tokens: Vec<&str> = pattern.split_whitespace().collect();
    let Some(t) = template.filter(|_| tokens.len() > path.len()) else {
        return subcommand_matches(pattern, path);
    };
    if !tokens.iter().zip(path).all(|(p, s)| glob_token(p, s)) {
        return false;
    }
    if tokens.len() > path.len() + 1 {
        return !must;
    }
    let p = tokens[path.len()];
    if must { template_always_matches(p, t) } else { template_may_match(p, t) }
}

fn literal_edges(t: &Template) -> (&str, &str) {
    fn edge(part: Option<&Part>) -> &str {
        match part {
            Some(Part::Lit(s)) => s.as_str(),
            _ => "",
        }
    }
    (edge(t.first()), edge(t.last()))
}

fn template_may_match(pattern: &str, t: &Template) -> bool {
    let (head, tail) = literal_edges(t);
    let pre = pattern.split('*').next().unwrap_or_default();
    let suf = pattern.rsplit('*').next().unwrap_or_default();
    (head.starts_with(pre) || pre.starts_with(head)) && (tail.ends_with(suf) || suf.ends_with(tail))
}

fn template_always_matches(pattern: &str, t: &Template) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    let [pre, middles @ .., suf] = parts.as_slice() else {
        return false;
    };
    if middles.iter().any(|m| !m.is_empty()) {
        return false;
    }
    let (head, tail) = literal_edges(t);
    head.starts_with(pre) && tail.ends_with(suf)
}

fn render_template(t: &Template) -> String {
    t.iter()
        .map(|p| match p {
            Part::Lit(s) => s.as_str(),
            Part::Dyn => "…",
        })
        .collect()
}

fn template_of(node: Node, src: &[u8], env: &Env, quoted: bool) -> Option<Template> {
    match node.kind() {
        "simple_expansion" | "expansion" => match resolve_expansion(node, src, env) {
            Some(v) => Some(vec![Part::Lit(v)]),
            None => quoted.then(|| vec![Part::Dyn]),
        },
        "string" => {
            let mut out = Vec::new();
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() == "string_content" {
                    out.push(Part::Lit(unescape_dquoted(child.utf8_text(src).ok()?)));
                } else {
                    out.extend(template_of(child, src, env, true)?);
                }
            }
            Some(out)
        }
        "concatenation" => {
            let mut out = Vec::new();
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                out.extend(template_of(child, src, env, quoted)?);
            }
            Some(out)
        }
        _ => literal_of(node, src, env).map(|v| vec![Part::Lit(v)]),
    }
}

fn operand_template(node: Node, src: &[u8], env: &Env) -> Option<Template> {
    let mut out: Template = Vec::new();
    for part in template_of(node, src, env, false)? {
        if let Part::Lit(s) = &part {
            if s.is_empty() {
                continue;
            }
            if let Some(Part::Lit(prev)) = out.last_mut() {
                prev.push_str(s);
                continue;
            }
        }
        out.push(part);
    }
    let leads_with_literal = matches!(out.first(), Some(Part::Lit(s)) if !s.starts_with('-'));
    (leads_with_literal && out.contains(&Part::Dyn)).then_some(out)
}

fn asks_for_help(g: &crate::config::Guarded, rest: &[Token]) -> bool {
    if g.help_flags.is_empty() || rest.iter().any(Option::is_none) {
        return false;
    }
    let takes_value = |t: &str| {
        g.value_flags.iter().any(|f| f == t) || g.ask_flags.iter().any(|r| r.flags.iter().any(|f| f == t))
    };
    rest.iter().enumerate().any(|(i, t)| {
        let t = t.as_deref().unwrap_or_default();
        g.help_flags.iter().any(|h| h == t)
            && !i
                .checked_sub(1)
                .and_then(|p| rest[p].as_deref())
                .is_some_and(takes_value)
    })
}

fn excepted(rule: &crate::config::FlagRule, path: &[String]) -> bool {
    let plain = path.iter().all(|t| !t.contains(['?', '#']) && !t.contains(".."));
    plain && rule.except.iter().any(|p| subcommand_matches(p, path))
}

fn flag_escalation(
    g: &crate::config::Guarded,
    path: &[String],
    rest: &[Token],
    templated: Option<usize>,
) -> Option<(String, bool)> {
    g.ask_flags
        .iter()
        .filter(|rule| subcommand_matches(&rule.subcommand, path) && !excepted(rule, path))
        .find_map(|rule| {
            first_flag_hit(rule, rest, templated).map(|(hit, runtime)| (format!("{hit} on {}", rule.subcommand), runtime))
        })
}

fn first_flag_hit(rule: &crate::config::FlagRule, rest: &[Token], templated: Option<usize>) -> Option<(String, bool)> {
    let is_safe = |flag: &str, value: Option<&str>| {
        rule.safe_values
            .get(flag)
            .zip(value)
            .is_some_and(|(ok, v)| ok.iter().any(|s| s.eq_ignore_ascii_case(v)))
    };
    let next_value = |i: usize| rest.get(i + 1).and_then(|t| t.as_deref());
    let mut i = 0;
    while i < rest.len() {
        let Some(text) = rest[i].as_deref() else {
            if templated == Some(i) {
                i += 1;
                continue;
            }
            return Some(("an argument built at runtime".to_string(), true));
        };
        i += 1;
        if let Some(long) = text.strip_prefix("--").filter(|l| !l.is_empty()) {
            let (name, attached) = match long.split_once('=') {
                Some((n, v)) => (format!("--{n}"), Some(v)),
                None => (text.to_string(), None),
            };
            if !rule.flags.contains(&name) {
                continue;
            }
            let value = attached.or_else(|| next_value(i - 1));
            if !is_safe(&name, value) {
                return Some((name, value.is_none() && rest.get(i).is_some_and(Option::is_none)));
            }
            if attached.is_none() {
                i += 1;
            }
        } else if let Some(cluster) = text.strip_prefix('-').filter(|c| !c.is_empty() && !c.starts_with('-')) {
            for (pos, c) in cluster.char_indices() {
                let flag = format!("-{c}");
                if !rule.flags.contains(&flag) {
                    continue;
                }
                let remainder = &cluster[pos + c.len_utf8()..];
                let value = if remainder.is_empty() { next_value(i - 1) } else { Some(remainder) };
                if !is_safe(&flag, value) {
                    return Some((flag, value.is_none() && remainder.is_empty() && rest.get(i).is_some_and(Option::is_none)));
                }
                if remainder.is_empty() {
                    i += 1;
                }
                break;
            }
        }
    }
    None
}

/// Resolves `$NAME` and `${NAME}` only. Anything with a modifier, such as
/// `${NAME:-default}`, stays unknown.
fn resolve_expansion(node: Node, src: &[u8], env: &Env) -> Token {
    env.get(expansion_name(node, src)?).cloned()
}

fn expansion_name<'s>(node: Node, src: &'s [u8]) -> Option<&'s str> {
    let text = node.utf8_text(src).ok()?;
    let name = text
        .strip_prefix("${")
        .and_then(|s| s.strip_suffix('}'))
        .or_else(|| text.strip_prefix('$'))?;
    (!name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')).then_some(name)
}

fn substituted_command(node: Node) -> Option<Node> {
    let mut cursor = node.walk();
    let sub = match node.kind() {
        "command_substitution" => node,
        "string" => match node.named_children(&mut cursor).collect::<Vec<_>>().as_slice() {
            [only] if only.kind() == "command_substitution" => *only,
            _ => return None,
        },
        _ => return None,
    };
    let mut cursor = sub.walk();
    match sub.named_children(&mut cursor).collect::<Vec<_>>().as_slice() {
        [cmd] if cmd.kind() == "command" => Some(*cmd),
        _ => None,
    }
}

fn starts_with_tmpdir(node: Node, src: &[u8]) -> bool {
    let mut cursor = node.walk();
    let first = match node.kind() {
        "string" | "concatenation" => node.named_children(&mut cursor).next(),
        _ => Some(node),
    };
    first.filter(|f| matches!(f.kind(), "expansion" | "simple_expansion")).is_some_and(|f| {
        f.utf8_text(src).is_ok_and(|t| {
            let name = t.trim_start_matches('$').trim_start_matches('{');
            name.starts_with("TMPDIR") && !name["TMPDIR".len()..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        })
    })
}

fn binary_lookup(node: Node, src: &[u8], env: &Env) -> Token {
    let (tokens, _, _) = command_words(substituted_command(node)?, src, env);
    let words: Vec<&str> = tokens.iter().map(|t| t.as_deref()).collect::<Option<_>>()?;
    let tool = match words.as_slice() {
        ["command", "-v", tool] | ["command", "-v", "-p", tool] | ["command", "-p", "-v", tool] => tool,
        ["whence", "-p", tool] | ["which", tool] => tool,
        _ => return None,
    };
    (!tool.is_empty() && !tool.starts_with('-') && !tool.contains(char::is_whitespace)).then(|| tool.to_string())
}

fn mktemp_dir(node: Node, src: &[u8], env: &Env) -> Option<Option<String>> {
    let cmd = substituted_command(node)?;
    let mut cursor = cmd.walk();
    let words: Vec<Node> = cmd
        .children(&mut cursor)
        .filter(|n| {
            matches!(
                n.kind(),
                "command_name" | "word" | "string" | "raw_string" | "concatenation" | "simple_expansion" | "expansion" | "number"
            )
        })
        .collect();
    let (head, args) = words.split_first()?;
    if literal_of(*head, src, env).is_none_or(|n| basename(&n) != "mktemp") {
        return None;
    }
    let tmpdir = env
        .get("TMPDIR")
        .map(|t| t.trim_end_matches('/').to_string())
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| "/tmp".to_string());
    let mut dir_flag: Option<Option<String>> = None;
    let mut in_tmpdir = false;
    let mut template = None;
    let mut i = 0;
    while i < args.len() {
        let text = literal_of(args[i], src, env);
        match text.as_deref() {
            Some("-p") | Some("--tmpdir") => {
                dir_flag = Some(args.get(i + 1).and_then(|n| literal_of(*n, src, env)));
                i += 1;
            }
            Some(t) if t.starts_with("--tmpdir=") => dir_flag = Some(Some(t["--tmpdir=".len()..].to_string())),
            Some("-t") => in_tmpdir = true,
            Some(t) if t.starts_with('-') && t.len() > 1 => {}
            _ if template.is_none() => template = Some(args[i]),
            _ => {}
        }
        i += 1;
    }
    let dir = match (dir_flag, template) {
        (Some(d), _) => d,
        (None, None) => Some(tmpdir),
        (None, Some(_)) if in_tmpdir => Some(tmpdir),
        (None, Some(t)) => match literal_of(t, src, env) {
            Some(path) if path.starts_with('/') => {
                std::path::Path::new(&path).parent().map(|p| p.display().to_string())
            }
            Some(_) => None,
            None => starts_with_tmpdir(t, src).then_some(tmpdir),
        },
    };
    Some(dir.map(|d| d.trim_end_matches('/').to_string()))
}

fn expand_root(root: &str, env: &Env) -> Option<String> {
    let expanded = match root.strip_prefix('$') {
        Some(var) => {
            let (name, tail) = var.split_once('/').unwrap_or((var, ""));
            let base = env.get(name)?;
            if tail.is_empty() {
                base.clone()
            } else {
                format!("{}/{tail}", base.trim_end_matches('/'))
            }
        }
        None => root.to_string(),
    };
    let trimmed = expanded.trim_end_matches('/');
    trimmed.starts_with('/').then(|| trimmed.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Cwd {
    Known(String),
    Unknown,
}

const MAX_CWDS: usize = 64;

fn normalize(path: &str) -> String {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    format!("/{}", segments.join("/"))
}

fn logical_dir(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    format!("/{}", out.join("/"))
}

fn change_dir(from: &Cwd, target: Option<&str>) -> Cwd {
    match target {
        None => Cwd::Unknown,
        Some(t) if t == "-" || t.starts_with('~') => Cwd::Unknown,
        Some(t) if t.starts_with('/') => Cwd::Known(logical_dir(t)),
        Some(t) => match from {
            Cwd::Known(base) => Cwd::Known(logical_dir(&format!("{base}/{t}"))),
            Cwd::Unknown => Cwd::Unknown,
        },
    }
}

fn is_dir_change(node: Node, src: &[u8]) -> bool {
    node.child_by_field_name("name")
        .and_then(|n| n.utf8_text(src).ok())
        .is_some_and(|n| matches!(basename(n), "cd" | "pushd"))
}

fn only_dir_changes(node: Node, src: &[u8]) -> bool {
    match node.kind() {
        "command" => is_dir_change(node, src),
        "list" | "redirected_statement" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .filter(|c| c.kind() != "file_redirect")
                .all(|c| only_dir_changes(c, src))
        }
        _ => false,
    }
}

fn always_runs(node: Node, src: &[u8]) -> bool {
    let mut child = node;
    while let Some(parent) = child.parent() {
        match parent.kind() {
            "program" => return true,
            "redirected_statement" | "compound_statement" => {}
            "list" => {
                let first = parent.named_child(0);
                if first.is_some_and(|f| f.id() != child.id()) {
                    let chained = parent
                        .child_by_field_name("operator")
                        .or_else(|| {
                            let mut cursor = parent.walk();
                            parent.children(&mut cursor).find(|c| matches!(c.kind(), "&&" | "||"))
                        })
                        .is_some_and(|op| op.kind() == "&&");
                    if !chained || !first.is_some_and(|f| only_dir_changes(f, src)) {
                        return false;
                    }
                }
            }
            _ => return false,
        }
        child = parent;
    }
    false
}

fn under_root(path: &str, roots: &[String]) -> bool {
    if path.contains("..") {
        return false;
    }
    let path = normalize(path);
    roots.iter().any(|r| {
        let Some(rest) = path.strip_prefix(r.as_str()).and_then(|rest| rest.strip_prefix('/')) else {
            return false;
        };
        let mut segments = rest.split('/');
        segments.next().is_some_and(|first| !first.is_empty() && !first.contains(['*', '?', '[']))
            && !rest.split('/').any(|s| s == ".git")
    })
}

fn physical(path: &str) -> Option<String> {
    let path = std::path::Path::new(path);
    let name = path.file_name()?;
    let parent = std::fs::canonicalize(path.parent()?).ok()?;
    Some(parent.join(name).display().to_string())
}

fn safe_path(path: &str, roots: &[String], local: bool) -> bool {
    let resolved = if local { physical(path) } else { None };
    under_root(resolved.as_deref().unwrap_or(path), roots)
}

fn safe_target(p: &str, roots: &[String], cwds: &[Cwd], remote: bool) -> bool {
    if p.starts_with('/') {
        return safe_path(p, roots, !remote);
    }
    if remote || p.starts_with('~') {
        return false;
    }
    cwds.iter().all(|c| match c {
        Cwd::Known(base) => safe_path(&format!("{base}/{p}"), roots, true),
        Cwd::Unknown => false,
    })
}

fn owned_target(p: &str, cwds: &[Cwd], session: &str) -> bool {
    let candidates: Vec<String> = if p.starts_with('/') {
        vec![p.to_string()]
    } else if p.starts_with('~') {
        return false;
    } else {
        let mut known = Vec::new();
        for c in cwds {
            match c {
                Cwd::Known(base) => known.push(format!("{base}/{p}")),
                Cwd::Unknown => return false,
            }
        }
        known
    };
    candidates.iter().all(|c| {
        let Some(real) = physical(c) else {
            return false;
        };
        let real_path = std::path::Path::new(&real);
        if real_path.join(".git").exists() {
            return false;
        }
        let Some(worktree) = real_path.ancestors().skip(1).find(|d| d.join(".git").exists()) else {
            return false;
        };
        crate::stamp::owner(worktree).as_deref() == Some(session)
            && under_root(&real, &[worktree.display().to_string()])
    })
}

fn unsafe_target(
    g: &crate::config::Guarded,
    rest: &[Token],
    chain: &[String],
    env: &Env,
    cwds: &[Cwd],
    session: Option<&str>,
) -> Option<(String, bool)> {
    let mut applies = g.path_flags.is_empty();
    let mut targets = Vec::new();
    let mut after_ddash = false;
    for t in rest {
        match t.as_deref() {
            Some("--") if !after_ddash => after_ddash = true,
            Some(text) if !after_ddash && text.starts_with('-') && text.len() > 1 => {
                if g.path_flags.iter().any(|f| flag_matches(f, text)) {
                    applies = true;
                }
            }
            other => targets.push(other),
        }
    }
    if !applies {
        return None;
    }
    if chain.iter().any(|c| c == "xargs") {
        return Some(("<targets read from stdin>".to_string(), true));
    }
    let mut roots: Vec<String> = Vec::new();
    for root in g.safe_paths.iter().filter_map(|r| expand_root(r, env)) {
        let real = std::fs::canonicalize(&root).ok().map(|p| p.display().to_string());
        for r in std::iter::once(normalize(&root)).chain(real) {
            if !roots.contains(&r) {
                roots.push(r);
            }
        }
    }
    let remote = chain.iter().any(|c| c == "ssh");
    let owner = session.filter(|s| g.owned_worktrees && !remote && !s.is_empty());
    targets.into_iter().find_map(|text| match text {
        Some(p) if safe_target(p, &roots, cwds, remote) => None,
        Some(p) if owner.is_some_and(|s| owned_target(p, cwds, s)) => None,
        Some(p) => Some((p.to_string(), false)),
        None => Some(("…".to_string(), true)),
    })
}

fn unescape_word(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn unescape_dquoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, chars.peek()) {
            ('\\', Some('\n')) => {
                chars.next();
            }
            ('\\', Some(&next @ ('$' | '`' | '"' | '\\'))) => {
                chars.next();
                out.push(next);
            }
            _ => out.push(c),
        }
    }
    out
}

/// The literal value of a node, or `None` if any part of it is dynamic.
fn literal_of(node: Node, src: &[u8], env: &Env) -> Token {
    match node.kind() {
        "simple_expansion" | "expansion" => resolve_expansion(node, src, env),
        "command_substitution" | "arithmetic_expansion" | "process_substitution" => None,
        "word" | "number" | "test_operator" => Some(unescape_word(node.utf8_text(src).ok()?)),
        "raw_string" => {
            let t = node.utf8_text(src).ok()?;
            Some(t.trim_start_matches('\'').trim_end_matches('\'').to_string())
        }
        "ansi_c_string" => {
            let t = node.utf8_text(src).ok()?;
            Some(unescape_word(t.trim_start_matches("$'").trim_end_matches('\'')))
        }
        "string" | "translated_string" => {
            let mut out = String::new();
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() == "string_content" {
                    out.push_str(&unescape_dquoted(child.utf8_text(src).ok()?));
                } else {
                    out.push_str(&literal_of(child, src, env)?);
                }
            }
            Some(out)
        }
        "concatenation" | "command_name" => {
            let mut out = String::new();
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                out.push_str(&literal_of(child, src, env)?);
            }
            Some(out)
        }
        _ => None,
    }
}

/// A `for` value carrying glob or brace metacharacters expands against the
/// filesystem, so it names whatever is on disk rather than itself.
fn loop_value(node: Node, src: &[u8], env: &Env) -> Token {
    let v = literal_of(node, src, env)?;
    (!v.contains(['*', '?', '[', '{', '~'])).then_some(v)
}

fn basename(s: &str) -> &str {
    s.rsplit('/').next().unwrap_or(s)
}

fn is_assignment(s: &str) -> bool {
    match s.find('=') {
        Some(0) | None => false,
        Some(i) => {
            let name = &s[..i];
            name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
    }
}

/// Collect a command node's own name plus its argument tokens, in order.
fn command_tokens(node: Node, src: &[u8], env: &Env) -> Vec<Token> {
    command_words(node, src, env).0
}

fn unwrap_name(node: Node) -> Node {
    match node.kind() {
        "command_name" if node.named_child_count() == 1 => node.named_child(0).unwrap_or(node),
        _ => node,
    }
}

fn split_expansion(node: Node, src: &[u8], env: &Env) -> Option<Vec<String>> {
    let inner = unwrap_name(node);
    if !matches!(inner.kind(), "simple_expansion" | "expansion") {
        return None;
    }
    let value = literal_of(inner, src, env)?;
    (value.is_empty() || value.contains(char::is_whitespace))
        .then(|| value.split_whitespace().map(str::to_string).collect())
}

fn splits_inside(node: Node, src: &[u8], env: &Env) -> bool {
    let inner = unwrap_name(node);
    if inner.kind() != "concatenation" {
        return false;
    }
    let mut cursor = inner.walk();
    inner.children(&mut cursor).any(|c| {
        matches!(c.kind(), "simple_expansion" | "expansion")
            && literal_of(c, src, env).is_some_and(|v| v.contains(char::is_whitespace))
    })
}

fn command_words(node: Node, src: &[u8], env: &Env) -> (Vec<Token>, Vec<Option<Template>>, Vec<Word>) {
    let mut tokens = Vec::new();
    let mut templates = Vec::new();
    let mut temps = Vec::new();
    let mut cursor = node.walk();
    if cursor.goto_first_child() {
        loop {
            if matches!(cursor.field_name(), Some("name") | Some("argument"))
                && let Some(words) = split_expansion(cursor.node(), src, env)
            {
                for word in words {
                    tokens.push(Some(word));
                    templates.push(None);
                    temps.push(Word::default());
                }
            } else if matches!(cursor.field_name(), Some("name") | Some("argument")) {
                let token = literal_of(cursor.node(), src, env).filter(|_| !splits_inside(cursor.node(), src, env));
                temps.push(match token {
                    Some(_) => Word::default(),
                    None => Word {
                        shape: template_of(cursor.node(), src, env, true),
                        dashed: cursor.node().utf8_text(src).is_ok_and(|t| t.starts_with('-')),
                        assigns: cursor.node().utf8_text(src).is_ok_and(is_assignment),
                        bare: !matches!(
                            unwrap_name(cursor.node()).kind(),
                            "string" | "raw_string" | "ansi_c_string" | "translated_string"
                        ),
                    },
                });
                templates.push(match token {
                    Some(_) => None,
                    None => operand_template(cursor.node(), src, env),
                });
                tokens.push(token);
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }
    (tokens, templates, temps)
}

#[derive(Debug, Clone)]
enum Stdin {
    Inherited,
    Text(String),
    File(Token),
    Opaque(String),
}

#[derive(Debug, Clone, Default)]
struct Input {
    stdin: Option<Stdin>,
    assigns: Vec<(String, Token)>,
}

fn heredoc_text(redirect: Node, src: &[u8]) -> Option<String> {
    let mut cursor = redirect.walk();
    let children: Vec<Node> = redirect.children(&mut cursor).collect();
    let quoted = children
        .iter()
        .find(|c| c.kind() == "heredoc_start")
        .and_then(|c| c.utf8_text(src).ok())
        .is_some_and(|t| t.contains(['\'', '"', '\\']));
    let Some(body) = children.iter().find(|c| c.kind() == "heredoc_body") else {
        return Some(String::new());
    };
    let text = body.utf8_text(src).ok()?;
    if !quoted {
        let mut c = body.walk();
        let expands = body.named_children(&mut c).any(|n| n.kind() != "heredoc_content");
        let escapes = ["\\\\", "\\$", "\\`", "\\\n"].iter().any(|e| text.contains(e));
        if expands || escapes {
            return None;
        }
    }
    Some(text.to_string())
}

fn is_cat(node: Node, src: &[u8], env: &Env) -> bool {
    node.kind() == "command"
        && matches!(command_tokens(node, src, env).as_slice(), [Some(c)] if basename(c) == "cat")
}

fn heredoc_stdin(redirect: Node, src: &[u8]) -> Stdin {
    heredoc_text(redirect, src).map_or_else(|| Stdin::Opaque("a heredoc with expansions".into()), Stdin::Text)
}

fn input_redirect(node: Node, src: &[u8], env: &Env) -> Option<Stdin> {
    let mut cursor = node.walk();
    let redirects: Vec<Node> = node.children(&mut cursor).collect();
    redirects.into_iter().rev().find_map(|r| match r.kind() {
        "heredoc_redirect" => Some(heredoc_stdin(r, src)),
        "herestring_redirect" => Some(
            r.named_child(0)
                .and_then(|v| literal_of(v, src, env))
                .map_or_else(|| Stdin::Opaque("a here-string built at runtime".into()), Stdin::Text),
        ),
        "file_redirect" => {
            let mut c = r.walk();
            let ops: Vec<&str> = r.children(&mut c).filter(|t| !t.is_named()).map(|t| t.kind()).collect();
            if ops == ["<"] {
                Some(Stdin::File(r.child_by_field_name("destination").and_then(|d| literal_of(d, src, env))))
            } else if ops.iter().any(|o| o.starts_with('<')) {
                Some(Stdin::Opaque("an unusual input redirect".into()))
            } else {
                None
            }
        }
        _ => None,
    })
}

fn producer_output(node: Node, src: &[u8], env: &Env) -> Stdin {
    if node.kind() == "redirected_statement"
        && node.child_by_field_name("body").is_some_and(|b| is_cat(b, src, env))
    {
        let mut cursor = node.walk();
        if let Some(h) = node.children(&mut cursor).find(|c| c.kind() == "heredoc_redirect") {
            return heredoc_stdin(h, src);
        }
    }
    if node.kind() != "command" {
        return Stdin::Opaque("stdin from a compound command".into());
    }
    let tokens = command_tokens(node, src, env);
    let Some(words) = tokens.iter().map(|t| t.as_deref()).collect::<Option<Vec<&str>>>() else {
        return Stdin::Opaque("stdin built at runtime".into());
    };
    match words.split_first() {
        Some((head, args)) if basename(head) == "echo" => {
            let args: Vec<&str> = args.iter().copied().skip_while(|a| matches!(*a, "-n" | "-e" | "-E")).collect();
            Stdin::Text(args.join(" "))
        }
        Some((head, [only])) if basename(head) == "printf" && !only.contains('%') => {
            Stdin::Text(only.replace("\\n", "\n"))
        }
        Some((head, [fmt, rest @ ..])) if basename(head) == "printf" && matches!(*fmt, "%s\\n" | "%s\n") => {
            Stdin::Text(rest.join("\n"))
        }
        Some((head, _)) => Stdin::Opaque(format!("stdin from `{}`", basename(head))),
        None => Stdin::Opaque("stdin from an empty command".into()),
    }
}

fn stdin_of(node: Node, src: &[u8], env: &Env) -> Stdin {
    if let Some(s) = input_redirect(node, src, env) {
        return s;
    }
    let mut n = node;
    while let Some(parent) = n.parent() {
        match parent.kind() {
            "redirected_statement" if parent.child_by_field_name("body").is_some_and(|b| b.id() == n.id()) => {
                if let Some(s) = input_redirect(parent, src, env) {
                    return s;
                }
                n = parent;
            }
            "pipeline" => {
                let mut cursor = parent.walk();
                let members: Vec<Node> = parent.named_children(&mut cursor).collect();
                return match members.iter().position(|m| m.id() == n.id()) {
                    Some(i) if i > 0 => producer_output(members[i - 1], src, env),
                    _ => match parent.parent().filter(|p| p.kind() == "heredoc_redirect") {
                        Some(h) => match h.parent().and_then(|r| r.child_by_field_name("body")) {
                            Some(b) if is_cat(b, src, env) => heredoc_stdin(h, src),
                            _ => Stdin::Opaque("stdin from a pipeline".into()),
                        },
                        None => Stdin::Inherited,
                    },
                };
            }
            _ => return Stdin::Inherited,
        }
    }
    Stdin::Inherited
}

fn prefix_assigns(node: Node, src: &[u8], env: &Env) -> Vec<(String, Token)> {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .filter(|c| c.kind() == "variable_assignment")
        .filter_map(|a| {
            let name = a.child_by_field_name("name")?.utf8_text(src).ok()?.to_string();
            let value = a.child_by_field_name("value").map_or(Some(String::new()), |v| literal_of(v, src, env));
            Some((name, value))
        })
        .collect()
}

fn flag_occurrences(rest: &[Token], flag: &str) -> Vec<Token> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        if let Some(t) = rest[i].as_deref() {
            if t == "--" {
                break;
            }
            if t == flag {
                if let Some(v) = rest.get(i + 1) {
                    out.push(v.clone());
                }
                i += 2;
                continue;
            }
            if flag.starts_with("--") {
                if let Some(v) = t.strip_prefix(flag).and_then(|r| r.strip_prefix('=')) {
                    out.push(Some(v.to_string()));
                }
            } else if flag.len() == 2 && t.len() > 2 && t.starts_with(flag) {
                out.push(Some(t[2..].to_string()));
            }
        }
        i += 1;
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Hit {
    No,
    Maybe,
    Yes,
}

fn any_hit(values: impl IntoIterator<Item = Token>, patterns: &[String]) -> Hit {
    values.into_iter().fold(Hit::No, |acc, v| {
        acc.max(match v {
            Some(t) if patterns.iter().any(|p| glob_token(p, &t)) => Hit::Yes,
            Some(_) => Hit::No,
            None => Hit::Maybe,
        })
    })
}

struct Call<'c> {
    path: &'c [String],
    stop: Option<usize>,
    rest: &'c [Token],
    words: &'c [Word],
    assigns: &'c [(String, Token)],
}

fn positionals(call: &Call, takes_value: impl Fn(&str) -> bool) -> Vec<Token> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < call.rest.len() {
        let word = call.words.get(i).cloned().unwrap_or_default();
        match call.rest[i].as_deref() {
            Some("--") => {
                out.extend(call.rest[i + 1..].iter().cloned());
                break;
            }
            Some(t) if t.starts_with('-') && t.len() > 1 => {
                if !t.contains('=') && takes_value(t) {
                    i += 1;
                }
            }
            None if word.dashed => {}
            other => out.push(other.map(str::to_string)),
        }
        i += 1;
    }
    out
}

fn rule_hit(rule: &crate::config::SqlRule, g: &crate::config::Guarded, call: &Call) -> Hit {
    if let Some(p) = &rule.subcommand
        && !subcommand_matches(p, call.path)
    {
        let tokens: Vec<&str> = p.split_whitespace().collect();
        let prefix_ok =
            tokens.len() > call.path.len() && tokens.iter().zip(call.path).all(|(p, s)| glob_token(p, s));
        return if call.stop.is_some() && prefix_ok { Hit::Maybe } else { Hit::No };
    }
    if rule.flag_values.is_empty() && rule.operands.is_empty() && rule.env_values.is_empty() {
        return Hit::Yes;
    }
    let mut hit = Hit::No;
    for (flag, patterns) in &rule.flag_values {
        hit = hit.max(any_hit(flag_occurrences(call.rest, flag), patterns));
    }
    if !rule.operands.is_empty() {
        let takes_value = |t: &str| {
            g.value_flags.iter().chain(&rule.command_flags).chain(&rule.file_flags).any(|f| f == t)
                || rule.flag_values.contains_key(t)
        };
        hit = hit.max(any_hit(positionals(call, takes_value), &rule.operands));
    }
    for (name, patterns) in &rule.env_values {
        let values = call.assigns.iter().filter(|(n, _)| n == name || n == "?").map(|(_, v)| v.clone());
        hit = hit.max(any_hit(values, patterns));
    }
    hit
}

struct SqlPolicy {
    read_only: Action,
    write: Action,
    deny: Vec<String>,
    ask_tables: Vec<String>,
    ask_columns: Vec<String>,
    command_flags: Vec<String>,
    file_flags: Vec<String>,
    stdin: bool,
}

fn union(into: &mut Vec<String>, from: &[String]) {
    for x in from {
        if !into.contains(x) {
            into.push(x.clone());
        }
    }
}

fn sql_policy(g: &crate::config::Guarded, call: &Call) -> Option<SqlPolicy> {
    let mut chosen: Vec<&crate::config::SqlRule> = Vec::new();
    let mut certain = false;
    for rule in &g.sql {
        match rule_hit(rule, g, call) {
            Hit::No => {}
            Hit::Maybe => chosen.push(rule),
            Hit::Yes => {
                certain = chosen.is_empty();
                chosen.push(rule);
                break;
            }
        }
    }
    let (first, others) = chosen.split_first()?;
    let mut p = SqlPolicy {
        read_only: first.read_only,
        write: first.write,
        deny: first.deny.clone(),
        ask_tables: first.ask_tables.clone(),
        ask_columns: first.ask_columns.clone(),
        command_flags: first.command_flags.clone(),
        file_flags: first.file_flags.clone(),
        stdin: first.stdin,
    };
    if certain {
        return Some(p);
    }
    for r in others {
        p.read_only = p.read_only.max(r.read_only);
        p.write = p.write.max(r.write);
        union(&mut p.deny, &r.deny);
        union(&mut p.ask_tables, &r.ask_tables);
        union(&mut p.ask_columns, &r.ask_columns);
        union(&mut p.command_flags, &r.command_flags);
        union(&mut p.file_flags, &r.file_flags);
        p.stdin |= r.stdin;
    }
    Some(p)
}

enum Wrapped {
    At(usize),
    Dynamic,
    NotFound,
}

/// Exact match, or the flag's letter bundled into a short-option cluster
/// such as `-lc` carrying `-c`.
fn flag_matches(flag: &str, text: &str) -> bool {
    if flag == text {
        return true;
    }
    flag.len() == 2
        && flag.starts_with('-')
        && text.starts_with('-')
        && !text.starts_with("--")
        && text.contains(flag.as_bytes()[1] as char)
}

/// Walk a wrapper's operands, skipping flags, their values, `VAR=value`
/// prefixes and any fixed leading operands, to find the command it runs.
fn find_wrapped(rest: &[Token], w: &crate::config::Wrapper, words: &[Word]) -> Wrapped {
    if !w.inhibit_flags.is_empty() {
        for t in rest {
            let Some(text) = t.as_deref() else { continue };
            if text == "--" {
                break;
            }
            if w.inhibit_flags.iter().any(|f| flag_matches(f, text)) {
                return Wrapped::NotFound;
            }
        }
    }
    let mut i = 0;
    let mut positionals = w.skip_positionals;
    let mut after_ddash = false;
    while i < rest.len() {
        let Some(text) = rest[i].as_deref() else {
            if words.get(i).is_some_and(|w| w.assigns) {
                i += 1;
                continue;
            }
            return Wrapped::Dynamic;
        };
        if !after_ddash && text == "--" {
            after_ddash = true;
            i += 1;
            continue;
        }
        if !after_ddash && text.starts_with('-') && text.len() > 1 {
            if w.value_flags.iter().any(|f| f == text) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if is_assignment(text) {
            i += 1;
            continue;
        }
        if positionals > 0 {
            positionals -= 1;
            i += 1;
            continue;
        }
        return Wrapped::At(i);
    }
    Wrapped::NotFound
}

/// Index of a shell's command-flag payload. Handles bundled short flags, so
/// `-lc` counts as carrying `-c`.
fn find_shell_payload(rest: &[Token], flags: &[String]) -> Wrapped {
    if flags.is_empty() {
        for (i, t) in rest.iter().enumerate() {
            let Some(text) = t.as_deref() else {
                return Wrapped::Dynamic;
            };
            if !text.starts_with('-') {
                return Wrapped::At(i);
            }
        }
        return Wrapped::NotFound;
    }
    for (i, t) in rest.iter().enumerate() {
        // A dynamic operand with no command flag anywhere is `bash "$script"`,
        // which is the opaque-script case: the guard reads the command, not
        // the filesystem, so it stays as quiet here as it does for
        // `bash deploy.sh`. Finding the flag and *then* a dynamic payload is a
        // different thing entirely, and is still reported by the caller.
        let Some(text) = t.as_deref() else { continue };
        if flags.iter().any(|f| flag_matches(f, text)) {
            return if i + 1 < rest.len() {
                Wrapped::At(i + 1)
            } else {
                Wrapped::NotFound
            };
        }
    }
    Wrapped::NotFound
}

struct Scanner<'a> {
    cfg: &'a Config,
    findings: Vec<Finding>,
    env: Env,
    /// Every non-guarded command the tree runs. An outright `allow` approves
    /// the whole Bash call, so these have to be accounted for before one is
    /// emitted.
    plain_commands: Vec<String>,
    cwds: Vec<Cwd>,
    files: HashMap<String, Option<String>>,
    session: Option<String>,
}

impl<'a> Scanner<'a> {
    fn unresolved(&mut self, what: impl Into<String>) {
        self.push_unresolved(what.into(), false);
    }

    fn unresolved_at_runtime(&mut self, what: impl Into<String>) {
        self.push_unresolved(what.into(), true);
    }

    fn push_unresolved(&mut self, what: String, runtime: bool) {
        if self.cfg.fail_closed {
            self.findings.push(Finding::Unresolved { what, action: self.cfg.unresolved_action, runtime });
        }
    }

    fn scan_source(&mut self, source: &str, depth: usize) {
        if depth > MAX_DEPTH {
            self.unresolved("nested shell payloads exceed the depth limit");
            return;
        }
        let mut parser = Parser::new();
        if parser.set_language(&tree_sitter_bash::LANGUAGE.into()).is_err() {
            self.unresolved("bash grammar failed to load");
            return;
        }
        let Some(tree) = parser.parse(source, None) else {
            self.unresolved("command could not be parsed");
            return;
        };
        let root = tree.root_node();
        if self.cfg.flag_syntax_errors && root.has_error() {
            self.unresolved("command contains a syntax error");
        }

        self.walk(root, source.as_bytes(), depth);
    }

    fn walk(&mut self, root: Node, src: &[u8], depth: usize) {
        let mut cursor = root.walk();
        // Pre-order, source order, so an assignment is recorded before the
        // command that expands it.
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            match node.kind() {
                "command" => self.handle_command(node, src, depth),
                "pipeline" => self.handle_pipeline(node, src),
                "redirected_statement" => self.handle_redirect(node, src, depth),
                "variable_assignment" => self.record_assignment(node, src),
                // Handled bodies are walked per binding, so skip the descent
                // that would otherwise scan them again unbound.
                "for_statement" if self.handle_for(node, src, depth) => continue,
                _ => {}
            }
            let children: Vec<Node> = node.children(&mut cursor).collect();
            stack.extend(children.into_iter().rev());
        }
    }

    /// A `for` loop over a literal word list is statically enumerable, so the
    /// body is scanned once per binding. Without this every `$f` inside the
    /// loop looks like a name built at runtime, which was the single largest
    /// source of false prompts after `$PWD`. It also sharpens detection: a
    /// loop over tool names that includes a guarded one now trips.
    fn handle_for(&mut self, node: Node, src: &[u8], depth: usize) -> bool {
        let (Some(var), Some(body)) = (
            node.child_by_field_name("variable"),
            node.child_by_field_name("body"),
        ) else {
            return false;
        };
        let Ok(name) = var.utf8_text(src) else {
            return false;
        };

        let mut cursor = node.walk();
        let values: Vec<Token> = node
            .children_by_field_name("value", &mut cursor)
            .map(|v| loop_value(v, src, &self.env))
            .collect();
        // No word list at all means `for f; do …` over "$@", which is not
        // enumerable from the source.
        if values.is_empty() || values.len() > MAX_LOOP_VALUES {
            return false;
        }

        let outer = self.env.get(name).cloned();
        for value in values {
            self.bind(name, value);
            self.walk(body, src, depth);
        }
        self.bind(name, outer);
        true
    }

    /// An unresolvable value must clear any earlier binding rather than leave
    /// a stale one to be substituted for it.
    fn bind(&mut self, name: &str, value: Token) {
        match value {
            Some(v) => self.env.insert(name.to_string(), v),
            None => self.env.remove(name),
        };
    }

    /// Only statement-level assignments persist. A command prefix such as
    /// `AWS_PROFILE=x aws …` is scoped to that one command, so recording it
    /// could wrongly resolve a later expansion.
    fn record_assignment(&mut self, node: Node, src: &[u8]) {
        if node.parent().map(|p| p.kind()) == Some("command") {
            return;
        }
        let (Some(name), Some(value)) = (
            node.child_by_field_name("name"),
            node.child_by_field_name("value"),
        ) else {
            return;
        };
        let Ok(name) = name.utf8_text(src) else {
            return;
        };
        let value = match mktemp_dir(value, src, &self.env) {
            Some(dir) => dir.map(|d| format!("{d}/mktemp-{name}")),
            None => binary_lookup(value, src, &self.env).or_else(|| literal_of(value, src, &self.env)),
        };
        self.bind(name, value);
    }

    fn handle_command(&mut self, node: Node, src: &[u8], depth: usize) {
        let (tokens, templates, temps) = command_words(node, src, &self.env);
        if let Some(Some(head)) = tokens.first() {
            match basename(head) {
                "cd" | "pushd" => {
                    let arg = tokens
                        .iter()
                        .enumerate()
                        .skip(1)
                        .find(|(_, t)| !t.as_deref().is_some_and(|t| t.starts_with('-') && t != "-"));
                    let target = arg.map_or(Some("~"), |(_, t)| t.as_deref());
                    let next: Vec<Cwd> = self.cwds.iter().map(|c| change_dir(c, target)).collect();
                    if depth == 0 && always_runs(node, src) {
                        self.cwds.clear();
                    }
                    self.files.retain(|path, _| path.starts_with('/'));
                    self.add_cwds(next);
                }
                "popd" => {
                    self.files.retain(|path, _| path.starts_with('/'));
                    self.add_cwds(vec![Cwd::Unknown]);
                }
                _ => {}
            }
        }
        let mut input = Input { stdin: None, assigns: prefix_assigns(node, src, &self.env) };
        if self.cfg.guarded.values().any(|g| !g.sql.is_empty()) {
            input.stdin = Some(stdin_of(node, src, &self.env));
        }
        self.analyze(&tokens, &templates, &temps, depth, Vec::new(), input);
        for t in tokens.iter().skip(1).flatten() {
            if let Some(f) = self.files.get_mut(t) {
                *f = None;
            }
        }
    }

    fn sql_verdict(&self, policy: &SqlPolicy, call: &Call, stdin: Option<&Stdin>) -> crate::sql::Verdict {
        use crate::sql::{Verdict, classify};
        let rules = crate::sql::Policy {
            deny: &policy.deny,
            ask_tables: &policy.ask_tables,
            ask_columns: &policy.ask_columns,
            functions: &self.cfg.sql_functions,
        };
        let mut verdict = Verdict::default();
        let mut sources = 0;
        if call.rest.iter().zip(call.words).any(|(t, w)| t.is_none() && w.bare) {
            verdict.merge(Verdict::runtime("an unquoted argument built at runtime"));
        }
        for flag in &policy.command_flags {
            for value in flag_occurrences(call.rest, flag) {
                sources += 1;
                verdict.merge(match value {
                    Some(sql) => classify(&sql, &rules),
                    None => Verdict::runtime("SQL built at runtime"),
                });
            }
        }
        let mut read_stdin = policy.stdin;
        for flag in &policy.file_flags {
            for value in flag_occurrences(call.rest, flag) {
                sources += 1;
                verdict.merge(match value.as_deref() {
                    Some("-") => {
                        read_stdin = true;
                        continue;
                    }
                    Some(path) => self.file_verdict(path, &rules),
                    None => Verdict::runtime("a SQL file named at runtime"),
                });
            }
        }
        if read_stdin {
            match stdin {
                Some(Stdin::Text(sql)) => {
                    sources += 1;
                    verdict.merge(classify(sql, &rules));
                }
                Some(Stdin::File(Some(path))) => {
                    sources += 1;
                    verdict.merge(self.file_verdict(path, &rules));
                }
                Some(Stdin::File(None)) => {
                    sources += 1;
                    verdict.merge(Verdict::runtime("stdin from a file named at runtime"));
                }
                Some(Stdin::Opaque(why)) => {
                    sources += 1;
                    verdict.merge(Verdict::runtime(why.clone()));
                }
                Some(Stdin::Inherited) | None => {}
            }
        }
        if sources == 0 {
            verdict.merge(Verdict::unknown("no SQL in the command"));
        }
        verdict
    }

    fn file_verdict(&self, path: &str, rules: &crate::sql::Policy) -> crate::sql::Verdict {
        match self.files.get(path) {
            Some(Some(sql)) => crate::sql::classify(sql, rules),
            _ => crate::sql::Verdict::unknown(format!("contents of {path} are not visible")),
        }
    }

    fn add_cwds(&mut self, next: Vec<Cwd>) {
        for c in next {
            if !self.cwds.contains(&c) {
                self.cwds.push(c);
            }
        }
        if self.cwds.len() > MAX_CWDS {
            self.cwds = vec![Cwd::Unknown];
        }
    }

    /// Resolve an invocation, following wrapper chains until it reaches
    /// something guarded, a shell payload, or a dead end.
    fn analyze(
        &mut self,
        tokens: &[Token],
        templates: &[Option<Template>],
        temps: &[Word],
        depth: usize,
        mut chain: Vec<String>,
        mut input: Input,
    ) {
        let mut tokens = tokens;
        let mut templates = templates;
        let mut temps = temps;
        loop {
            let Some((head, rest)) = tokens.split_first() else {
                return;
            };
            let Some(raw) = head.as_deref() else {
                self.unresolved_at_runtime("the command name is built at runtime");
                return;
            };
            if raw.is_empty() {
                return;
            }
            let name = basename(raw).to_string();
            chain.push(name.clone());

            if let Some(g) = self.cfg.guarded.get(&name)
                && !g.safe_paths.is_empty()
            {
                match unsafe_target(g, rest, &chain, &self.env, &self.cwds, self.session.as_deref()) {
                    Some((target, runtime)) => {
                        let action = g.action.unwrap_or(Action::Ask);
                        self.findings.push(Finding::Guarded {
                            name,
                            action,
                            chain,
                            reason: g.reason.clone(),
                            runtime: (runtime && action == Action::Ask).then(|| "a target built at runtime".to_string()),
                            subcommand: vec![target],
                            matched: Some("outside safe_paths".to_string()),
                            sql: None,
                        })
                    }
                    None => self.plain_commands.push(name),
                }
                return;
            }

            if let Some(g) = self.cfg.guarded.get(&name) {
                let (mut subcommand, stop) = subcommand_path(rest, &g.value_flags);
                let templated = stop
                    .filter(|_| {
                        g.templated.iter().any(|p| {
                            p.split_whitespace().count() == subcommand.len()
                                && subcommand_matches(p, &subcommand)
                        })
                    })
                    .and_then(|i| Some((i, templates.get(i + 1)?.as_ref()?)));
                let (mut action, mut matched) =
                    resolve_subcommand(g, &subcommand, templated.map(|(_, t)| t));
                let mut runtime =
                    (stop.is_some() && matched.is_none()).then(|| "an argument built at runtime".to_string());
                if action < Action::Deny && asks_for_help(g, rest) {
                    action = Action::Allow;
                    matched = Some("--help".to_string());
                } else if action < Action::Ask
                    && let Some((hit, dynamic)) = flag_escalation(g, &subcommand, rest, templated.map(|(i, _)| i))
                {
                    action = Action::Ask;
                    runtime = dynamic.then(|| format!("{hit} built at runtime"));
                    matched = Some(hit);
                } else if action < Action::Ask
                    && let Some((hit, dynamic)) = operand_escalation(g, rest, temps.get(1..).unwrap_or_default())
                {
                    action = Action::Ask;
                    runtime = dynamic.then(|| format!("an operand built at runtime ({hit})"));
                    matched = Some(hit);
                }
                let call = Call {
                    path: &subcommand,
                    stop,
                    rest,
                    words: temps.get(1..).unwrap_or_default(),
                    assigns: &input.assigns,
                };
                let mut sql = None;
                if let Some(policy) = sql_policy(g, &call) {
                    let target = action;
                    let verdict = self.sql_verdict(&policy, &call, input.stdin.as_ref());
                    runtime = verdict
                        .unknown
                        .clone()
                        .filter(|_| verdict.unknown_at_runtime && verdict.sensitive.is_none() && verdict.write.is_none());
                    action = if action == Action::Deny || verdict.denied.is_some() {
                        Action::Deny
                    } else if verdict.read_only() {
                        policy.read_only
                    } else {
                        let mut a = action;
                        if verdict.sensitive.is_some() {
                            a = a.max(Action::Ask);
                        }
                        if verdict.write.is_some() {
                            a = a.max(policy.write);
                        }
                        a
                    };
                    sql = Some(SqlNote {
                        target,
                        verdict: verdict.label().to_string(),
                        blockers: verdict.blockers(),
                        statements: verdict.statements,
                    });
                }
                if let Some((_, t)) = templated {
                    subcommand.push(render_template(t));
                }
                self.findings.push(Finding::Guarded {
                    name,
                    action,
                    chain,
                    reason: g.reason.clone(),
                    runtime: runtime.filter(|_| action == Action::Ask),
                    subcommand,
                    matched,
                    sql,
                });
                return;
            }

            if let Some(w) = self.cfg.wrappers.get(&name) {
                match find_wrapped(rest, w, temps.get(1..).unwrap_or_default()) {
                    Wrapped::At(i) => {
                        for (j, t) in rest[..i].iter().enumerate() {
                            match t.as_deref() {
                                Some(a) if is_assignment(a) => {
                                    let (n, v) = a.split_once('=').unwrap_or((a, ""));
                                    input.assigns.push((n.to_string(), Some(v.to_string())));
                                }
                                None if temps.get(j + 1).is_some_and(|w| w.assigns) => {
                                    input.assigns.push(("?".to_string(), None));
                                }
                                _ => {}
                            }
                        }
                        tokens = &rest[i..];
                        templates = &templates[i + 1..];
                        temps = &temps[i + 1..];
                        continue;
                    }
                    Wrapped::Dynamic => {
                        self.unresolved_at_runtime(format!("`{name}` operands are built at runtime"));
                        return;
                    }
                    Wrapped::NotFound => {
                        self.plain_commands.push(name);
                        return;
                    }
                }
            }

            if let Some(s) = self.cfg.shells.get(&name) {
                match find_shell_payload(rest, &s.command_flags) {
                    Wrapped::At(i) => match rest[i].as_deref() {
                        Some(payload) => self.scan_source(payload, depth + 1),
                        None => self
                            .unresolved_at_runtime(format!("`{name}` runs a string built at runtime")),
                    },
                    Wrapped::Dynamic => {
                        self.unresolved_at_runtime(format!("`{name}` operands are built at runtime"))
                    }
                    Wrapped::NotFound => {}
                }
                return;
            }

            self.plain_commands.push(name);
            return;
        }
    }

    /// `curl … | bash` executes whatever the upstream produced.
    fn handle_pipeline(&mut self, node: Node, src: &[u8]) {
        let mut cursor = node.walk();
        let commands: Vec<Node> = node
            .named_children(&mut cursor)
            .filter(|n| n.kind() == "command")
            .collect();
        for cmd in commands.into_iter().skip(1) {
            let tokens = command_tokens(cmd, src, &self.env);
            let Some((Some(head), rest)) = tokens.split_first() else {
                continue;
            };
            let name = basename(head);
            if let Some(s) = self.cfg.shells.get(name)
                && matches!(find_shell_payload(rest, &s.command_flags), Wrapped::NotFound)
            {
                self.unresolved(format!("piped into `{name}`"));
            }
        }
    }

    /// A heredoc fed to a shell is executed, so its body is real source.
    fn track_writes(&mut self, node: Node, src: &[u8]) {
        let mut cursor = node.walk();
        let redirects: Vec<Node> = node.children(&mut cursor).collect();
        let mut written = Vec::new();
        for r in redirects.iter().filter(|r| r.kind() == "file_redirect") {
            let mut c = r.walk();
            let writes = r.children(&mut c).any(|t| !t.is_named() && t.kind().contains('>'));
            if !writes {
                continue;
            }
            match r.child_by_field_name("destination").and_then(|d| literal_of(d, src, &self.env)) {
                Some(path) => written.push(path),
                None => self.files.values_mut().for_each(|f| *f = None),
            }
        }
        let heredoc = redirects.iter().find(|r| r.kind() == "heredoc_redirect");
        let from_cat = node.child_by_field_name("body").is_some_and(|b| is_cat(b, src, &self.env));
        for path in &written {
            self.files.insert(path.clone(), None);
        }
        if let (true, Some(h), [path]) = (from_cat, heredoc, written.as_slice()) {
            let mut c = h.walk();
            let piped = h.children(&mut c).any(|n| n.kind() == "pipeline");
            if !piped {
                self.files.insert(path.clone(), heredoc_text(*h, src));
            }
        }
    }

    fn handle_redirect(&mut self, node: Node, src: &[u8], depth: usize) {
        self.track_writes(node, src);
        let Some(body) = node.child_by_field_name("body") else {
            return;
        };
        if body.kind() != "command" {
            return;
        }
        let tokens = command_tokens(body, src, &self.env);
        let Some((Some(head), rest)) = tokens.split_first() else {
            return;
        };
        let name = basename(head);
        let Some(s) = self.cfg.shells.get(name) else {
            return;
        };
        if !matches!(find_shell_payload(rest, &s.command_flags), Wrapped::NotFound) {
            return;
        }
        let mut cursor = node.walk();
        let mut stack: Vec<Node> = node.children(&mut cursor).collect();
        let mut bodies = Vec::new();
        while let Some(n) = stack.pop() {
            if n.kind() == "heredoc_body"
                && let Ok(t) = n.utf8_text(src)
            {
                bodies.push(t.to_string());
            }
            let mut c = n.walk();
            stack.extend(n.children(&mut c));
        }
        for b in bodies {
            self.scan_source(&b, depth + 1);
        }
    }
}

#[derive(Debug, Default)]
pub struct Report {
    pub findings: Vec<Finding>,
    /// Non-guarded commands this call also runs that are not on the benign
    /// list. Non-empty means an allow-listed subcommand must not be turned
    /// into an outright `allow`.
    pub unvetted: Vec<String>,
    pub llm: Option<crate::llm::Review>,
    pub kickback: Option<Kickback>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kickback {
    Sent,
    Retried,
}

impl Report {
    /// `None` means stay silent and let the normal permission flow decide.
    pub fn action(&self) -> Option<Action> {
        let action = self.findings.iter().map(Finding::action).max()?;
        if action == Action::Defer {
            return None;
        }
        // A hook `allow` approves the entire Bash call, not just the guarded
        // part, so `aws … && rm -rf x` must never ride in on the allow-list.
        if action == Action::Allow && !self.unvetted.is_empty() {
            return None;
        }
        Some(action)
    }

    pub fn reasons(&self) -> Vec<String> {
        let decisive = self.findings.iter().map(Finding::action).max();
        let mut parts: Vec<String> = Vec::new();
        for f in self.findings.iter().filter(|f| Some(f.action()) == decisive) {
            let d = f.describe();
            if !parts.contains(&d) {
                parts.push(d);
            }
        }
        parts
    }

    pub fn reason(&self) -> String {
        self.reasons().join("\n")
    }

    pub fn runtime_only(&self) -> bool {
        self.action() == Some(Action::Ask)
            && self
                .findings
                .iter()
                .filter(|f| f.action() >= Action::Ask)
                .all(|f| f.runtime_cause().is_some())
    }

    /// Why an allow-listed command was withheld from an outright allow.
    pub fn withheld(&self) -> Option<String> {
        let max = self.findings.iter().map(Finding::action).max();
        (max == Some(Action::Allow) && !self.unvetted.is_empty()).then(|| {
            format!(
                "allow-listed, but the call also runs unvetted {}",
                self.unvetted
                    .iter()
                    .map(|c| format!("`{c}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })
    }
}

pub fn scan(command: &str, cfg: &Config) -> Report {
    scan_in(command, cfg, None)
}

/// Seed the variables the hook can legitimately know before scanning. `$PWD`
/// alone accounted for the largest share of false prompts, and the hook is
/// told the working directory outright — a path built from it is no more
/// unknowable than one written literally.
fn seed_env(cfg: &Config, cwd: Option<&str>) -> Env {
    let mut env = Env::new();
    for name in &cfg.resolve_env {
        if let Ok(value) = std::env::var(name)
            && !value.is_empty()
        {
            env.insert(name.clone(), value);
        }
    }
    if let Some(dir) = cwd.filter(|d| !d.is_empty()) {
        env.insert("PWD".to_string(), dir.to_string());
    }
    env
}

pub fn scan_in(command: &str, cfg: &Config, cwd: Option<&str>) -> Report {
    scan_session(command, cfg, cwd, None)
}

pub fn scan_session(command: &str, cfg: &Config, cwd: Option<&str>, session: Option<&str>) -> Report {
    let env = seed_env(cfg, cwd);
    let start = env.get("PWD").map_or(Cwd::Unknown, |d| Cwd::Known(normalize(d)));
    let mut scanner = Scanner {
        cfg,
        findings: Vec::new(),
        cwds: vec![start],
        files: HashMap::new(),
        env,
        plain_commands: Vec::new(),
        session: session.map(str::to_owned),
    };
    scanner.scan_source(command, 0);

    let mut seen = Vec::new();
    scanner.findings.retain(|f| {
        let key = f.describe();
        if seen.contains(&key) {
            false
        } else {
            seen.push(key);
            true
        }
    });

    let mut unvetted: Vec<String> = scanner
        .plain_commands
        .into_iter()
        .filter(|c| !cfg.benign.contains(c))
        .collect();
    unvetted.sort();
    unvetted.dedup();

    Report { findings: scanner.findings, unvetted, llm: None, kickback: None }
}
