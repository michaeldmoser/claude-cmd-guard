use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

pub const DEFAULT_CONFIG: &str = include_str!("../guard.default.toml");

/// Ordered least- to most-restrictive so `max` picks the stricter of two.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    /// Make no decision, leaving the call to the normal permission flow. Sits
    /// above `Allow` so a deferred command can never ride in on another
    /// command's outright allow.
    Defer,
    Ask,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuntimeUnknowns {
    #[default]
    Kickback,
    Ask,
}

impl RuntimeUnknowns {
    pub fn as_str(self) -> &'static str {
        match self {
            RuntimeUnknowns::Kickback => "kickback",
            RuntimeUnknowns::Ask => "ask",
        }
    }
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Defer => "defer",
            Action::Ask => "ask",
            Action::Deny => "deny",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Guarded {
    pub name: String,
    /// Applied when no subcommand pattern below matches.
    pub action: Option<Action>,
    pub reason: Option<String>,
    /// Subcommand patterns, checked deny -> ask -> allow so a narrow deny can
    /// carve an exception out of a broad allow. Each pattern is matched
    /// token-wise against the leading operands and may use `*` within a token,
    /// so `* describe-*` covers `aws ec2 describe-instances`. A pattern matches
    /// a prefix, so `get` covers `kubectl get pods -o yaml`.
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default)]
    pub ask: Vec<String>,
    /// Flags of this tool that consume the following token, so the operand
    /// scan does not mistake a flag's value for the subcommand.
    #[serde(default)]
    pub value_flags: Vec<String>,
    #[serde(default)]
    pub ask_flags: Vec<FlagRule>,
    #[serde(default)]
    pub help_flags: Vec<String>,
    #[serde(default)]
    pub templated: Vec<String>,
    #[serde(default)]
    pub ask_operands: Vec<OperandRule>,
    #[serde(default)]
    pub safe_paths: Vec<String>,
    #[serde(default)]
    pub owned_worktrees: bool,
    #[serde(default)]
    pub path_flags: Vec<String>,
    #[serde(default)]
    pub sql: Vec<SqlRule>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SqlRule {
    #[serde(default)]
    pub subcommand: Option<String>,
    #[serde(default)]
    pub flag_values: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub operands: Vec<String>,
    #[serde(default)]
    pub env_values: HashMap<String, Vec<String>>,
    #[serde(default = "default_command_flags")]
    pub command_flags: Vec<String>,
    #[serde(default = "default_file_flags")]
    pub file_flags: Vec<String>,
    #[serde(default = "default_true")]
    pub stdin: bool,
    #[serde(default = "default_allow")]
    pub read_only: Action,
    #[serde(default = "default_ask")]
    pub write: Action,
    #[serde(default = "default_sql_deny")]
    pub deny: Vec<String>,
    #[serde(default = "default_ask_tables")]
    pub ask_tables: Vec<String>,
    #[serde(default = "default_ask_columns")]
    pub ask_columns: Vec<String>,
}

fn owned(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}
fn default_command_flags() -> Vec<String> {
    owned(&["-c", "--command"])
}
fn default_file_flags() -> Vec<String> {
    owned(&["-f", "--file"])
}
fn default_allow() -> Action {
    Action::Allow
}
fn default_sql_deny() -> Vec<String> {
    owned(crate::sql::DEFAULT_DENY)
}
fn default_ask_tables() -> Vec<String> {
    owned(crate::sql::DEFAULT_ASK_TABLES)
}
fn default_ask_columns() -> Vec<String> {
    owned(crate::sql::DEFAULT_ASK_COLUMNS)
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlagRule {
    pub subcommand: String,
    pub flags: Vec<String>,
    #[serde(default)]
    pub safe_values: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub except: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperandRule {
    pub subcommand: String,
    pub operands: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wrapper {
    pub name: String,
    #[serde(default)]
    pub skip_positionals: usize,
    #[serde(default)]
    pub value_flags: Vec<String>,
    /// Flags that turn the wrapper into a lookup rather than an execution,
    /// as in `command -v aws`.
    #[serde(default)]
    pub inhibit_flags: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Shell {
    pub name: String,
    #[serde(default)]
    pub command_flags: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_model")]
    pub model: String,
    #[serde(default = "default_endpoint")]
    pub endpoint: String,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_keep_alive")]
    pub keep_alive: String,
    #[serde(default = "default_num_ctx")]
    pub num_ctx: u32,
    #[serde(default = "default_max_chars")]
    pub max_chars: usize,
    #[serde(default)]
    pub context: String,
}

fn default_model() -> String {
    "qwen3:4b-instruct-2507-q4_K_M".to_string()
}
fn default_endpoint() -> String {
    "http://127.0.0.1:11434".to_string()
}
fn default_timeout_ms() -> u64 {
    8000
}
fn default_keep_alive() -> String {
    "30m".to_string()
}
fn default_num_ctx() -> u32 {
    4096
}
fn default_max_chars() -> usize {
    4000
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawConfig {
    #[serde(default = "default_ask")]
    pub default_action: Action,
    #[serde(default = "default_true")]
    pub fail_closed: bool,
    #[serde(default)]
    pub flag_syntax_errors: bool,
    #[serde(default = "default_ask")]
    pub unresolved_action: Action,
    #[serde(default)]
    pub runtime_unknowns: RuntimeUnknowns,
    #[serde(default)]
    pub guarded: Vec<Guarded>,
    #[serde(default)]
    pub wrappers: Vec<Wrapper>,
    #[serde(default)]
    pub shells: Vec<Shell>,
    #[serde(default)]
    pub benign_commands: Vec<String>,
    #[serde(default)]
    pub resolve_env: Vec<String>,
    #[serde(default)]
    pub log_path: Option<String>,
    #[serde(default)]
    pub log_redact_flags: Vec<String>,
    #[serde(default)]
    pub llm: Option<LlmConfig>,
    #[serde(default)]
    pub sql_functions: Vec<String>,
    #[serde(default)]
    pub sql_functions_replace: bool,
}

fn default_ask() -> Action {
    Action::Ask
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone)]
pub struct Config {
    pub fail_closed: bool,
    pub flag_syntax_errors: bool,
    pub unresolved_action: Action,
    pub runtime_unknowns: RuntimeUnknowns,
    pub guarded: HashMap<String, Guarded>,
    pub wrappers: HashMap<String, Wrapper>,
    pub shells: HashMap<String, Shell>,
    /// Read-only helpers a guarded command may be composed with while still
    /// qualifying for an outright allow. See `Report::unvetted`.
    pub benign: HashSet<String>,
    /// Variables substituted from the hook's own environment before matching.
    /// `PWD` is always bound from the reported working directory as well.
    pub resolve_env: Vec<String>,
    pub log_path: Option<String>,
    pub log_redact_flags: Vec<String>,
    pub llm: Option<LlmConfig>,
    pub sql_functions: HashSet<String>,
}

impl Config {
    fn build(raw: RawConfig) -> Self {
        let default_action = raw.default_action;
        let guarded = raw
            .guarded
            .into_iter()
            .map(|mut g| {
                g.action.get_or_insert(default_action);
                (g.name.clone(), g)
            })
            .collect();
        let mut sql_functions: HashSet<String> = raw.sql_functions.iter().map(|f| f.to_ascii_lowercase()).collect();
        if !raw.sql_functions_replace {
            sql_functions.extend(crate::sql::DEFAULT_FUNCTIONS.iter().map(|f| f.to_string()));
        }
        Config {
            fail_closed: raw.fail_closed,
            flag_syntax_errors: raw.flag_syntax_errors,
            unresolved_action: raw.unresolved_action,
            runtime_unknowns: raw.runtime_unknowns,
            guarded,
            wrappers: raw.wrappers.into_iter().map(|w| (w.name.clone(), w)).collect(),
            shells: raw.shells.into_iter().map(|s| (s.name.clone(), s)).collect(),
            benign: raw.benign_commands.into_iter().collect(),
            resolve_env: raw.resolve_env,
            log_path: raw.log_path,
            log_redact_flags: raw.log_redact_flags,
            llm: raw.llm,
            sql_functions,
        }
    }

    pub fn defaults() -> Self {
        Config::build(toml::from_str(DEFAULT_CONFIG).expect("compiled-in default config must parse"))
    }

    /// Wrappers and shells are mechanism, not policy: a user config always
    /// gets the built-in set unioned in, so a short hand-written config that
    /// only lists tools cannot silently lose the unwrapping that makes those
    /// listings meaningful. The guarded list *is* policy, so naming any entry
    /// replaces the defaults outright and lets entries be dropped.
    pub fn parse(text: &str) -> Result<Self, toml::de::Error> {
        let mut cfg = Config::build(toml::from_str(text)?);
        let defaults = Config::defaults();
        for (name, w) in defaults.wrappers {
            cfg.wrappers.entry(name).or_insert(w);
        }
        for (name, s) in defaults.shells {
            cfg.shells.entry(name).or_insert(s);
        }
        cfg.benign.extend(defaults.benign);
        for name in defaults.resolve_env {
            if !cfg.resolve_env.contains(&name) {
                cfg.resolve_env.push(name);
            }
        }
        if cfg.guarded.is_empty() {
            cfg.guarded = defaults.guarded;
        }
        Ok(cfg)
    }

    /// A project-local config may only add guards or tighten an existing one.
    /// Loosening is ignored so an untrusted repo cannot disarm the hook.
    fn merge_project(&mut self, other: Config) {
        for (name, g) in other.guarded {
            self.guarded
                .entry(name)
                .and_modify(|existing| {
                    existing.action = existing.action.max(g.action);
                    if existing.reason.is_none() {
                        existing.reason = g.reason.clone();
                    }
                    // Only the restrictive lists are inherited; a project must
                    // not be able to widen what gets auto-approved.
                    existing.deny.extend(g.deny.clone());
                    existing.ask.extend(g.ask.clone());
                    existing.ask_flags.extend(g.ask_flags.clone());
                    existing.ask_operands.extend(g.ask_operands.clone());
                    existing.sql.extend(g.sql.iter().cloned().map(tighten));
                })
                .or_insert_with(|| Guarded {
                    sql: g.sql.iter().cloned().map(tighten).collect(),
                    allow: Vec::new(),
                    help_flags: Vec::new(),
                    templated: Vec::new(),
                    safe_paths: Vec::new(),
                    owned_worktrees: false,
                    path_flags: Vec::new(),
                    ..g
                });
        }
        for (name, w) in other.wrappers {
            self.wrappers.entry(name).or_insert(w);
        }
        for (name, s) in other.shells {
            self.shells.entry(name).or_insert(s);
        }
        self.fail_closed |= other.fail_closed;
        self.flag_syntax_errors |= other.flag_syntax_errors;
        self.unresolved_action = self.unresolved_action.max(other.unresolved_action);
    }

    #[doc(hidden)]
    pub fn merge_project_for_test(&mut self, other: Config) {
        self.merge_project(other)
    }
}

fn tighten(mut rule: SqlRule) -> SqlRule {
    rule.read_only = rule.read_only.max(Action::Ask);
    rule
}

fn user_config_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("CLAUDE_CMD_GUARD_CONFIG")
        && !p.is_empty()
    {
        return Some(PathBuf::from(p));
    }
    let home = std::env::var("HOME").ok()?;
    let p = PathBuf::from(home).join(".claude/cmd-guard.toml");
    p.exists().then_some(p)
}

fn project_config_path(cwd: Option<&str>) -> Option<PathBuf> {
    let dir = std::env::var("CLAUDE_PROJECT_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| cwd.map(str::to_owned))?;
    let p = PathBuf::from(dir).join(".claude/cmd-guard.toml");
    p.exists().then_some(p)
}

pub struct Loaded {
    pub config: Config,
    pub warnings: Vec<String>,
}

/// Never fails: a broken config degrades to the compiled-in defaults and
/// reports why, rather than leaving the session unguarded or fully blocked.
pub fn load(cwd: Option<&str>) -> Loaded {
    let mut warnings = Vec::new();
    let mut config = match user_config_path() {
        Some(path) => match std::fs::read_to_string(&path) {
            Ok(text) => match Config::parse(&text) {
                Ok(c) => c,
                Err(e) => {
                    warnings.push(format!("{}: {e}; using built-in defaults", path.display()));
                    Config::defaults()
                }
            },
            Err(e) => {
                warnings.push(format!("{}: {e}; using built-in defaults", path.display()));
                Config::defaults()
            }
        },
        None => Config::defaults(),
    };

    if let Some(path) = project_config_path(cwd) {
        match std::fs::read_to_string(&path).map_err(|e| e.to_string()).and_then(|t| {
            Config::parse(&t).map_err(|e| e.to_string())
        }) {
            Ok(project) => config.merge_project(project),
            Err(e) => warnings.push(format!("{}: {e}; ignored", path.display())),
        }
    }

    Loaded { config, warnings }
}
