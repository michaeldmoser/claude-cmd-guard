use serde_json::Value;
use std::collections::HashSet;

pub const DEFAULT_DENY: &[&str] = &[
    "drop",
    "truncate",
    "alter",
    "grant",
    "revoke",
    "create_role",
    "alter_role",
    "drop_role",
    "copy_to_program",
    "copy_from_program",
    "delete_without_where",
    "update_without_where",
];

pub const DEFAULT_ASK_TABLES: &[&str] = &["oauth_*", "*_tokens", "api_keys", "*secrets*", "*credentials*"];

pub const DEFAULT_ASK_COLUMNS: &[&str] = &["*password", "*password_hash", "*password_digest", "*secret*", "*token*", "*api_key*"];

const NEUTRAL_SETTINGS: &[&str] = &[
    "statement_timeout",
    "lock_timeout",
    "idle_in_transaction_session_timeout",
    "work_mem",
    "timezone",
    "application_name",
    "datestyle",
    "extra_float_digits",
];

const SAFE_META: &[&str] = &[
    "x", "timing", "pset", "t", "a", "H", "l", "l+", "list", "list+", "conninfo", "echo", "encoding", "z", "sf",
    "sf+", "sv", "sv+", "q", "quit",
];

pub const DEFAULT_FUNCTIONS: &[&str] = &[
    "count", "sum", "avg", "min", "max", "array_agg", "string_agg", "json_agg", "jsonb_agg", "json_object_agg",
    "jsonb_object_agg", "bool_and", "bool_or", "every", "percentile_cont", "percentile_disc", "mode", "stddev",
    "stddev_pop", "stddev_samp", "variance", "var_pop", "var_samp", "corr", "covar_pop", "covar_samp",
    "row_number", "rank", "dense_rank", "percent_rank", "cume_dist", "ntile", "lag", "lead", "first_value",
    "last_value", "nth_value",
    "now", "date_trunc", "date_part", "extract", "to_char", "to_date", "to_timestamp", "to_number", "age",
    "make_date", "make_time", "make_timestamp", "make_timestamptz", "make_interval", "timezone", "justify_days",
    "justify_hours", "justify_interval", "date_bin", "isfinite", "clock_timestamp", "statement_timestamp",
    "transaction_timestamp", "overlaps",
    "lower", "upper", "length", "char_length", "character_length", "octet_length", "bit_length", "substring",
    "substr", "trim", "btrim", "ltrim", "rtrim", "replace", "concat", "concat_ws", "left", "right", "split_part",
    "position", "strpos", "regexp_replace", "regexp_match", "regexp_matches", "regexp_split_to_array",
    "regexp_split_to_table", "regexp_like", "regexp_count", "regexp_substr", "format", "md5", "lpad", "rpad",
    "initcap", "reverse", "starts_with", "repeat", "translate", "overlay", "quote_ident", "quote_literal",
    "quote_nullable", "chr", "ascii", "encode", "decode", "string_to_array", "array_to_string", "like_escape",
    "abs", "round", "ceil", "ceiling", "floor", "trunc", "mod", "power", "pow", "sqrt", "cbrt", "exp", "ln",
    "log", "log10", "sign", "div", "greatest", "least", "random", "width_bucket", "pi", "degrees", "radians",
    "json_build_object", "jsonb_build_object", "json_build_array", "jsonb_build_array", "json_object",
    "jsonb_object", "to_json", "to_jsonb", "row_to_json", "array_to_json", "json_array_elements",
    "jsonb_array_elements", "json_array_elements_text", "jsonb_array_elements_text", "json_each", "jsonb_each",
    "json_each_text", "jsonb_each_text", "json_object_keys", "jsonb_object_keys", "json_array_length",
    "jsonb_array_length", "json_typeof", "jsonb_typeof", "json_extract_path", "jsonb_extract_path",
    "json_extract_path_text", "jsonb_extract_path_text", "jsonb_pretty", "jsonb_set", "jsonb_insert",
    "jsonb_strip_nulls", "json_strip_nulls", "jsonb_path_query", "jsonb_path_query_array",
    "jsonb_path_query_first", "jsonb_path_exists", "jsonb_path_match", "json_populate_record",
    "jsonb_populate_record", "json_to_record", "jsonb_to_record", "json_to_recordset", "jsonb_to_recordset",
    "array_length", "array_upper", "array_lower", "array_position", "array_positions", "array_append",
    "array_prepend", "array_cat", "array_remove", "array_replace", "array_dims", "cardinality", "unnest",
    "generate_series", "generate_subscripts",
    "coalesce", "nullif", "num_nonnulls", "num_nulls", "gen_random_uuid", "uuid_generate_v4",
    "pg_size_pretty", "pg_total_relation_size", "pg_relation_size", "pg_table_size", "pg_indexes_size",
    "pg_database_size", "pg_column_size", "pg_size_bytes", "pg_get_indexdef", "pg_get_viewdef",
    "pg_get_constraintdef", "pg_get_functiondef", "pg_get_triggerdef", "pg_get_expr", "pg_get_userbyid",
    "pg_typeof", "format_type", "obj_description", "col_description", "shobj_description", "to_regclass",
    "to_regtype", "has_table_privilege", "has_schema_privilege", "has_database_privilege",
    "has_column_privilege", "pg_has_role", "current_setting", "pg_backend_pid", "version", "current_database",
    "current_schema", "current_schemas", "pg_postmaster_start_time", "pg_is_in_recovery",
    "pg_last_xact_replay_timestamp", "pg_blocking_pids", "inet_server_addr",
];

pub struct Policy<'a> {
    pub deny: &'a [String],
    pub ask_tables: &'a [String],
    pub ask_columns: &'a [String],
    pub functions: &'a HashSet<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub statements: Vec<String>,
    pub denied: Option<String>,
    pub sensitive: Option<String>,
    pub write: Option<String>,
    pub unknown: Option<String>,
    pub unknown_at_runtime: bool,
}

impl Verdict {
    pub fn read_only(&self) -> bool {
        self.denied.is_none() && self.sensitive.is_none() && self.write.is_none() && self.unknown.is_none()
    }

    pub fn label(&self) -> &'static str {
        if self.denied.is_some() {
            "denied"
        } else if self.sensitive.is_some() {
            "sensitive"
        } else if self.write.is_some() {
            "write"
        } else if self.unknown.is_some() {
            "unknown"
        } else {
            "read-only"
        }
    }

    pub fn blockers(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for b in [&self.denied, &self.sensitive, &self.write, &self.unknown].into_iter().flatten() {
            if !out.contains(b) {
                out.push(b.clone());
            }
        }
        out
    }

    pub fn unknown(why: impl Into<String>) -> Self {
        Verdict { unknown: Some(why.into()), ..Verdict::default() }
    }

    pub fn runtime(why: impl Into<String>) -> Self {
        Verdict { unknown_at_runtime: true, ..Verdict::unknown(why) }
    }

    pub fn merge(&mut self, other: Verdict) {
        for s in other.statements {
            if !self.statements.contains(&s) {
                self.statements.push(s);
            }
        }
        self.denied = self.denied.take().or(other.denied);
        self.sensitive = self.sensitive.take().or(other.sensitive);
        self.write = self.write.take().or(other.write);
        self.unknown_at_runtime = match (&self.unknown, &other.unknown) {
            (None, _) => other.unknown_at_runtime,
            (_, None) => self.unknown_at_runtime,
            _ => self.unknown_at_runtime && other.unknown_at_runtime,
        };
        self.unknown = self.unknown.take().or(other.unknown);
    }

    fn note(slot: &mut Option<String>, why: impl Into<String>) {
        if slot.is_none() {
            *slot = Some(why.into());
        }
    }
}

pub fn glob(pattern: &str, text: &str) -> bool {
    let pattern = pattern.to_ascii_lowercase();
    let text = text.to_ascii_lowercase();
    let parts: Vec<&str> = pattern.split('*').collect();
    let [first, rest @ ..] = parts.as_slice() else {
        return true;
    };
    let Some(mut tail) = text.strip_prefix(first) else {
        return false;
    };
    let Some((last, middles)) = rest.split_last() else {
        return tail.is_empty();
    };
    for mid in middles {
        match tail.find(mid) {
            Some(i) => tail = &tail[i + mid.len()..],
            None => return false,
        }
    }
    tail.len() >= last.len() && tail.ends_with(last)
}

fn meta_command(line: &str, v: &mut Verdict) {
    let name = line.split_whitespace().next().unwrap_or_default();
    let safe = SAFE_META.contains(&name) || (name.starts_with('d') && name.chars().all(|c| c.is_ascii_alphabetic() || c == '+'));
    if !safe || line.contains(['`', '\\']) {
        Verdict::note(&mut v.unknown, format!("psql \\{name}"));
    }
}

pub fn classify(text: &str, policy: &Policy) -> Verdict {
    let mut v = Verdict::default();
    let mut sql = String::new();
    for line in text.lines() {
        match line.trim_start().strip_prefix('\\') {
            Some(meta) => meta_command(meta, &mut v),
            None => sql.push_str(line),
        }
        sql.push('\n');
    }
    if sql.trim().is_empty() {
        return v;
    }
    let parsed = match pg_query::parse(&sql, pg_query::ParserOptions::DEFAULT) {
        Ok(p) => p,
        Err(_) => {
            Verdict::note(&mut v.unknown, "SQL the parser rejects");
            return v;
        }
    };
    let Ok(tree) = serde_json::to_value(&parsed.protobuf) else {
        Verdict::note(&mut v.unknown, "SQL tree could not be read");
        return v;
    };
    for raw in tree.get("stmts").and_then(Value::as_array).into_iter().flatten() {
        let Some((kind, body)) = raw.get("stmt").and_then(node_of) else {
            Verdict::note(&mut v.unknown, "an empty statement");
            continue;
        };
        statement(kind, body, policy, &mut v);
        walk(raw, policy, &mut v);
    }
    v
}

fn node_of(wrapper: &Value) -> Option<(&str, &Value)> {
    let obj = wrapper.get("node")?.as_object()?;
    let (k, b) = obj.iter().next()?;
    Some((k.as_str(), b))
}

fn snake(kind: &str) -> String {
    let base = kind.strip_suffix("Stmt").unwrap_or(kind);
    let mut out = String::new();
    for (i, c) in base.chars().enumerate() {
        if c.is_ascii_uppercase() && i > 0 {
            out.push('_');
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

fn flag(body: &Value, key: &str) -> bool {
    body.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn int(body: &Value, key: &str) -> i64 {
    body.get(key).and_then(Value::as_i64).unwrap_or(0)
}

fn text<'v>(body: &'v Value, key: &str) -> &'v str {
    body.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn statement(kind: &str, body: &Value, policy: &Policy, v: &mut Verdict) {
    let name = snake(kind);
    if !v.statements.contains(&name) {
        v.statements.push(name.clone());
    }
    for tag in deny_tags(kind, body) {
        if policy.deny.iter().any(|d| d.eq_ignore_ascii_case(&tag)) {
            Verdict::note(&mut v.denied, format!("stmt:{tag}"));
        }
    }
    let read = match kind {
        "SelectStmt" | "VariableShowStmt" | "ExplainStmt" => true,
        "TransactionStmt" => (1..=7).contains(&int(body, "kind")),
        "VariableSetStmt" => {
            matches!(int(body, "kind"), 1 | 2)
                && NEUTRAL_SETTINGS.iter().any(|s| s.eq_ignore_ascii_case(text(body, "name")))
        }
        "CopyStmt" => !flag(body, "is_from") && !flag(body, "is_program") && text(body, "filename").is_empty(),
        _ => false,
    };
    if !read {
        let detail = match kind {
            "VariableSetStmt" if text(body, "name").is_empty() => "reset".to_string(),
            "VariableSetStmt" => format!("set {}", text(body, "name")),
            _ => name,
        };
        Verdict::note(&mut v.write, format!("stmt:{detail}"));
    }
}

fn deny_tags(kind: &str, body: &Value) -> Vec<String> {
    let mut tags = vec![snake(kind)];
    match kind {
        "DropStmt" | "DropdbStmt" | "DropTableSpaceStmt" | "DropOwnedStmt" | "DropSubscriptionStmt"
        | "DropUserMappingStmt" => tags.push("drop".into()),
        "DropRoleStmt" => tags.push("drop_role".into()),
        "TruncateStmt" => tags.push("truncate".into()),
        "CreateRoleStmt" => tags.push("create_role".into()),
        "AlterRoleStmt" | "AlterRoleSetStmt" => tags.push("alter_role".into()),
        "RenameStmt" => tags.push("alter".into()),
        k if k.starts_with("Alter") => tags.push("alter".into()),
        "GrantStmt" | "GrantRoleStmt" => tags.push(if flag(body, "is_grant") { "grant" } else { "revoke" }.into()),
        "CopyStmt" if flag(body, "is_program") => {
            tags.push(if flag(body, "is_from") { "copy_from_program" } else { "copy_to_program" }.into())
        }
        "DeleteStmt" if unbounded(body) => tags.push("delete_without_where".into()),
        "UpdateStmt" if unbounded(body) => tags.push("update_without_where".into()),
        _ => {}
    }
    tags
}

fn unbounded(body: &Value) -> bool {
    match body.get("where_clause") {
        None | Some(Value::Null) => true,
        Some(w) => !mentions(w, &["ColumnRef", "SubLink"]),
    }
}

fn mentions(value: &Value, kinds: &[&str]) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(k, v)| kinds.contains(&k.as_str()) || mentions(v, kinds)),
        Value::Array(items) => items.iter().any(|i| mentions(i, kinds)),
        _ => false,
    }
}

fn strings(list: Option<&Value>) -> Vec<String> {
    list.and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|n| n.pointer("/node/String/sval").and_then(Value::as_str))
        .map(str::to_string)
        .collect()
}

fn walk(value: &Value, policy: &Policy, v: &mut Verdict) {
    match value {
        Value::Object(map) => {
            if let Some(rel) = map.get("relname").and_then(Value::as_str) {
                let schema = map.get("schemaname").and_then(Value::as_str).unwrap_or_default();
                let full = if schema.is_empty() { rel.to_string() } else { format!("{schema}.{rel}") };
                if policy.ask_tables.iter().any(|p| glob(p, rel) || glob(p, &full)) {
                    Verdict::note(&mut v.sensitive, format!("table:{full}"));
                }
            }
            if map.get("into_clause").is_some_and(|c| !c.is_null()) {
                Verdict::note(&mut v.write, "stmt:select_into");
            }
            if map.get("locking_clause").and_then(Value::as_array).is_some_and(|l| !l.is_empty()) {
                Verdict::note(&mut v.write, "stmt:locking_clause");
            }
            if let Some((kind, body)) = node_of(value) {
                inner_node(kind, body, policy, v);
            }
            for child in map.values() {
                walk(child, policy, v);
            }
        }
        Value::Array(items) => {
            for i in items {
                walk(i, policy, v);
            }
        }
        _ => {}
    }
}

fn inner_node(kind: &str, body: &Value, policy: &Policy, v: &mut Verdict) {
    match kind {
        "FuncCall" => {
            let name = strings(body.get("funcname"));
            let allowed = match name.as_slice() {
                [f] => policy.functions.contains(&f.to_ascii_lowercase()),
                [schema, f] => schema == "pg_catalog" && policy.functions.contains(&f.to_ascii_lowercase()),
                _ => false,
            };
            if !allowed {
                Verdict::note(&mut v.write, format!("fn:{}", name.join(".")));
            }
        }
        "ColumnRef" => {
            if let Some(col) = strings(body.get("fields")).last()
                && policy.ask_columns.iter().any(|p| glob(p, col))
            {
                Verdict::note(&mut v.sensitive, format!("column:{col}"));
            }
        }
        "InsertStmt" | "UpdateStmt" | "DeleteStmt" | "MergeStmt" => {
            for tag in deny_tags(kind, body) {
                if policy.deny.iter().any(|d| d.eq_ignore_ascii_case(&tag)) {
                    Verdict::note(&mut v.denied, format!("stmt:{tag}"));
                }
            }
            Verdict::note(&mut v.write, format!("stmt:{}", snake(kind)));
        }
        _ => {}
    }
}
