use claude_cmd_guard::config::{Action, Config};
use claude_cmd_guard::scan::{Finding, scan};

fn cfg() -> Config {
    Config::parse(
        r#"
[[guarded]]
name = "psql"
action = "ask"
allow = ["localhost", "*.cluster-ro.*"]

[[guarded.sql]]
flag_values = { "-h" = ["*.cluster-ro.*"] }
write = "allow"
deny = []

[[guarded.sql]]
flag_values = { "-h" = ["*.cluster.*"], "--host" = ["*.cluster.*"] }
operands = ["postgres://*@*.cluster.*"]
env_values = { PGHOST = ["*.cluster.*"] }

[[guarded]]
name = "heroku"
action = "ask"
value_flags = ["-a", "--app"]

[[guarded.sql]]
subcommand = "pg:psql"

[[guarded]]
name = "db"
action = "defer"
ask = ["prod"]
value_flags = ["-c"]

[[guarded.sql]]
subcommand = "prod"
"#,
    )
    .unwrap()
}

fn decide(command: &str) -> Option<Action> {
    scan(command, &cfg()).action()
}

fn verdict(command: &str) -> String {
    scan(command, &cfg())
        .findings
        .iter()
        .find_map(|f| match f {
            Finding::Guarded { sql: Some(n), .. } => Some(n.verdict.clone()),
            _ => None,
        })
        .unwrap_or_default()
}

const PRIMARY: &str = "psql -h db.cluster.aws";

fn on_primary(sql: &str) -> Option<Action> {
    decide(&format!("{PRIMARY} -c {sql:?}"))
}

#[test]
fn read_only_sql_on_a_guarded_target_is_allowed() {
    for sql in [
        "select count(*) from bookings",
        "SELECT b.id, lower(b.name) FROM bookings b JOIN properties p ON p.id = b.property_id LIMIT 5",
        "select date_trunc('day', created_at), count(*) from bookings group by 1",
        "with recent as (select * from bookings where id > 5) select * from recent",
        "explain select * from bookings",
        "show statement_timeout",
        "begin; set local statement_timeout = '30s'; select 1; rollback",
        "copy (select id from bookings) to stdout with csv",
        "select extract(epoch from now()), substring('abc' from 1 for 2), trim(' x ')",
        "values (1), (2)",
    ] {
        assert_eq!(on_primary(sql), Some(Action::Allow), "{sql}");
    }
}

#[test]
fn writes_ask_and_destructive_statements_are_denied() {
    assert_eq!(on_primary("update bookings set x = 1 where id = 2"), Some(Action::Ask));
    assert_eq!(on_primary("insert into t values (1)"), Some(Action::Ask));
    assert_eq!(on_primary("create index concurrently i on t (x)"), Some(Action::Ask));
    for sql in [
        "drop table bookings",
        "truncate bookings",
        "delete from bookings",
        "delete from bookings where true",
        "update bookings set x = 1",
        "alter table bookings add column y int",
        "grant select on bookings to someone",
        "revoke select on bookings from someone",
        "create role r",
        "copy bookings to program 'curl x'",
        "select 1; drop table bookings",
        "with d as (delete from t returning *) select * from d",
    ] {
        assert_eq!(on_primary(sql), Some(Action::Deny), "{sql}");
    }
}

#[test]
fn selects_with_side_effects_are_not_read_only() {
    for sql in [
        "select pg_terminate_backend(123)",
        "select nextval('bookings_id_seq')",
        "select setval('s', 1)",
        "select my_schema.lower(x) from t",
        "select * into backup from bookings",
        "select * from bookings for update",
        "with d as (delete from t where id = 1 returning *) select * from d",
        "explain analyze update t set x = 1 where id = 1",
        "set search_path = evil, public; select lower('x')",
        "set role admin; select 1",
        "reset all",
        "do $$ begin perform 1; end $$",
        "lock table bookings",
        "vacuum bookings",
        "copy bookings to '/tmp/x'",
    ] {
        assert_eq!(on_primary(sql), Some(Action::Ask), "{sql}");
    }
}

#[test]
fn sensitive_reads_ask() {
    assert_eq!(on_primary("select * from api_keys"), Some(Action::Ask));
    assert_eq!(on_primary("select * from public.oauth_applications"), Some(Action::Ask));
    assert_eq!(on_primary("select encrypted_password from users"), Some(Action::Ask));
    assert_eq!(on_primary("select id from users where access_token is not null"), Some(Action::Ask));
    assert_eq!(on_primary("select email, phone from users"), Some(Action::Allow));
    assert_eq!(on_primary("select last_password_reset_at from users"), Some(Action::Allow));
    assert_eq!(on_primary("select password_digest from users"), Some(Action::Ask));
    assert_eq!(verdict(&format!("{PRIMARY} -c 'select * from api_keys'")), "sensitive");
}

#[test]
fn psql_meta_commands_are_judged_individually() {
    assert_eq!(on_primary("\\dt+"), Some(Action::Allow));
    assert_eq!(on_primary("\\x"), Some(Action::Allow));
    assert_eq!(on_primary("\\! rm -rf /"), Some(Action::Ask));
    assert_eq!(on_primary("\\copy t to 'x'"), Some(Action::Ask));
    assert_eq!(on_primary("\\echo `id`"), Some(Action::Ask));
    assert_eq!(on_primary("select 1 \\gexec"), Some(Action::Ask));
}

#[test]
fn a_double_quoted_backslash_before_an_ordinary_character_survives() {
    assert_eq!(decide(&format!(r#"{PRIMARY} -c "\d teammates""#)), Some(Action::Allow));
    assert_eq!(decide(&format!(r#"{PRIMARY} -c "\dt+""#)), Some(Action::Allow));
    assert_eq!(decide(&format!(r#"{PRIMARY} -c "\! rm -rf /""#)), Some(Action::Ask));
    assert_eq!(decide(&format!(r#"{PRIMARY} -c "select '\$x'""#)), Some(Action::Allow));
}

#[test]
fn sql_arrives_through_heredocs_here_strings_and_pipes() {
    assert_eq!(decide(&format!("{PRIMARY} <<'SQL'\nselect 1;\nSQL")), Some(Action::Allow));
    assert_eq!(decide(&format!("{PRIMARY} <<SQL\nselect 1;\nSQL")), Some(Action::Allow));
    assert_eq!(decide(&format!("{PRIMARY} <<SQL\nselect $ID;\nSQL")), Some(Action::Ask));
    assert_eq!(decide(&format!("{PRIMARY} <<'SQL'\ndrop table t;\nSQL")), Some(Action::Deny));
    assert_eq!(decide(&format!("{PRIMARY} <<< 'select 1'")), Some(Action::Allow));
    assert_eq!(decide(&format!("echo 'select 1' | {PRIMARY}")), Some(Action::Allow));
    assert_eq!(decide(&format!("printf 'truncate t' | {PRIMARY}")), Some(Action::Deny));
    assert_eq!(decide(&format!("cat <<'SQL' | {PRIMARY}\nselect 1;\nSQL")), Some(Action::Allow));
    assert_eq!(decide(&format!("generate_sql | {PRIMARY}")), Some(Action::Ask));
    assert_eq!(decide(&format!("{PRIMARY} < q.sql")), Some(Action::Ask));
    assert_eq!(decide(PRIMARY), Some(Action::Ask));
}

#[test]
fn a_file_is_read_only_when_written_by_a_heredoc_in_the_same_command() {
    let write = "cat > q.sql <<'SQL'\nselect 1;\nSQL\n";
    assert_eq!(decide(&format!("{PRIMARY} -f q.sql")), Some(Action::Ask));
    assert_eq!(decide(&format!("{write}{PRIMARY} -f q.sql")), Some(Action::Allow));
    assert_eq!(decide(&format!("{write}{PRIMARY} < q.sql")), Some(Action::Allow));
    assert_eq!(decide(&format!("cat > q.sql <<'SQL'\ndrop table t;\nSQL\n{PRIMARY} -f q.sql")), Some(Action::Deny));
    assert_eq!(decide(&format!("{write}echo 'drop table t' >> q.sql; {PRIMARY} -f q.sql")), Some(Action::Ask));
    assert_eq!(decide(&format!("{write}cp evil.sql q.sql; {PRIMARY} -f q.sql")), Some(Action::Ask));
    assert_eq!(decide(&format!("{write}cd elsewhere && {PRIMARY} -f q.sql")), Some(Action::Ask));
    assert_eq!(decide(&format!("{write}{PRIMARY} -f other.sql")), Some(Action::Ask));
}

#[test]
fn sql_built_at_runtime_is_unknown() {
    assert_eq!(decide(&format!("{PRIMARY} -c \"select * from t where id = $ID\"")), Some(Action::Ask));
    assert_eq!(decide(&format!("{PRIMARY} -c \"$(cat q.sql)\"")), Some(Action::Ask));
    assert_eq!(decide(&format!("{PRIMARY} $OPTS -c 'select 1'")), Some(Action::Ask));
}

#[test]
fn every_sql_source_is_judged() {
    assert_eq!(decide(&format!("{PRIMARY} -c 'select 1' -c 'drop table t'")), Some(Action::Deny));
    assert_eq!(decide(&format!("{PRIMARY} -c 'select 1' <<'SQL'\ndrop table t;\nSQL")), Some(Action::Deny));
    assert_eq!(decide(&format!("{PRIMARY} -c 'select 1' -f evil.sql")), Some(Action::Ask));
}

#[test]
fn targets_are_found_by_flag_operand_and_environment() {
    assert_eq!(decide("psql --host=db.cluster.aws -c 'truncate t'"), Some(Action::Deny));
    assert_eq!(decide("psql -hdb.cluster.aws -c 'truncate t'"), Some(Action::Deny));
    assert_eq!(decide("psql postgres://u@db.cluster.aws/app -c 'truncate t'"), Some(Action::Deny));
    assert_eq!(decide("PGHOST=db.cluster.aws psql -c 'truncate t'"), Some(Action::Deny));
    assert_eq!(decide("env PGHOST=db.cluster.aws psql -c 'truncate t'"), Some(Action::Deny));
    assert_eq!(decide("sudo -E psql -h db.cluster.aws -c 'select 1'"), Some(Action::Allow));
    assert_eq!(decide("bash -c \"psql -h db.cluster.aws -c 'truncate t'\""), Some(Action::Deny));
}

#[test]
fn a_target_known_only_at_runtime_gets_the_strictest_rule_that_could_apply() {
    assert_eq!(decide("psql -h \"$HOST\" -c 'truncate t'"), Some(Action::Deny));
    assert_eq!(decide("psql -h \"$HOST\" -c 'select 1'"), Some(Action::Allow));
    assert_eq!(decide("psql -h \"$HOST\" -c 'update t set x = 1 where id = 1'"), Some(Action::Ask));
}

#[test]
fn targets_without_a_sql_rule_keep_their_old_decision() {
    assert_eq!(decide("psql -h localhost -c 'drop table t'"), Some(Action::Allow));
    assert_eq!(decide("psql -h other.example.com -c 'select 1'"), Some(Action::Ask));
}

#[test]
fn a_rule_can_let_writes_through_and_still_ask_for_secrets() {
    let ro = "psql -h db.cluster-ro.aws";
    assert_eq!(decide(&format!("{ro} -c 'update t set x = 1'")), Some(Action::Allow));
    assert_eq!(decide(&format!("{ro} -c 'select * from api_keys'")), Some(Action::Ask));
}

#[test]
fn heroku_and_db_wrappers_attach_by_subcommand() {
    let h = "heroku pg:psql GREEN --app uplisting-api-production";
    assert_eq!(decide(&format!("{h} -c 'select id from bookings limit 5' 2>&1 | tail -5")), Some(Action::Allow));
    assert_eq!(decide(&format!("{h} -c 'drop table bookings'")), Some(Action::Deny));
    assert_eq!(decide("heroku pg:psql -a x -c 'select 1'"), Some(Action::Allow));
    assert_eq!(decide("heroku apps"), Some(Action::Ask));
    assert_eq!(decide("db prod -c 'select 1'"), Some(Action::Allow));
    assert_eq!(decide("db prod -c 'truncate t'"), Some(Action::Deny));
    assert_eq!(decide("./bin/db prod -c 'update t set x = 1 where id = 2'"), Some(Action::Ask));
    assert_eq!(decide("db local -c 'drop table t'"), None);
}

#[test]
fn a_target_level_deny_is_never_lifted() {
    let c = Config::parse(
        r#"
[[guarded]]
name = "psql"
deny = ["*"]
[[guarded.sql]]
"#,
    )
    .unwrap();
    assert_eq!(scan("psql prod -c 'select 1'", &c).action(), Some(Action::Deny));
}

#[test]
fn an_allowed_read_does_not_carry_other_commands_with_it() {
    assert_eq!(decide(&format!("{PRIMARY} -c 'select 1' && rm -rf build")), None);
}

#[test]
fn a_project_config_cannot_make_reads_allow() {
    let mut c = Config::parse("[[guarded]]\nname = \"psql\"\n").unwrap();
    let project = Config::parse(
        r#"
[[guarded]]
name = "psql"
[[guarded.sql]]
read_only = "allow"
deny = ["insert"]
"#,
    )
    .unwrap();
    c.merge_project_for_test(project);
    assert_eq!(scan("psql x -c 'select 1'", &c).action(), Some(Action::Ask));
    assert_eq!(scan("psql x -c 'insert into t values (1)'", &c).action(), Some(Action::Deny));
    let mut fresh = Config::parse("[[guarded]]\nname = \"aws\"\n").unwrap();
    fresh.merge_project_for_test(Config::parse("[[guarded]]\nname = \"psql\"\n[[guarded.sql]]\n").unwrap());
    assert_eq!(scan("psql x -c 'select 1'", &fresh).action(), Some(Action::Ask));
}

#[test]
fn the_function_allow_list_extends_or_replaces() {
    let base = "[[guarded]]\nname = \"psql\"\n[[guarded.sql]]\n";
    let extended = Config::parse(&format!("sql_functions = [\"my_report\"]\n{base}")).unwrap();
    assert_eq!(scan("psql x -c 'select my_report(1), count(*)'", &extended).action(), Some(Action::Allow));
    let replaced = Config::parse(&format!("sql_functions = [\"my_report\"]\nsql_functions_replace = true\n{base}")).unwrap();
    assert_eq!(scan("psql x -c 'select count(*) from t'", &replaced).action(), Some(Action::Ask));
}

#[test]
fn the_reason_names_the_sql_verdict() {
    let r = scan(&format!("{PRIMARY} -c 'select pg_terminate_backend(1)'"), &cfg());
    assert!(r.reason().contains("sql write: fn:pg_terminate_backend"), "{}", r.reason());
}

#[test]
fn the_reason_says_when_the_sql_overrules_the_target_rule() {
    let r = scan("db prod -c 'select 1'", &cfg());
    assert!(r.reason().contains("rule `prod` asked - sql read-only -> allowed"), "{}", r.reason());
    let r = scan("db prod -c 'truncate t'", &cfg());
    assert!(r.reason().contains("rule `prod` asked - sql denied: stmt:truncate -> denied"), "{}", r.reason());
    let r = scan("db prod -c 'update t set x = 1 where id = 1'", &cfg());
    assert!(r.reason().contains("asked by rule `prod` - sql write: stmt:update"), "{}", r.reason());
    assert!(!r.reason().contains("->"), "{}", r.reason());
}

#[test]
fn shipped_defaults_classify_heroku_pg_psql() {
    let d = Config::defaults();
    assert_eq!(scan("heroku pg:psql -a app -c 'select 1'", &d).action(), Some(Action::Allow));
    assert_eq!(scan("heroku pg:psql -a app -c 'drop table t'", &d).action(), Some(Action::Deny));
}
