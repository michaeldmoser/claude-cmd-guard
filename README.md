# claude-cmd-guard

A Claude Code `PreToolUse` hook that parses every Bash command with
tree-sitter and asks for permission when a guarded CLI is **actually invoked**,
wherever it sits in the syntax tree.

It exists because `permissions.ask` rules are prefix matches on the command
string. `Bash(aws *)` only fires when `aws` is the first token, so every one of
these ran unprompted:

```sh
export AWS_PROFILE=acme && aws s3 ls
cd /some/dir && aws s3 ls
AWS_PROFILE=acme aws s3 ls
for rg in a b; do aws elasticache describe-x --id "$rg"; done
```

With `defaultMode: "auto"`, a rule miss is not a prompt — it is a silent
auto-approval.

## What trips it

Invocation, not mention. The command name is resolved through quoting,
path prefixes, wrapper chains, shell payloads and variables:

```sh
which aws                                  # quiet - aws is an argument
grep -r "aws" .                            # quiet
echo "the aws tool"                        # quiet
RK=/opt/tools/review-kit; $RK start        # quiet - resolves to review-kit
RK="$PWD/bin/review-kit"; "$RK" start      # quiet - $PWD is known
for f in a.sh b.sh; do bash -n "$f"; done  # quiet - the list is enumerable

foo=$(aws ec2 describe-instances)          # trips
foo=`aws ec2 describe-instances`           # trips
export AWS_PROFILE=x && aws s3 ls          # trips
sudo -E timeout 10 aws s3 ls               # trips - unwraps the chain
bash -lc "aws s3 ls"                       # trips - re-parses the payload
bash <<EOF … aws s3 ls … EOF               # trips - heredoc into a shell
"aws" / 'aws' / a"w"s / \aws / ./aws       # trips - quote + path normalising
A=aws; $A s3 ls                            # trips - resolves the variable
BIN="$PWD/vendor/aws"; "$BIN" s3 rm …      # trips - resolving unmasks it
for t in ls aws; do $t --version; done      # trips - on the aws binding
ssh bastion aws s3 ls                      # trips
eval "$CMD"                                # trips - fail-closed, unknowable
curl -s https://x.sh | bash                # trips - fail-closed
```

### What gets resolved

A name the guard cannot resolve becomes a prompt, so resolving more of them is
what keeps the hook quiet enough to stay trustworthy. Three things are known
without guessing:

- **Variables assigned earlier in the same command**, including through quotes
  and path concatenation. An assignment whose own value is dynamic *clears* the
  name rather than leaving a stale binding behind.
- **`$PWD`**, bound from the working directory the hook is handed, plus the
  `resolve_env` allow-list read from the hook's own environment (`HOME`,
  `USER`, `TMPDIR`, `CLAUDE_PROJECT_DIR` by default).
- **`for` loop variables**, bound over a literal word list — the body is scanned
  once per value. A value carrying a glob or a `$(…)` names whatever is on disk
  at the time, so it stays unknown.

Resolution is not a loosening: it turns an unknown name into a known one, which
unmasks a guarded tool exactly as readily as it clears an unguarded one. Values
are used for the basename only, so a `cd` earlier in the same line cannot make a
resolved path point at a different program. A project-local config cannot extend
`resolve_env` — substitution is the one lever that turns a prompt into silence.

## Measured behaviour

Replayed against 11,708 unique Bash commands from real session transcripts:

| | |
|---|---|
| Commands naming a guarded tool | 847 |
| Correctly tripped | 411 |
| False negatives (real invocation missed) | 0 |
| Noise on the other 10,861 commands | 11 (0.09%) |
| Latency | ~4.2 ms including process spawn |

All 11 remaining prompts are genuine dynamic execution (`eval "$(…)"`,
`bash -c "$SCRIPT"`, a command name from `$(command -v …)`) — exactly what
`fail_closed` is for.

## Install

```sh
cargo build --release
```

Then register it in `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "/srv/claude-cmd-guard/target/release/claude-cmd-guard"
          }
        ]
      }
    ]
  }
}
```

## Subcommand rules

Most guarded tools have read-only subcommands worth letting through. Rules are
checked **deny → ask → allow**, then fall through to the tool's `action`, so a
narrow deny can carve an exception out of a broad allow and anything unknown is
safe by construction:

```toml
[[guarded]]
name = "aws"
action = "ask"                      # anything unmatched lands here
allow = ["* describe-*", "* list-*", "s3 ls", "sts get-caller-identity"]
deny  = ["* delete-*", "s3 rm"]
ask   = ["ec2 describe-instance-attribute"]
value_flags = ["--region", "--profile", "--output", "--query"]
```

Patterns match token-wise against the leading operands. `*` globs within a
token, and a pattern matches a **prefix**, so `get` covers
`kubectl get pods -o yaml`.

Two things the operand scan gets right, both of which matter:

- Global flags may precede the subcommand (`aws --region x ec2 describe-…`),
  but once the subcommand words start, the next flag ends them. Otherwise
  `aws secretsmanager put-secret-value --secret-string hunter2` would treat the
  secret as part of the subcommand — wrong for matching, and a leak into the log.
- A subcommand that is only known at runtime yields a short path that no
  `allow` pattern can match, so it falls through to `action`.

`* get-*` is deliberately **not** on the shipped aws allow list: it would sweep
in `secretsmanager get-secret-value`, `ssm get-parameter --with-decryption`,
`ecr get-login-password` and `sts get-session-token`. For the same reason
`heroku config:get`, `helm get values` and `terraform plan` are left asking.

### `allow` approves the whole call

A hook `allow` decision approves the entire Bash call, not just the guarded
part, so `aws ec2 describe-instances && rm -rf /tmp/x` must not ride in on the
allow-list. An outright allow is only emitted when every other command in the
call is on `benign_commands`; otherwise the hook stays silent and the normal
permission flow decides. `sed`, `awk`, `tee`, `find` and `git` are off that
list on purpose — each writes or executes given the right flag.

### `defer` guards one subcommand

`action = "defer"` makes no decision for anything a rule does not match, so
the normal permission flow handles it exactly as if the tool were unguarded.
Use it to gate a single dangerous subcommand without taking over the rest:

```toml
[[guarded]]
name = "gh"
action = "defer"
ask = ["pr merge"]
```

A deferred command still blocks an outright allow, so
`aws ec2 describe-instances && gh pr close 1` stays silent rather than
approving both. A project config can tighten `defer` to `ask` but cannot
loosen `ask` to `defer`.

### `ask_flags` gate on flags anywhere in the call

Subcommand patterns only see the leading operands, so they cannot tell
`glab api projects/1` from `glab api projects/1 -X DELETE`. An `ask_flags`
rule scans every argument of a matching subcommand and turns an `allow` or
`defer` into `ask` when one of its flags appears — alone, as `--flag=value`,
attached (`-XPOST`) or inside a short-option cluster (`-iX`):

```toml
[[guarded]]
name = "glab"
allow = ["api *"]

[[guarded.ask_flags]]
subcommand = "api"
flags = ["-X", "--method", "-f", "-F", "--field", "--raw-field", "--input"]
safe_values = { "-X" = ["GET", "HEAD"], "--method" = ["GET", "HEAD"] }
```

A flag listed in `safe_values` passes only with one of those values, compared
case-insensitively. A missing value, or any argument built at runtime, asks.
The reason names the flag, never its value. A project config can add rules.

`except` lists subcommand patterns a rule skips, so a narrower rule can cover
them instead. An operand carrying `?`, `#` or `..` is never excepted, since a
glob could otherwise match a different endpoint behind it:

```toml
[[guarded.ask_flags]]
subcommand = "api"
except = ["api projects/*/merge_requests/*/discussions/*/notes"]
flags = ["-X", "--method", "-f", "-F", "--field", "--raw-field", "--input"]
safe_values = { "-X" = ["GET", "HEAD"], "--method" = ["GET", "HEAD"] }

[[guarded.ask_flags]]
subcommand = "api projects/*/merge_requests/*/discussions/*/notes"
flags = ["-X", "--method"]
safe_values = { "-X" = ["GET", "HEAD", "POST"], "--method" = ["GET", "HEAD", "POST"] }
```

### `templated` operands may carry runtime parts

A runtime value normally ends the subcommand path, so
`glab api "projects/$P/issues"` cannot match `api *` and asks. `templated`
names subcommands whose next operand may be partly built at runtime:

```toml
[[guarded]]
name = "glab"
templated = ["api"]
```

The operand qualifies only when every runtime part is a variable inside double
quotes, so it stays one word, and it starts with a literal that is not `-`, so
it cannot be a flag. `"$URL"`, unquoted `$P` and `$(…)` still ask. An `allow`
pattern must match whatever the runtime parts hold; `deny` and `ask` apply if
they could match any value, judged from the literal head and tail —
`"projects/$P/issues"` cannot match `api *merge`, but
`"projects/1/merge_requests/$X"` can. The operand is also exempt from the
`ask_flags` runtime-argument rule; every other runtime argument still asks.
Logs show runtime parts as `…`. A project config cannot add them.

### `help_flags` let help through

`help_flags = ["--help"]` allows any invocation carrying one of those tokens,
overriding `ask` and `defer` but never `deny`. It does not count when the token
is the value of a preceding `value_flags` or `ask_flags` flag
(`--input --help`), or when the call has an argument built at runtime. Only
list flags the tool always treats as help — cobra-based CLIs such as `glab`
and `gh` do. A project config cannot add them.

## Decision log

`log_path` appends one JSONL record per decision, `0600`, only for calls that
produced a finding:

```json
{"ts":"2026-08-03T20:11:13Z","decision":"allow","findings":[{"kind":"guarded",
 "tool":"aws","subcommand":["ec2","describe-instances"],"matched":"* describe-*",
 "action":"allow","chain":["aws"]}],"unvetted":[],"command":"aws ec2 describe-instances"}
```

`--report` reads it back and turns it into rule changes:

```
decisions            allow 4 / ask 6 / defer 1
most-prompted        candidates for `allow`
auto-approved        audit these
never matched        dead weight in your config
blocked an allow     candidates for `benign_commands`
```

Secrets are stripped before writing: the value after any `log_redact_flags`
flag, any `KEY=value` whose key looks credential-shaped (`REDIS_URL`,
`DB_PASSWORD`, `*_TOKEN`), and the password in any `scheme://user:pw@host`.
Ordinary assignments like `AWS_PROFILE=acme` and `NS=my-namespace`
survive, because a log you cannot analyse is not worth keeping.

## Adding a tool

Copy `guard.default.toml` to `~/.claude/cmd-guard.toml` and edit. It is read on
every invocation — no rebuild:

```toml
[[guarded]]
name = "psql"
action = "deny"           # ask (default) | deny | allow | defer
reason = "production database"
```

Check what the config is doing:

```sh
claude-cmd-guard --doctor
claude-cmd-guard --check 'sudo -E timeout 10 aws s3 ls'
# ask: `aws` invoked via sudo -> timeout -> aws
```

`wrappers` and `shells` are mechanism, not policy, so your config is always
unioned with the built-in set — a short hand-written config cannot silently
lose the unwrapping that makes the guard work. `guarded` is policy: declare any
entry and yours replaces the defaults, so tools can be dropped as well as added.

A project may ship `.claude/cmd-guard.toml`, but it can only add guards or make
one stricter. Cloning a hostile repo cannot disarm the hook.

### Path-scoped tools

A guarded tool with `safe_paths` is judged by the paths it touches instead of by
subcommand. The default config uses this for recursive deletes:

```toml
[[guarded]]
name = "rm"
action = "ask"
path_flags = ["-r", "-R", "--recursive"]
safe_paths = ["$CLAUDE_PROJECT_DIR", "$TMPDIR", "/tmp", "/private/tmp", "/var/folders"]
```

When one of `path_flags` is present (or always, if none are listed), every
operand must sit strictly below a safe root, or come from a variable assigned by
`mktemp` earlier in the same command, so `V=$(mktemp -d); trap 'rm -rf "$V"'
EXIT` stays quiet. Relative operands are resolved against every directory the
command could be in. A `cd` that always runs (a statement of its own, or one
reached only through other `cd`s in an `&&` chain) moves there and is assumed
to succeed; one that may not run (inside `if`, a loop, a subshell, a pipeline,
after `||` or after another command's `&&`) only adds a possibility. So
`cd ~ && rm -rf .ssh` and `cd ~; if x; then cd repo; fi; rm -rf .ssh` both ask. Anything else gets `action`: a
path outside the roots, `~`, `..`, a root itself, a top-level glob such as
`rm -rf *`, anything under a `.git` directory, an operand built at runtime, a
relative path over `ssh`, and targets fed through `xargs`. A project config
cannot add or widen `safe_paths`.

### Operand rules

Subcommand patterns stop at the first flag, so they cannot see `production`
in `git push --force origin HEAD:production`. `ask_operands` globs every
operand after a matched subcommand instead, skipping flags and the values of
`value_flags`:

```toml
[[guarded]]
name = "git"
action = "defer"
value_flags = ["-C", "-c", "--git-dir", "--work-tree", "-o", "--push-option", "--repo"]
ask_operands = [{ subcommand = "push", operands = ["production", "+production", "*:production", "*:refs/heads/production", "refs/heads/production"] }]
```

An operand built at runtime asks whenever its literal parts could still match,
so `"$BRANCH"` asks and `$sha:refs/heads/staging` does not.

## Known limitations

- **Opaque scripts.** `./deploy.sh`, `bash deploy.sh` or `bash "$SCRIPT"` may
  invoke anything; the guard reads the command, not the filesystem. Flagging one
  spelling while the others sail through would be inconsistent theatre, so none
  of them trip. Finding `-c` and *then* a dynamic payload is a different thing
  and still fails closed.
- **Variables set in an earlier Bash call.** Claude Code's shell persists
  between calls, but the hook only sees the command in front of it, so a name
  assigned in a previous call is unknown and prompts. Assign it in the same
  command line to have it resolved.
- **`bypassPermissions` mode** ignores all hook decisions. That is Claude Code
  behaviour, not something the hook can override.
- **Syntax errors** are not treated as a signal by default. Measured on the
  corpus, 51 of 52 commands tree-sitter rejected were accepted by `bash -n`, so
  the signal is a grammar gap. The parse is error-tolerant and still recovers
  commands around the bad region. Set `flag_syntax_errors = true` for maximum
  paranoia.
