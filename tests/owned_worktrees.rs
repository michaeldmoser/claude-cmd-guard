use claude_cmd_guard::config::{Action, Config};
use claude_cmd_guard::scan::scan_session;
use claude_cmd_guard::stamp;
use std::path::{Path, PathBuf};
use std::process::Command;

const NULL_OID: &str = "0000000000000000000000000000000000000000";

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn workspace(tag: &str) -> (Dir, PathBuf) {
    let base = std::env::temp_dir().join(format!("cmd-guard-owned-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let base = std::fs::canonicalize(&base).unwrap();
    (Dir(base.clone()), base)
}

fn worktree(at: &Path, gitdirs: &Path, owner: Option<&str>) -> PathBuf {
    let name = at.file_name().unwrap();
    let gitdir = gitdirs.join(".git/worktrees").join(name);
    std::fs::create_dir_all(at.join("src")).unwrap();
    std::fs::create_dir_all(&gitdir).unwrap();
    std::fs::write(at.join(".git"), format!("gitdir: {}\n", gitdir.display())).unwrap();
    if let Some(s) = owner {
        std::fs::write(gitdir.join(stamp::STAMP_FILE), format!("{s}\n")).unwrap();
    }
    at.to_path_buf()
}

fn rm_cfg(owned: bool) -> Config {
    Config::parse(&format!(
        "[[guarded]]\nname = \"rm\"\npath_flags = [\"-r\"]\nsafe_paths = [\"/nowhere\"]\nowned_worktrees = {owned}\n"
    ))
    .unwrap()
}

fn decide(c: &Config, cmd: &str, cwd: &Path, session: Option<&str>) -> Option<Action> {
    scan_session(cmd, c, Some(&cwd.display().to_string()), session).action()
}

#[test]
fn deletes_inside_a_worktree_this_session_created_stay_quiet() {
    let (_d, base) = workspace("own");
    let wt = worktree(&base.join("wt"), &base.join("main"), Some("s1"));
    let c = rm_cfg(true);

    assert_eq!(
        decide(
            &c,
            &format!("rm -rf {}/src/build", wt.display()),
            &base,
            Some("s1")
        ),
        None
    );
    assert_eq!(
        decide(&c, "rm -rf src/build node_modules", &wt, Some("s1")),
        None
    );
    assert_eq!(
        decide(&c, "rm -rf ../build", &wt.join("src"), Some("s1")),
        None
    );
}

#[test]
fn a_worktree_owned_by_anyone_else_asks() {
    let (_d, base) = workspace("other");
    let theirs = worktree(&base.join("theirs"), &base.join("main"), Some("s2"));
    let unstamped = worktree(&base.join("old"), &base.join("main"), None);
    let c = rm_cfg(true);

    for wt in [&theirs, &unstamped] {
        let cmd = format!("rm -rf {}/src", wt.display());
        assert_eq!(
            decide(&c, &cmd, &base, Some("s1")),
            Some(Action::Ask),
            "{cmd}"
        );
    }
    let cmd = format!("rm -rf {}/src", theirs.display());
    assert_eq!(decide(&c, &cmd, &base, None), Some(Action::Ask));
    assert_eq!(decide(&c, &cmd, &base, Some("")), Some(Action::Ask));
}

#[test]
fn the_worktree_itself_and_its_git_link_still_ask() {
    let (_d, base) = workspace("root");
    let wt = worktree(&base.join("wt"), &base.join("main"), Some("s1"));
    let c = rm_cfg(true);

    for cmd in [
        format!("rm -rf {}", wt.display()),
        format!("rm -rf {}/", wt.display()),
        format!("rm -rf {}/.git", wt.display()),
        format!("rm -rf {}/*", wt.display()),
        format!("rm -rf {}/src/..", wt.display()),
    ] {
        assert_eq!(
            decide(&c, &cmd, &base, Some("s1")),
            Some(Action::Ask),
            "{cmd}"
        );
    }
}

#[test]
fn a_main_clone_is_never_owned() {
    let (_d, base) = workspace("clone");
    let clone = base.join("clone");
    std::fs::create_dir_all(clone.join(".git")).unwrap();
    std::fs::create_dir_all(clone.join("src")).unwrap();
    std::fs::write(clone.join(".git").join(stamp::STAMP_FILE), "s1\n").unwrap();

    let cmd = format!("rm -rf {}/src", clone.display());
    assert_eq!(
        decide(&rm_cfg(true), &cmd, &base, Some("s1")),
        Some(Action::Ask)
    );
}

#[test]
fn only_the_nearest_worktree_decides() {
    let (_d, base) = workspace("nested");
    let outer = worktree(&base.join("outer"), &base.join("hub"), Some("s1"));
    let inner = worktree(&outer.join("api"), &base.join("api-clone"), None);
    let mine = worktree(&outer.join("web"), &base.join("web-clone"), Some("s1"));
    std::fs::create_dir_all(outer.join("e2e/node_modules")).unwrap();
    let c = rm_cfg(true);

    assert_eq!(
        decide(
            &c,
            &format!("rm -rf {}/e2e/node_modules", outer.display()),
            &base,
            Some("s1")
        ),
        None
    );
    assert_eq!(
        decide(
            &c,
            &format!("rm -rf {}/src", mine.display()),
            &base,
            Some("s1")
        ),
        None
    );
    for cmd in [
        format!("rm -rf {}/src", inner.display()),
        format!("rm -rf {}", inner.display()),
        format!("rm -rf {}", mine.display()),
    ] {
        assert_eq!(
            decide(&c, &cmd, &base, Some("s1")),
            Some(Action::Ask),
            "{cmd}"
        );
    }
}

#[test]
fn a_symlink_out_of_an_owned_worktree_asks() {
    let (_d, base) = workspace("link");
    let wt = worktree(&base.join("wt"), &base.join("main"), Some("s1"));
    let outside = base.join("outside");
    std::fs::create_dir_all(outside.join("data")).unwrap();
    std::os::unix::fs::symlink(&outside, wt.join("link")).unwrap();

    let cmd = format!("rm -rf {}/link/data", wt.display());
    assert_eq!(
        decide(&rm_cfg(true), &cmd, &base, Some("s1")),
        Some(Action::Ask)
    );
}

#[test]
fn ownership_is_ignored_unless_the_rule_opts_in() {
    let (_d, base) = workspace("off");
    let wt = worktree(&base.join("wt"), &base.join("main"), Some("s1"));

    let cmd = format!("rm -rf {}/src", wt.display());
    assert_eq!(
        decide(&rm_cfg(false), &cmd, &base, Some("s1")),
        Some(Action::Ask)
    );
}

#[test]
fn a_project_config_cannot_opt_in() {
    let (_d, base) = workspace("project");
    let wt = worktree(&base.join("wt"), &base.join("main"), Some("s1"));
    let cmd = format!("rm -rf {}/src", wt.display());

    let mut c = rm_cfg(false);
    c.merge_project_for_test(rm_cfg(true));
    assert_eq!(decide(&c, &cmd, &base, Some("s1")), Some(Action::Ask));

    let mut fresh = Config::parse("[[guarded]]\nname = \"aws\"\n").unwrap();
    fresh.merge_project_for_test(
        Config::parse(
            "[[guarded]]\nname = \"shred\"\nsafe_paths = [\"/nowhere\"]\nowned_worktrees = true\n",
        )
        .unwrap(),
    );
    let cmd = format!("shred -u {}/src/x", wt.display());
    assert_eq!(decide(&fresh, &cmd, &base, Some("s1")), Some(Action::Ask));
}

#[test]
fn a_stamp_is_written_once_and_only_for_a_new_checkout() {
    let (_d, base) = workspace("write");

    assert!(stamp::write(&base, NULL_OID, Some("s1")));
    assert_eq!(
        std::fs::read_to_string(base.join(stamp::STAMP_FILE))
            .unwrap()
            .trim(),
        "s1"
    );
    assert!(!stamp::write(&base, NULL_OID, Some("s2")));
    assert_eq!(
        std::fs::read_to_string(base.join(stamp::STAMP_FILE))
            .unwrap()
            .trim(),
        "s1"
    );

    let (_e, other) = workspace("write-skip");
    assert!(!stamp::write(
        &other,
        "766bc88107de677a0ce81790c92c89104eb9b2bd",
        Some("s1")
    ));
    assert!(!stamp::write(&other, NULL_OID, None));
    assert!(!stamp::write(&other, NULL_OID, Some("")));
    assert!(!other.join(stamp::STAMP_FILE).exists());
}

fn git(dir: &Path, args: &[&str], session: Option<&str>) {
    let mut cmd = Command::new("git");
    cmd.current_dir(dir)
        .args(args)
        .env_remove("CLAUDE_CODE_SESSION_ID");
    if let Some(s) = session {
        cmd.env("CLAUDE_CODE_SESSION_ID", s);
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn git_worktree_add_stamps_through_a_config_hook() {
    let (_d, base) = workspace("git");
    let repo = base.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q"], None);
    git(
        &repo,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "i",
        ],
        None,
    );
    git(
        &repo,
        &["config", "hook.claude-session.event", "post-checkout"],
        None,
    );
    let bin = format!(
        "{} --stamp-worktree",
        env!("CARGO_BIN_EXE_claude-cmd-guard")
    );
    git(
        &repo,
        &["config", "hook.claude-session.command", &bin],
        None,
    );

    git(
        &repo,
        &["worktree", "add", "-q", "../mine", "-b", "mine"],
        Some("s1"),
    );
    git(
        &repo,
        &["worktree", "add", "-q", "--detach", "../manual"],
        None,
    );
    git(&repo, &["checkout", "-q", "-b", "other"], Some("s1"));

    let c = rm_cfg(true);
    std::fs::create_dir_all(base.join("mine/build")).unwrap();
    std::fs::create_dir_all(base.join("manual/build")).unwrap();
    std::fs::create_dir_all(repo.join("build")).unwrap();
    assert_eq!(
        decide(
            &c,
            &format!("rm -rf {}/mine/build", base.display()),
            &base,
            Some("s1")
        ),
        None
    );
    assert_eq!(
        decide(
            &c,
            &format!("rm -rf {}/mine/build", base.display()),
            &base,
            Some("s2")
        ),
        Some(Action::Ask)
    );
    assert_eq!(
        decide(
            &c,
            &format!("rm -rf {}/manual/build", base.display()),
            &base,
            Some("s1")
        ),
        Some(Action::Ask)
    );
    assert_eq!(
        decide(
            &c,
            &format!("rm -rf {}/build", repo.display()),
            &base,
            Some("s1")
        ),
        Some(Action::Ask)
    );
}
