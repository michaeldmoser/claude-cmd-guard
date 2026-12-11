use std::io::Write;
use std::path::{Path, PathBuf};

pub const STAMP_FILE: &str = "claude-session";

pub fn write(git_dir: &Path, previous_head: &str, session: Option<&str>) -> bool {
    let Some(session) = session.filter(|s| !s.is_empty()) else {
        return false;
    };
    if previous_head.is_empty() || !previous_head.bytes().all(|b| b == b'0') {
        return false;
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(git_dir.join(STAMP_FILE))
        .and_then(|mut f| writeln!(f, "{session}"))
        .is_ok()
}

pub fn owner(worktree: &Path) -> Option<String> {
    let link = std::fs::read_to_string(worktree.join(".git")).ok()?;
    let gitdir = PathBuf::from(link.strip_prefix("gitdir:")?.trim());
    let gitdir = if gitdir.is_absolute() {
        gitdir
    } else {
        worktree.join(gitdir)
    };
    let stamp = std::fs::read_to_string(gitdir.join(STAMP_FILE)).ok()?;
    Some(stamp.trim().to_string()).filter(|s| !s.is_empty())
}
