//! `git:` relay transport via the system `git` binary (never libgit2).
//!
//! Layout inside the repository matches `dir:`: `ops/<prefix>/<op_id>.op`.
//! Relays never receive `replica.db`.

use crate::error::{Error, Result};
use crate::relay::{export_ops_to_dir, list_op_files, read_op_file};
use std::collections::HashSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Parse `git:<url-or-path>` into the URL/path portion.
///
/// Rejects bare `git://` daemon URLs (which would otherwise lose the scheme),
/// empty targets, leading `-` option injection, control characters,
/// `<helper>::` remote-helper syntax (e.g. `ext::`, `fd::`), and shell
/// command/quote injection characters.
pub fn parse_git_relay(uri: &str) -> Result<&str> {
    if uri.starts_with("git://") {
        return Err(Error::msg(
            "unsupported git:// scheme; use git:<url-or-path> or a bare git@<host>:<path>, ssh://, https://, or http:// remote",
        ));
    }
    let remote = uri
        .strip_prefix("git:")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::msg("git relay URI must look like git:<url-or-path>"))?;
    validate_git_remote(remote)
}

pub(crate) fn validate_git_remote(remote: &str) -> Result<&str> {
    if remote.is_empty() {
        return Err(Error::msg("git relay URI must look like git:<url-or-path>"));
    }
    if remote.starts_with('-') {
        return Err(Error::msg("git relay remote must not start with '-'"));
    }
    if remote.chars().any(char::is_control) {
        return Err(Error::msg(
            "git relay remote must not contain control characters",
        ));
    }
    if has_remote_helper_prefix(remote) {
        return Err(Error::msg(
            "git relay remote must not use '<helper>::' remote-helper syntax",
        ));
    }
    if remote
        .chars()
        .any(|c| matches!(c, '`' | '$' | ';' | '|' | '<' | '>' | '\\' | '\'' | '"'))
    {
        return Err(Error::msg(
            "git relay remote must not contain shell metacharacters",
        ));
    }
    Ok(remote)
}

fn has_remote_helper_prefix(s: &str) -> bool {
    let Some((prefix, _)) = s.split_once("::") else {
        return false;
    };
    let mut chars = prefix.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Git variables that must not leak from the caller into relay subprocesses.
const CLEARED_GIT_ENV: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_PREFIX",
];

fn git_command() -> Command {
    let mut cmd = Command::new("git");
    for key in CLEARED_GIT_ENV {
        cmd.env_remove(key);
    }
    // Also drop any unexpected GIT_* that could redirect the repo, except the
    // ones we set intentionally below.
    let inherited: Vec<OsString> = std::env::vars_os()
        .filter_map(|(k, _)| {
            let key = k.to_string_lossy();
            if key.starts_with("GIT_")
                && key != "GIT_TERMINAL_PROMPT"
                && key != "GIT_SSH_COMMAND"
                && !CLEARED_GIT_ENV.iter().any(|c| *c == key)
            {
                Some(k)
            } else {
                None
            }
        })
        .collect();
    for key in inherited {
        cmd.env_remove(key);
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env(
        "GIT_SSH_COMMAND",
        "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new",
    );
    cmd
}

fn run_git(cwd: &Path, args: &[&str]) -> Result<String> {
    let mut cmd = git_command();
    // Prefer `git -C <cwd>` so GIT_DIR inheritance cannot retarget the process.
    cmd.arg("-C").arg(cwd).args(args);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = cmd
        .output()
        .map_err(|e| Error::msg(format!("failed to spawn git: {e}")))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        return Err(Error::msg(format!(
            "git {} failed: {}",
            args.join(" "),
            err.trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn abort_rebase_if_needed(work: &Path) {
    let _ = run_git(work, &["rebase", "--abort"]);
}

/// Ensure `work` is a git checkout of `remote` (clone or fetch+rebase).
pub fn prepare_worktree(remote: &str, work: &Path) -> Result<()> {
    let remote = validate_git_remote(remote)?;
    if work.join(".git").exists() || work.join(".git").is_file() {
        run_git(work, &["remote", "set-url", "origin", remote])?;
        run_git(work, &["fetch", "--prune", "origin"])?;
        let head = run_git(work, &["symbolic-ref", "-q", "--short", "HEAD"])
            .unwrap_or_else(|_| "main".into());
        let upstream = format!("origin/{head}");
        if run_git(work, &["rev-parse", "--verify", &upstream]).is_ok() {
            if let Err(e) = run_git(work, &["rebase", &upstream]) {
                abort_rebase_if_needed(work);
                return Err(Error::msg(format!(
                    "git rebase onto {upstream} failed (aborted): {e}"
                )));
            }
        }
        return Ok(());
    }
    if let Some(parent) = work.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut cmd = git_command();
    cmd.args(["clone", "--quiet", "--", remote]).arg(work);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = cmd
        .output()
        .map_err(|e| Error::msg(format!("failed to spawn git clone: {e}")))?;
    if !output.status.success() {
        // Empty remote may not exist yet: init a local repo and set origin.
        if work.exists() {
            let _ = std::fs::remove_dir_all(work);
        }
        std::fs::create_dir_all(work)?;
        run_git(work, &["init", "-b", "main"])?;
        run_git(work, &["remote", "add", "origin", remote])?;
    }
    Ok(())
}

/// Pull op files from a prepared git worktree into the caller's known set.
pub fn pull_ops(work: &Path, known: &HashSet<String>) -> Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    for (op_id, path) in list_op_files(work)? {
        if known.contains(&op_id) {
            continue;
        }
        out.push((op_id, read_op_file(&path)?));
    }
    Ok(out)
}

/// Publish missing ops into the worktree and push to origin.
///
/// Always attempts to push even when no new files were written, so a previous
/// commit that failed to push is retried. Push failures are returned as `Err`.
pub fn push_ops<'a>(
    work: &Path,
    ops: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> Result<usize> {
    let written = export_ops_to_dir(work, ops)?;
    if work.join("replica.db").exists() {
        return Err(Error::msg(
            "refusing to push: replica.db present in git relay worktree",
        ));
    }
    if written > 0 || !run_git(work, &["status", "--porcelain"])?.is_empty() {
        run_git(work, &["add", "ops"])?;
        let status = run_git(work, &["status", "--porcelain"])?;
        if !status.is_empty() {
            run_git(
                work,
                &[
                    "-c",
                    "user.name=secretspec-peer",
                    "-c",
                    "user.email=secretspec-peer@localhost",
                    "commit",
                    "-m",
                    "secretspec-peer: publish ops",
                ],
            )?;
        }
    }
    // Always try to publish any local commits (including prior failed pushes).
    let unpushed = unpushed_commit_count(work)?;
    if unpushed > 0 || written > 0 {
        run_git(work, &["push", "-u", "origin", "HEAD"])?;
    }
    Ok(written)
}

/// Number of local commits not present on `origin/<branch>` (0 if no upstream).
pub fn unpushed_commit_count(work: &Path) -> Result<usize> {
    let head = match run_git(work, &["symbolic-ref", "-q", "--short", "HEAD"]) {
        Ok(h) => h,
        Err(_) => return Ok(0),
    };
    let upstream = format!("origin/{head}");
    if run_git(work, &["rev-parse", "--verify", &upstream]).is_err() {
        // No upstream yet: count local commits if any.
        return match run_git(work, &["rev-list", "--count", "HEAD"]) {
            Ok(s) => Ok(s.parse().unwrap_or(0)),
            Err(_) => Ok(0),
        };
    }
    let range = format!("{upstream}..HEAD");
    let out = run_git(work, &["rev-list", "--count", &range])?;
    Ok(out.parse().unwrap_or(0))
}

/// Stage/commit/push arbitrary paths already written into the worktree.
pub fn commit_and_push(work: &Path, paths: &[&str], message: &str) -> Result<()> {
    let mut args = vec!["add"];
    args.extend_from_slice(paths);
    run_git(work, &args)?;
    let status = run_git(work, &["status", "--porcelain"])?;
    if !status.is_empty() {
        run_git(
            work,
            &[
                "-c",
                "user.name=secretspec-peer",
                "-c",
                "user.email=secretspec-peer@localhost",
                "commit",
                "-m",
                message,
            ],
        )?;
    }
    run_git(work, &["push", "-u", "origin", "HEAD"])?;
    Ok(())
}

pub fn default_worktree(store_id: &str) -> Result<PathBuf> {
    Ok(crate::paths::store_dir(store_id)?.join("git-relay"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn cleared_env_removes_git_dir() {
        let dir = tempdir().unwrap();
        // Safety: scoped to this test process; restored by Drop of temp env if any.
        unsafe {
            std::env::set_var("GIT_DIR", "/tmp/should-not-be-used");
        }
        run_git(dir.path(), &["init", "-b", "main"]).unwrap();
        assert!(dir.path().join(".git").exists());
        unsafe {
            std::env::remove_var("GIT_DIR");
        }
    }

    #[test]
    fn parse_git_relay_validates_explicit_remotes() {
        assert_eq!(
            parse_git_relay("git:git@github.com:org/repo.git").unwrap(),
            "git@github.com:org/repo.git"
        );
        assert_eq!(
            parse_git_relay("git:/path/to/local/clone").unwrap(),
            "/path/to/local/clone"
        );
        assert_eq!(
            parse_git_relay("git:ssh://[::1]:2222/org/repo.git").unwrap(),
            "ssh://[::1]:2222/org/repo.git"
        );
        assert_eq!(
            parse_git_relay("git:file:///tmp/repo.git").unwrap(),
            "file:///tmp/repo.git"
        );
        assert_eq!(
            parse_git_relay("git:git@github.com:org/repo::name.git").unwrap(),
            "git@github.com:org/repo::name.git"
        );

        for bad in [
            "git:",
            "git://github.com/org/repo.git",
            "git:-u/bin/sh",
            "git:--upload-pack=sh",
            "git:ext::sh -c id",
            "git:EXT::sh -c id",
            "git:fd::3",
            "git:my-helper.v1+2::addr",
            "git:git@github.com:org/repo.git\nfoo",
            "git:git@github.com:org/repo.git\tfoo",
            "git:git@github.com:org/repo.git\0",
            "git:git@github.com:org/repo.git;id",
            "git:git@github.com:org/$(id).git",
            "git:git@github.com:org/`id`.git",
            "git:https://github.com/org/repo.git|cat",
        ] {
            assert!(
                parse_git_relay(bad).is_err(),
                "expected parse_git_relay to reject {bad:?}"
            );
        }
    }

    #[test]
    fn prepare_worktree_rejects_unsafe_remote_before_spawning_git() {
        let dir = tempdir().unwrap();
        let work = dir.path().join("worktree");
        for bad in [
            "--upload-pack=sh",
            "-u/bin/sh",
            "ext::sh -c id",
            "git@github.com:org/repo.git\nfoo",
            "git@github.com:org/repo.git;id",
        ] {
            assert!(
                prepare_worktree(bad, &work).is_err(),
                "expected prepare_worktree to reject {bad:?}"
            );
            assert!(!work.exists(), "worktree must not be created for {bad:?}");
        }
    }
}
