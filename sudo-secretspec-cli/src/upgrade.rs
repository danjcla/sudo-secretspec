//! Activate the installed boundary from the package already on the machine.
//!
//! `upgrade` is the stable operator command from the release that introduces
//! upgrade contract 1. It does not install intermediate releases. The package
//! manager may replace several versions at once; this command then runs
//! `install` from that package, and each store applies every registered schema
//! hop itself.

use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::platform::{self, Host};
use crate::version_pair;

/// First on-disk contract that can jump to any later release.
///
/// Installers that write this value, and every later installer, apply the
/// schema-hop registry instead of requiring each intermediate release to be
/// installed. A config written before this field existed reads as 0.
pub const CONTRACT: u32 = 1;

/// Debian/Ubuntu installer copied by the package, kept off `PATH`.
pub const DEBIAN_INSTALLER: &str = "/usr/lib/sudo-secretspec/installer/libexec/sudo-secretspec";

/// What `upgrade` should do after it has classified the current executable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Choice {
    /// This process is already the package copy. Run `install` here.
    ActivateHere,
    /// Replace this process with the package copy's `install`.
    Reexec(PathBuf),
}

/// Pick the package copy that should activate the boundary.
///
/// `candidates` are `(path, version)` pairs the caller has already probed.
/// A candidate older than the installed boundary is skipped, so a leftover
/// keg cannot downgrade a newer boundary. Equal versions still activate:
/// a package upgrade that has not yet run `install` reports the new version
/// only after activation, and a same-version retry must be idempotent.
pub fn choose(
    current_is_media: bool,
    installed: Option<&str>,
    candidates: &[(PathBuf, String)],
) -> Result<Choice, String> {
    if current_is_media {
        return Ok(Choice::ActivateHere);
    }
    let mut best: Option<(PathBuf, String)> = None;
    let mut skipped_older = 0usize;
    for (path, version) in candidates {
        if version_pair::release_version(version).is_none() {
            continue;
        }
        if let Some(installed) = installed {
            if version_pair::is_older_release(version, installed) == Some(true) {
                skipped_older += 1;
                continue;
            }
        }
        let replace = match &best {
            None => true,
            Some((_, current)) => version_pair::is_older_release(current, version) == Some(true),
        };
        if replace {
            best = Some((path.clone(), version.clone()));
        }
    }
    if let Some((path, _)) = best {
        return Ok(Choice::Reexec(path));
    }
    if skipped_older > 0 {
        return Err(
            "the staged package is older than the installed boundary; nothing was changed. \
             Install the newer package, then run `sudo-secretspec upgrade`."
                .into(),
        );
    }
    Err(
        "no package copy of sudo-secretspec was found. Install or upgrade the package, then retry \
         `sudo-secretspec upgrade`. On macOS the copy is $(brew --prefix)/opt/sudo-secretspec/libexec/sudo-secretspec. \
         On Debian or Ubuntu it is /usr/lib/sudo-secretspec/installer/libexec/sudo-secretspec."
            .into(),
    )
}

/// Whether `current` is a package or tarball copy rather than the installed client.
///
/// The installed broker path is also under `libexec`, but lifecycle commands are
/// refused there before this runs. A tarball's `./libexec/sudo-secretspec` is
/// media even when it is not one of the package-manager candidates.
pub fn invoked_from_media(current: &Path, installed_client: &Path, candidates: &[PathBuf]) -> bool {
    if candidates
        .iter()
        .any(|candidate| same_file(current, candidate))
    {
        return true;
    }
    !same_file(current, installed_client)
        && current
            .file_name()
            .is_some_and(|name| name == "sudo-secretspec")
        && current
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|name| name == "libexec")
}

fn same_file(left: &Path, right: &Path) -> bool {
    match (std::fs::metadata(left), std::fs::metadata(right)) {
        (Ok(left), Ok(right)) => left.dev() == right.dev() && left.ino() == right.ino(),
        _ => false,
    }
}

/// Package copies this host can activate from, without running a package manager.
pub fn candidate_paths(host: Host) -> Vec<PathBuf> {
    match host {
        Host::NixOs => Vec::new(),
        Host::MacOs => crate::drift::media_candidates_for_host(host),
        Host::Linux => {
            let path = PathBuf::from(DEBIAN_INSTALLER);
            if path.is_file() {
                vec![path]
            } else {
                Vec::new()
            }
        }
    }
}

/// Probe each existing candidate. A binary whose version is not a release id is omitted.
pub fn probed_candidates(paths: &[PathBuf]) -> Vec<(PathBuf, String)> {
    paths
        .iter()
        .filter_map(|path| {
            let version = version_pair::installed_version(path)?;
            Some((path.clone(), version))
        })
        .collect()
}

/// Re-exec the package copy, or return when this process should run `install`.
///
/// `exec` does not return on success. The `Result` is only the failure to start
/// that copy, or a refusal to downgrade or to guess a missing package.
pub fn reexec_or_activate() -> Result<(), String> {
    let current = std::env::current_exe()
        .map_err(|error| format!("cannot resolve the running sudo-secretspec binary: {error}"))?;
    let installed_client = PathBuf::from(platform::client_path(platform::host()));
    let paths = candidate_paths(platform::host());
    let current_is_media = invoked_from_media(&current, &installed_client, &paths);
    let installed = version_pair::installed_version(Path::new(platform::BROKER_PATH))
        .or_else(|| version_pair::installed_client_version());
    match choose(
        current_is_media,
        installed.as_deref(),
        &probed_candidates(&paths),
    )? {
        Choice::ActivateHere => Ok(()),
        Choice::Reexec(path) => {
            let error = Command::new(path).arg("install").exec();
            Err(format!("cannot run the package installer: {error}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(path: &str, version: &str) -> (PathBuf, String) {
        (PathBuf::from(path), version.to_string())
    }

    #[test]
    fn the_package_copy_activates_itself() {
        assert_eq!(
            choose(true, Some("0.21.1-sudo.12"), &[]).unwrap(),
            Choice::ActivateHere
        );
    }

    #[test]
    fn a_jump_selects_the_newest_package_and_skips_an_older_keg() {
        let candidates = [
            pair(
                "/opt/homebrew/Cellar/sudo-secretspec/0.21.1-sudo.12/libexec/sudo-secretspec",
                "0.21.1-sudo.12",
            ),
            pair(
                "/opt/homebrew/opt/sudo-secretspec/libexec/sudo-secretspec",
                "0.21.1-sudo.17",
            ),
        ];
        assert_eq!(
            choose(false, Some("0.21.1-sudo.14"), &candidates).unwrap(),
            Choice::Reexec(PathBuf::from(
                "/opt/homebrew/opt/sudo-secretspec/libexec/sudo-secretspec"
            ))
        );
    }

    #[test]
    fn an_older_package_does_not_downgrade() {
        let candidates = [pair("/opt/old", "0.21.1-sudo.12")];
        let error = choose(false, Some("0.21.1-sudo.16"), &candidates).unwrap_err();
        assert!(
            error.contains("older than the installed boundary"),
            "{error}"
        );
    }

    #[test]
    fn a_same_version_package_still_activates() {
        let candidates = [pair("/opt/same", "0.21.1-sudo.16")];
        assert!(matches!(
            choose(false, Some("0.21.1-sudo.16"), &candidates).unwrap(),
            Choice::Reexec(_)
        ));
    }

    #[test]
    fn a_missing_package_names_the_command() {
        let error = choose(false, None, &[]).unwrap_err();
        assert!(error.contains("sudo-secretspec upgrade"), "{error}");
    }
}
