//! Local paths for replicas, identities, and user provider claims.

use crate::error::{Error, Result};
use std::path::PathBuf;

/// Plain store id accepted by the operator CLI and provider entrypoint:
/// `[A-Za-z0-9_-]{1,64}`. Rejects empty, overlong, and any value that could
/// escape the data-home join (path separators, `.`, `..`, spaces, etc.).
pub fn validate_store_id(store_id: &str) -> Result<()> {
    if store_id.is_empty()
        || store_id.len() > 64
        || !store_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(Error::msg("store id must be [A-Za-z0-9_-]{1,64}"));
    }
    Ok(())
}

/// `~/.local/share/secretspec-peer/<store-id>/` (XDG data home on Unix).
pub fn store_dir(store_id: &str) -> Result<PathBuf> {
    validate_store_id(store_id)?;
    Ok(data_home()?.join(store_id))
}

pub fn replica_db_path(store_id: &str) -> Result<PathBuf> {
    Ok(store_dir(store_id)?.join("replica.db"))
}

pub fn identity_path(store_id: &str) -> Result<PathBuf> {
    Ok(store_dir(store_id)?.join("identity.json"))
}

pub fn data_home() -> Result<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg).join("secretspec-peer"));
        }
    }
    let home = std::env::var_os("HOME").ok_or_else(|| Error::msg("HOME is unset"))?;
    Ok(PathBuf::from(home).join(".local/share/secretspec-peer"))
}

pub fn config_home() -> Result<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg));
        }
    }
    let home = std::env::var_os("HOME").ok_or_else(|| Error::msg("HOME is unset"))?;
    Ok(PathBuf::from(home).join(".config"))
}

/// User `providers.d` directory matching
/// `secretspec::provider::external::platform_directories()`.
///
/// - Linux: `$XDG_CONFIG_HOME/secretspec/providers.d` (if non-empty) or
///   `$HOME/.config/secretspec/providers.d`.
/// - macOS: `$HOME/Library/Application Support/SecretSpec/providers.d`.
/// - Windows: `%APPDATA%\SecretSpec\providers.d`.
pub fn user_providers_d() -> Result<PathBuf> {
    user_providers_d_for(
        ProviderPlatform::current(),
        std::env::var_os("XDG_CONFIG_HOME").as_deref(),
        std::env::var_os("HOME").as_deref(),
        std::env::var_os("APPDATA").as_deref(),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum ProviderPlatform {
    Linux,
    MacOs,
    Windows,
    Other,
}

impl ProviderPlatform {
    fn current() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self::Linux
        }
        #[cfg(target_os = "macos")]
        {
            Self::MacOs
        }
        #[cfg(windows)]
        {
            Self::Windows
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            Self::Other
        }
    }
}

fn non_empty_env(value: Option<&std::ffi::OsStr>) -> Option<&std::ffi::OsStr> {
    value.filter(|v| !v.is_empty())
}

fn user_providers_d_for(
    platform: ProviderPlatform,
    xdg_config_home: Option<&std::ffi::OsStr>,
    home: Option<&std::ffi::OsStr>,
    appdata: Option<&std::ffi::OsStr>,
) -> Result<PathBuf> {
    match platform {
        ProviderPlatform::Linux => {
            let base = if let Some(xdg) = non_empty_env(xdg_config_home) {
                PathBuf::from(xdg)
            } else {
                let home = non_empty_env(home).ok_or_else(|| Error::msg("HOME is unset"))?;
                PathBuf::from(home).join(".config")
            };
            Ok(base.join("secretspec").join("providers.d"))
        }
        ProviderPlatform::MacOs => {
            let home = non_empty_env(home).ok_or_else(|| Error::msg("HOME is unset"))?;
            Ok(PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("SecretSpec")
                .join("providers.d"))
        }
        ProviderPlatform::Windows => {
            let appdata = non_empty_env(appdata).ok_or_else(|| Error::msg("APPDATA is unset"))?;
            Ok(PathBuf::from(appdata)
                .join("SecretSpec")
                .join("providers.d"))
        }
        ProviderPlatform::Other => Err(Error::msg(
            "unsupported platform for user providers.d directory",
        )),
    }
}

pub fn claim_path() -> Result<PathBuf> {
    Ok(user_providers_d()?.join("peer.secretspec.json"))
}

pub fn ensure_dir_private(path: &std::path::Path) -> Result<()> {
    if !path.exists() {
        std::fs::create_dir_all(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn linux_prefers_non_empty_xdg_config_home_over_home() {
        let got = user_providers_d_for(
            ProviderPlatform::Linux,
            Some(OsStr::new("/synthetic/xdg-config")),
            Some(OsStr::new("/synthetic/home")),
            Some(OsStr::new("/synthetic/appdata")),
        )
        .unwrap();
        assert_eq!(
            got,
            PathBuf::from("/synthetic/xdg-config")
                .join("secretspec")
                .join("providers.d")
        );
    }

    #[test]
    fn linux_falls_back_to_home_when_xdg_unset_or_empty() {
        let expected = PathBuf::from("/synthetic/home")
            .join(".config")
            .join("secretspec")
            .join("providers.d");

        let unset = user_providers_d_for(
            ProviderPlatform::Linux,
            None,
            Some(OsStr::new("/synthetic/home")),
            Some(OsStr::new("/synthetic/appdata")),
        )
        .unwrap();
        assert_eq!(unset, expected);

        let empty = user_providers_d_for(
            ProviderPlatform::Linux,
            Some(OsStr::new("")),
            Some(OsStr::new("/synthetic/home")),
            Some(OsStr::new("/synthetic/appdata")),
        )
        .unwrap();
        assert_eq!(empty, expected);
    }

    #[test]
    fn linux_errors_when_xdg_and_home_missing_or_empty() {
        assert!(user_providers_d_for(ProviderPlatform::Linux, None, None, None).is_err());
        assert!(
            user_providers_d_for(
                ProviderPlatform::Linux,
                Some(OsStr::new("")),
                Some(OsStr::new("")),
                Some(OsStr::new("/synthetic/appdata")),
            )
            .is_err()
        );
    }

    #[test]
    fn macos_uses_library_application_support_and_ignores_xdg_and_appdata() {
        let got = user_providers_d_for(
            ProviderPlatform::MacOs,
            Some(OsStr::new("/synthetic/xdg-config")),
            Some(OsStr::new("/Users/alice")),
            Some(OsStr::new("/synthetic/appdata")),
        )
        .unwrap();
        assert_eq!(
            got,
            PathBuf::from("/Users/alice")
                .join("Library")
                .join("Application Support")
                .join("SecretSpec")
                .join("providers.d")
        );
    }

    #[test]
    fn macos_errors_when_home_missing_or_empty() {
        assert!(
            user_providers_d_for(
                ProviderPlatform::MacOs,
                Some(OsStr::new("/synthetic/xdg-config")),
                None,
                Some(OsStr::new("/synthetic/appdata")),
            )
            .is_err()
        );
        assert!(
            user_providers_d_for(
                ProviderPlatform::MacOs,
                Some(OsStr::new("/synthetic/xdg-config")),
                Some(OsStr::new("")),
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn windows_uses_appdata_and_ignores_xdg_and_home() {
        let appdata = PathBuf::from(r"C:\Users\alice\AppData\Roaming");
        let got = user_providers_d_for(
            ProviderPlatform::Windows,
            Some(OsStr::new("/synthetic/xdg-config")),
            Some(OsStr::new("/synthetic/home")),
            Some(appdata.as_os_str()),
        )
        .unwrap();
        assert_eq!(got, appdata.join("SecretSpec").join("providers.d"));
    }

    #[test]
    fn windows_errors_when_appdata_missing_or_empty() {
        assert!(
            user_providers_d_for(
                ProviderPlatform::Windows,
                Some(OsStr::new("/synthetic/xdg-config")),
                Some(OsStr::new("/synthetic/home")),
                None,
            )
            .is_err()
        );
        assert!(
            user_providers_d_for(
                ProviderPlatform::Windows,
                Some(OsStr::new("/synthetic/xdg-config")),
                Some(OsStr::new("/synthetic/home")),
                Some(OsStr::new("")),
            )
            .is_err()
        );
    }

    #[test]
    fn unsupported_platform_returns_error() {
        assert!(
            user_providers_d_for(
                ProviderPlatform::Other,
                Some(OsStr::new("/synthetic/xdg-config")),
                Some(OsStr::new("/synthetic/home")),
                Some(OsStr::new("/synthetic/appdata")),
            )
            .is_err()
        );
    }

    #[test]
    fn claim_path_appends_peer_claim_filename() {
        assert_eq!(
            claim_path().ok(),
            user_providers_d()
                .ok()
                .map(|dir| dir.join("peer.secretspec.json"))
        );
    }

    #[test]
    fn ensure_dir_private_creates_nested_providers_d_with_0700() {
        let tmp = tempfile::tempdir().unwrap();
        let providers_d = tmp
            .path()
            .join("Library")
            .join("Application Support")
            .join("SecretSpec")
            .join("providers.d");
        ensure_dir_private(&providers_d).unwrap();
        assert!(providers_d.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&providers_d)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700);
        }
    }
}
