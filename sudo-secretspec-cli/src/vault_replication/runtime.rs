//! Broker-side vault replication runtime, enrollment persistence, follower
//! local-write enforcement, crash recovery, and offline key/enrollment helpers.
//!
//! All vault-touching operations stay behind authenticated root elevation
//! (never exposed through `__broker` or NOPASSWD sudoers) and keep relay I/O
//! strictly outside the vault directory lock and SQLite transactions.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::num::NonZeroU64;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use age::secrecy::ExposeSecret;
use age::x25519::Identity;
use ed25519_dalek::{SigningKey, VerifyingKey};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::audit::{self, AppendEventRequest, AuditError, ClientFamily, Outcome};
use crate::config::{self, Config};
use crate::declarations;
use crate::drift;
use crate::platform;

use super::enrollment::{Enrollment, EnrollmentError, VerifiedEnrollment};
use super::relay::{DirectoryRelay, Published};
use super::storage::{
    ApplyOutcome, CAPTURE_OPERATION, IMPORT_OPERATION, LocalReplica, StorageError,
};

/// Vault subdirectory holding replication configuration, enrollment, and keys.
pub const DIR_NAME: &str = "replication";
const CONFIG_FILE: &str = "config.toml";
const ENROLLMENT_FILE: &str = "enrollment.bin";
const WRITER_KEY_FILE: &str = "writer.key";
const RECIPIENT_KEY_FILE: &str = "recipient.key";
const MAX_CONFIG_BYTES: u64 = 128 * 1024;
const MAX_ENROLLMENT_BYTES: u64 = 64 * 1024;
const MAX_KEY_BYTES: u64 = 1024;
const MAX_SYNC_BATCH: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ReplicaRole {
    Writer,
    Follower,
}

impl ReplicaRole {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Writer => "writer",
            Self::Follower => "follower",
        }
    }
}

/// Pinned local replication configuration stored inside `<vault>/replication/config.toml`.
///
/// Transport input never modifies this file: operators establish the role,
/// group, offline root verifying key, exact enrollment digest, and local slot
/// mappings explicitly via authenticated `replication enroll`.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicaConfig {
    pub role: ReplicaRole,
    pub group: Uuid,
    pub root_verifying_key: String,
    pub enrollment_digest: String,
    pub slots: BTreeMap<Uuid, String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatusReport {
    pub configured: bool,
    pub vault: PathBuf,
    pub role: Option<ReplicaRole>,
    pub group: Option<Uuid>,
    pub epoch: Option<u64>,
    pub enrollment_digest: Option<String>,
    pub enrolled_slots: usize,
    pub sequence: u64,
    pub pending_audit: Option<Uuid>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaptureReport {
    pub vault: PathBuf,
    pub sequence: u64,
    pub published_new: usize,
    pub published_existing: usize,
    pub transaction: Uuid,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncReport {
    pub vault: PathBuf,
    pub start_sequence: u64,
    pub end_sequence: u64,
    pub applied: usize,
    pub replayed: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReconcileReport {
    pub vault: PathBuf,
    pub reconciled: bool,
    pub transaction: Option<Uuid>,
    pub operation: Option<&'static str>,
}

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("replication vault operation must run as root (through authenticated sudo)")]
    NotRoot,
    #[error("configuration error: {0}")]
    Config(String),
    #[error("replication is not configured on this vault")]
    NotConfigured,
    #[error("replication is already configured on this vault")]
    AlreadyConfigured,
    #[error("replication role mismatch: expected {expected}, vault is configured as {actual}")]
    WrongRole {
        expected: &'static str,
        actual: &'static str,
    },
    #[error("cannot locally modify enrolled replication slot '{name}' on a follower vault")]
    FollowerReadOnly { name: String },
    #[error("cannot run bulk local mutation on a follower vault with enrolled replication slots")]
    FollowerBulkReadOnly,
    #[error(
        "vault replication has unreconcilable pending audit receipt {transaction} ({operation}): {detail}"
    )]
    UnreconcilablePendingAudit {
        transaction: Uuid,
        operation: &'static str,
        detail: String,
    },
    #[error("replication safety check failed: {0}")]
    Invalid(String),
    #[error("vault is busy: {0}")]
    Busy(String),
    #[error(transparent)]
    Enrollment(#[from] EnrollmentError),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Audit(#[from] AuditError),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

struct LoadedReplica {
    config: ReplicaConfig,
    enrollment: VerifiedEnrollment,
    items: BTreeMap<Uuid, String>,
    sorted_secret_names: Vec<String>,
    writer_key: Option<SigningKey>,
    recipient_key: Option<Identity>,
}

fn with_private_umask<T>(f: impl FnOnce() -> T) -> T {
    // SAFETY: umask has no preconditions; previous mask is restored below.
    let old = unsafe { libc::umask(0o077) };
    let result = f();
    // SAFETY: as above.
    unsafe { libc::umask(old) };
    result
}

fn lchown_path(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::other("path contains interior NUL"))?;
    // SAFETY: `c_path` is a valid NUL-terminated string outliving the call.
    if unsafe { libc::lchown(c_path.as_ptr(), uid, gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    let handle = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)?;
    handle.sync_all()
}

fn map_lock_err(err: io::Error) -> RuntimeError {
    if err.kind() == io::ErrorKind::WouldBlock {
        RuntimeError::Busy(err.to_string())
    } else {
        RuntimeError::Invalid(err.to_string())
    }
}

pub fn decode_hex_32(hex: &str, label: &str) -> Result<[u8; 32], RuntimeError> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RuntimeError::Invalid(format!(
            "{label} must be 64 hex characters"
        )));
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = &trimmed[i * 2..i * 2 + 2];
        *slot = u8::from_str_radix(pair, 16)
            .map_err(|_| RuntimeError::Invalid(format!("{label} contains invalid hex")))?;
    }
    Ok(out)
}

#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn read_protected_file(
    path: &Path,
    expected_uid: Option<u32>,
    max_bytes: u64,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, RuntimeError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            RuntimeError::Invalid(format!("missing {label}: {}", path.display()))
        } else {
            RuntimeError::Io(e)
        }
    })?;
    if meta.is_symlink() || !meta.is_file() || meta.nlink() != 1 {
        return Err(RuntimeError::Invalid(format!(
            "{label} must be a regular unlinked file"
        )));
    }
    if meta.permissions().mode() & 0o777 != 0o600 {
        return Err(RuntimeError::Invalid(format!("{label} must be mode 0600")));
    }
    if let Some(uid) = expected_uid
        && meta.uid() != uid
    {
        return Err(RuntimeError::Invalid(format!(
            "{label} owner uid {} does not match expected service uid {uid}",
            meta.uid()
        )));
    }
    if drift::has_extended_acl(platform::host(), path) {
        return Err(RuntimeError::Invalid(format!(
            "{label} must be free of extended ACLs"
        )));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let opened = file.metadata()?;
    if (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
        return Err(RuntimeError::Invalid(format!(
            "{label} changed during read"
        )));
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.take(max_bytes + 1).read_to_end(&mut buf)?;
    if buf.is_empty() || buf.len() as u64 > max_bytes {
        return Err(RuntimeError::Invalid(format!(
            "{label} size is empty or exceeds bound"
        )));
    }
    Ok(buf)
}

fn parse_ed25519_key_bytes(raw: &[u8], label: &str) -> Result<SigningKey, RuntimeError> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| RuntimeError::Invalid(format!("{label} must be UTF-8 hex")))?;
    let seed = Zeroizing::new(decode_hex_32(text, label)?);
    Ok(SigningKey::from_bytes(&seed))
}

fn parse_age_identity_bytes(raw: &[u8]) -> Result<Identity, RuntimeError> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| RuntimeError::Invalid("recipient key must be UTF-8".into()))?;
    text.trim()
        .parse::<Identity>()
        .map_err(|_| RuntimeError::Invalid("invalid age x25519 recipient identity".into()))
}

fn write_private_file_new(
    path: &Path,
    bytes: &[u8],
    chown_ids: Option<(u32, u32)>,
) -> Result<(), RuntimeError> {
    let mut file = with_private_umask(|| {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
    })?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    if let Some((uid, gid)) = chown_ids {
        lchown_path(path, uid, gid)?;
    }
    Ok(())
}

/// Generate a fresh Ed25519 signing key (root or online writer) from `/dev/urandom`,
/// write it to a brand-new `0600` file, and return ONLY the 64-hex public verifying key.
pub fn generate_ed25519_key_file(output: &Path) -> Result<String, RuntimeError> {
    let mut urandom = File::open("/dev/urandom")?;
    let mut seed = Zeroizing::new([0u8; 32]);
    urandom.read_exact(&mut *seed)?;
    let signing = SigningKey::from_bytes(&seed);
    let secret_hex = Zeroizing::new(format!("{}\n", encode_hex(&*seed)));
    write_private_file_new(output, secret_hex.as_bytes(), None)?;
    Ok(encode_hex(signing.verifying_key().as_bytes()))
}

/// Generate a fresh age X25519 recipient identity, write the secret key to a
/// brand-new `0600` file, and return ONLY the public `age1...` recipient string.
pub fn generate_recipient_key_file(output: &Path) -> Result<String, RuntimeError> {
    let identity = Identity::generate();
    let public = identity.to_public().to_string();
    let secret = identity.to_string();
    let line = Zeroizing::new(format!("{}\n", secret.expose_secret()));
    write_private_file_new(output, line.as_bytes(), None)?;
    Ok(public)
}

/// Sign an offline [`Enrollment`] document using the `0600` Ed25519 root key
/// at `root_key_path`, write `enrollment.bin` to `output` (must not exist),
/// and return its 64-hex SHA-256 `enrollment_digest`.
pub fn sign_enrollment_file(
    root_key_path: &Path,
    enrollment: &Enrollment,
    output: &Path,
) -> Result<String, RuntimeError> {
    let raw = read_protected_file(root_key_path, None, MAX_KEY_BYTES, "root key")?;
    let root = parse_ed25519_key_bytes(&raw, "root key")?;
    let signed = enrollment.sign(&root)?;
    let digest = encode_hex(&Sha256::digest(&signed));
    write_private_file_new(output, &signed, None)?;
    Ok(digest)
}

/// Resolve the vault's declared slot secret names against `<vault>/secretspec.toml`
/// under `profile`, ensuring exact 1:1 correspondence with `enrollment.slots()`.
fn resolve_slot_items(
    vault: &Path,
    profile: &str,
    enrollment: &VerifiedEnrollment,
    slots: &BTreeMap<Uuid, String>,
) -> Result<(BTreeMap<Uuid, String>, Vec<String>), RuntimeError> {
    let enrolled_set: BTreeSet<Uuid> = enrollment.slots().iter().copied().collect();
    let configured_set: BTreeSet<Uuid> = slots.keys().copied().collect();
    if enrolled_set != configured_set {
        return Err(RuntimeError::Invalid(
            "configured slot UUIDs must match the signed enrollment slot set exactly".into(),
        ));
    }

    let manifest_path = vault.join("secretspec.toml");
    let spec = secretspec::Spec::try_from(manifest_path.as_path()).map_err(|e| {
        RuntimeError::Invalid(format!(
            "cannot load vault manifest {}: {e}",
            manifest_path.display()
        ))
    })?;
    let declared: BTreeSet<String> = spec
        .secrets(profile)
        .ok_or_else(|| {
            RuntimeError::Invalid(format!(
                "profile '{profile}' is not declared in {}",
                manifest_path.display()
            ))
        })?
        .into_iter()
        .map(str::to_owned)
        .collect();

    let mut seen_names = BTreeSet::new();
    let mut items = BTreeMap::new();
    for (&slot_id, secret_name) in slots {
        if !declared.contains(secret_name) {
            return Err(RuntimeError::Invalid(format!(
                "enrolled secret '{secret_name}' is not declared under profile '{profile}'"
            )));
        }
        if !seen_names.insert(secret_name.clone()) {
            return Err(RuntimeError::Invalid(format!(
                "duplicate enrolled secret name '{secret_name}'"
            )));
        }
        items.insert(
            slot_id,
            format!("{}/{profile}/{secret_name}", spec.project()),
        );
    }
    let sorted_names = seen_names.into_iter().collect();
    Ok((items, sorted_names))
}

/// Validate `<vault>/replication` directory metadata and load config, verified
/// enrollment, slot mappings, and role key material.
fn load_replica(
    vault: &Path,
    profile: &str,
    expected_uid: Option<u32>,
) -> Result<Option<LoadedReplica>, RuntimeError> {
    let dir = vault.join(DIR_NAME);
    match fs::symlink_metadata(&dir) {
        Ok(meta) => {
            if meta.is_symlink() || !meta.is_dir() {
                return Err(RuntimeError::Invalid(
                    "vault replication path must be a regular directory".into(),
                ));
            }
            if meta.permissions().mode() & 0o777 != 0o700 {
                return Err(RuntimeError::Invalid(
                    "vault replication directory must be mode 0700".into(),
                ));
            }
            if let Some(uid) = expected_uid
                && meta.uid() != uid
            {
                return Err(RuntimeError::Invalid(format!(
                    "vault replication directory owner uid {} does not match service uid {uid}",
                    meta.uid()
                )));
            }
            if drift::has_extended_acl(platform::host(), &dir) {
                return Err(RuntimeError::Invalid(
                    "vault replication directory must be free of extended ACLs".into(),
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(RuntimeError::Io(e)),
    }

    let config_raw = read_protected_file(
        &dir.join(CONFIG_FILE),
        expected_uid,
        MAX_CONFIG_BYTES,
        "replication config",
    )?;
    let config_str = std::str::from_utf8(&config_raw)
        .map_err(|_| RuntimeError::Invalid("replication config must be UTF-8".into()))?;
    let config: ReplicaConfig = toml::from_str(config_str)
        .map_err(|_| RuntimeError::Invalid("invalid replication config TOML".into()))?;

    let root_bytes = decode_hex_32(&config.root_verifying_key, "root_verifying_key")?;
    let root_vk = VerifyingKey::from_bytes(&root_bytes)
        .map_err(|_| RuntimeError::Invalid("invalid Ed25519 root_verifying_key".into()))?;
    let expected_digest = decode_hex_32(&config.enrollment_digest, "enrollment_digest")?;

    let enrollment_raw = read_protected_file(
        &dir.join(ENROLLMENT_FILE),
        expected_uid,
        MAX_ENROLLMENT_BYTES,
        "replication enrollment",
    )?;
    let enrollment =
        VerifiedEnrollment::from_pin(&enrollment_raw, root_vk, config.group, expected_digest)?;

    let (items, sorted_secret_names) =
        resolve_slot_items(vault, profile, &enrollment, &config.slots)?;

    let writer_path = dir.join(WRITER_KEY_FILE);
    let recipient_path = dir.join(RECIPIENT_KEY_FILE);

    let (writer_key, recipient_key) = match config.role {
        ReplicaRole::Writer => {
            let raw = read_protected_file(&writer_path, expected_uid, MAX_KEY_BYTES, "writer key")?;
            let signer = parse_ed25519_key_bytes(&raw, "writer key")?;
            if !enrollment.is_writer(&signer) {
                return Err(RuntimeError::Invalid(
                    "writer key does not match the enrolled online writer public key".into(),
                ));
            }
            (Some(signer), None)
        }
        ReplicaRole::Follower => {
            if fs::symlink_metadata(&writer_path).is_ok() {
                return Err(RuntimeError::Invalid(
                    "follower vault must not hold a writer signing key".into(),
                ));
            }
            let raw = read_protected_file(
                &recipient_path,
                expected_uid,
                MAX_KEY_BYTES,
                "recipient key",
            )?;
            let identity = parse_age_identity_bytes(&raw)?;
            if !enrollment.is_recipient(&identity) {
                return Err(RuntimeError::Invalid(
                    "recipient key is not an enrolled member of this replica group".into(),
                ));
            }
            (None, Some(identity))
        }
    };

    Ok(Some(LoadedReplica {
        config,
        enrollment,
        items,
        sorted_secret_names,
        writer_key,
        recipient_key,
    }))
}

/// Open `<vault>/secrets.db` with the exact durable SQLite pragmas and history
/// schema required by [`LocalReplica`]. Creates `secrets.db` with `0600` (and
/// service ownership if `chown_ids` is set) when `create_if_missing` is true.
fn open_vault_sqlite(
    vault: &Path,
    expected_uid: Option<u32>,
    chown_ids: Option<(u32, u32)>,
    create_if_missing: bool,
) -> Result<Option<Connection>, RuntimeError> {
    let db_path = vault.join("secrets.db");
    let existed = match fs::symlink_metadata(&db_path) {
        Ok(meta) => {
            if meta.is_symlink() || !meta.is_file() || meta.nlink() != 1 {
                return Err(RuntimeError::Invalid(
                    "secrets.db must be a regular unlinked file".into(),
                ));
            }
            if meta.permissions().mode() & 0o777 != 0o600 {
                return Err(RuntimeError::Invalid("secrets.db must be mode 0600".into()));
            }
            if let Some(uid) = expected_uid
                && meta.uid() != uid
            {
                return Err(RuntimeError::Invalid(format!(
                    "secrets.db owner uid {} does not match expected service uid {uid}",
                    meta.uid()
                )));
            }
            true
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if !create_if_missing {
                return Ok(None);
            }
            false
        }
        Err(e) => return Err(RuntimeError::Io(e)),
    };

    let conn = with_private_umask(|| secretspec::sqlite_history::open_history_connection(&db_path))
        .map_err(|e| RuntimeError::Invalid(format!("cannot open vault sqlite store: {e}")))?;

    if !existed {
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600))?;
        if let Some((uid, gid)) = chown_ids {
            lchown_path(&db_path, uid, gid)?;
        }
    }

    Ok(Some(conn))
}

/// Enforce the single-writer invariant inside the broker boundary: a follower
/// vault must refuse local mutations targeting any enrolled replication slot
/// (or bulk mutations like `restore --all`).
///
/// Unconfigured vaults (`<vault>/replication` absent) return `Ok(())` with zero
/// overhead. Corrupt or tampered replication metadata fails closed.
pub(crate) fn follower_blocks_local_mutation(
    vault: &Path,
    profile: &str,
    expected_uid: Option<u32>,
    secret_name: Option<&str>,
    all: bool,
) -> Result<(), RuntimeError> {
    let Some(loaded) = load_replica(vault, profile, expected_uid)? else {
        return Ok(());
    };
    if loaded.config.role != ReplicaRole::Follower {
        return Ok(());
    }
    if all {
        return Err(RuntimeError::FollowerBulkReadOnly);
    }
    if let Some(name) = secret_name
        && loaded
            .config
            .slots
            .values()
            .any(|enrolled| enrolled == name)
    {
        return Err(RuntimeError::FollowerReadOnly {
            name: name.to_owned(),
        });
    }
    Ok(())
}

/// Validate `<vault>/replication` for `doctor` drift checks. Returns `Ok(())`
/// when unconfigured or valid, or a list of concrete safety findings.
pub(crate) fn audit_drift_entries(
    vault: &Path,
    expected_uid: u32,
    expected_gid: u32,
) -> Vec<(PathBuf, &'static str, String)> {
    let mut findings = Vec::new();
    let dir = vault.join(DIR_NAME);
    let meta = match fs::symlink_metadata(&dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return findings,
        Err(e) => {
            findings.push((
                dir,
                "METADATA_MISMATCH",
                format!("replication dir unreadable: {e}"),
            ));
            return findings;
        }
    };
    if meta.is_symlink() {
        findings.push((
            dir,
            "SYMLINK_FORBIDDEN",
            "path must not be a symlink".into(),
        ));
        return findings;
    }
    if !meta.is_dir()
        || meta.uid() != expected_uid
        || meta.gid() != expected_gid
        || meta.permissions().mode() & 0o777 != 0o700
    {
        findings.push((
            dir.clone(),
            "METADATA_MISMATCH",
            "replication directory must be 0700 and owned by the service user".into(),
        ));
    }
    if drift::has_extended_acl(platform::host(), &dir) {
        findings.push((
            dir.clone(),
            "EXTENDED_ACL",
            "replication directory must be free of extended ACLs".into(),
        ));
    }

    let allowed_files = [
        CONFIG_FILE,
        ENROLLMENT_FILE,
        WRITER_KEY_FILE,
        RECIPIENT_KEY_FILE,
    ];
    if let Ok(entries) = fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let path = entry.path();
            if !allowed_files.iter().any(|a| *a == name) {
                findings.push((
                    path.clone(),
                    "UNEXPECTED_RUNTIME_ENTRY",
                    "replication directory contains an unexpected entry".into(),
                ));
                continue;
            }
            match fs::symlink_metadata(&path) {
                Ok(emeta) => {
                    if emeta.is_symlink() {
                        findings.push((
                            path,
                            "SYMLINK_FORBIDDEN",
                            "path must not be a symlink".into(),
                        ));
                    } else if !emeta.is_file()
                        || emeta.nlink() != 1
                        || emeta.uid() != expected_uid
                        || emeta.gid() != expected_gid
                        || emeta.permissions().mode() & 0o777 != 0o600
                    {
                        findings.push((
                            path,
                            "METADATA_MISMATCH",
                            "replication state file must be a 0600 regular file owned by the service user".into(),
                        ));
                    } else if drift::has_extended_acl(platform::host(), &path) {
                        findings.push((
                            path,
                            "EXTENDED_ACL",
                            "replication state file must be free of extended ACLs".into(),
                        ));
                    }
                }
                Err(e) => findings.push((
                    path,
                    "METADATA_MISMATCH",
                    format!("replication state file unreadable: {e}"),
                )),
            }
        }
    }
    findings
}

/// Enroll a vault as either the single writer or a follower of a pinned
/// offline-signed replica group. Refuses if replication is already configured.
#[allow(clippy::too_many_arguments)]
pub fn enroll_vault(
    vault: &Path,
    profile: &str,
    expected_uid: Option<u32>,
    expected_gid: Option<u32>,
    config: &ReplicaConfig,
    enrollment_bytes: &[u8],
    writer_key_bytes: Option<&[u8]>,
    recipient_key_bytes: Option<&[u8]>,
) -> Result<StatusReport, RuntimeError> {
    audit::check_protected_dir(vault, expected_uid)?;
    let _vault_guard = declarations::lock_directory(vault, true).map_err(map_lock_err)?;

    let dir = vault.join(DIR_NAME);
    if fs::symlink_metadata(&dir).is_ok() {
        return Err(RuntimeError::AlreadyConfigured);
    }

    // Validate every piece BEFORE touching disk.
    let root_bytes = decode_hex_32(&config.root_verifying_key, "root_verifying_key")?;
    let root_vk = VerifyingKey::from_bytes(&root_bytes)
        .map_err(|_| RuntimeError::Invalid("invalid Ed25519 root_verifying_key".into()))?;
    let expected_digest = decode_hex_32(&config.enrollment_digest, "enrollment_digest")?;
    let verified =
        VerifiedEnrollment::from_pin(enrollment_bytes, root_vk, config.group, expected_digest)?;
    let _ = resolve_slot_items(vault, profile, &verified, &config.slots)?;

    let key_payload: (&str, Zeroizing<Vec<u8>>) = match config.role {
        ReplicaRole::Writer => {
            if recipient_key_bytes.is_some() {
                return Err(RuntimeError::Invalid(
                    "writer enrollment does not accept --recipient-key".into(),
                ));
            }
            let raw = writer_key_bytes.ok_or_else(|| {
                RuntimeError::Invalid("writer enrollment requires --writer-key".into())
            })?;
            let signer = parse_ed25519_key_bytes(raw, "writer key")?;
            if !verified.is_writer(&signer) {
                return Err(RuntimeError::Invalid(
                    "writer key does not match the enrolled online writer public key".into(),
                ));
            }
            let normalized =
                Zeroizing::new(format!("{}\n", encode_hex(&signer.to_bytes())).into_bytes());
            (WRITER_KEY_FILE, normalized)
        }
        ReplicaRole::Follower => {
            if writer_key_bytes.is_some() {
                return Err(RuntimeError::Invalid(
                    "follower enrollment does not accept --writer-key".into(),
                ));
            }
            let raw = recipient_key_bytes.ok_or_else(|| {
                RuntimeError::Invalid("follower enrollment requires --recipient-key".into())
            })?;
            let identity = parse_age_identity_bytes(raw)?;
            if !verified.is_recipient(&identity) {
                return Err(RuntimeError::Invalid(
                    "recipient key is not an enrolled member of this replica group".into(),
                ));
            }
            let secret = identity.to_string();
            let normalized = Zeroizing::new(format!("{}\n", secret.expose_secret()).into_bytes());
            (RECIPIENT_KEY_FILE, normalized)
        }
    };

    let config_toml = toml::to_string_pretty(config)
        .map_err(|e| RuntimeError::Invalid(format!("cannot serialize replication config: {e}")))?;

    let chown_ids = match (expected_uid, expected_gid) {
        (Some(u), Some(g)) if unsafe { libc::geteuid() } == 0 => Some((u, g)),
        _ => None,
    };

    // Stage inside a private sibling directory under `<vault>`? No, build the
    // directory and clean it up completely if any write fails before fsync.
    with_private_umask(|| DirBuilder::new().mode(0o700).create(&dir))?;
    let write_res = (|| -> Result<(), RuntimeError> {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        if let Some((u, g)) = chown_ids {
            lchown_path(&dir, u, g)?;
        }
        write_private_file_new(&dir.join(CONFIG_FILE), config_toml.as_bytes(), chown_ids)?;
        write_private_file_new(&dir.join(ENROLLMENT_FILE), enrollment_bytes, chown_ids)?;
        write_private_file_new(&dir.join(key_payload.0), &key_payload.1, chown_ids)?;
        sync_dir(&dir)?;
        sync_dir(vault)?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_dir_all(&dir);
        return Err(e);
    }

    drop(_vault_guard);
    status_vault(vault, profile, expected_uid)
}

/// Value-free diagnostic status of vault replication.
pub fn status_vault(
    vault: &Path,
    profile: &str,
    expected_uid: Option<u32>,
) -> Result<StatusReport, RuntimeError> {
    audit::check_protected_dir(vault, expected_uid)?;
    let Some(loaded) = load_replica(vault, profile, expected_uid)? else {
        return Ok(StatusReport {
            configured: false,
            vault: vault.to_path_buf(),
            role: None,
            group: None,
            epoch: None,
            enrollment_digest: None,
            enrolled_slots: 0,
            sequence: 0,
            pending_audit: None,
        });
    };

    let replica = LocalReplica::new(&loaded.enrollment, loaded.items)?;
    let (sequence, pending_audit) = if let Some(db) =
        open_vault_sqlite(vault, expected_uid, None, false)?
    {
        match loaded.config.role {
            ReplicaRole::Writer => (
                replica.latest_outbound_sequence(&db)?,
                replica.pending_capture_audit(&db)?,
            ),
            ReplicaRole::Follower => (replica.applied_sequence(&db)?, replica.pending_audit(&db)?),
        }
    } else {
        (0, None)
    };

    Ok(StatusReport {
        configured: true,
        vault: vault.to_path_buf(),
        role: Some(loaded.config.role),
        group: Some(loaded.enrollment.group()),
        epoch: Some(loaded.enrollment.epoch().get()),
        enrollment_digest: Some(encode_hex(&loaded.enrollment.digest())),
        enrolled_slots: loaded.enrollment.slots().len(),
        sequence,
        pending_audit,
    })
}

fn effective_audit_uid(vault: &Path, expected_uid: Option<u32>) -> Result<u32, RuntimeError> {
    if let Some(uid) = expected_uid {
        Ok(uid)
    } else {
        Ok(fs::symlink_metadata(vault)?.uid())
    }
}

/// Reconcile an interrupted replication audit receipt on a writer or follower
/// vault while holding the exclusive vault directory lock.
///
/// - If the ledger already holds `Outcome::Success` for the pending transaction,
///   clears `pending = 0` via `confirm_audit` / `confirm_capture`.
/// - If the ledger holds only `Outcome::Attempt` (crash after SQLite commit and
///   before terminal audit event), appends the matching `Outcome::Success`
///   without rewriting any existing terminal entry, then clears `pending = 0`.
/// - If the ledger holds `Outcome::Unknown` / `Outcome::Failure` or has no
///   record of the transaction, fails closed without modifying the ledger.
fn reconcile_locked(
    vault: &Path,
    audit_uid: u32,
    expected_uid: Option<u32>,
    loaded: &LoadedReplica,
    replica: &LocalReplica<'_>,
    db: &Connection,
) -> Result<ReconcileReport, RuntimeError> {
    let (pending, operation) = match loaded.config.role {
        ReplicaRole::Writer => (replica.pending_capture_audit(db)?, CAPTURE_OPERATION),
        ReplicaRole::Follower => (replica.pending_audit(db)?, IMPORT_OPERATION),
    };
    let Some(tx) = pending else {
        return Ok(ReconcileReport {
            vault: vault.to_path_buf(),
            reconciled: false,
            transaction: None,
            operation: None,
        });
    };

    let outcome = audit::last_operation_outcome(vault, audit_uid, tx, operation)?;
    match outcome {
        Some(Outcome::Success) => {}
        Some(Outcome::Attempt) => {
            let Some(attempt) = audit::unterminated_attempt(vault, expected_uid, tx)? else {
                return Err(RuntimeError::UnreconcilablePendingAudit {
                    transaction: tx,
                    operation,
                    detail: "audit attempt was settled concurrently".into(),
                });
            };
            if attempt.operation != operation {
                return Err(RuntimeError::UnreconcilablePendingAudit {
                    transaction: tx,
                    operation,
                    detail: format!(
                        "ledger attempt operation '{}' does not match",
                        attempt.operation
                    ),
                });
            }
            audit::append_event(
                vault,
                AppendEventRequest {
                    operation: attempt.operation,
                    phase: Outcome::Success,
                    transaction: tx,
                    actor: attempt.actor,
                    client: attempt.client,
                    reason_sha256: attempt.reason_sha256,
                    command_basename: attempt.command_basename,
                    names: attempt.names,
                    result_code: Some(0),
                    expected_uid,
                },
            )?;
        }
        Some(other) => {
            return Err(RuntimeError::UnreconcilablePendingAudit {
                transaction: tx,
                operation,
                detail: format!(
                    "existing terminal audit outcome '{}' cannot be rewritten",
                    other.as_str()
                ),
            });
        }
        None => {
            return Err(RuntimeError::UnreconcilablePendingAudit {
                transaction: tx,
                operation,
                detail: "no matching audit attempt found in ledger".into(),
            });
        }
    }

    match loaded.config.role {
        ReplicaRole::Writer => replica.confirm_capture(db, vault, audit_uid, tx)?,
        ReplicaRole::Follower => replica.confirm_audit(db, vault, audit_uid, tx)?,
    }

    Ok(ReconcileReport {
        vault: vault.to_path_buf(),
        reconciled: true,
        transaction: Some(tx),
        operation: Some(operation),
    })
}

/// Public crash-recovery entrypoint: reconcile an interrupted audit receipt on
/// a configured writer or follower vault.
pub fn reconcile_vault(
    vault: &Path,
    profile: &str,
    expected_uid: Option<u32>,
) -> Result<ReconcileReport, RuntimeError> {
    audit::check_protected_dir(vault, expected_uid)?;
    let _vault_guard = declarations::lock_directory(vault, true).map_err(map_lock_err)?;
    let loaded = load_replica(vault, profile, expected_uid)?.ok_or(RuntimeError::NotConfigured)?;
    let replica = LocalReplica::new(&loaded.enrollment, loaded.items.clone())?;
    let Some(db) = open_vault_sqlite(vault, expected_uid, None, false)? else {
        return Ok(ReconcileReport {
            vault: vault.to_path_buf(),
            reconciled: false,
            transaction: None,
            operation: None,
        });
    };
    let audit_uid = effective_audit_uid(vault, expected_uid)?;
    reconcile_locked(vault, audit_uid, expected_uid, &loaded, &replica, &db)
}

/// Writer workflow: audit attempt, capture a sealed checkpoint of the enrolled
/// SQLite slots into `replica_outbox`, write terminal audit success, confirm
/// capture, release the vault lock, and publish confirmed ciphertext to the
/// local [`DirectoryRelay`] outside the vault lock.
#[allow(clippy::too_many_arguments)]
pub fn capture_and_publish(
    vault: &Path,
    profile: &str,
    expected_uid: Option<u32>,
    expected_gid: Option<u32>,
    relay_dir: &Path,
    actor: &str,
    client: ClientFamily,
    reason_sha256: &str,
) -> Result<CaptureReport, RuntimeError> {
    if !crate::broker::is_valid_reason_digest(reason_sha256) {
        return Err(RuntimeError::Invalid(
            "reason_sha256 must be the hex SHA-256 of a non-empty reason".into(),
        ));
    }
    audit::check_protected_dir(vault, expected_uid)?;

    let (enrollment_digest, sequence, transaction, outbound_envelopes) = {
        let _vault_guard = declarations::lock_directory(vault, true).map_err(map_lock_err)?;
        let loaded =
            load_replica(vault, profile, expected_uid)?.ok_or(RuntimeError::NotConfigured)?;
        if loaded.config.role != ReplicaRole::Writer {
            return Err(RuntimeError::WrongRole {
                expected: ReplicaRole::Writer.as_str(),
                actual: loaded.config.role.as_str(),
            });
        }
        let signer = loaded
            .writer_key
            .as_ref()
            .ok_or_else(|| RuntimeError::Invalid("missing writer key".into()))?;
        let replica = LocalReplica::new(&loaded.enrollment, loaded.items.clone())?;
        let chown_ids = match (expected_uid, expected_gid) {
            (Some(u), Some(g)) if unsafe { libc::geteuid() } == 0 => Some((u, g)),
            _ => None,
        };
        let mut db = open_vault_sqlite(vault, expected_uid, chown_ids, true)?
            .ok_or_else(|| RuntimeError::Invalid("secrets.db unavailable".into()))?;
        let audit_uid = effective_audit_uid(vault, expected_uid)?;

        // Fail closed or finish any prior interrupted capture receipt before
        // minting a new outbox sequence.
        reconcile_locked(vault, audit_uid, expected_uid, &loaded, &replica, &db)?;

        let transaction = Uuid::new_v4();
        let make_req = |phase: Outcome, result_code: Option<u8>| AppendEventRequest {
            operation: CAPTURE_OPERATION.to_owned(),
            phase,
            transaction,
            actor: actor.to_owned(),
            client,
            reason_sha256: Some(reason_sha256.to_owned()),
            command_basename: None,
            names: loaded.sorted_secret_names.clone(),
            result_code,
            expected_uid,
        };

        audit::append_event(vault, make_req(Outcome::Attempt, None))?;
        let sequence = match replica.capture_checkpoint(&mut db, signer, transaction) {
            Ok(seq) => seq,
            Err(err) => {
                let _ = audit::append_event(vault, make_req(Outcome::Failure, Some(1)));
                return Err(err.into());
            }
        };
        audit::append_event(vault, make_req(Outcome::Success, Some(0)))?;
        replica.confirm_capture(&db, vault, audit_uid, transaction)?;

        // Collect all confirmed outbound checkpoints (1..=sequence) so a fresh
        // or partially-populated relay receives the complete contiguous stream.
        let mut envelopes = Vec::new();
        for seq in 1..=sequence {
            if let Some(bytes) = replica.outbound(&db, seq)? {
                envelopes.push((seq, bytes));
            }
        }
        (loaded.enrollment.digest(), sequence, transaction, envelopes)
    };
    // Vault lock and SQLite connection are released before any relay I/O.

    let relay = DirectoryRelay::open(relay_dir, enrollment_digest)?;
    let mut published_new = 0usize;
    let mut published_existing = 0usize;
    for (seq, bytes) in outbound_envelopes {
        let nz = NonZeroU64::new(seq)
            .ok_or_else(|| RuntimeError::Invalid("invalid sequence 0 in outbox".into()))?;
        match relay.publish(nz, &bytes)? {
            Published::Added => published_new += 1,
            Published::AlreadyPresent => published_existing += 1,
        }
    }

    Ok(CaptureReport {
        vault: vault.to_path_buf(),
        sequence,
        published_new,
        published_existing,
        transaction,
    })
}

/// Follower workflow: fetch contiguous sealed envelopes from [`DirectoryRelay`]
/// outside the vault lock, then for each envelope take the exclusive vault lock,
/// record an audit attempt BEFORE decryption, apply atomically, record terminal
/// audit success, and confirm the receipt.
#[allow(clippy::too_many_arguments)]
pub fn sync_from_relay(
    vault: &Path,
    profile: &str,
    expected_uid: Option<u32>,
    expected_gid: Option<u32>,
    relay_dir: &Path,
    actor: &str,
    client: ClientFamily,
    reason_sha256: &str,
) -> Result<SyncReport, RuntimeError> {
    if !crate::broker::is_valid_reason_digest(reason_sha256) {
        return Err(RuntimeError::Invalid(
            "reason_sha256 must be the hex SHA-256 of a non-empty reason".into(),
        ));
    }
    audit::check_protected_dir(vault, expected_uid)?;

    // Step 1: Under vault lock, verify follower config, reconcile any pending
    // receipt, and read current applied sequence.
    let (enrollment_digest, start_sequence) = {
        let _vault_guard = declarations::lock_directory(vault, true).map_err(map_lock_err)?;
        let loaded =
            load_replica(vault, profile, expected_uid)?.ok_or(RuntimeError::NotConfigured)?;
        if loaded.config.role != ReplicaRole::Follower {
            return Err(RuntimeError::WrongRole {
                expected: ReplicaRole::Follower.as_str(),
                actual: loaded.config.role.as_str(),
            });
        }
        let replica = LocalReplica::new(&loaded.enrollment, loaded.items.clone())?;
        let seq = if let Some(db) = open_vault_sqlite(vault, expected_uid, None, false)? {
            let audit_uid = effective_audit_uid(vault, expected_uid)?;
            reconcile_locked(vault, audit_uid, expected_uid, &loaded, &replica, &db)?;
            replica.applied_sequence(&db)?
        } else {
            0
        };
        (loaded.enrollment.digest(), seq)
    };

    // Step 2: Fetch bounded contiguous envelopes from the untrusted relay
    // OUTSIDE the vault lock and SQLite transaction.
    let relay = DirectoryRelay::open(relay_dir, enrollment_digest)?;
    let mut fetched = Vec::new();
    let mut next_seq = start_sequence
        .checked_add(1)
        .ok_or_else(|| RuntimeError::Invalid("sequence overflow".into()))?;
    for _ in 0..MAX_SYNC_BATCH {
        let nz = NonZeroU64::new(next_seq)
            .ok_or_else(|| RuntimeError::Invalid("invalid zero sequence".into()))?;
        let Some(bytes) = relay.fetch(nz)? else {
            break;
        };
        fetched.push(bytes);
        next_seq = next_seq
            .checked_add(1)
            .ok_or_else(|| RuntimeError::Invalid("sequence overflow".into()))?;
    }

    if fetched.is_empty() {
        return Ok(SyncReport {
            vault: vault.to_path_buf(),
            start_sequence,
            end_sequence: start_sequence,
            applied: 0,
            replayed: 0,
        });
    }

    // Step 3: Apply each envelope under the exclusive vault lock, auditing
    // every attempt BEFORE decrypting or accessing values.
    let mut applied = 0usize;
    let mut replayed = 0usize;
    let mut end_sequence = start_sequence;
    let chown_ids = match (expected_uid, expected_gid) {
        (Some(u), Some(g)) if unsafe { libc::geteuid() } == 0 => Some((u, g)),
        _ => None,
    };

    for envelope in fetched {
        let _vault_guard = declarations::lock_directory(vault, true).map_err(map_lock_err)?;
        let loaded =
            load_replica(vault, profile, expected_uid)?.ok_or(RuntimeError::NotConfigured)?;
        if loaded.config.role != ReplicaRole::Follower {
            return Err(RuntimeError::WrongRole {
                expected: ReplicaRole::Follower.as_str(),
                actual: loaded.config.role.as_str(),
            });
        }
        let identity = loaded
            .recipient_key
            .as_ref()
            .ok_or_else(|| RuntimeError::Invalid("missing recipient key".into()))?;
        let replica = LocalReplica::new(&loaded.enrollment, loaded.items.clone())?;
        let mut db = open_vault_sqlite(vault, expected_uid, chown_ids, true)?
            .ok_or_else(|| RuntimeError::Invalid("secrets.db unavailable".into()))?;
        let audit_uid = effective_audit_uid(vault, expected_uid)?;

        reconcile_locked(vault, audit_uid, expected_uid, &loaded, &replica, &db)?;

        let transaction = Uuid::new_v4();
        let make_req = |phase: Outcome, result_code: Option<u8>| AppendEventRequest {
            operation: IMPORT_OPERATION.to_owned(),
            phase,
            transaction,
            actor: actor.to_owned(),
            client,
            reason_sha256: Some(reason_sha256.to_owned()),
            command_basename: None,
            names: loaded.sorted_secret_names.clone(),
            result_code,
            expected_uid,
        };

        audit::append_event(vault, make_req(Outcome::Attempt, None))?;
        match replica.apply(&mut db, &envelope, identity, transaction) {
            Ok(ApplyOutcome::AwaitingAudit) => {
                audit::append_event(vault, make_req(Outcome::Success, Some(0)))?;
                replica.confirm_audit(&db, vault, audit_uid, transaction)?;
                applied += 1;
                end_sequence = replica.applied_sequence(&db)?;
            }
            Ok(ApplyOutcome::Replay) => {
                audit::append_event(vault, make_req(Outcome::Success, Some(0)))?;
                replayed += 1;
                end_sequence = replica.applied_sequence(&db)?;
            }
            Err(err) => {
                let _ = audit::append_event(vault, make_req(Outcome::Failure, Some(1)));
                return Err(err.into());
            }
        }
    }

    Ok(SyncReport {
        vault: vault.to_path_buf(),
        start_sequence,
        end_sequence,
        applied,
        replayed,
    })
}

/// Resolve the installed pool config and service UID/GID for authenticated
/// root-only CLI execution.
pub fn resolve_installed_vault(selector: Option<&str>) -> Result<(Config, u32, u32), RuntimeError> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(RuntimeError::NotRoot);
    }
    let _installation_guard = if platform::lifecycle_refusal_for(
        platform::host(),
        platform::BROKER_PATH,
        "amend-declarations",
    )
    .is_none()
    {
        Some(declarations::installation_lock().map_err(map_lock_err)?)
    } else {
        None
    };
    let share = declarations::share_root();
    declarations::refuse_pending_in(&share).map_err(map_lock_err)?;

    let (cfg, _) =
        config::installed_pool(selector).map_err(|e| RuntimeError::Config(e.to_string()))?;
    let service_uid = drift::uid_for_user(&cfg.service_user).ok_or_else(|| {
        RuntimeError::Config(format!(
            "service user '{}' does not exist",
            cfg.service_user
        ))
    })?;
    let service_gid = fs::metadata(&cfg.vault)?.gid();
    Ok((cfg, service_uid, service_gid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use secretspec::SecretBytes;

    fn fixture_vault(root: &Path, name: &str) -> PathBuf {
        let vault = root.join(name);
        fs::create_dir(&vault).unwrap();
        fs::set_permissions(&vault, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(
            vault.join("secretspec.toml"),
            "[project]\nname = \"fleet\"\nrevision = \"1.0\"\n\
             [profiles.default]\n\
             GROUNDBOX_API_KEY = { description = \"replicated slot\", required = false }\n\
             LOCAL_ONLY = { description = \"local slot\", required = false }\n",
        )
        .unwrap();
        fs::set_permissions(
            vault.join("secretspec.toml"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        vault
    }

    fn reason_hash() -> String {
        crate::broker::reason_sha256("vault replication test").unwrap()
    }

    #[test]
    fn end_to_end_writer_to_follower_sync_delete_and_follower_write_guard() {
        let tmp = tempfile::tempdir().unwrap();
        let keys_dir = tmp.path().join("keys");
        let relay_dir = tmp.path().join("relay");
        fs::create_dir(&keys_dir).unwrap();
        fs::create_dir(&relay_dir).unwrap();

        let root_key_path = keys_dir.join("root.key");
        let writer_key_path = keys_dir.join("writer.key");
        let follower_key_path = keys_dir.join("follower.key");
        let enrollment_path = keys_dir.join("enrollment.bin");

        let root_pub = generate_ed25519_key_file(&root_key_path).unwrap();
        let writer_pub = generate_ed25519_key_file(&writer_key_path).unwrap();
        let follower_recipient = generate_recipient_key_file(&follower_key_path).unwrap();

        assert_eq!(
            fs::symlink_metadata(&root_key_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let group = Uuid::new_v4();
        let slot = Uuid::new_v4();
        let enrollment = Enrollment {
            group,
            epoch: NonZeroU64::MIN,
            previous: [0; 32],
            writer: decode_hex_32(&writer_pub, "writer_pub").unwrap(),
            recipients: vec![follower_recipient],
            slots: vec![slot],
        };
        let digest = sign_enrollment_file(&root_key_path, &enrollment, &enrollment_path).unwrap();
        let enrollment_bytes = fs::read(&enrollment_path).unwrap();

        let writer_vault = fixture_vault(tmp.path(), "writer-vault");
        let follower_vault = fixture_vault(tmp.path(), "follower-vault");

        let base_cfg = |role| ReplicaConfig {
            role,
            group,
            root_verifying_key: root_pub.clone(),
            enrollment_digest: digest.clone(),
            slots: BTreeMap::from([(slot, "GROUNDBOX_API_KEY".to_owned())]),
        };

        let writer_status = enroll_vault(
            &writer_vault,
            "default",
            None,
            None,
            &base_cfg(ReplicaRole::Writer),
            &enrollment_bytes,
            Some(&fs::read(&writer_key_path).unwrap()),
            None,
        )
        .unwrap();
        assert!(writer_status.configured);
        assert_eq!(writer_status.role, Some(ReplicaRole::Writer));

        let follower_status = enroll_vault(
            &follower_vault,
            "default",
            None,
            None,
            &base_cfg(ReplicaRole::Follower),
            &enrollment_bytes,
            None,
            Some(&fs::read(&follower_key_path).unwrap()),
        )
        .unwrap();
        assert!(follower_status.configured);
        assert_eq!(follower_status.role, Some(ReplicaRole::Follower));

        // Follower blocks local mutation of enrolled slot, allows un-enrolled slot.
        let blocked = follower_blocks_local_mutation(
            &follower_vault,
            "default",
            None,
            Some("GROUNDBOX_API_KEY"),
            false,
        );
        assert!(matches!(
            blocked,
            Err(RuntimeError::FollowerReadOnly { .. })
        ));
        follower_blocks_local_mutation(&follower_vault, "default", None, Some("LOCAL_ONLY"), false)
            .unwrap();
        assert!(matches!(
            follower_blocks_local_mutation(&follower_vault, "default", None, None, true),
            Err(RuntimeError::FollowerBulkReadOnly)
        ));
        // Writer allows local mutation of enrolled slot.
        follower_blocks_local_mutation(
            &writer_vault,
            "default",
            None,
            Some("GROUNDBOX_API_KEY"),
            false,
        )
        .unwrap();

        // Populate writer secret through real SqliteProvider.
        let mut writer_secrets =
            secretspec::Secrets::load_from(&writer_vault.join("secretspec.toml"))
                .unwrap()
                .with_reason("vault replication test");
        writer_secrets.set_provider(format!(
            "sqlite://{}?history=true",
            writer_vault.join("secrets.db").display()
        ));
        writer_secrets.set_profile("default".to_owned());
        writer_secrets
            .set(
                "GROUNDBOX_API_KEY",
                SecretBytes::from_slice(b"synthetic-replica-value-1"),
            )
            .unwrap();

        // Capture & publish checkpoint 1.
        let cap1 = capture_and_publish(
            &writer_vault,
            "default",
            None,
            None,
            &relay_dir,
            "operator",
            ClientFamily::Unknown,
            &reason_hash(),
        )
        .unwrap();
        assert_eq!(cap1.sequence, 1);
        assert_eq!(cap1.published_new, 1);

        // Follower syncs checkpoint 1.
        let sync1 = sync_from_relay(
            &follower_vault,
            "default",
            None,
            None,
            &relay_dir,
            "operator",
            ClientFamily::Unknown,
            &reason_hash(),
        )
        .unwrap();
        assert_eq!(sync1.applied, 1);
        assert_eq!(sync1.end_sequence, 1);

        let mut follower_secrets =
            secretspec::Secrets::load_from(&follower_vault.join("secretspec.toml"))
                .unwrap()
                .with_reason("vault replication test");
        follower_secrets.set_provider(format!(
            "sqlite://{}?history=true",
            follower_vault.join("secrets.db").display()
        ));
        follower_secrets.set_profile("default".to_owned());
        let resolved = match follower_secrets
            .resolve_named_inline_bytes_read_only("GROUNDBOX_API_KEY")
            .unwrap()
        {
            secretspec::NamedResolution::Resolved(s) => s.value.unwrap(),
            other => panic!("expected resolved secret, got {other:?}"),
        };
        assert_eq!(resolved.expose_secret(), b"synthetic-replica-value-1");

        // Delete on writer, capture checkpoint 2, sync to follower -> absent.
        writer_secrets.delete("GROUNDBOX_API_KEY").unwrap();
        let cap2 = capture_and_publish(
            &writer_vault,
            "default",
            None,
            None,
            &relay_dir,
            "operator",
            ClientFamily::Unknown,
            &reason_hash(),
        )
        .unwrap();
        assert_eq!(cap2.sequence, 2);
        assert_eq!(cap2.published_new, 1);
        assert_eq!(cap2.published_existing, 1);

        let sync2 = sync_from_relay(
            &follower_vault,
            "default",
            None,
            None,
            &relay_dir,
            "operator",
            ClientFamily::Unknown,
            &reason_hash(),
        )
        .unwrap();
        assert_eq!(sync2.applied, 1);
        assert_eq!(sync2.end_sequence, 2);
        assert!(matches!(
            follower_secrets
                .resolve_named_inline_bytes_read_only("GROUNDBOX_API_KEY")
                .unwrap(),
            secretspec::NamedResolution::Missing { .. }
        ));

        // Both audit ledgers verify cleanly.
        assert_eq!(
            audit::verify_read_only(&writer_vault, None).unwrap().count,
            4
        );
        assert_eq!(
            audit::verify_read_only(&follower_vault, None)
                .unwrap()
                .count,
            4
        );
    }

    #[test]
    fn reconcile_finishes_open_attempt_and_refuses_unknown_terminal() {
        let tmp = tempfile::tempdir().unwrap();
        let keys_dir = tmp.path().join("keys");
        fs::create_dir(&keys_dir).unwrap();

        let root_key_path = keys_dir.join("root.key");
        let writer_key_path = keys_dir.join("writer.key");
        let follower_key_path = keys_dir.join("follower.key");
        let enrollment_path = keys_dir.join("enrollment.bin");

        let root_pub = generate_ed25519_key_file(&root_key_path).unwrap();
        let writer_pub = generate_ed25519_key_file(&writer_key_path).unwrap();
        let follower_recipient = generate_recipient_key_file(&follower_key_path).unwrap();

        let group = Uuid::new_v4();
        let slot = Uuid::new_v4();
        let enrollment = Enrollment {
            group,
            epoch: NonZeroU64::MIN,
            previous: [0; 32],
            writer: decode_hex_32(&writer_pub, "writer_pub").unwrap(),
            recipients: vec![follower_recipient],
            slots: vec![slot],
        };
        let digest = sign_enrollment_file(&root_key_path, &enrollment, &enrollment_path).unwrap();
        let enrollment_bytes = fs::read(&enrollment_path).unwrap();

        let writer_vault = fixture_vault(tmp.path(), "writer-vault");
        enroll_vault(
            &writer_vault,
            "default",
            None,
            None,
            &ReplicaConfig {
                role: ReplicaRole::Writer,
                group,
                root_verifying_key: root_pub,
                enrollment_digest: digest,
                slots: BTreeMap::from([(slot, "GROUNDBOX_API_KEY".to_owned())]),
            },
            &enrollment_bytes,
            Some(&fs::read(&writer_key_path).unwrap()),
            None,
        )
        .unwrap();

        // Simulate crash: Attempt logged + capture_checkpoint committed (pending=1),
        // but process died before Success terminal event.
        let loaded = load_replica(&writer_vault, "default", None)
            .unwrap()
            .unwrap();
        let replica = LocalReplica::new(&loaded.enrollment, loaded.items.clone()).unwrap();
        let mut db = open_vault_sqlite(&writer_vault, None, None, true)
            .unwrap()
            .unwrap();
        let tx1 = Uuid::new_v4();
        audit::append_event(
            &writer_vault,
            AppendEventRequest {
                operation: CAPTURE_OPERATION.to_owned(),
                phase: Outcome::Attempt,
                transaction: tx1,
                actor: "operator".to_owned(),
                client: ClientFamily::Unknown,
                reason_sha256: Some(reason_hash()),
                command_basename: None,
                names: loaded.sorted_secret_names.clone(),
                result_code: None,
                expected_uid: None,
            },
        )
        .unwrap();
        replica
            .capture_checkpoint(&mut db, loaded.writer_key.as_ref().unwrap(), tx1)
            .unwrap();
        assert_eq!(replica.pending_capture_audit(&db).unwrap(), Some(tx1));

        // Reconcile completes the open attempt and confirms pending=0.
        let rec = reconcile_vault(&writer_vault, "default", None).unwrap();
        assert!(rec.reconciled);
        assert_eq!(rec.transaction, Some(tx1));
        assert_eq!(replica.pending_capture_audit(&db).unwrap(), None);

        // Now simulate a second crash whose attempt was settled as Unknown:
        // reconcile MUST refuse and never rewrite an existing terminal entry.
        let tx2 = Uuid::new_v4();
        for (phase, code) in [(Outcome::Attempt, None), (Outcome::Unknown, Some(125))] {
            audit::append_event(
                &writer_vault,
                AppendEventRequest {
                    operation: CAPTURE_OPERATION.to_owned(),
                    phase,
                    transaction: tx2,
                    actor: "operator".to_owned(),
                    client: ClientFamily::Unknown,
                    reason_sha256: Some(reason_hash()),
                    command_basename: None,
                    names: loaded.sorted_secret_names.clone(),
                    result_code: code,
                    expected_uid: None,
                },
            )
            .unwrap();
        }
        replica
            .capture_checkpoint(&mut db, loaded.writer_key.as_ref().unwrap(), tx2)
            .unwrap();
        let err = reconcile_vault(&writer_vault, "default", None).unwrap_err();
        assert!(
            matches!(err, RuntimeError::UnreconcilablePendingAudit { transaction, .. } if transaction == tx2),
            "{err}"
        );
    }

    #[test]
    fn audit_drift_validates_replication_dir_and_catches_unexpected_or_loose_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = fixture_vault(tmp.path(), "vault");
        let meta = fs::symlink_metadata(&vault).unwrap();
        let (uid, gid) = (meta.uid(), meta.gid());

        // Unconfigured vault has zero drift findings.
        assert!(audit_drift_entries(&vault, uid, gid).is_empty());

        let rep = vault.join(DIR_NAME);
        fs::create_dir(&rep).unwrap();
        fs::set_permissions(&rep, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(rep.join(CONFIG_FILE), b"role = \"follower\"\n").unwrap();
        fs::set_permissions(rep.join(CONFIG_FILE), fs::Permissions::from_mode(0o600)).unwrap();
        assert!(audit_drift_entries(&vault, uid, gid).is_empty());

        // Unexpected file and loose mode are flagged.
        fs::write(rep.join("stray.txt"), b"x").unwrap();
        fs::set_permissions(rep.join(CONFIG_FILE), fs::Permissions::from_mode(0o644)).unwrap();
        let findings = audit_drift_entries(&vault, uid, gid);
        assert!(
            findings
                .iter()
                .any(|(_, code, _)| *code == "UNEXPECTED_RUNTIME_ENTRY")
        );
        assert!(
            findings
                .iter()
                .any(|(_, code, _)| *code == "METADATA_MISMATCH")
        );
    }
}
