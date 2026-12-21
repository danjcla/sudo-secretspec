//! Kani harnesses for the first pure-helper slice.
//!
//! These proofs call the production helpers. They do not model
//! `purge_ambient_env`, environment mutation, clap, or the privileged run path.
//! Selector and scope inputs are bounded so each harness stays finite.

use std::ffi::OsString;

const SELECTOR_BOUND: usize = 72;
const KEY_BOUND: usize = 24;
const ARG_BOUND: usize = 16;

fn any_ascii<const N: usize>() -> String {
    let len: usize = kani::any();
    kani::assume(len <= N);
    let raw: [u8; N] = kani::any();
    let mut i = 0;
    while i < N {
        kani::assume(raw[i] <= 0x7f);
        i += 1;
    }
    let mut bytes = Vec::with_capacity(len);
    let mut j = 0;
    while j < len {
        bytes.push(raw[j]);
        j += 1;
    }
    String::from_utf8(bytes).expect("ASCII is UTF-8")
}

fn selector_law(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    let mut i = 1;
    while i < bytes.len() {
        let b = bytes[i];
        if !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
            return false;
        }
        i += 1;
    }
    true
}

/// A selector is accepted only for 1..=64 bytes, an ASCII letter first, then
/// ASCII letters, digits, `_`, or `-`. `parse_scope` returns the same decision.
#[kani::proof]
#[kani::unwind(74)]
fn valid_manifest_selector_matches_law() {
    let value = any_ascii::<SELECTOR_BOUND>();
    let accepted = crate::config::valid_manifest_selector(&value);
    assert_eq!(accepted, selector_law(&value));
    match crate::broker::parse_scope(&value) {
        Ok(parsed) => {
            assert!(accepted);
            assert_eq!(parsed, value);
        }
        Err(message) => {
            assert!(!accepted);
            assert_eq!(
                message,
                "scope must start with a letter and contain up to 64 ASCII letters, digits, underscores or hyphens"
            );
        }
    }
}

/// A non-ASCII selector is rejected even when its UTF-8 length is inside the bound.
#[kani::proof]
fn valid_manifest_selector_rejects_non_ascii() {
    let value = "é";
    assert!(!crate::config::valid_manifest_selector(value));
    assert!(crate::broker::parse_scope(value).is_err());
}

fn long_option(arg: &OsString) -> bool {
    arg.as_encoded_bytes().starts_with(b"--")
}

fn argv_shape_law(raw: &[OsString]) -> Result<(), &'static str> {
    let Some(operation) = raw.first() else {
        return Err("an operation is required");
    };
    if operation.as_encoded_bytes().starts_with(b"-") {
        return Err("the operation must come first");
    }
    let pooled = raw.get(1).is_some_and(|arg| arg == "--pool");
    if operation == "audit-verify" {
        return match raw.len() {
            1 => Ok(()),
            3 if pooled => Ok(()),
            _ => Err("audit-verify takes only --pool <name>"),
        };
    }
    if !raw.get(1).is_some_and(long_option) || (pooled && !raw.get(3).is_some_and(long_option)) {
        return Err("the first argument after the operation must be a --option");
    }
    Ok(())
}

/// The broker's own argument-shape check matches the sudo policy line.
#[kani::proof]
#[kani::unwind(18)]
fn check_argv_shape_matches_policy() {
    let argc: usize = kani::any();
    kani::assume(argc <= 4);
    let mut raw = Vec::with_capacity(argc);
    let mut i = 0;
    while i < argc {
        raw.push(OsString::from(any_ascii::<ARG_BOUND>()));
        i += 1;
    }
    assert_eq!(crate::broker::check_argv_shape(&raw), argv_shape_law(&raw));
}

/// Concrete shapes named by the policy, including the audit-verify pool form.
#[kani::proof]
fn check_argv_shape_named_cases() {
    let audit = [OsString::from("audit-verify")];
    assert!(crate::broker::check_argv_shape(&audit).is_ok());
    let pooled = [
        OsString::from("audit-verify"),
        OsString::from("--pool"),
        OsString::from("ops"),
    ];
    assert!(crate::broker::check_argv_shape(&pooled).is_ok());
    let extra = [
        OsString::from("audit-verify"),
        OsString::from("--pool"),
        OsString::from("ops"),
        OsString::from("--json"),
    ];
    assert_eq!(
        crate::broker::check_argv_shape(&extra),
        Err("audit-verify takes only --pool <name>")
    );
    let missing = [OsString::from("source-get")];
    assert_eq!(
        crate::broker::check_argv_shape(&missing),
        Err("the first argument after the operation must be a --option")
    );
}

/// The ambient-control predicate is true exactly for `SECRETSPEC_` and `XDG_` prefixes.
#[kani::proof]
#[kani::unwind(26)]
fn is_ambient_control_var_matches_prefixes() {
    let key = any_ascii::<KEY_BOUND>();
    let expected = key.starts_with("SECRETSPEC_") || key.starts_with("XDG_");
    assert_eq!(crate::broker::is_ambient_control_var(&key), expected);
}

#[kani::proof]
fn is_ambient_control_var_prefix_boundaries() {
    assert!(!crate::broker::is_ambient_control_var("SECRETSPEC"));
    assert!(!crate::broker::is_ambient_control_var("XDG"));
    assert!(crate::broker::is_ambient_control_var("SECRETSPEC_"));
    assert!(crate::broker::is_ambient_control_var("XDG_"));
    assert!(crate::broker::is_ambient_control_var("SECRETSPEC_PROFILE"));
    assert!(crate::broker::is_ambient_control_var("XDG_CONFIG_HOME"));
}
