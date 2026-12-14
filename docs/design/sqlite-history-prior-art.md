# SQLite history design evidence

This record preserves the November 2026 research behind the SQLite history
proposal. The recommendations below are for future decisions about retention,
verification, and packaging. SQLite history in sudo-secretspec is opt-in via
`?history=true`. [Original findings, §VII](https://github.com/djbclark/secretspec-sqlite/blob/58d6f8c7f3bbfd7ad97f6f623fba1b39ee8731a0/upstream/PEER-PRACTICE-2026-11.md#vii-implications-for-our-questions) · [Downstream issue #10](https://github.com/frdminc/sudo-secretspec/issues/10) · [SQLite provider](../../secretspec/src/provider/sqlite.rs)

## Retention and recovery

- **Keep versions by default once history is enabled.** Make pruning an
  explicit action. If count or age limits are introduced, require users to opt
  in and document that retaining every version grows the database. Vault KV v2
  exposes per-key limits. 1Password keeps a version history for recovery. [Vault KV v2 configuration](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2#configure-the-kv-engine) · [1Password item history](https://support.1password.com/item-history/)
- **Give deletion and destruction different semantics.** Delete makes a
  version unavailable while preserving a recovery path. An explicit destroy
  operation ends that recovery path. Scope any erasure claim to the copies the
  operation controls, since backups and other copies can retain data. [Vault KV v2 deletion and destruction](https://developer.hashicorp.com/vault/docs/secrets/kv/kv-v2) · [SQLite secure deletion](https://www.sqlite.org/pragma.html#pragma_secure_delete)
- **Restore as a new write.** Append a new version with the recovered value
  and preserve the intervening versions. This keeps the record of what happened
  between the original write and the restore. [Original recovery rationale](https://github.com/djbclark/secretspec-sqlite/blob/58d6f8c7f3bbfd7ad97f6f623fba1b39ee8731a0/upstream/PEER-PRACTICE-2026-11.md#vii-implications-for-our-questions)

## Ledger and blob addresses

- **Pair a hash chain with read-only verification.** Verification can detect
  an inconsistent chain. Claims about rollback or replacement need a trusted
  checkpoint outside the database. SQLite triggers can reject updates and
  deletes during normal operation. Their protection depends on who controls
  the database file and schema. [Certificate Transparency consistency proofs](https://www.rfc-editor.org/rfc/rfc6962.html#section-2.1.2) · [SQLite trigger behavior](https://www.sqlite.org/lang_createtrigger.html#the_raise_function)
- **Treat deduplication as a confidentiality tradeoff.** A plain content hash
  exposes equality and lets someone who sees the address confirm a guessed
  value. The study proposed a per-store keyed address if deduplication is
  needed. Equal values still share an address within that store. Independent
  addresses avoid that linkage at the cost of deduplication. Vault's audit
  hashing illustrates the use of a key to limit value confirmation. [Vault audit hashing](https://developer.hashicorp.com/vault/docs/audit#hashing-sensitive-values) · [Original blob-addressing analysis](https://github.com/djbclark/secretspec-sqlite/blob/58d6f8c7f3bbfd7ad97f6f623fba1b39ee8731a0/upstream/PEER-PRACTICE-2026-11.md#vii-implications-for-our-questions)

## SQLite linkage

The upstream study favored bundled SQLite for a predictable library version,
with a system-library option for packagers. sudo-secretspec links system SQLite
because bundled builds have hung in its macOS build path. For future schema
changes, document and test the minimum library version that supports the
features used. For example, a trigger with a computed `RAISE` message requires
SQLite 3.47.0 or later. [Current dependency configuration](../../secretspec/Cargo.toml) · [rusqlite linkage options](https://github.com/rusqlite/rusqlite/blob/master/README.md#notes-on-building-rusqlite-and-libsqlite3-sys) · [Debian guidance on embedded code](https://www.debian.org/doc/debian-policy/ch-source.html#embedded-code-copies) · [SQLite `RAISE` documentation](https://www.sqlite.org/lang_createtrigger.html#the_raise_function)
