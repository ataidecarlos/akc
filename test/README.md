# Testing akc

## Philosophy

akc uses a two-tier testing approach:

1. **Unit tests** (`cargo test`) — isolated module tests: crypto, SQLite encryption,
   history, all-or-nothing deletes, config parsing, and upgrade checksum verification.
2. **Integration tests** (`test/test.ps1` or `test/test.sh`) — start a real `akc --serve`
   process with a temporary SQLite database and exercise the CLI end to end:
   status, get/set/delete/list, stdin values, JSON output, filters, aliases,
   failed operations leaving state untouched, auth failures, unreachable server
   errors, encrypted-at-rest checks, and concurrent writers.

**Core principles:**
- Test behavior, not implementation details
- Test failure modes and user-facing errors
- Verify data at rest is not plaintext
- Failed operations must not leave partial state

## Running tests

**Windows (PowerShell):**
```powershell
cargo test
.\test\test.ps1
```

**Linux / macOS (Bash):**
```bash
cargo test
./test/test.sh
```

Both suites must pass before a release. CI runs unit tests and the integration
suite on Linux, macOS, and Windows for every push and pull request.

## Regression tests worth knowing about

- `db::tests::database_is_encrypted_at_rest` — names and values must never be
  plaintext in the database or WAL.
- `db::tests::delete_of_a_missing_name_removes_nothing` — deletes are atomic.
- `db::tests::wrong_master_key_is_rejected` — opening the database with the
  wrong key fails with a clear error.
- `db::tests::import_vault_reads_a_legacy_store` — old akc vaults import cleanly.
- `crypto::tests::*` — legacy container compatibility, tamper detection, and
  bounded KDF parameters.
- `config::tests::old_local_settings_explain_the_migration` — akc 5 configs are
  rejected with instructions instead of being silently ignored.
- Integration scripts cover missing-name rollback, blank-value rejection,
  auth failures, and concurrent writes.
