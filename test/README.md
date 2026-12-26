# Testing akc

## Philosophy

akc uses a two-tier testing approach:

1. **Unit tests** (`cargo test`) — isolated module tests: crypto, SQLite
   encryption, schema migration/validation, atomic delete/import, rekeying,
   config/URL validation, server listen policy, and upgrade checksum verification.
2. **Integration tests** (`test/test.ps1` or `test/test.sh`) — start a real
   `akc --serve` process with a temporary SQLite database and exercise the CLI
   end to end: status, get/set/delete/list, stdin values,
   `--json` reads/writes/errors, filters, aliases, failed operations leaving
   state untouched, auth failures, unreachable server errors, encrypted-at-rest
   checks, API error contract (Unix), TLS with a private CA (Unix), and
   concurrent writers.

**Core principles:**
- Test behavior, not implementation details
- Test failure modes and user-facing errors
- Verify data at rest is not plaintext, and deleted ciphertext is not retained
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

Both suites must pass before a release. CI runs the unit tests, integration
suites on Linux/macOS/Windows, and a Docker build + container smoke test.

## Regression tests worth knowing about

- `db::tests::database_is_encrypted_at_rest` — names and values must never be
  plaintext in the database or WAL.
- `db::tests::delete_removes_ciphertext_not_keeps_history` — deletes must not
  retain old values in a history table.
- `db::tests::database_without_key_metadata_fails_closed` — a partial or
  db-only restore must not initialize a healthy empty vault.
- `db::tests::newer_schema_is_rejected` / `v1_database_is_migrated_and_history_removed`
  — schema version enforcement and secure migration.
- `db::tests::rekey_rewraps_without_losing_secrets` — key rotation preserves data.
- `config::tests::plain_http_is_only_allowed_on_loopback` and
  `server::tests::non_loopback_plaintext_is_rejected` — TLS is fail-closed.
- `tests::flag_first_set_does_not_silently_store_wrong_name` — `--set` must not
  shift name and value.
- Integration scripts cover missing-name rollback, blank-value rejection,
  stdin leading-dash values, secret named `delete`, dot-name rejection,
  JSON errors/outputs, non-TTY delete requiring --yes, auth failures, API error contract, TLS, and concurrent
  writes.
