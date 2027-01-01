# Changelog

All notable changes to akc are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [7.0.0-preview.1] - 2027-01-01

Preview of akc 7: a local vault for one person and their AI agents. The design has not been
reviewed from outside; do not keep your only copy of an important secret here yet.

### Added

- **A local vault with one password.** `akc init` makes a vault on this computer with a password
  and a recovery code; no server, container, certificate or token is needed. `akc approve` opens a
  project for up to 8 hours, `akc lock` ends all approvals, and `akc status` shows what is open.
- **Secrets with history and projects.** `akc set`, `get`, `list`, `delete`, `undo`, `history` and
  `trash`; old values are kept for 30 days (up to 20 per secret) and deleted secrets stay in the
  trash for 30 days. `akc project add` creates projects; `.akc.toml` names a project and the
  secrets a folder needs, and `akc run` runs a program with them while hiding their values.
- **Agents and grants.** `akc grant` gives an agent a limited key for one project, with optional
  write access and expiry; `akc grants`, `akc revoke`, `akc folders`, `akc activity`. A folder
  needs the person's permission once per project, and a grant never needs an approval.
- **Backups, restore and import.** Daily local backups plus an optional chosen folder
  (`akc backup`, `akc backup now`, `akc backup --to FOLDER`); `akc restore FILE` checks the file
  before replacing the vault and keeps the old one aside. `akc import` reads `.env` files and akc 6
  exports without changing the old server.
- **Password changes and recovery.** `akc password` changes the password; `akc password --stolen`
  makes new keys for the vault and every project, removes grants and lists the secrets to replace
  at their source; `akc recover` uses the recovery code.
- **New command line, JSON and exit codes.** Plain verbs with per-command help, short three-line
  usage errors, `akc help akc6` for the old help, `--json` documents for the main commands, and
  documented exit codes (0 done, 1 failed, 2 wrong use, 3 needs the person, 130 cancelled) in
  `docs/JSON.md`. `akc --help` is grouped; passwords and codes are asked for on the terminal,
  never as arguments.
- **macOS (Apple Silicon).** The new commands work on macOS, and sign-out ends approvals when the
  user's `loginwindow` process exits; screen lock, sleep and fast user switching keep them.
- **Signed updates, except the first preview.** `akc update [--check] [--to VERSION] [--yes]` and the old `akc --update`
  download `checksums.txt`, its minisign signature and the program; the signature is checked
  against keys built into akc (`src/release_keys.rs`), the signed comment must name the exact
  version, the SHA-256 must match, downloads are HTTPS-only with redirects limited to GitHub hosts,
  and the new program file is written beside the old one only after every check passes. A failed
  check says not to install the file by hand. `akc update --check --json` reports the current and
  latest versions. `7.0.0-preview.1` is published without a signature and its build has no release
  keys, so it refuses `akc update`; check that download with `checksums.txt` and
  `gh attestation verify FILE --repo ataidecarlos/akc`, and get the next preview from the releases
  page.
- **Documents for 7.0.** `README.md` rewritten for akc 7, `SECURITY.md`, `docs/RELEASING.md`,
  `docs/FORMAT.md`, `docs/JSON.md` and `docs/SERVER.md` (the akc 6 server guide).

### Changed

- Top-level help now describes akc 7; the old akc 6 help is kept under `akc help akc6`.
- `akc backup now` and `akc backup --to` exit 1 and print `Error:` when the chosen-folder copy
  fails.
- Docker `latest` is published only for a full release tag (no `-`), not for every push to
  `master`.

### Unchanged for akc 6 users

- The old command line still works on Windows, Linux and macOS when an akc 6 server is set up:
  `akc NAME`, `akc NAME --set`, `akc --list`, `akc --status`, `akc --delete`, `akc --raw`,
  `akc --json`, `akc --serve`, `--init-db`, `--import-vault`, `--export-vault` and `--rekey`, with
  their texts and exit codes. `akc -- NAME` reaches an old secret whose name matches a new command.
- The akc 6 server, container, API and operating notes are unchanged and moved to
  `docs/SERVER.md`. The old `akc --update` options (`--force`, `--yes`, `--to`) stay, now with the
  signature check.
- akc 6 databases, exports and config files are untouched by akc 7; `akc import` can copy secrets
  from an akc 6 export into the new vault.

## [6.0.2] - 2026-12-26

Second hardening pass from the final independent review.

### Fixed

- **Host-loss bootstrap safety:** `scripts/setup-server.sh` now refuses to
  generate a new master key when a populated `akc.db` already exists (restore
  the matching key instead), regenerates CA/server cert pairs when either the
  public cert or private key is missing, and skips the `--init-db` hint when a
  database already exists.
- **`--rekey`:** refuses when the new master key equals the current key.
- **Export collision guard:** now also protects `<db>.lock` and `-journal`;
  root-run admin lock/WAL/SHM sidecars align ownership with the database file
  so the non-root container user can still open them.
- **Duplicate config keys** are rejected with a file:line error.
- **Secret names** are capped at 256 bytes (in addition to control-character
  rejection).
- **Body limit error** now says `request body exceeds 1 MiB limit`.
- **`--update --json`** is rejected explicitly instead of mixing human output
  with JSON.

### Added

- **`akc --raw NAME`**: read one secret with no trailing newline (exact bytes;
  mutually exclusive with `--json` and multi-name reads).

### Changed

- **Docs:** moved the agent brief below the Usage table, added a server-ready
  wait loop and `umask 077` to the local quickstart, documented that plain
  `akc NAME` appends a newline (use `--json`/`--raw` for exact bytes), explained
  that the health check is schema/liveness only, and clarified inline-comment,
  exit-code, and rekey-of-an-exposed-key limits.
- **Image tag** default in `scripts/setup-server.sh` and README is `6.0.2`.

## [6.0.1] - 2026-12-26

Hardening pass from the post-6.0.0 review.

### Added

- **`akc --init-db`**: explicit creation of a new empty database. `--init-db`
  and `--import-vault` refuse an existing path; `--serve`, `--export-vault`,
  and `--rekey` only open existing initialized databases. Missing, zero-byte,
  truncated, or unrelated database files now fail closed instead of silently
  becoming a fresh empty vault.
- **Explicit recovery key for `--export-vault`**: `--vault-key-file` is now
  required and must differ from the master key. Export refuses output paths
  colliding with the DB/sidecars/master key/recovery key and writes atomically
  through a mode-600 temp file.
- **Live-rekey guard**: `--serve` holds an advisory `<db>.lock`; `--rekey`
  refuses to run while the server is running.
- **Migration log line**: v1→v2 migration reports how many legacy history rows
  were removed.
- **JSON fallbacks**: unknown routes (`404`) and wrong methods (`405`) return
  `{"error":"..."}`. Usage errors with `--json` are compact clean JSON on stderr
  (still exit 2).
- **Arm64 Docker smoke test** in CI, alongside amd64.

### Changed

- **Credential layout:** token, CA private key, and server TLS private key now
  live under `/keys` (`/keys/token`, `/keys/tls/ca.key`, `/keys/tls/key.pem`);
  `/data` holds only the encrypted DB and public certificates. Upgrade note:
  move those files from `/data` to `/keys` when upgrading an existing 6.0.0
  deployment (see README).
- **Token revocation:** reloading an empty or comment-only token file with
  `SIGHUP` revokes all clients instead of keeping old tokens. Unreadable token
  files still keep the previous tokens. Permission warnings now repeat on reload.
- **Export consistency:** `--export-vault` reads every secret in one read
  transaction, giving a consistent snapshot against a live server.
- **Write path:** fresh inserts no longer force a truncating WAL checkpoint;
  deletes and overwrites still checkpoint to purge replaced ciphertext.
- **Deletes:** duplicate names in an atomic delete are deduplicated instead of
  failing the operation.
- **Values are no longer trimmed:** `--set` stores the exact stdin value
  (including surrounding whitespace); only empty input is rejected. Use
  `printf '%s'` so a trailing newline is not stored.
- **Errors/key files:** raw binary key files give an actionable UTF-8/hex hint
  (`openssl rand -hex 32`); README clarifies 64 hex characters. TLS certificate
  trust failures now clearly mention `ca_cert` instead of claiming the server
  is unreachable.
- **Names/TTY polish:** secret names reject control characters; `--delete`
  prompts go to stderr and cancel-JSON works under `--json`; filtered `--list`
  on a TTY no longer claims the vault is empty; invalid names/empty values/
  non-TTY delete without `--yes` exit 2.
- **CLI:** server-side value handling is authoritative; `--rekey` output no
  longer hardcodes container ownership; `--help` examples include `--json`;
  `--set` documents quiet success; admin `--json` suppresses permission/short-key
  warnings; short bearer tokens and `--serve --token` warn.
- **Container/dependencies:** removed unused `sqlite` CLI from the runtime image
  (raw SQLite backups use host `sqlite3`; `--export-vault` is recommended);
  bumped `reqwest` 0.11 → 0.12.
- **Docs:** README adds a 60-second local quickstart with install pointer,
  concrete positioning, updated `/data` vs `/keys` backup/snapshot guidance,
  total-host-loss restore steps (token/TLS/CA regeneration), and
  export/rekey/init documentation. Fixed stale test name in `test/README.md`.

## [6.0.0] - 2026-12-24

akc is now a small client/server secret store: a Rust HTTP service backed by
encrypted SQLite, deployed as a Linux container, with one tiny CLI for agents
and humans.

### Added

- **`akc --serve`**: HTTPS JSON API backed by SQLite (WAL). Endpoints for
  health, status, list, get, set, and atomic multi-delete.
- **Encryption at rest in SQLite**: random data key wrapped by the configured
  master key file; secret names (HMAC-indexed) and values encrypted with
  AES-256-GCM.
- **Schema versioning and migrations**: schema version is validated on open;
  v1 databases migrate automatically to v2. Partial/legacy metadata fails closed
  rather than reinitializing the data key.
- **Re-keying and imports**: `akc --rekey` re-wraps the data key under a new
  master key; `akc --import-vault` imports atomically into a fresh database and
  supports a separate old vault key (`--vault-key-file`).
- **Client config**: `server_url`, `token`, optional `ca_cert`, with
  `--server`/`--token`/`--ca-cert` and `AKC_SERVER_URL`/`AKC_TOKEN`/`AKC_CA_CERT`
  overrides.
- **`akc --status`**: human-readable and `--json` server status.
- **Linux container**: multi-stage Dockerfile, healthcheck, non-root user, and
  a GHCR image workflow.

### Changed

- Config files from akc 5 (`keychain`, `key_file`, `sync_url`) are rejected with
  migration instructions.
- The CLI keeps the agent-facing operations (`get`, `set`, `delete`, `list`,
  `--json`) and clearer help/error output.
- `--set=VALUE` requires the `=`; space-separated `--set NAME VALUE` is rejected
  instead of silently shifting the name/value pair. Stdin is the documented
  agent path; leading-dash values work with `--set=-value`.
- **Transport is fail-closed:** the server refuses non-loopback plaintext HTTP;
  the client refuses non-loopback `http://` URLs. Loopback HTTP remains allowed
  for local tests with a warning.
- **Deletes no longer retain values:** `secret_history` is removed (and dropped
  on v1 migration with `secure_delete` + `VACUUM` + WAL truncate); `--delete`
  removes the current row and checkpoints the WAL.
- **Errors/JSON contract:** auth runs before request-body parsing; API errors
  (including malformed JSON/body limits) are JSON with matching statuses.
  Runtime CLI errors with `--json` are JSON on stderr; `set`/`delete` support
  `--json` output.
- **Secret names:** `.` and `..` are rejected client/server; the bulk-delete
  route moved to `/v1/delete` so a secret literally named `delete` works.
- **Healthcheck** performs a DB query and returns 503 if the database is
  unavailable.
- **Container defaults** keep the master key in `/keys/master.key` (separate
  from `/data`), include the `sqlite` CLI for safe backups, and require
  documented ownership (`99:100`). README quickstart uses generic placeholders
  and includes key/TLS generation, permission and backup/restore instructions.
- **Help/errors:** config example is parseable, platform-correct config paths and
  `AKC_CONFIG_DIR` appear in errors, transport errors are collapsed, invalid
  URLs are rejected when resolving the endpoint, and options are grouped in
  `--help`. Permission warnings cover config, token, key and TLS key files.
- Added MIT `LICENSE`, Cargo metadata, CI Docker build/smoke job, TLS integration
  coverage on Unix, and corrected GHCR `latest` tagging.
- **Multi-token file + SIGHUP reload:** `--token-file` accepts one token per line (comments/blank lines ignored); `SIGHUP` reloads hashes without restart, so revoking one device does not lock out others.
- **Portable encrypted export:** `akc --export-vault` writes the legacy encrypted container under a separate recovery key, restorable with `--import-vault`; `--rekey` tightens the new key file to mode 600.
- **`--status`** now includes the client version and warns on client/server skew; `--json` shapes are pretty-printed and documented.
- **Bootstrap script:** `scripts/setup-server.sh` generates master key, token, private CA and a SAN-correct certificate (DNS or IP literal), sets modes/ownership, and prints the container/client commands.
- **Safety fixes:** `--set` has no inline value (stdin only); non-TTY `--delete` requires `--yes`; runtime errors with `--json` are JSON-only (permission warnings suppressed); missing names are usage exit 2; invalid `.`/`..` rejected; secret wording is `secret not found`; healthcheck queries real schema tables; restore docs require removing stale WAL/SHM; backups use `umask 077` + `chmod 600`; inline config comments produce a clear error.
- **Docs/packaging:** README leads with the agent paragraph, adds badges/name expansion/generic Docker variables, clarifies token blast radius and visible DB metadata, documents 15 s timeout, last-writer-wins, TLS healthcheck limitation, key-directory snapshot risk and `--export-vault` backup loop. Release workflow checks out the requested tag and only auto-promotes automatic tag builds to latest; Docker workflow builds amd64+arm64.

### Removed

- Local vault commands and modules: `--init`, `--rotate`, `--password`,
  `--keychain`, `--new-password`, `--new-key-file`, `--force` on init, the local
  storage/password modules, and the local file-locking code.
- Lock/unlock concepts from the design; the service holds the data key while it
  runs and authenticates clients by bearer token.

## [5.0.0] - 2026-11-16

akc is local-only again. The sync feature shipped in 4.1.0 is removed until it
has had more time to stabilize; the vault format and every local command are
unchanged.

### Removed

- **Cloud sync and the `worker/` server.** `--sync`, `--sync-url`, `AKC_SYNC_URL`,
  `sync_url`, `src/sync.rs`, and the Cloudflare Worker are gone. A 4.x config
  that still contains `sync_url` fails with a message saying to delete the line.
  The vault file needs no migration.
- **Local release scripts.** `scripts/build-release.ps1`,
  `build-release.sh`, `build-release-macos.sh`, and `generate_checksums.rs` are
  gone. `.github/workflows/release.yml` now builds all five assets natively on
  GitHub-hosted runners, including the arm64 runners, and writes `checksums.txt`
  there.
- **`scripts/akc-git.sh`.** The shared-vault-in-git advice is now a short README
  section instead of a wrapper script.
- **The `hkdf` dependency**, which only sync used.

### Added

- **CI on GitHub.** `.github/workflows/ci.yml` runs the unit and integration
  suites on Linux, macOS and Windows for every push and pull request.

### Fixed

- A file that starts with `AKCSTORE` but is shorter than the header panicked in
  `read_params` instead of reporting truncation.
- The Argon2 memory-cost cap is 256 MiB instead of 1 GiB, so a crafted header
  cannot force a multi-gigabyte allocation.
- `--update` has a 60-second HTTP timeout and a 64 MiB download cap, so a
  stalled or hostile server cannot hang it or exhaust memory.
- `--init` no longer reuses `--password` / `AKC_PASSWORD` as the new master key;
  it uses only `--new-password`, `--new-key-file`, the configured key file, or
  the prompt, matching the documented behavior.
- `--delete` asks for confirmation on a terminal; `--yes` skips it. Scripts and
  agents are never prompted because their stdin is not a terminal.
- On Unix, a key file readable by other users produces a warning.
- The intermediate `--set` value is zeroized.

## [4.1.0] - 2026-10-29

### Added

- **`--sync`.** Optional encrypted sync through a server that only stores
  ciphertext. One Cloudflare Worker and one D1 database deploy in minutes on the
  free plan; the server code is in `worker/`.
- **`sync_url`** in the config, overridable with `--sync-url` or `AKC_SYNC_URL`.

The vault format is unchanged: sync decrypts the current container in memory,
merges per-secret changes, and saves it again, so existing vaults need no
migration. The sync identity is derived from the master key, so there is no
second secret to copy between machines: the password that opens the vault opens
its online backup, and a new machine joins with only the password and the server
URL. A consequence is that `--rotate` changes the identity: it deletes the copy
the retired password opened and re-uploads the vault under the new key.

The Worker gained `DELETE /v1/sync` for that deletion and a `vaults` marker
table: a machine still on the retired key gets `410 Gone` instead of recreating
a stale copy. Rerun `worker/schema.sql` and `wrangler deploy` before rotating on
a machine that syncs.

## [4.0.0] - 2026-10-15

The command line is redesigned. This is a breaking release; the migration table is
at the end of this section.

### Added

- **A config file at `~/.config/akc/config`.** It names the keychain and the
  master key file, so `akc NAME` works from any process with no path and no
  prompt. Override per-invocation with `--keychain` and `--key-file`. The format
  is `key = value`; an unknown setting is an error rather than being silently
  ignored.
- **Master key files.** `--key-file`, `AKC_KEY_FILE`, or the config's `key_file`,
  falling back to `~/.config/akc/key`. Only the trailing newline is stripped, so
  a key written by `printf` behaves identically to one written by `echo`, and a
  key with meaningful surrounding spaces keeps them. This is what lets an agent
  fetch a secret with nothing configured in its environment.
- **`--json`** for reads, so a caller does not have to parse output by eye.
- **`--set` reads the value from stdin** when no value is given, so a secret need
  never appear in `argv` where any local process could read it from `ps`. A
  terminal gets a hidden prompt instead of a visible one, which would leave the
  value in the scrollback. `--set ""` is an explicitly empty value and is
  rejected — a different thing from `--set`, and from `--set "   "`.
- **`--rotate`**, replacing `change-password`, with `--new-key-file` and
  `--new-password` for non-interactive use. The vault is a single blob, so this
  is one re-encrypt rather than a loop over secrets, and it costs the same
  whether the vault holds one key or a thousand. It backs the old file up and
  refuses to write if the current key is wrong.
- **macOS (Apple Silicon) is now a published platform.** `akc-macos-aarch64` joins
  the four existing assets, so `--update` works on an M-series Mac. Previously the
  only way to run akc there was to build it.
- **`scripts/build-release-macos.sh`**, which cross-builds all five assets from a
  Mac using `cargo-xwin` for the MSVC Windows targets and `cargo-zigbuild` for the
  musl Linux ones — so a release no longer needs a Windows box and a WSL box.
- **A write lock on every write**, on `<vault>.lock`, held across the whole
  read-modify-write cycle and reloading inside it. Add `*.lock` to your
  `.gitignore`.
- `scripts/akc-git.sh`, wrapping an akc command with the pull-before-write,
  push-after sequence a vault committed to git needs, rebasing and retrying when
  the push is rejected.

### Changed

- **Breaking: the command syntax is now flags on a bare NAME.** `akc NAME` reads
  a secret, `akc NAME --set VALUE` writes one, `akc --list` lists, `akc NAME
  --delete` removes. Every command is a flag and the bare positional is only ever
  a secret name, so a secret can never collide with a command word.
- **Breaking: the keychain path is no longer a positional argument.** It comes
  from the config file or `--keychain`.
- **Breaking: reading takes one or more names** and prints one value per line, so
  reading several secrets costs a single key derivation rather than one each. A
  name that does not exist aborts the whole read rather than printing a partial
  result for a caller to misread.
- **Breaking: `upgrade` is now `--update`**, and its `--version` is now `--to`.

### Removed

- **Breaking: interactive mode.** The flag-based syntax does not translate to a
  line-oriented REPL, and the tool is built for agents. `--init --force` remains
  the way to discard a vault.

### Fixed

- **Concurrent writes no longer lose secrets.** The vault is a single blob
  rewritten wholesale by every write, so a second writer holding state it read
  before the first writer saved would silently discard the first writer's change.
  Ten concurrent writes left one key standing.

### Migrating from 3.x

| 3.x | 4.0.0 |
|---|---|
| `akc secrets.akc get NAME` | `akc --keychain secrets.akc NAME` |
| `akc secrets.akc set NAME VALUE` | `akc --keychain secrets.akc NAME --set VALUE` |
| `akc secrets.akc list` | `akc --keychain secrets.akc --list` |
| `akc secrets.akc delete NAME` | `akc --keychain secrets.akc NAME --delete` |
| `akc secrets.akc init` | `akc --keychain secrets.akc --init` |
| `akc secrets.akc change-password` | `akc --keychain secrets.akc --rotate` |
| `akc upgrade --version X` | `akc --update --to X` |
| `akc secrets.akc` (interactive) | removed |

Put the keychain and key paths in `~/.config/akc/config` and every `--keychain`
above disappears. Vaults written by 3.x need no migration: the container format
is unchanged, only the command line moved. macOS users had no binary before this
release, so for them it is a first install rather than an upgrade.

## [3.0.0] - 2026-10-03

### Added

- **`change-password` command**, which re-keys a keychain while keeping every
  secret. It verifies the current password first, so a wrong one changes nothing,
  and backs the file up before rewriting it. Available as
  `akc <file> change-password`, with `--new-password` / `AKC_NEW_PASSWORD` for
  non-interactive use.
- `init --force` for deliberately discarding an existing keychain. It backs the
  old file up first.

### Changed

- **Breaking: `init` refuses to overwrite an existing keychain.** It previously
  replaced one silently, so a typo'd new password locked the secrets away behind a
  password the user did not have, with only the backup left to recover from. Use
  `change-password` to re-key, or `init --force` to discard on purpose.
- **Breaking: every action that upserts a password asks for it twice.** `init` and
  `change-password` both confirm a typed password. Double entry applies only to a
  typed password; one supplied via `--password`/`AKC_PASSWORD` cannot contain a typo.
- **Breaking: secret values are normalized.** Surrounding whitespace is always
  removed, and a value that is empty after trimming is rejected instead of stored.
  Previously interactive `set` silently trimmed while the CLI did not, so the same
  operation behaved differently depending on how it was invoked. Both error
  messages now state the rule.
- **Breaking: no interactive `init`.** Interactive mode only ever runs against an
  existing keychain, so wiping it is now `init --force` from the CLI. Interactive
  `change-password` replaces the old interactive `init`.

### Fixed

- **`test/test.sh` aborted the whole suite at the first expected failure.**
  `run_akc` toggled `set -e` on and left it enabled, so any later deliberately
  failing command killed the run with a bare exit code 1 and no output. The
  function no longer touches shell options, and expected failures capture their
  status explicitly.
- **Interactive `init` no longer reverts the new password.** Re-initializing from
  interactive mode replaced the file under the new password but left the session
  holding the old one, so the next `set`/`delete` silently re-encrypted the vault
  under the old password and discarded the secrets entered since. The session now
  adopts the new password.
- **Interactive `init` honours `AKC_PASSWORD`/`--password`.** It previously always
  prompted on the console, which hung indefinitely whenever stdin was a pipe and
  made interactive mode unusable from scripts and CI.
- **`upgrade` works on Windows ARM64.** Previously `upgrade` refused to run on
  `windows-aarch64`.
- **`upgrade` no longer risks leaving you without a binary.** On Windows the old
  binary was moved aside and the new one renamed into place; if that second step
  failed you were left with no `akc` at all. It now restores the previous binary
  on failure.
- **`upgrade` no longer silently leaves `akc.old.exe` behind.** The cleanup delete
  of the running image always failed and the error was discarded; it is now
  reported.
- **`upgrade` reports an unsupported platform before making any network call**
  instead of after contacting GitHub.
- **`Keychain::save` rejects oversize stores before writing**, instead of leaving a
  partially written file.
- `init` now writes with an exclusive create, so a keychain cannot be clobbered by
  a race between the existence check and the write.

### Changed

- **Breaking: release assets are architecture-explicit.** `akc.exe` was a single
  file that could only be one architecture — it was in fact ARM64 while the
  release README described it as "Windows x64", so x64 users received a binary
  they could not run. Assets are now `akc-windows-x86_64.exe`,
  `akc-windows-aarch64.exe`, `akc-linux-x86_64` and `akc-linux-aarch64`.
- **Keychain files gained a cleartext header** carrying a magic marker, a container
  version, and the Argon2id parameters. Keychains written by 1.x and 2.x are still
  readable and are migrated automatically on their next write. A vault's recorded
  KDF parameters are preserved on save, so changing the defaults never silently
  weakens or strengthens an existing vault.
- Interactive mode reads its password prompt through an injectable seam, so the
  whole session is covered by tests without a terminal.
- `scripts/generate_checksums.rs` is wired up as a Cargo example and discovers
  release assets instead of hardcoding their names, so a renamed binary can no
  longer be left out of `checksums.txt`.
- Added `scripts/build-release.ps1` and `scripts/build-release.sh` to build all four
  release assets, which were previously produced by undocumented manual steps.
- `test/test.sh` gained an `AKC=<path>` override and now fails with a clear message
  when the selected binary cannot run on the host, instead of "Exec format error".

### Removed

- The unused `create` argument of `Keychain::save`, along with its unreachable
  "file may already exist" path.
- The unused `tag_name` field on `ReleaseInfo`.

## [2.0.0] - 2026-09-23

### Added

- Interactive mode with `get`, `set`, `list`, `delete`, `init`, `help`, and `exit` commands
- `AKC_PASSWORD` environment variable
- Backups before re-initializing an existing keychain

### Changed

- Breaking CLI syntax change: keychain path now comes immediately after `akc`
- Existing keychains are backed up as `<keychain>_<YYYYMMDD_HHMMSS>.bak` before `init` replaces them

## [1.1.0] - 2026-09-19

### Added

- `upgrade` command: check for and install updates from GitHub releases
  - Checksum verification (SHA256) before replacing binary
  - Confirmation prompt (skip with `--yes`)
  - Force upgrade with `--force`
  - Upgrade to specific version with `--version <VER>` (supports downgrade and pre-release)
- Checksums published with each release (`checksums.txt`)
- Cross-platform upgrade: automatically detects OS and architecture

### Fixed

- `--password` option now visible in `akc --help` (was only in subcommand help)

## [1.0.1] - 2026-09-19

### Added

- Linux support: x86_64 and ARM64 static binaries (musl)
- Bash test script (`test/test.sh`) alongside PowerShell tests
- Reorganized release structure with date-based naming (YYYYMMDD_x)

## [1.0.0] - 2026-09-19

### Added

- Initial release
- CLI commands: `init`, `set`, `get`, `list`, `delete`
- AES-256-GCM encryption with Argon2id key derivation
- Portable encrypted file format (any filename, `.akc` suggested)
- Atomic writes for cloud sync safety (OneDrive/Dropbox)
- Memory zeroization for secrets
- Interactive password prompts with confirmation
- `--password` flag for scripting
- Comprehensive test suite (15 unit + 19 integration tests)
