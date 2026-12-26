# akc

[![CI](https://github.com/ataidecarlos/akc/actions/workflows/ci.yml/badge.svg)](https://github.com/ataidecarlos/akc/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**A minimal secret store for AI agents and humans.** `akc` is short for **agent keychain**: one tiny CLI, one local service, zero ceremony once configured.

`akc` keeps secrets in an encrypted SQLite database on a machine you own and serves them over HTTPS. Clients never hold vault files or master keys—they only need a server URL and a bearer token. Agents call four verbs; humans rarely need to think about it.

## Give this to an agent

The product is a short `AGENTS.md` paragraph. Add this once; then agents just manage secrets:

```markdown
Secrets live in akc; the config file supplies the server URL and token.
Consume secrets without printing them: `akc NAME | <consumer>` or `akc NAME` redirected to a
file/pipe, never echoed into chat, logs, or commits. Use bare `akc NAME` / `akc NAME --json` only
when you can see the output without retaining it (interactive shell or redacting harness).
Store only through stdin: `printf '%s' "$VALUE" | akc NAME --set`.
List names with `akc --list --json` (JSON array); delete with `akc NAME --delete --yes`.
Runtime errors exit 1 and are `{"error":"..."}` on stderr with `--json`; usage errors exit 2 as text.
`--json` shapes: get `{"NAME":"value"}`, list `["NAME"]`, status `{status,version,client_version,secrets,database}`,
set/delete `{"status":"ok",...}`. Stop on any non-zero exit.
```

Once configured, the agent loop is four verbs:

```text
$ printf '%s' "$NEW_TOKEN" | akc GITHUB_PAT --set
$ akc GITHUB_PAT          # prints the value only; pipe it to its consumer
$ akc --list --json
$ akc OLD_KEY --delete --yes
```

## Why akc?

Password managers (Bitwarden CLI, 1Password CLI) are built around personal vaults, accounts, and interactive sessions. SOPS/age and `.env` files solve encryption at rest but leave file sync, permissions, and multi-agent concurrency to you. Cloud secret managers (Doppler, Infisical, etc.) require an account and a network dependency outside your control.

akc occupies a narrower niche: a **single self-hosted LAN service** for a small set of secrets managed mostly by agents—no SaaS account, no interactive unlock for agents, no client-side vault file, and a tiny CLI an `AGENTS.md` paragraph can teach.

### Properties

- **Encrypted at rest:** secret names are HMAC-indexed; names and values are encrypted with AES-256-GCM under a data key wrapped by a master key kept outside the database directory. A stolen database/backup without the master key is ciphertext. (Metadata such as schema, timestamps, revisions, row count, and ciphertext lengths remains visible.)
- **Single source of truth:** SQLite with WAL and transactional writes; no file sync conflicts.
- **Small surface:** one Rust binary (`akc` client and `akc --serve` server), one small Linux container.
- **No accounts, no prompts for agents:** stdin-first writes, JSON reads *and* JSON errors, clear exit distinctions.

## Quick start

The server is a Linux container. The bootstrap script creates the master key, token, private CA, and a server certificate with the right SAN (DNS name or IP literal) and sane modes. Keep the master key under a different mount/share than the database directory—snapshots of a parent directory that contains both defeat at-rest protection.

```bash
git clone https://github.com/ataidecarlos/akc.git
cd akc

# Configure these for your host; AKC_BIND_IP is the Docker host IP, AKC_HOST is what clients dial.
export AKC_HOST=secrets.example            # DNS name or IP clients use
export AKC_BIND_IP=192.168.1.10            # host IP Docker publishes on
export AKC_PORT=8787
export AKC_DIR=/srv/akc/data               # database, token, TLS
export AKC_KEY_DIR=/srv/akc-keys           # master key ONLY (separate mount/share)

sudo -E ./scripts/setup-server.sh
```

The script prints the container and client commands; the equivalent is:

```bash
export AKC_IMAGE=akc:6.0.0
docker build -t "$AKC_IMAGE" .
# Or use the published image:
# export AKC_IMAGE=ghcr.io/ataidecarlos/akc:latest
# docker pull "$AKC_IMAGE"

docker run -d --name akc --restart=unless-stopped \
  -p "${AKC_BIND_IP}:${AKC_PORT}:8787" \
  -v "$AKC_DIR:/data" \
  -v "$AKC_KEY_DIR:/keys" \
  "$AKC_IMAGE"
```

The container defaults to:

```text
akc --serve --db /data/akc.db --key-file /keys/master.key \
  --token-file /data/token --listen 0.0.0.0:8787 \
  --tls-cert /data/tls/cert.pem --tls-key /data/tls/key.pem
```

Plain HTTP is only allowed on loopback; the server refuses to listen on a non-loopback address without TLS.

### Configure a client

On the server host, the bootstrap script already created `/data/token` and `/data/tls/ca.pem`. Make a mode-600 config on the first client:

```bash
mkdir -p ~/.config/akc
cp "$AKC_DIR/tls/ca.pem" ~/.config/akc/ca.pem
chmod 644 ~/.config/akc/ca.pem
TOKEN=$(cat "$AKC_DIR/token")
printf 'server_url = https://%s:%s\ntoken = %s\nca_cert = ~/.config/akc/ca.pem\n' \
  "$AKC_HOST" "$AKC_PORT" "$TOKEN" > ~/.config/akc/config
chmod 600 ~/.config/akc/config
akc --status
```

For another machine, copy `ca.pem` (public) and one token from `/data/token` (send it over a secure channel) into that machine's `~/.config/akc/`; Windows uses `%APPDATA%\akc\config`. `AKC_CONFIG_DIR` relocates the directory. `--server`, `--token`, `--ca-cert`, and `AKC_SERVER_URL`, `AKC_TOKEN`, `AKC_CA_CERT` override the config. Prefer the config file for the token—`--token` is visible in process arguments. Config comments must be on their own line; inline `#` is rejected with a clear error. Old local `keychain` / `key_file` / `sync_url` settings are rejected with migration instructions.

On Unix, akc warns when the config, key file, token file, or TLS private key is readable by other users; fix with `chmod 600`. Warning text is suppressed when `--json` is used so stderr stays valid JSON.

## Usage

| Command | What it does |
|---|---|
| `akc NAME...` | Print the value of each name, one per line. All names resolve before anything is printed. |
| `printf '%s' "$VALUE" \| akc NAME --set` | Store or overwrite `NAME` from stdin (hidden prompt on a terminal; otherwise reads to EOF—stdin must be closed). Surrounding whitespace is trimmed; blank values are rejected. Writes are intentionally quiet in text mode; use `--json` for confirmation. |
| `akc --list [NAME...]` | List secret names, or only the named secrets that exist. Missing filter names are omitted silently (documented behavior; use `akc NAME` to test existence). |
| `akc NAME... --delete` | Remove one or more secrets atomically. Requires `--yes` when stdin is not a terminal; on a terminal it prompts `[y/N]` and a declined prompt exits 0 without deleting. `--yes` skips the prompt. Aliases: `--drop`, `--remove`, `--rm`. |
| `akc --status` | Show server URL, server version, client version, secret count, and database health. A client/server version mismatch prints a warning in text mode. |
| `akc --json` | JSON output for all client verbs. Shapes: get → `{"NAME":"value"}`; list → `["NAME"]`; status → `{"status","version","client_version","secrets","database"}`; set → `{"status":"ok","name":"NAME"}`; delete → `{"status":"ok","names":[...]}`. Runtime errors exit 1 with `{"error":"..."}` on stderr; clap usage errors exit 2 as plain text. |
| `akc --update` | Check for and install a newer client binary from GitHub Releases. |

Values are trimmed before storage and an empty value is rejected; this intentionally changes leading/trailing whitespace, so avoid edge-whitespace secrets. Secret names must be non-empty, must not be `.` or `..`, and must not contain NUL bytes; spaces, `/`, and Unicode are supported. Client HTTP timeout is fixed at 15 seconds. Concurrent writes are **last-writer-wins** and do not report conflicts. Writes (`--set`/`--delete`) are silent on success unless `--json` is used.

### Admin commands

```bash
# Import a legacy akc 1.x–5.x vault into a FRESH database (atomic; refuses non-empty DB)
akc --import-vault old.akc --db /path/akc.db \
  --key-file /path/new-master.key [--vault-key-file /path/old.key] [--json]

# Export every secret to a portable encrypted vault under a recovery key
# (restorable with --import-vault above; safe offline backup for master-key loss)
akc --export-vault /path/backup.akc --db /path/akc.db \
  --key-file /path/master.key --vault-key-file /path/recovery.key [--json]

# Re-wrap the database data key under a new master key (stop the server first)
akc --rekey --db /path/akc.db \
  --key-file /path/old-master.key --new-key-file /path/new-master.key [--json]
```

The old vault key defaults to `--key-file`; pass `--vault-key-file` when the old vault password differs from the new database master key, or as the separate recovery key for `--export-vault`. `--rekey` only changes the key that wraps the data key; it tightens `--new-key-file` to mode `600` on Unix, but does not install it. Generate the new key securely, run the rekey with the server stopped, install the new key (`install -m 600`, `chown 99:100` in the container), verify startup, then remove the old key. Backups made before a rekey still need the old key. Keep the old key file until the restart is verified.

Example off-box backup loop (adjust paths/transport):

```bash
# Keep the recovery key on a different machine/medium from this backup.
umask 077
akc --export-vault "/backups/akc-$(date +%F).akc" --db /srv/akc/data/akc.db \
  --key-file /keys/master.key --vault-key-file /root/akc-recovery.key
rsync -a /backups/ /offsite/akc/
```

## Server operations

- **Data:** `/data/akc.db` (SQLite, WAL mode) plus `-wal`/`-shm` sidecars. **Master key:** `/keys/master.key`, mounted separately by default. Separate mounts are organizational, not a boundary against theft of the whole host/disk: if a snapshot captures both `/data` and `/keys` (or a parent directory), whoever has the snapshot has the key and ciphertext. Keep the key on a different backup set/share or use `--export-vault` with a separately held recovery key.
- **Delete semantics:** there is no history table. `--delete` removes the current secret row, and SQLite runs with `secure_delete=ON` plus a WAL truncate checkpoint after writes. Backups or snapshots made before the delete still contain the old ciphertext until replaced. Non-TTY deletion requires `--yes`.
- **Backups (required):** storage may have no redundancy. Keep master key and database backups **separate**—never store the master key with a database backup. Either use `--export-vault` with a separate recovery key, or take a SQLite backup:
  ```bash
  umask 077
  docker exec akc sqlite3 /data/akc.db ".backup '/data/backup-$(date +%Y%m%d-%H%M%S).db'"
  docker exec akc chmod 600 "/data/backup-....db"
  ```
  Then copy the backup file off-box; ensure the copied artifact stays mode `600`. Do not copy `akc.db` while the server is running—the WAL may be missing recent changes.
- **Restore (test this before you need it):**
  1. Stop the container: `docker stop akc`.
  2. Move aside **the old database and both sidecars** (`akc.db`, `akc.db-wal`, `akc.db-shm`) so no stale WAL can be replayed over the backup.
  3. Install the backup as `/data/akc.db` with mode `600`/owner `99:100`, and make sure **no** `akc.db-wal` or `akc.db-shm` remains beside it.
  4. Start the container with the matching master key in `/keys/master.key`, then verify with `akc --status` and `akc --list`.
  A DB-only restore without `kdf_salt`/`wrapped_dek` fails closed; a stale WAL beside a replaced DB can return inconsistent old/new state, which is why both sidecars must be removed.
- **Logs:** `docker logs akc` shows startup/errors; secrets and tokens are never logged.
- **Healthcheck:** `GET /v1/healthz` queries the schema tables (`meta`, `secrets`) and returns 503 if the database is unavailable. Docker health uses `--no-check-certificate` over localhost and is **DB liveness only**, not a TLS certificate check; monitor certificate expiry separately (`openssl x509 -enddate -noout -in /data/tls/cert.pem`).
- **Upgrade:** back up first (schema migrations are automatic and may drop legacy tables; keep a pre-upgrade copy if you may need to roll back to an older binary). Rebuild/pull a new image, then stop the old container and start the new one against the same `/data` and `/keys`. Schema version is checked at startup; newer schema versions are refused, and partial database metadata fails closed.
- **Tokens:** the token file accepts one bearer token per line; blank lines and lines starting with `#` are ignored. A one-line file is backward compatible. Send `SIGHUP` (`docker kill -s HUP akc`) after editing the file to reload hashes without restarting connections; clients whose token was removed immediately fail `unauthorized`. Give each device its own token so revoking one lost laptop does not lock out every other device. A token grants full vault access: list, read, overwrite, and delete every secret—there is no per-agent isolation or scoping.
- **Certificates:** replace `/data/tls/cert.pem`/`key.pem` before expiry and restart; update clients if the CA changes.
- **Availability:** the service is a single source of truth. If the server host is down, every `akc` call fails with a clear unreachable error (closed port is immediate; a blackholed host takes the 15 s timeout). Agents cannot fetch secrets until it is back.

### API

All secret endpoints require `Authorization: Bearer <token>` and speak JSON. Authentication is checked before request bodies are parsed, and all errors (including malformed JSON / wrong content type / body too large) are `{"error":"message"}` with a matching HTTP status. Maximum body size is 1 MiB.

| Method | Path | Body / response |
|---|---|---|
| `GET` | `/v1/healthz` | `{"status":"ok","version":"6.0.0"}` or `503` if DB schema/query unhealthy (unauthenticated) |
| `GET` | `/v1/status` | `{"status","version","secrets","database"}` |
| `GET` | `/v1/secrets` | `{"names":["..."]}` |
| `GET` | `/v1/secrets/{name}` | `{"name":"...","value":"..."}`; `404` when missing |
| `PUT` | `/v1/secrets/{name}` | `{"value":"..."}`; `204` on success |
| `POST` | `/v1/delete` | `{"names":["..."]}`; atomic, `204` or `404` |

## Security notes

- **Threat model:** protects secrets at rest if the database or a backup leaks without the master key, and authenticates clients on the LAN with a bearer token over TLS. Anyone who can read the master key or run code as the server process can read the secrets. Same-user malware and a compromised server are out of scope. Any agent/config holding a token can enumerate, read, overwrite, and delete every secret—treat a stolen client config as a whole-vault compromise until that token is removed and reloaded.
- **TLS:** non-loopback plaintext serving is refused; non-loopback `http://` client URLs are refused. Loopback HTTP is allowed for local development with a warning. Bind the published port to your LAN address; do not port-forward the service to the internet. For remote agents, use a VPN/Tailscale with TLS.
- **Master key:** use at least 32 random bytes (`openssl rand -hex 32`). A short key gets a startup warning. It must stay out of the repository and out of database backups. Only its trailing newline is stripped when read, so meaningful spaces survive.
- **Database metadata:** encryption protects names/values; schema, row count, timestamps, revisions, and ciphertext lengths are not hidden. Do not treat the file as uniformly opaque ciphertext.
- **`--update` trust model:** `--update` verifies SHA-256 checksums downloaded from the same GitHub release/repository. That protects against transit corruption, not a compromised GitHub account or release; there is no offline signing key yet. Treat GitHub account security as part of your trust boundary.
- **No off-box backup automation is built in;** use `--export-vault` + your own cron/rsync as shown above.
- **Schema/audit:** database schema is versioned and checked at startup; there is no read API for audit history and deleted values are not retained in a history table.

## Installation

Download a client binary from the [GitHub releases page](https://github.com/ataidecarlos/akc/releases) and put it on `PATH`; `akc --update` installs newer versions from the same page.

| Asset | Platform |
|---|---|
| `akc-windows-x86_64.exe` | Windows x64 |
| `akc-windows-aarch64.exe` | Windows ARM64 |
| `akc-linux-x86_64` | Linux x86_64 (static, musl) |
| `akc-linux-aarch64` | Linux ARM64 (static, musl) |
| `akc-macos-aarch64` | macOS Apple Silicon |

Build from source:

```bash
cargo build --release --locked
# Binary: target/release/akc (target\release\akc.exe on Windows)
```

## Development

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
./test/test.sh        # Linux/macOS end-to-end suite (includes TLS when openssl exists)
./test/test.ps1       # Windows end-to-end suite
```

## Compatibility

- Database schema version 2 removes the legacy `secret_history` table (and its stored ciphertext) on first opening a v1 database; v1 databases are migrated automatically and fail closed if key metadata/schema version is missing.
- `akc --import-vault` reads legacy single-file vaults written by akc 1.x–5.x (including the headerless v1 format) and imports atomically into a fresh database.
- `akc --export-vault` writes the same legacy encrypted container format under a recovery key, restorable with `--import-vault`.
- The old local-vault commands (`--init`, `--rotate`, `--password`, `--keychain`, `--new-password`, `--new-key-file`) are removed in 6.0. Use `--import-vault`, `--export-vault`, and `--rekey` instead.
- The API bulk-delete route is `/v1/delete` (previously `/v1/secrets/delete`, which shadowed a secret named `delete`). `--set` accepts no inline value; use stdin.
