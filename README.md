# akc

[![CI](https://github.com/ataidecarlos/akc/actions/workflows/ci.yml/badge.svg)](https://github.com/ataidecarlos/akc/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**A minimal secret store for AI agents.** `akc` is short for **agent keychain**: one tiny CLI plus one self-hosted service you control. Setup takes a few minutes once (container, TLS, token, backup plan); after that agents just call the CLI.

Secrets live in an encrypted SQLite database on a machine you own and are served over HTTPS. Clients hold no vault files or master keys—only a server URL and bearer token. The core agent loop is four verbs:

```text
$ printf '%s' "$NEW_TOKEN" | akc GITHUB_PAT --set
$ akc GITHUB_PAT | <consumer>
$ akc --list --json
$ akc OLD_KEY --delete --yes
```

## Try it locally in 60 seconds

Get the binary onto `PATH` from the [releases page](https://github.com/ataidecarlos/akc/releases) (or run `cargo build --release --locked`; see Installation). Not a password manager: no UI, no accounts, no multi-user sharing. Loopback HTTP is allowed for local testing with a warning (expected here); real deployments require TLS.

```bash
umask 077
mkdir -p /tmp/akc-try && cd /tmp/akc-try
openssl rand -hex 32 > master.key && openssl rand -hex 32 > token
chmod 600 master.key token

akc --init-db --db akc.db --key-file master.key          # creates a new vault once
akc --serve --db akc.db --key-file master.key --token-file token \
  --listen 127.0.0.1:8787 >server.log 2>&1 &
echo $! > server.pid

printf 'server_url = http://127.0.0.1:8787\ntoken = %s\n' "$(cat token)" > config
chmod 600 config
export AKC_CONFIG_DIR=$PWD
for _ in $(seq 1 20); do akc --status >/dev/null 2>&1 && break; sleep 0.2; done
akc --status
printf '%s' 'hello' | akc GREETING --set
akc GREETING                                              # prints: hello
kill "$(cat server.pid)"
```

`--serve` never creates a missing, zero-byte, or mistyped database. Create one explicitly with `--init-db` (or `--import-vault`) so a mis-mounted volume or bad backup path fails closed instead of starting an empty vault.

## Why akc?

Password managers (Bitwarden CLI, 1Password CLI) are built around personal vaults, accounts, and interactive sessions. SOPS/age and `.env` files encrypt at rest but leave file sync, permissions, and multi-agent concurrency to you. Cloud secret managers require an account and a network dependency outside your control.

akc occupies a narrower niche: a **single self-hosted LAN service** for a small set of secrets managed mostly by agents—no SaaS account, no interactive unlock for agents, no client-side vault file, and a tiny CLI one `AGENTS.md` paragraph can teach.

### Properties

- **Encrypted at rest:** secret names are HMAC-indexed; names and values are AES-256-GCM encrypted under a data key wrapped by an out-of-band master key. Metadata (schema, timestamps, revisions, row count, ciphertext lengths) remains visible.
- **Single source of truth:** SQLite with WAL and transactional writes; no file sync conflicts.
- **Small surface:** one Rust binary (client and `--serve` server), one small Linux container.
- **No accounts or prompts for agents:** stdin-first writes, JSON reads and JSON errors, clear exit codes.

## Server quick start

The bootstrap script creates the master key, token, private CA, and SAN-correct server certificate with sane modes. Keep the credentials directory under a different mount/share than the data directory.

```bash
git clone https://github.com/ataidecarlos/akc.git
cd akc

export AKC_IMAGE=akc:6.0.2
docker build -t "$AKC_IMAGE" .
# Or use the published image:
# export AKC_IMAGE=ghcr.io/ataidecarlos/akc:latest
# docker pull "$AKC_IMAGE"

export AKC_HOST=secrets.example            # DNS name or IP literal clients use
export AKC_BIND_IP=192.168.1.10            # host IP Docker publishes on
export AKC_PORT=8787
export AKC_DIR=/srv/akc/data               # encrypted DB + public certs
export AKC_KEY_DIR=/srv/akc-keys           # master key, token, TLS/CA private keys

sudo -E ./scripts/setup-server.sh
```

Initialize the empty vault once, then run the container:

```bash
docker run --rm -v "$AKC_DIR:/data" -v "$AKC_KEY_DIR:/keys" "$AKC_IMAGE" \
  --init-db --db /data/akc.db --key-file /keys/master.key

docker run -d --name akc --restart=unless-stopped \
  -p "${AKC_BIND_IP}:${AKC_PORT}:8787" \
  -v "$AKC_DIR:/data" \
  -v "$AKC_KEY_DIR:/keys" \
  "$AKC_IMAGE"
```

The container defaults to:

```text
akc --serve --db /data/akc.db --key-file /keys/master.key \
  --token-file /keys/token --listen 0.0.0.0:8787 \
  --tls-cert /data/tls/cert.pem --tls-key /keys/tls/key.pem
```

Plain HTTP is only allowed on loopback; the server refuses to listen on a non-loopback address without TLS.

### Configure a client

The bootstrap script created `/srv/akc/data/tls/ca.pem` (public) and `/srv/akc-keys/token` (secret). Make a mode-600 config on the first client:

```bash
umask 077
mkdir -p ~/.config/akc
cp "$AKC_DIR/tls/ca.pem" ~/.config/akc/ca.pem
chmod 644 ~/.config/akc/ca.pem
TOKEN=$(cat "$AKC_KEY_DIR/token")
printf 'server_url = https://%s:%s\ntoken = %s\nca_cert = ~/.config/akc/ca.pem\n' \
  "$AKC_HOST" "$AKC_PORT" "$TOKEN" > ~/.config/akc/config
chmod 600 ~/.config/akc/config
akc --status
```

For another machine, copy `ca.pem` and one token over a secure channel into that machine's `~/.config/akc/`; Windows uses `%APPDATA%\akc\config`. `AKC_CONFIG_DIR` relocates the directory. `--server`, `--token`, `--ca-cert`, and `AKC_SERVER_URL`, `AKC_TOKEN`, `AKC_CA_CERT` override the config. Prefer the config file for the token—`--token` is visible in process arguments. Comments must be on their own line; inline `#` after whitespace is rejected (a `#` inside a value is literal). Duplicate settings are rejected. Old local `keychain` / `key_file` / `sync_url` settings are rejected with migration instructions.

On Unix, akc warns when the config, key file, token file, or TLS private key is readable by other users; fix with `chmod 600`. Warnings are suppressed under `--json` so stderr stays valid JSON.

## Usage

| Command | What it does |
|---|---|
| `akc NAME...` | Print the value of each name, one per line (each gets a trailing newline). All names resolve before anything is printed. |
| `akc --raw NAME` | Print exactly one secret with no trailing newline (exact bytes; cannot be combined with `--json` or multiple names). |
| `printf '%s' "$VALUE" \| akc NAME --set` | Store or overwrite `NAME` from stdin (hidden prompt on a terminal; otherwise reads to EOF—stdin must be closed). The value is stored exactly as received; empty input is rejected. Use `printf '%s'` so `echo`/newline does not become part of the secret. Silent on success in text mode; use `--json` for confirmation. |
| `akc --list [NAME...]` | List secret names, or only the named secrets that exist. Missing filter names are omitted silently. |
| `akc NAME... --delete` | Remove one or more secrets atomically. Requires `--yes` when stdin is not a terminal; on a terminal it prompts `[y/N]` and a declined prompt exits 0. Aliases: `--drop`, `--remove`, `--rm`. |
| `akc --status` | Show server URL, server version, client version, secret count, and database health. A version mismatch warns in text mode. |
| `akc --json` | JSON output for all client verbs. Get → `{"NAME":"value"}` (exact bytes); list → `["NAME"]`; status → `{status,version,client_version,secrets,database}`; set → `{"status":"ok","name":"NAME"}`; delete → `{"status":"ok","names":[...]}`. Success JSON is pretty-printed; runtime/config/missing-option errors exit 1 with compact `{"error":"..."}` on stderr; CLI argument/validation errors (clap errors, bad names, empty stdin, non-TTY delete without `--yes`) exit 2 with compact JSON on stderr when `--json` is present. |
| `akc --update` | Check for and install a newer client binary from GitHub Releases (`--json` is rejected). |

Values are stored exactly as received (no trimming); empty input is rejected. Plain `akc NAME` appends a newline and cannot represent multi-line values unambiguously—use `akc --json NAME` field extraction or `akc --raw NAME` for exact bytes. Secret names must be 1–256 bytes, non-empty, not `.` or `..`, and contain no control characters (space, `/`, and Unicode are supported). For names starting with `-`, put flags before `--` (e.g. `akc --json -- -weird` or `akc --set --json -- -weird`). `akc --list NAME` omits missing names silently; inspect the output or use `akc NAME` to test existence. Client HTTP timeout is 15 seconds; `--set` reading stdin waits for EOF with no timeout. Concurrent writes are **last-writer-wins** and do not report conflicts. On Unix, warnings are suppressed under `--json` (including admin commands) so stderr stays valid JSON.

## Give this to an agent

```markdown
Secrets live in akc; the config is `$AKC_CONFIG_DIR/config` (default `~/.config/akc/config` on
Unix, `%APPDATA%\akc\config` on Windows) with server_url, token, and optional ca_cert.
Consume without retaining: `akc NAME | <consumer>` or redirect to a pipe/file; never echo
into chat, logs, or commits. For exact bytes use `akc --json NAME` (extract the field) or
`akc --raw NAME` (no trailing newline); plain `akc NAME` appends a newline.
Write only through closed stdin (must reach EOF; no stdin timeout): `printf '%s' "$VALUE" | akc NAME --set`.
Values are stored exactly (whitespace preserved; empty stdin rejected).
List names: `akc --list --json` (missing filtered names are omitted silently); delete:
`akc NAME --delete --yes` (deleting a missing name fails; batch is atomic).
For names starting with `-`, put flags before `--`: `akc --set --json -- -weird`.
Exit 2 = CLI argument/validation error; exit 1 = config, missing option, or runtime/server
error. With --json, errors on stderr are compact {"error":"..."} (success JSON is
pretty-printed). TLS trust failures name `ca_cert`; 15s is the HTTP timeout. JSON shapes: get
{"NAME":"value"}, list ["NAME"], status {status,version,client_version,secrets,database},
set/delete {"status":"ok",...}. Key order is not significant. Stop on any non-zero exit.
```

### Admin commands

```bash
# Create an empty database once (fails if the path exists)
akc --init-db --db /path/akc.db --key-file /path/master.key [--json]

# Import a legacy akc 1.x–5.x vault into a FRESH database (atomic; fails if DB path exists)
akc --import-vault old.akc --db /path/akc.db \
  --key-file /path/new-master.key [--vault-key-file /path/old.key] [--json]

# Export every secret to a portable encrypted vault. --vault-key-file is REQUIRED
# and must differ from the database master key. Snapshot-consistent against a live server;
# refuses output paths colliding with the DB/sidecars/keys and writes via atomic temp file.
akc --export-vault /path/backup.akc --db /path/akc.db \
  --key-file /path/master.key --vault-key-file /path/recovery.key [--json]

# Re-wrap the database data key under a new master key (stop the server first)
akc --rekey --db /path/akc.db \
  --key-file /path/old-master.key --new-key-file /path/new-master.key [--json]
```

For `--import-vault`, the old vault key defaults to `--key-file`; pass `--vault-key-file` when it differs. For `--export-vault`, the recovery key must be provided explicitly and must not equal the master key. `--rekey` only changes the key wrapping the data key (it refuses if the new key equals the current key); it tightens `--new-key-file` to mode `600` on Unix but does not install it. It does not rotate the data key, so anyone with the old master key plus a pre-rekey database snapshot can still decrypt that snapshot—treat a leaked master key as requiring a new vault/export migration. Generate the new key securely, run rekey with the server stopped (the advisory lock refuses a live server), install the new key with mode `600` readable by the server user (UID `99:100` in the default container), verify startup, then remove the old key. Backups made before a rekey still need the old key.

Off-box export backup (safe while the server is running):

```bash
# Keep the recovery key on a different machine/medium from this backup.
umask 077
akc --export-vault "/backups/akc-$(date +%F).akc" --db /srv/akc/data/akc.db \
  --key-file /srv/akc-keys/master.key --vault-key-file /root/akc-recovery.key
rsync -a /backups/ /offsite/akc/
```

## Server operations

- **Layout:** `/data` holds `akc.db` (plus WAL/SHM sidecars) and public certificates (`tls/ca.pem`, `tls/cert.pem`). `/keys` holds `master.key`, `token`, and the private keys (`tls/ca.key`, `tls/key.pem`). Snapshots of `/data` therefore contain only the encrypted database and public certs; a snapshot of a parent directory containing both `/data` and `/keys` still captures everything. Keep `/keys` on a different backup set/share, and never store the master key with a database backup.
- **Delete semantics:** there is no history table. `--delete` removes the current row; deletes and overwrites run with `secure_delete=ON` plus a truncating WAL checkpoint to purge replaced ciphertext. Fresh inserts do not force a per-write checkpoint. Backups or snapshots made before a delete still contain old ciphertext until replaced; non-TTY deletion requires `--yes`.
- **Backups (required):** storage may have no redundancy.
  - Preferred: `--export-vault` with a separately held recovery key (shown above).
  - Raw SQLite copy: use `sqlite3` on a host that can see the database (the container image intentionally has no `sqlite3` CLI), or stop the server before copying `akc.db` and its sidecars. Do not copy `akc.db` alone while the server is running—the WAL may be missing recent changes.
    ```bash
    umask 077
    sqlite3 /srv/akc/data/akc.db ".backup '/backups/akc-$(date +%F).db'"
    rsync -a /backups/ /offsite/akc/
    ```
- **Restore (test this before you need it):**
  1. Stop the container: `docker stop akc`.
  2. Move aside **the old database and both sidecars** (`akc.db`, `akc.db-wal`, `akc.db-shm`) so no stale WAL can be replayed over the backup.
  3. Install the backup as `/data/akc.db` with mode `600` and owner `99:100`, and make sure **no** `akc.db-wal` or `akc.db-shm` remains beside it.
  4. Put the matching master key at `/keys/master.key`.
  5. Start the container and verify with `akc --status` and `akc --list`.
  - A DB-only restore without `kdf_salt`/`wrapped_dek` fails closed; a missing, zero-byte, or unrelated database file is refused instead of initialized empty.
  - **Total host loss:** restore the backed-up database as `/data/akc.db` **and its matching master key** as `/keys/master.key` first; the bootstrap script refuses to mint a new master key next to an existing database. Then rerun `sudo -E ./scripts/setup-server.sh` to regenerate missing `/keys/token` and TLS materials (it regenerates CA/server cert pairs when either half is missing); update each client's config token and, if the CA changed, copy the new `/data/tls/ca.pem` to clients. Start the container.
  - **No master key, only an export:** `akc --import-vault backup.akc --db /data/akc.db --key-file /keys/master.key --vault-key-file recovery.key` creates a fresh database from the export; then start the server.
- **Logs:** `docker logs akc` shows startup/errors and schema migration notices; secrets and tokens are never logged.
- **Healthcheck:** `GET /v1/healthz` queries the schema tables (`meta`, `secrets`) and returns 503 if the database is unavailable; `--status` is the same schema/row-access liveness check, not full integrity or decryption verification. Docker health uses `--no-check-certificate` over localhost and is **DB liveness only**; monitor certificate expiry separately (`openssl x509 -enddate -noout -in /data/tls/cert.pem`).
- **Upgrade:** back up first. Rebuild or pull the new image, stop the old container, and start it against the same `/data` and `/keys`. Schema version is checked at startup; newer versions are refused and partial metadata fails closed. v1 databases migrate to v2 only after the master key is verified, and the migration prints how many legacy history rows it removed. `--serve` holds an advisory lock on `<db>.lock`; `--rekey` takes the same lock and refuses to run while the server is up.
  - Upgrading from 6.0.0 to 6.0.1: move `/data/token` to `/keys/token`, `/data/tls/key.pem` to `/keys/tls/key.pem`, and `/data/tls/ca.key` to `/keys/tls/ca.key` before starting the new container (the default paths changed so `/data` snapshots no longer contain credentials). Existing databases need no re-init.
- **Tokens:** the token file accepts one bearer token per line; blank lines and `#` comments are ignored. Send `SIGHUP` (`docker kill -s HUP akc`) after editing to reload hashes without restarting connections; removed tokens immediately fail `unauthorized`. An empty or comment-only token file reloaded with `SIGHUP` revokes **all** clients; a missing/unreadable token file keeps the previous tokens and logs a warning. File-permission and short-token (<32 chars) warnings are emitted on startup and every reload; `--serve --token` also warns that argv is visible in `ps`. Give each device its own token. A token grants full vault access: list, read, overwrite, and delete every secret—there is no per-agent isolation or scoping.
- **Certificates:** replace `/data/tls/cert.pem` and `/keys/tls/key.pem` before expiry and restart; update clients if the CA (`/data/tls/ca.pem`) changes.
- **Availability:** the service is a single source of truth. If the server host is down, every `akc` call fails with a clear unreachable error (closed port is immediate; a blackholed host takes the 15 s timeout). All database operations serialize behind one in-process mutex, so a slow/stalled disk stalls concurrent requests including health checks; the release profile uses `panic = "abort"`, so let the container restart policy (`unless-stopped`) bring it back if needed.

### API

All secret endpoints require `Authorization: Bearer <token>` and speak JSON. Authentication is checked before request bodies are parsed. Errors are `{"error":"message"}` with a matching HTTP status, including malformed JSON, wrong content type, oversized bodies (1 MiB max), unknown routes (`404`), and wrong methods (`405`).

| Method | Path | Body / response |
|---|---|---|
| `GET` | `/v1/healthz` | `{"status":"ok","version":"6.0.2"}` or `503` if DB schema/query unhealthy (unauthenticated) |
| `GET` | `/v1/status` | `{"status","version","secrets","database"}` |
| `GET` | `/v1/secrets` | `{"names":["..."]}` |
| `GET` | `/v1/secrets/{name}` | `{"name":"...","value":"..."}`; `404` when missing |
| `PUT` | `/v1/secrets/{name}` | `{"value":"..."}`; `204` on success |
| `POST` | `/v1/delete` | `{"names":["..."]}`; atomic, `204` or `404` |

## Security notes

- **Threat model:** protects secrets at rest if the database or a backup leaks without the master key, and authenticates clients on the LAN with a bearer token over TLS. Anyone who can read the master key, `/keys`, or run code as the server process can read the secrets. Same-user malware and a compromised server are out of scope. Any agent/config holding a token can enumerate, read, overwrite, and delete every secret—treat a stolen client config as a whole-vault compromise until that token is removed and reloaded.
- **TLS:** non-loopback plaintext serving is refused; non-loopback `http://` client URLs are refused. Loopback HTTP is allowed for local development with a warning. Bind the published port to your LAN address; do not port-forward the service to the internet. For remote agents, use a VPN/Tailscale with TLS.
- **Master key:** a text file containing 64 hex characters, e.g. `openssl rand -hex 32 > master.key`. Raw binary files are rejected with a hint. A short key warns at startup. Keep it out of the repository, `/data`, and database backups. Only its trailing newline is stripped when read, so meaningful spaces survive.
- **`/keys` is sensitive:** it holds the master key, bearer token, CA private key, and server TLS key. Treat its backups as live credentials; storing them next to `/data` snapshots defeats the separation.
- **Database metadata:** encryption protects names/values; schema, row count, timestamps, revisions, and ciphertext lengths are not hidden.
- **`--update` trust model:** `--update` verifies SHA-256 checksums downloaded from the same GitHub release/repository. That protects against transit corruption, not a compromised GitHub account or release; there is no offline signing key yet.
- **No off-box backup automation is built in;** use `--export-vault` plus your own cron/rsync as shown above.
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

- Database schema version 2 removes the legacy `secret_history` table (and its stored ciphertext) on first opening a v1 database; v1 databases migrate automatically after the master key is verified, and fail closed if key metadata/schema version is missing.
- `akc --import-vault` reads legacy single-file vaults written by akc 1.x–5.x (including the headerless v1 format) and imports atomically into a fresh database path.
- `akc --export-vault` writes the same legacy encrypted container format under an explicit recovery key, restorable with `--import-vault`.
- Database open/init is fail-closed: `--serve`, `--export-vault`, and `--rekey` only open existing initialized databases; `--init-db` and `--import-vault` only create new paths.
- The old local-vault commands (`--init`, `--rotate`, `--password`, `--keychain`, `--new-password`, `--new-key-file`) are removed in 6.0. Use `--init-db`, `--import-vault`, `--export-vault`, and `--rekey` instead.
- The API bulk-delete route is `/v1/delete` (previously `/v1/secrets/delete`, which shadowed a secret named `delete`). `--set` accepts no inline value; use stdin.
