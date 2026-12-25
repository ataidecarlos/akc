# akc

**A minimal secret store for AI agents and humans.** One tiny CLI, one local service, zero ceremony once configured.

`akc` keeps secrets in an encrypted SQLite database on a machine you own and serves them over HTTPS. Clients never hold vault files or master keys—they only need a server URL and a bearer token. Agents call four verbs; humans rarely need to think about it.

- **Agent-first:** `akc NAME`, `printf '%s' "$VALUE" | akc NAME --set`, `akc --list`, `akc NAME --delete --yes`.
- **Encrypted at rest:** secret names and values are encrypted with AES-256-GCM under a data key wrapped by a master key kept outside the database. A stolen database or backup is ciphertext.
- **Single source of truth:** SQLite with WAL and transactional writes; no file sync conflicts.
- **Small surface:** one Rust binary, two roles (`akc` client and `akc --serve` server), one container image.
- **No accounts, no prompts for agents:** deterministic output, JSON reads *and* JSON errors with `--json`, and clear failures when the server is unreachable or the token is wrong.

## Why akc?

Password managers (Bitwarden CLI, 1Password CLI) are built around personal vaults, accounts, and interactive sessions. SOPS/age and `.env` files solve encryption at rest but leave file sync, permissions, and multi-agent concurrency to you. Cloud secret managers (Doppler, Infisical, etc.) require an account and a network dependency outside your control.

akc occupies a narrower niche: a **single self-hosted LAN service** for a small set of secrets managed mostly by agents—no SaaS account, no interactive unlock for agents, no client-side vault file, and a tiny CLI an `AGENTS.md` paragraph can teach.

```text
$ akc --status
akc server
  url       https://secrets.example:8787
  status    ok
  version   6.0.0
  secrets   3
  database  ok

$ printf '%s' "$NEW_TOKEN" | akc GITHUB_PAT --set
$ akc GITHUB_PAT          # prints the value only
```

## Quick start

The server is a Linux container. Use generic placeholders below and substitute your own host/paths.

### 1. Prepare the server files

Keep the **master key outside the database directory**. The image's default command reads the database/token/TLS from `/data` and the master key from `/keys/master.key`.

```bash
export AKC_HOST=secrets.example:8787          # host:port clients will use
export AKC_DIR=/srv/akc/data                  # database, token, TLS cert/key
export AKC_KEY_DIR=/srv/akc/keys              # master key ONLY
export AKC_NAME=secrets.example               # certificate CN / DNS SAN

mkdir -p "$AKC_DIR/tls" "$AKC_KEY_DIR"
chmod 700 "$AKC_DIR" "$AKC_DIR/tls" "$AKC_KEY_DIR"

# Master key (never commit or back up beside the database)
openssl rand -hex 32 > "$AKC_KEY_DIR/master.key"
chmod 600 "$AKC_KEY_DIR/master.key"

# Client bearer token
openssl rand -hex 32 > "$AKC_DIR/token"
chmod 600 "$AKC_DIR/token"

# Private CA + server certificate with SANs for the host/IP clients use
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$AKC_DIR/tls/ca.key" -out "$AKC_DIR/tls/ca.pem" \
  -days 3650 -subj "/CN=akc CA"
openssl req -newkey rsa:2048 -nodes \
  -keyout "$AKC_DIR/tls/key.pem" -out "$AKC_DIR/tls/req.csr" \
  -subj "/CN=$AKC_NAME"
printf 'subjectAltName=DNS:%s,IP:127.0.0.1\n' "${AKC_NAME%%:*}" > "$AKC_DIR/tls/ext.cnf"
openssl x509 -req -in "$AKC_DIR/tls/req.csr" \
  -CA "$AKC_DIR/tls/ca.pem" -CAkey "$AKC_DIR/tls/ca.key" -CAcreateserial \
  -out "$AKC_DIR/tls/cert.pem" -days 3650 -extfile "$AKC_DIR/tls/ext.cnf"
rm -f "$AKC_DIR/tls/req.csr" "$AKC_DIR/tls/ext.cnf" "$AKC_DIR/tls/ca.srl"
chmod 600 "$AKC_DIR/tls/ca.key" "$AKC_DIR/tls/key.pem"
chmod 644 "$AKC_DIR/tls/ca.pem" "$AKC_DIR/tls/cert.pem"

# The container runs as uid 99 / gid 100.
chown -R 99:100 "$AKC_DIR" "$AKC_KEY_DIR"
```

Certificate expiry is your responsibility: monitor `openssl x509 -enddate -noout -in "$AKC_DIR/tls/cert.pem"` and renew before it expires, then restart clients/containers with the new cert.

### 2. Run the server

Use the published image (once a release tag has been pushed) or build locally:

```bash
# Option A: build from a clone of this repo
git clone https://github.com/ataidecarlos/akc.git
cd akc && docker build -t akc:6.0.0 .

# Option B: pull a published image (tags published by .github/workflows/docker.yml)
# docker pull ghcr.io/ataidecarlos/akc:latest

docker run -d --name akc --restart=unless-stopped \
  -p "$AKC_HOST:8787" \
  -v "$AKC_DIR:/data" \
  -v "$AKC_KEY_DIR:/keys" \
  akc:6.0.0
```

The container command defaults to:

```text
akc --serve --db /data/akc.db --key-file /keys/master.key \
  --token-file /data/token --listen 0.0.0.0:8787 \
  --tls-cert /data/tls/cert.pem --tls-key /data/tls/key.pem
```

Plain HTTP is only allowed on loopback; the server refuses to listen on a non-loopback address without TLS.

### 3. Configure a client

Copy `ca.pem` from the server to the client (mode `644`), then create the client config (mode `600`):

```bash
mkdir -p ~/.config/akc
cp ca.pem ~/.config/akc/ca.pem
chmod 644 ~/.config/akc/ca.pem
cat > ~/.config/akc/config <<'EOF'
server_url = https://secrets.example:8787
token = <service token from /srv/akc/data/token>
ca_cert = ~/.config/akc/ca.pem
EOF
chmod 600 ~/.config/akc/config
akc --status
```

Windows uses `%APPDATA%\akc\config`; `AKC_CONFIG_DIR` relocates the directory. `--server`, `--token`, `--ca-cert`, and `AKC_SERVER_URL`, `AKC_TOKEN`, `AKC_CA_CERT` override the config. Prefer the config file for the token—`--token` is visible in process arguments. Config comments must be on their own line; inline `#` comments are not supported. Old local `keychain` / `key_file` / `sync_url` settings are rejected with migration instructions.

On Unix, akc warns when the config, key file, token file, or TLS private key is readable by other users; fix with `chmod 600`.

### 4. Tell an agent

Add one paragraph to `AGENTS.md`:

```markdown
Secrets live in akc; the config file supplies the server URL and token.
Read with `akc NAME` (never echo values into chat/logs/commits), or `akc NAME --json` to parse.
Store only through stdin: `printf '%s' "$VALUE" | akc NAME --set`.
List with `akc --list --json`; delete with `akc NAME --delete --yes`.
Never put `--set` before the name or pass a secret in argv.
Check the exit code; with `--json` runtime errors are JSON on stderr. Stop on non-zero exit.
```

## Usage

| Command | What it does |
|---|---|
| `akc NAME...` | Print the value of each name, one per line. All names resolve before anything is printed. |
| `printf '%s' "$VALUE" \| akc NAME --set` | Store or overwrite `NAME` from stdin (hidden prompt on a terminal; otherwise reads to EOF). Surrounding whitespace is trimmed; blank values are rejected. |
| `akc NAME --set=VALUE` | Store a literal value. The `=` is required; `akc NAME --set VALUE` is rejected rather than risk storing under the wrong name. Use stdin for secrets in scripts. |
| `akc --list [NAME...]` | List secret names, or only the named secrets that exist. |
| `akc NAME... --delete` | Remove one or more secrets atomically. Prompts only on a terminal; non-TTY runs proceed without prompting; `--yes` skips. Aliases: `--drop`, `--remove`, `--rm`. |
| `akc --status` | Show server status: URL, version, secret count, database health. |
| `akc --json` | JSON output for `get`, `--list`, `--status`, `--set`, `--delete`; runtime errors are `{"error":"..."}` on stderr. Clap usage errors remain normal CLI text with exit 2. |
| `akc --update` | Check for and install a newer client binary from GitHub Releases. |

Values are always trimmed before storage, and an empty value is rejected. Secret names must be non-empty, must not be `.` or `..`, and must not contain NUL bytes. Names with spaces, `/`, or Unicode are supported. Concurrent writes are **last-writer-wins** and do not report conflicts; coordinate writers if that matters.

### Admin commands

```bash
# Import a legacy akc 1.x–5.x vault into a FRESH database (atomic; refuses non-empty DB)
akc --import-vault old.akc --db /path/akc.db \
  --key-file /path/new-master.key [--vault-key-file /path/old.key] \
  [--json]

# Re-wrap the database data key under a new master key (stop the server first)
akc --rekey --db /path/akc.db \
  --key-file /path/old-master.key --new-key-file /path/new-master.key [--json]
# Then replace the server's master key file with the new one and restart.
```

The old vault key defaults to `--key-file`; pass `--vault-key-file` when the old vault password differs from the new database master key. `--rekey` only changes the key that wraps the data key; replace the old key file for the server afterwards and restart. Backups made before a rekey still need the old key.

## Server operations

- **Data:** `/data/akc.db` (SQLite, WAL mode) plus `-wal`/`-shm` sidecars. **Master key:** `/keys/master.key`, mounted separately by default.
- **Delete semantics:** there is no history table. `--delete` removes the current secret row, and SQLite runs with `secure_delete=ON` plus a WAL truncate checkpoint after writes. Backups or snapshots made before the delete still contain the old ciphertext until replaced.
- **Backups (required):** Unraid/disk storage may have no redundancy. Keep master key and database backups **separate**—never store the master key with the database backup.
  - Safe live backup (image includes `sqlite3`):
    ```bash
    docker exec akc sqlite3 /data/akc.db ".backup '/data/backup-$(date +%Y%m%d-%H%M%S).db'"
    ```
    Then copy the backup file off-box. Do not copy `akc.db` while the server is running: the WAL may be missing recent changes. If you stop the container first, copy `akc.db` together with `-wal` and `-shm`.
  - **Restore:** put the backed-up `akc.db` in `/data/akc.db` with the matching master key in `/keys/master.key`, start the server, and verify with `akc --status` and `akc --list`. Restoring only `akc.db` without the key metadata fails closed; a missing `kdf_salt`/`wrapped_dek` is an error, not an empty vault.
  - Back up `/keys/master.key` separately (e.g. a password manager or offline key escrow). Losing it makes the database and every backup unreadable.
- **Logs:** `docker logs akc` shows startup/errors; secrets and tokens are never logged.
- **Healthcheck:** `GET /v1/healthz` runs a database query and returns 503 if the DB is unavailable.
- **Upgrade:** rebuild/pull a new image, stop the old container, start the new one against the same `/data` and `/keys`. Schema migrations run at startup; newer schema versions are refused, and partial database metadata fails closed.
- **Token rotation:** replace `/data/token` (`chown 99:100`/`chmod 600` as your host mapping requires), restart the container, and update every client config. Clients with the old token get `unauthorized`.
- **Certificates:** replace `/data/tls/cert.pem`/`key.pem` before expiry and restart; update clients if the CA changes.
- **Availability:** the service is a single source of truth. If the server host is down, every `akc` call fails with a clear unreachable error; agents cannot fetch secrets until it is back.

### API

All secret endpoints require `Authorization: Bearer <token>` and speak JSON. Authentication is checked before request bodies are parsed, and all errors (including malformed JSON / wrong content type / body too large) are `{"error":"message"}` with a matching HTTP status. Maximum body size is 1 MiB.

| Method | Path | Body / response |
|---|---|---|
| `GET` | `/v1/healthz` | `{"status":"ok","version":"6.0.0"}` or `503` if DB unhealthy (unauthenticated) |
| `GET` | `/v1/status` | `{"status","version","secrets","database"}` |
| `GET` | `/v1/secrets` | `{"names":["..."]}` |
| `GET` | `/v1/secrets/{name}` | `{"name":"...","value":"..."}`; `404` when missing |
| `PUT` | `/v1/secrets/{name}` | `{"value":"..."}`; `204` on success |
| `POST` | `/v1/delete` | `{"names":["..."]}`; atomic, `204` or `404` |

## Security notes

- **Threat model:** protects secrets at rest if the database or a backup leaks, and authenticates clients on the LAN with a bearer token over TLS. Anyone who can read the master key or run code as the server process can read the secrets. Same-user malware and a compromised server are out of scope.
- **TLS:** non-loopback plaintext serving is refused; non-loopback `http://` client URLs are refused. Loopback HTTP is allowed for local development with a warning. Bind the published port to your LAN address; do not port-forward the service to the internet. For remote agents, use a VPN/Tailscale with TLS.
- **Master key:** use at least 32 random bytes (`openssl rand -hex 32`). A short key gets a startup warning. It must stay out of the repository and out of database backups. Only its trailing newline is stripped when read, so meaningful spaces survive.
- **Token:** one service token today; keep the token file and client config mode `600` on Unix. Rotating requires restarting the server and updating clients.
- **`--update` trust model:** `--update` verifies SHA-256 checksums downloaded from the same GitHub release/repository. That protects against transit corruption, not a compromised GitHub account or release; there is no offline signing key yet. Treat GitHub account security as part of your trust boundary.
- **No off-box backup automation is built in yet;** use the backup procedure above.
- **Schema/audit:** database schema is versioned and checked at startup; there is no read API for audit history and deleted values are not retained in a history table.

## Installation

Download a client binary from the [GitHub releases page](https://github.com/ataidecarlos/akc/releases) and put it on `PATH`; `akc --update` installs newer versions from the same page. v6.0.0 must be published as a release/tag for the public assets to match this README.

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
- The old local-vault commands (`--init`, `--rotate`, `--password`, `--keychain`, `--new-password`, `--new-key-file`) are removed in 6.0. Use `--import-vault` and `--rekey` instead.
- The API bulk-delete route is `/v1/delete` (previously `/v1/secrets/delete`, which shadowed a secret named `delete`).
