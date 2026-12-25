# akc

**A minimal secret store for AI agents and humans.** One tiny CLI, one local service, zero ceremony once configured.

`akc` keeps secrets in an encrypted SQLite database on a machine you own and serves them over HTTPS. Clients never hold vault files or master keys—they only need a server URL and a bearer token. Agents call four verbs; humans rarely need to think about it.

- **Agent-first:** `akc NAME`, `akc NAME --set`, `akc --list`, `akc --delete NAME`.
- **Encrypted at rest:** secret names and values are encrypted with AES-256-GCM under a data key wrapped by a master key kept outside the database. A stolen database or backup is ciphertext.
- **Single source of truth:** SQLite with WAL and transactional writes; no file sync conflicts.
- **Small surface:** one Rust binary, two roles (`akc` client and `akc --serve` server), one container image.
- **No accounts, no prompts for agents:** agents get deterministic output, a distinct `--json` mode, and a clear error when the server is unreachable or the token is wrong.

## Quick start

### 1. Run the server

The server is a Linux container. It needs three files under `/data`:

| File | Purpose |
|---|---|
| `/data/master.key` | Master key; encrypts the wrapped data key. Keep a separate backup of this. |
| `/data/token` | Bearer token clients use. Generate with `openssl rand -hex 32`. |
| `/data/tls/cert.pem`, `/data/tls/key.pem` | Server certificate and private key. |

```bash
docker build -t akc .
docker run -d --name akc --restart=unless-stopped \
  -p 192.168.0.250:8787:8787 \
  -v /mnt/user/appdata/akc:/data \
  akc
```

The container defaults to `--serve --db /data/akc.db --key-file /data/master.key --token-file /data/token --listen 0.0.0.0:8787 --tls-cert /data/tls/cert.pem --tls-key /data/tls/key.pem`. Override the command to change ports or paths.

Generate a private CA and server certificate with SANs for the host/IP (for example `IP:192.168.0.250,DNS:unraid`), trust the CA on client machines, and pass it to clients via `ca_cert`.

### 2. Configure a client

Create `~/.config/akc/config` (Linux/macOS) or `%APPDATA%\akc\config` (Windows):

```ini
server_url = https://192.168.0.250:8787
token = <service token>
ca_cert = ~/.config/akc/ca.pem
```

`ca_cert` is optional for a publicly trusted certificate. `AKC_CONFIG_DIR` relocates the config directory. `--server`, `--token`, `--ca-cert`, and their `AKC_SERVER_URL`, `AKC_TOKEN`, `AKC_CA_CERT` environment variables override the file.

Older local `keychain` / `key_file` / `sync_url` settings are recognized and rejected with migration instructions.

### 3. Tell an agent

Add one paragraph to `AGENTS.md`:

```markdown
Secrets live in akc. Fetch a value with `akc NAME` (never echo it into chat or commits).
Store a value with `printf '%s' "$VALUE" | akc NAME --set` or `akc NAME --set "$VALUE"`.
List names with `akc --list`; remove one with `akc NAME --delete --yes`.
Use `--json` for machine-readable output. The config file supplies the server URL and token.
```

## Usage

| Command | What it does |
|---|---|
| `akc NAME...` | Print the value of each name, one per line. All names resolve before anything is printed. |
| `akc NAME --set [VALUE]` | Store or overwrite `NAME`. With no value, reads stdin (hidden prompt on a terminal). Surrounding whitespace is trimmed; blank values are rejected. |
| `akc --list [NAME...]` | List secret names, or only the named secrets that exist. |
| `akc NAME... --delete` | Remove one or more secrets atomically. Prompts only on a terminal; `--yes` skips. Aliases: `--drop`, `--remove`, `--rm`. |
| `akc --status` | Show server status: URL, version, secret count, database health. |
| `akc --json` | Machine-readable output for `get`, `--list`, and `--status`. |
| `akc --update` | Check for and install a newer client binary from GitHub Releases. |

Values are always passed to the server trimmed, and an empty value is rejected. Prefer the stdin form (`printf '%s' "$VALUE" | akc NAME --set`) so secrets stay out of shell history and process arguments.

## Server operations

- **Data:** `/data/akc.db` (SQLite, WAL mode) plus `-wal`/`-shm` sidecars. Back up all three together or use `sqlite3 akc.db ".backup backup.db"`.
- **History:** every set/delete appends to `secret_history` in the same transaction.
- **Backups:** there is no off-box backup built in yet. The database and the master key must be backed up separately—never store the master key with the database backup.
- **Logs:** `docker logs akc` shows startup and errors; secrets and tokens are never logged.
- **Healthcheck:** `GET /v1/healthz` (unauthenticated, returns status and version).
- **Upgrade:** rebuild/pull a new image, stop the old container, start the new one against the same `/data`.

### API

All secret endpoints require `Authorization: Bearer <token>` and speak JSON.

| Method | Path | Body / response |
|---|---|---|
| `GET` | `/v1/healthz` | `{"status":"ok","version":"6.0.0"}` |
| `GET` | `/v1/status` | `{"status","version","secrets","database"}` |
| `GET` | `/v1/secrets` | `{"names":["..."]}` |
| `GET` | `/v1/secrets/{name}` | `{"name":"...","value":"..."}`; `404` when missing |
| `PUT` | `/v1/secrets/{name}` | `{"value":"..."}`; `204` on success |
| `POST` | `/v1/secrets/delete` | `{"names":["..."]}`; atomic, `204` or `404` |

Errors are `{"error":"message"}` with a matching HTTP status.

## Migrating a local akc 5 vault

Import the old encrypted vault once; the service encrypts it under its own data key in SQLite:

```bash
akc --import-vault /path/to/old.akc --db /path/to/akc.db --key-file /path/to/master.key
```

The old master key can be reused as `/data/master.key`. Verify secrets with `akc --list` and `akc NAME` after import, then retire the old local config/keychain.

## Security notes

- **Threat model:** the service protects secrets at rest if the database or a backup leaks, and authenticates clients on the LAN with a bearer token over TLS. Anyone who can read the master key or run code as the server process can read the secrets.
- **TLS:** run with a private CA and pass `ca_cert` to clients. Bind to the LAN address only; do not port-forward the service to the internet. For remote agents, use a VPN/Tailscale rather than exposing it.
- **Master key:** keep it out of the repository and never store it beside a database backup. Only its trailing newline is stripped when read, so a key with meaningful spaces keeps them.
- **Token:** one service token today; keep the token file mode `0600`. Rotate by changing the file and restarting the container.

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

Docker image builds are in `.github/workflows/docker.yml` and push `linux/amd64` images to GHCR on version tags.

## Development

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
./test/test.sh        # Linux/macOS end-to-end suite
./test/test.ps1       # Windows end-to-end suite
```

## Compatibility

- The server database format is versioned; future migrations run at startup.
- `akc --import-vault` reads legacy single-file vaults written by akc 1.x–5.x (including the headerless v1 format).
- The old local-vault commands (`--init`, `--rotate`, `--password`, `--keychain`, `--new-password`, `--new-key-file`) are removed in 6.0.
