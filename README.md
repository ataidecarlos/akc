# akc

[![CI](https://github.com/ataidecarlos/akc/actions/workflows/ci.yml/badge.svg)](https://github.com/ataidecarlos/akc/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

`akc` is a local secret store for one person and their AI agents: one password opens a vault on your computer, and each agent gets its own limited grant instead of your password. It needs no server or account.

**Status:** preview (`7.0.0-preview.1`). The design has not been reviewed from outside. Do not keep your only copy of an important secret here yet.

## Install

Download the file for your computer from the [releases page](https://github.com/ataidecarlos/akc/releases) and put it on `PATH`:

| Asset | Platform |
|---|---|
| `akc-windows-x86_64.exe` | Windows x64 |
| `akc-windows-aarch64.exe` | Windows ARM64 |
| `akc-linux-x86_64` | Linux x64 (static) |
| `akc-linux-aarch64` | Linux ARM64 (static) |
| `akc-macos-aarch64` | macOS (Apple Silicon) |

**Limit:** Each computer has its own vault; there is no sync yet.

Preview 1 is not signed with a minisign key. To check a download, compare its SHA-256 with `checksums.txt` and run:

```text
gh attestation verify FILE --repo ataidecarlos/akc
```

A build without release keys refuses `akc update`; get the next preview from the releases page. Later releases are signed, and `akc update` checks the minisign (Ed25519) signature of `checksums.txt` against the public keys in `src/release_keys.rs`; the signed comment names the version, so an old release cannot be offered as a new one. A preview is not offered by `akc update`.

On macOS, a file downloaded with a browser is blocked because it is not signed by Apple. Download with `curl -LO`, or run `xattr -d com.apple.quarantine akc-macos-aarch64`, then `chmod +x akc-macos-aarch64`.

`akc update --check` tells you whether a newer release exists, and `akc update` installs it after checking the signature. `akc --update` keeps the old options.

## First minute

```text
akc init
akc set GITHUB_TOKEN
```

Put a `.akc.toml` in the folder that needs the secret (it holds names, never values):

```toml
project = "default"

[env]
GITHUB_TOKEN = "GITHUB_TOKEN"
```

Then allow this folder and run a program with the secret in its environment:

```text
akc approve
akc run -- node -e "console.log(process.env.GITHUB_TOKEN ? 'ready' : 'missing')"
```

It prints `ready`.

`akc status` shows what is open; `akc lock` ends every approval now. Approvals last 8 hours and end at `akc lock`, sign-out or restart.

## Agents and grants

A grant is a separate key for one agent and one project, with an optional expiry and optional write access. It never contains your password or vault key.

```text
akc grant agent-1 --project default --expires 7d
akc grants
AKC_GRANT=agent-1 akc get GITHUB_TOKEN
akc revoke agent-1
```

While a project is approved, an agent in an allowed folder can use it without asking you. A new folder is allowed once by you with `akc approve`, and `akc folders` lists or removes those permissions. `akc activity` shows who used which secret and when.

## Backups, password and recovery

`akc backup` shows the daily local copies and the optional folder you choose with `akc backup --to FOLDER`; `akc backup now` makes one at once. Backups stay encrypted and are restored with `akc restore FILE`, which checks the file before replacing the vault.

There is no password reset. The vault is encrypted with your password and a recovery code; if you lose both, the vault is gone. Write the recovery code on paper and keep it away from this computer. `akc password` changes the password, `akc password --stolen` replaces every key and lists the secrets to replace at their source, and `akc recover` uses the recovery code to set a new password.

## What it does not protect against

- **A program running as you while a project is approved can read that project.** Approvals are per project and per computer, not per program. Use a separate user account, container or machine for an agent you do not trust.
- Anyone with a copy of the vault or a backup can try passwords on their own computer. The strength of the password is the real defence; the delays after wrong passwords are a courtesy.
- A grant on your own computer follows read-only and expiry as rules, not walls: a hostile program running as you can read the grant file and the vault file.
- Losing both the password and the recovery code means the vault cannot be opened. There is no reset.
- **Preview format:** the vault format may still change before 7.0 is final.

The full threat model and key design are in [docs/SECURITY_DESIGN.md](docs/SECURITY_DESIGN.md). Report a vulnerability as described in [SECURITY.md](SECURITY.md).

## For an agent's instruction file

```markdown
Secrets live in akc. Read one with `akc get NAME --json` (one JSON document on stdout) or
run a program with `akc run -- <command>`; never write values into files, logs or chat.
Exit code 3 means the person must decide: stop and ask them to run `akc approve`, do not
work around it. Warnings go to stderr; the error JSON document is the last line of stderr.
See docs/JSON.md for every shape, error code and exit code.
```

## More documents

- [docs/JSON.md](docs/JSON.md) — JSON output and exit codes
- [docs/FORMAT.md](docs/FORMAT.md) — vault, grant, activity and backup formats
- [docs/SERVER.md](docs/SERVER.md) — the akc 6 server and old flags (unchanged, including its API and operations)
- [docs/RELEASING.md](docs/RELEASING.md) — signing keys and the release steps
- [CHANGELOG.md](CHANGELOG.md)
