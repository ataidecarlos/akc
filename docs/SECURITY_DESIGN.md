# akc 7 security design

Status: implemented as `7.0.0-preview.1` on 2027-01-01. Not independently reviewed.
`7.0.0-preview.1` is a local vault on one computer; the server and sync parts
describe the Stage 2 design and are not built yet.

Part 1 says what akc protects against. Part 2 says how the keys work. Part 3 lists what must be proven or
reviewed before real secrets depend on it.

## Part 1: Threat model

### What we protect

Secret values, secret names and project names. Also the ability to change them unnoticed.

### Who we defend against

| Situation | Result we want |
|---|---|
| Someone copies the server's database or a backup | They see no names or values. They can try to guess the password on their own hardware. |
| Someone controls the server | Same as above. They can also delete data, refuse service, or serve old data. |
| Someone listens on the network | They learn nothing useful. |
| Someone steals a locked laptop | Same as a copied database. |
| An agent's grant leaks | They reach one project, until the grant is revoked or expires. |
| An agent makes a mistake | It cannot reach projects it was not given. Changes can be undone. |
| Someone learns your password | They also need a copy of the vault or access to your server. In the Stage 2 design an optional second factor blocks a new login; it is not built in the preview. |

### What we do not defend against

- **Hostile software running as your user** while a project is approved. The operating system treats it as you.
- **A device controlled by an attacker**, at any time.
- **An agent misusing a secret** you gave it on purpose.
- **A hacked server sending a malicious web vault page.** The installed apps do not have this weakness.
- **Losing both the password and the recovery code.** The vault is gone.

### What the server can still see

There is no server in `7.0.0-preview.1`; what a server sees is the Stage 2 design: how many projects and
secrets exist, their approximate sizes, when they change, which grant or device connects, and from where.
On your own computer the vault file shows sizes and change times to anyone who can read it.

## Part 2: Keys

### The keys and who holds them

| Key | Made from | Unlocks | Where it lives |
|---|---|---|---|
| Password key | Your password, through Argon2id | The vault key | Memory only, for a moment |
| Recovery key | A random recovery code | The vault key | On paper, with you |
| Vault key | Random | All project keys | Memory only while a request with the password or recovery code is handled, then wiped |
| Project key | Random, one per project | Secrets in that project | Memory, while the project is approved |
| Grant key | Random, one per grant | One project key | A private file on the agent's machine, and in the vault, locked by the vault key |
| Release signing key | A minisign Ed25519 key made by the maintainer | The update signatures for `checksums.txt` | Secret key off GitHub and off this computer's synced folders; public keys in `src/release_keys.rs` |

### From password to vault

1. The password is normalised (Unicode NFKC), so it types the same on every keyboard.
2. Argon2id runs with a random salt stored with the vault: 64 MiB of memory, 3 passes, 4 lanes. These are
   akc's current settings. The client refuses anything weaker, whatever the server says.
3. HKDF-SHA256 derives the **unlock key** with `akc v1 unlock key`; the unlock key opens the vault key.
4. In the Stage 2 server design HKDF also splits off a separate **login proof** that the server stores as a
   hash of. The preview has no server and derives only the unlock key.

The recovery code carries at least 128 random bits, so it needs no slow hash. In the preview it derives the
recovery key directly with `akc v1 recovery key`; the Stage 2 server login split is not built.

### Encrypting secrets

- AES-256-GCM with a fresh random nonce each time, as today.
- Each value is bound to its format version, vault, project, secret and revision. Moving it or replaying it
  elsewhere makes decryption fail.
- Names are encrypted and records use random IDs; akc searches names locally. In the preview the file
  does not hide how many projects and secrets exist or their approximate sizes (see `docs/FORMAT.md`).
- In the Stage 2 server design, values are padded to size steps so an exact length is not revealed; the
  preview vault file does not pad values.
- Old values and deleted secrets stay encrypted under the same project key for 30 days.
- In the Stage 2 sync design, each project carries a signed-off list of its secrets and their revisions,
  protected by the project key, with a counter that only goes up. A device that has seen counter 50 refuses
  counter 49. **A brand-new device has nothing to compare with, so it cannot detect old data.** The preview
  keeps the secret records and versions with `current_version` numbers in one local vault file instead.

### Grants

- Your device creates a random 256-bit grant key and hands it to the agent's machine. The server never supplies a
  key, which avoids the key-swapping attacks found in other products.
- The project key is locked with the grant key. The grant's name, project, access and expiry are sealed in the same
  box, so none of them can be edited.
- The vault keeps its own copy of each grant, locked by the vault key. That is the trusted list. It also lets akc
  give the remaining grants a new project key after one is revoked.
- **No public-key encryption.** An earlier draft used HPKE. The vault owner can already read everything a grant can,
  so hiding the grant key from them gains nothing. Sharing with another person will need public keys (Stage 5).
- A grant works without you: after `lock`, sign-out and restart, until it expires or is revoked. `lock` says so.
- A grant is permission for its one project in any folder, so the folder question does not apply to it.
- When a grant is named, akc never falls back to your approval.
- Creating, listing and revoking grants always needs the password, even while the project is approved.
- **On your own computer, expiry and read-only are rules akc follows, not walls.** A program running as you can read
  the grant file and the vault file, and use the project key directly.
- In the Stage 2 server design, the server enforces read-only access, expiry and logging; there is no
  server in `7.0.0-preview.1`, so this is the "own computer" row above. A read-only grant working
  *together with* a hostile server could still forge a value, because it holds the project key.

### History, trash and undo (7.0.0-preview.1)

- Each secret keeps the current value and up to 20 older values for 30 days. `akc undo NAME` puts the
  previous value back; `--to N` puts back a listed version.
- `akc delete NAME` moves the secret to the trash for 30 days; `akc trash` lists it; `akc undo NAME`
  brings it back. `akc delete NAME --forever` removes it at once, and expired versions and trash are
  removed by later changes or the background process.
- Old values and trash are encrypted with the project key and bound to the secret, version and
  deleted flag, so an edited file cannot make one appear as another.
- Local and chosen-folder backups are copies of the vault file, so a backup made before a delete or a
  password change still holds the old ciphertext until that backup is replaced or pruned.

### Activity log (7.0.0-preview.1)

- Every project has an encrypted activity log: `akc activity` shows time, who (you or a grant), what
  happened, the secret names used, and the folder. Values and program arguments are never recorded.
- The log key is derived from the project key with HKDF; records are AES-256-GCM encrypted and chained
  by record number in the file. Logs stay for 90 days and are capped at 1 MiB per project file.
- Refusals and successes are recorded; some non-events (for example a denied approval) are not. A
  missing or read-only activity folder does not block commands; akc reports that events are missing.
- The log notices a cut or replacement while the background process runs by comparing record numbers
  and lengths. A cut or replacement while no akc background process runs cannot be seen.
- When a project is rekeyed (after a grant is revoked or a stolen-password reset), its log is moved
  under the new activity log id; old grants no longer have a key to read it.

### Approvals on your computer

- **Scope: one approval per project, per machine.** Every terminal shares it.
- **Consequence:** while a project is approved, any program running as you can read that project. A terminal was
  never a real wall between programs, so this gives up little and removes most of the noise.
- **Duration:** 8 hours. It ends early with `akc lock`, sign-out or restart.
- **Locking the screen does not end it**, so agents keep working while you are at lunch. Opening the whole
  vault or changing grants always needs you again.
- **Neither does sleep, a break or a closed SSH session.** The approval lasts for its full time. On Linux, signing
  out of the last session, SSH included, still counts as sign-out. On macOS, signing out of the desktop
  ends it: the background process watches the user's `loginwindow` process, which runs during screen lock,
  sleep and fast user switching, and ends approvals when that process exits. An SSH-only session with no
  `loginwindow` process is not watched, as on Linux without a `/run/user/<uid>` folder.
- `approve --for` can make an approval shorter than 8 hours, never longer.
- An agent that needs approval gets a clear "waiting for approval" result. You approve by running
  `akc approve` in any terminal and typing your password. Windows Hello and Touch ID are deferred.

### Which folders may use a project

`.akc.toml` names the project a folder uses, so a downloaded folder could name one you have already approved. akc
therefore asks **once per folder and project**, confirmed with the vault password, and remembers the answer.

- `approve` gives this permission along with the 8-hour approval, so it takes one password, not two.
- `run` always checks it, even with `--project`. Other commands check it when the file chose the project.
- An agent cannot confirm it. The command stops and says what the person should run.
- An allowed folder can use every secret in that project. One project per codebase is the safest habit, so akc
  suggests a separate project when a new folder asks for `default`.
- Permissions stay on one computer and are never synced. Each is sealed with the project's key, so editing the file
  that stores them cannot create one.

**What this does not stop.** It stops a downloaded *file* from steering akc. A hostile *program* you run yourself can
still ask akc for any project approved at that moment, as the threat model says. Replacing the contents of an
allowed folder does not trigger a new question either. Folder permissions are sealed with the project key and
survive `lock` and restart; they are stored on one computer only.

### Rules for the background process

These came out of the approval prototype.

- **Both sides check identity.** The process accepts only your user account, and the client checks that the process
  belongs to you *before* sending a password. Otherwise another account could pose as it.
- **The vault key is never stored between requests.** It exists only while the request that carried the password or
  recovery code is handled, and is wiped when that request ends. Approving one project opens only that project, and
  recovering or changing the password approves nothing.
- **`lock` always wins,** including over an approval that is still being processed.
- **A cancelled approval never takes effect** if akc notices the cancellation before granting it.
- **The activity log notices outside changes while the background process runs**, but a cut or replacement while no akc background process is running cannot be seen.
- **On Linux it runs under the user's systemd manager.** Started inside a login session, it would keep that session
  open and approvals would survive sign-out. Without systemd, or with lingering enabled, they still do.
- **On macOS it runs as a detached process** and checks every 5 seconds that the same `loginwindow`
  process (pid, start time, user id and name) is still there; when it ends, approvals end and the
  process exits. If no `loginwindow` process belongs to the user at startup, nothing is watched.
- **Expiry uses two clocks** and takes the earlier one, so sleep or a changed clock cannot extend an approval.
- **Delays after wrong passwords are a courtesy.** A program running as you can restart the process, or copy the
  vault and guess elsewhere. The strength of the password is the real defence. Once a full wait has passed,
  `akc lock` ends the process and the next process starts the count again.
- **A newer program never talks to an older background process.** Every request (except the frozen Lock request)
  starts with the program version. A process with another version does not read the rest and answers
  `OtherVersion { version }`; the client stops and says to run `akc lock`. This makes a security fix take effect
  after an update instead of waiting for sign-out.
- **The Lock bytes are frozen for ever and understood by every version.** A Lock request is the single byte 4,
  `Locked` is byte 18 followed by a big-endian u32 count, `LockedWait` is byte 52 followed by a big-endian u32
  count and a big-endian u64 wait time in seconds, and `OtherVersion` is byte 49 followed by a big-endian u32
  length and the UTF-8 version. A new program can therefore always stop an old background process, and a new
  program understands an old process's `LockedWait` answer.
- **`akc lock` ends the background process.** After its answer the process takes no new request, lets running
  requests finish (at most 10 seconds), holds the write gate and exits. While a failed-password wait time is
  still running it clears approvals but stays, so `akc lock` cannot reset the wait; `akc lock` says how long to
  wait. Once that wait has passed, `akc lock` ends the process; the next process starts the failure count again.
  With no process running it does not start one just to end it. Concurrent commands start a new process
  instead of failing while the old one still holds the lock file or pipe.

### Changing and revoking

| Event | What happens |
|---|---|
| Routine password change | New salt, vault re-locked under the new password, old password and login proof stop working; recovery code, grants, approvals and folder permissions carry on |
| "My password was stolen" | New password, new recovery code, new vault key and new project keys; vault, old versions, trash and activity re-encrypted; approvals end; all grants are removed and their grant key files deleted; akc lists the secrets to replace at source |
| Grant revoked | New project key; project, old versions, trash and activity re-encrypted under it; the grant file and vault record are removed; other grants are rekeyed; your approval and folder permissions carry on; akc lists secrets to replace at source |
| Device removed | Not built in the preview; it belongs to the Stage 2 server design. Use the "stolen" path if the device was stolen |

No key change can take back data somebody already copied. Replacing the secret at its source is the only cure.
The local routine password change is not enough after a theft: someone with the old password and an old copy
of the vault can still open that copy, which is why the stolen path replaces every key and lists replacements.

### Backups and restore (7.0.0-preview.1)

- A backup (`.akcbak`) is a byte-for-byte copy of the encrypted vault file; it needs the vault password or
  recovery code to open. akc keeps up to 7 daily local copies in `<state>/backups`, up to 30 daily copies in
  the chosen folder, and up to 3 copies made automatically before a restore.
- The chosen folder is set with `akc backup --to FOLDER`; a missing or unwritable folder is reported and
  does not stop local backups or commands.
- `akc restore FILE` asks for the password or recovery code, opens and fully checks the backup (project
  keys, names, every current and old value, trash, grant records), shows what it found and asks the person
  to type `RESTORE`. The background process checks the SHA-256 of the bytes it reads against what was
  checked, writes the vault atomically and verifies it again. A damaged or changed backup is refused with
  the vault unchanged. The previous vault is kept as `backups/before-restore-<time>.akcbak`.
- Restoring brings back grants and folder permissions as they were then; grant key files from later
  changes may be missing or stale, and akc says which. Backups made before a revocation, deletion or
  password change still hold the old encrypted data until pruned.

### Import (7.0.0-preview.1)

- `akc import FILE` reads a `.env` file or an encrypted akc 1 to 6 export (`AKCSTORE` file, with
  `--key-file` or an asked recovery key) into the approved project. It encrypts each value on this
  computer and saves it through the same `set` path as `akc set`: a new name is added, an existing
  name is skipped unless `--replace`, and a value equal to the stored one is left unchanged. It
  never changes the old server or export, supports `--dry-run`, `--project`, `--replace`, and
  prints a ready `.akc.toml` `[env]` list. Values are never printed, and a `.env` source is
  reported as still readable until the person deletes it. Running an interrupted import again is
  safe.

### Release signing (7.0.0-preview.1)

- The first preview, `7.0.0-preview.1`, is published without a minisign signature and its build has
  no release keys. Check that download against `checksums.txt` and with
  `gh attestation verify FILE --repo ataidecarlos/akc`. A build without release keys refuses `akc update`;
  get the next preview from the releases page.
- A build with release keys makes `akc update` and `akc --update` verify `checksums.txt.minisig` with
  minisign-verify against the Ed25519 public keys built into the running program
  (`src/release_keys.rs`; an empty list refuses to install). Only the prehashed form is accepted
  (`allow_legacy = false`).
- The signed trusted comment must be exactly `akc v<version>` for the version being installed, and the
  SHA-256 of the downloaded program must match the signed `checksums.txt`. Without `--to`, an older
  version is never installed even if a signature is valid.
- Downloads use HTTPS only, including after redirects; redirects may only go to `github.com` or
  `*.githubusercontent.com`; each file is capped at 64 MiB. The folder is tested for writability
  before downloading by creating and removing a probe file. Every check finishes before the new
  program file is created; it is created owner-only in the same folder, flushed, and renamed into
  place. There is no option or environment variable that changes keys, addresses, or skips the checks.
- The release workflow builds on GitHub and makes a draft release only, with build provenance attestations
  and no permission to publish or mark latest. For a full version tag (no `-`), the workflow checks
  that `src/release_keys.rs` has a public key; a preview tag with `-` may be built with no key. The
  maintainer signs and publishes signed releases from their computer with `scripts/sign-release.ps1`
  and a minisign secret key GitHub never sees; an unsigned preview is checked and published by hand
  after the checks. `docs/RELEASING.md` covers keys, loss and theft. Old akc 6 programs get
  7.0.0 through their own `--update`, which checks only the checksum; from then on signatures are
  checked when the build has release keys.

### Moving from akc 6

1. Export the old secrets with the akc 6 `--export-vault` command, or use a `.env` file.
2. `akc import FILE --key-file OLDKEY` encrypts them on your device into a new vault, in the chosen
   project (default `default`) with unchanged names.
3. It encrypts each secret and saves it under its original name; existing names are skipped unless
   `--replace`, and with `--dry-run` it changes nothing.
4. The old server, export and config are never modified. You turn the server off yourself, when ready.

## Part 3: Before real secrets

### To prove with prototypes, using fake secrets only

These passed in the prototypes and are now in `7.0.0-preview.1`; the remaining platform gaps are noted.

| Question | Pass condition | Result |
|---|---|---|
| Can an agent approve itself? **Not without the password, on both systems**. A real second user account is untested | No, on Windows and Linux ARM64, without the password | Passed; approvals are built |
| Can one background process serve every terminal? **Yes, and it survives closing the terminal that started it.** Sign-out ends it on Debian 13 x64 with systemd, about 12 seconds after the last session closes. Desktop sign-out and restart end it on Windows 11 x64; on macOS the watcher follows the user's `loginwindow` process. Sleep is untested | Survives sleep, and stops at sign-out | Passed except sleep is untested; sign-out watcher is built (real macOS sign-out is untested) |
| Is password hashing quick enough in a browser? **Yes on a fast ARM64 laptop: about 0.3 seconds**. Slower laptops and phones are untested | Under 2 seconds on an ordinary laptop | Passed for the test laptop; no browser vault is built yet |

### Still to design

- **Limits of hiding secrets in output.** `run` hides exact values only. A program that prints a secret encoded,
  split up or reversed gets past it. This prevents accidents, not theft.

### To ask an outside reviewer

No review is planned for now. It must happen before 7.0 is final.

1. Is AES-256-GCM acceptable for values locked by a password-derived key, or is a key-committing design needed?
2. Is the login proof enough, or should akc use a protocol such as OPAQUE?
3. Is the counter design sound when two devices edit while offline?

### Rules for building it

- Use established libraries. Write no cryptographic primitives.
- Publish test vectors so another client can check itself against ours.
- Freeze the format only after the prototypes and the review. A preview release may still change it, and says so.

### File format in 7.0.0-preview.1

The vault format is version 1 and every byte and key derivation is written in `docs/FORMAT.md`. A unit
test builds a vault from fixed inputs and compares it with `tests/data/sample-vault.bin`, so a format
change cannot pass unnoticed. Labels and magic numbers are unique and versioned. A file from a newer akc
is refused with an update message; files from the earlier prototype are refused and not read. The preview
format may still change before 7.0 is final.
