# akc v1 on-disk format

This document describes akc 7's first vault format (`7.0.0-preview.1`). Every integer is big-endian
unless stated otherwise. A "blob" is a 4-byte unsigned byte length followed by that many bytes.
All labels, magics and associated-data prefixes are defined in `src/format.rs`.

## Primitives

- Encryption: AES-256-GCM with a fresh random 12-byte nonce. The stored encrypted blob is
  `nonce (12 bytes) || ciphertext || tag (16 bytes)`.
- Associated data: only the exact byte string described below is authenticated.
- HKDF: HKDF-SHA256 with an explicit salt (or an all-zero/empty salt as noted) and the listed
  `info` string; output length is 32 bytes unless noted.
- UTF-8 strings in encrypted plaintexts are raw bytes; names are not normalized.
- Secret names are case-sensitive.

## Keys and key derivation

### Password unlock key

1. Normalize the password with Unicode NFKC, then encode as UTF-8.
2. Argon2id version `0x13`, `m_cost = 65536` KiB, `t_cost = 3`, `p_cost = 4`, output 32 bytes,
   salt = the vault's 16-byte `salt`.
3. `HKDF-SHA256(salt = vault salt, ikm = Argon2 output, info = "akc v1 unlock key", len = 32)`.

The resulting 32-byte key decrypts `encrypted_vault_key` (the vault key). A wrong password yields
an authentication failure.

### Recovery key

A recovery code contains 16 random bytes (`CODE_BYTES`) plus 4 checksum bytes:

- Checksum = first 4 bytes of `SHA-256("akc v1 recovery code" || 16 code bytes)`.
- The 20 bytes (16 code bytes followed by the 4 checksum bytes) are encoded as 32 Crockford
  base32 characters (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`), uppercase, shown in groups of 4 separated
  by `-` (e.g. `XXXX-XXXX-...`). Parsing ignores case, spaces and `-`, and maps `I`/`L` to `1`,
  `O` to `0`.
- Recovery key = `HKDF-SHA256(salt = vault recovery_salt, ikm = 16 code bytes,
  info = "akc v1 recovery key", len = 32)`.

The recovery key decrypts `encrypted_vault_key_recovery`.

### Vault content keys

- `vault_key`: random 32 bytes, wrapped by the password unlock key and recovery key.
- `project_key`: random 32 bytes per project, wrapped by `vault_key`.
- `grant_key`: random 32 bytes per grant, stored in the agent's grant key file and wrapped by the
  vault owner copy.
- `grant_box_key = HKDF-SHA256(salt = none/zero, ikm = grant_key,
  info = "akc v1 grant box key", len = 32)`.
- `activity_log_key = HKDF-SHA256(salt = none/zero, ikm = project_key,
  info = "akc v1 activity log key", len = 32)`.
- `activity_log_id = HKDF-SHA256(salt = none/zero, ikm = project_key,
  info = "akc v1 activity log id", len = 16)`.

## Associated data

Vault associated data:

```
"akc v1 vault" || vault_id (16) || project_id_or_zero (16) || record_id_or_zero (16)
    || field_len (u32) || field
```

Grant associated data uses prefix `"akc v1 grant"` and the same field layout. Folder associated
data uses `"akc v1 folder"`:

```
"akc v1 folder" || vault_id (16) || project_id (16)
    || field_len (u32) || "folder-permission" || path_len (u32) || path UTF-8
```

Activity associated data uses `"akc v1 activity"`:

```
"akc v1 activity" || vault_id (16) || project_id (16) || record_number (u64)
```

Vault field labels:

| Field | Used for |
|---|---|
| `vault-key-password` | encrypted vault key under the password unlock key |
| `vault-key-recovery` | encrypted vault key under the recovery key |
| `project-key` | project key under the vault key |
| `project-name` | project name under the project key |
| `secret-name` | secret name under the project key |
| `secret-current` | current/deleted secret value under the project key |
| `secret-version` | an old secret version under the project key |
| `grant-box` | grant details under the grant box key |
| `grant-owner` | grant key + details under the vault key |

For `secret-current`, the field label is followed by:

```
version (u32) || deleted_flag (u8) || deleted_at (u64)
```

`deleted_flag` is `0` with `deleted_at = 0` for a live secret, or `1` with the deletion time for a
deleted secret.

For `secret-version`, the field label is followed by:

```
version_number (u32) || replaced_at (u64)
```

## `vault.bin`

The vault file is at most 16 MiB. Layout:

```
magic                       8 bytes   "AKCV1\x00\x00\x00"
vault_id                    16 bytes  random
salt                        16 bytes  Argon2 password salt
recovery_salt               16 bytes  recovery HKDF salt
encrypted_vault_key         blob      vault key, field "vault-key-password"
encrypted_vault_key_recovery blob     vault key, field "vault-key-recovery"
project_count               u32       <= 4096
  project:
    id                      16 bytes
    encrypted_name          blob      project name, field "project-name"
    encrypted_key           blob      project key, field "project-key"
    secret_count            u32       <= 4096
      secret:
        id                  16 bytes
        encrypted_name      blob      secret name, field "secret-name"
        current_version     u32       >= 1
        deleted_flag        u8        0 or 1
        deleted_at          u64       0 when live, otherwise UTC seconds
        encrypted_value     blob      current value, field "secret-current"
        version_count       u32       <= 20
          version:
            number          u32       ascending, >= 1 and < current_version
            replaced_at     u64       UTC seconds
            encrypted_value blob      value, field "secret-version"
grant_count                 u32       <= 4096
  grant:
    id                      16 bytes
    project_id              16 bytes
    grant_box               blob      grant details sealed under grant box key
    owner_copy              blob      grant key || grant details sealed under vault key
```

Encrypted blob plaintexts:

- Project name: UTF-8 project name.
- Secret name: UTF-8 secret name.
- Secret value (current or version): raw value bytes.
- Grant details (`grant_box` plaintext, and the tail of `owner_copy` plaintext):

```
project_key                 32 bytes
project_name_len            u32
project_name                UTF-8
grant_name_len              u32
grant_name                  UTF-8
write                       u8        0 = read-only, 1 = read/write
created                     u64       UTC seconds
expires_flag                u8        0 = never, 1 = expires_at
expires_at                  u64       0 when never
```

- `owner_copy` plaintext is `grant_key (32 bytes) || grant details`.

Magic detection: a file starting with one of `AKCNV1\0\0`, `AKCNV2\0\0` or `AKCNV3\0\0` is a
prototype vault and is refused with the prototype message. A file starting with `AKCV` followed by
an ASCII digit greater than `1` is a newer format and is refused with the newer-version message.
No other format number is accepted.

## Grant key file

Path: `<state_dir>/grants/<grant_name>-grant`, UTF-8 text, at most 4096 bytes, one line:

```
akc v1 grant <id><key>
```

The prefix is exactly `"akc v1 grant "`, followed immediately by 32 lowercase hex characters of the
16-byte grant id and 64 lowercase hex characters of the 32-byte grant key, then a newline. Only the
trailing CR/LF is ignored when parsing.

## Activity log

Path: `<state_dir>/activity/<32 lowercase hex of activity_log_id>.log`.

A cut or replacement of the log while no akc background process is running cannot be seen.

The file is a sequence of frames:

```
frame_length       u32       = 8 + blob length (max record 64 KiB)
record_number      u64       starting at 1, increasing by one per record
blob               bytes     encrypted record (nonce || ciphertext || tag)
```

Record AD is `"akc v1 activity" || vault_id || project_id || record_number (u64)`. The encryption
key is `activity_log_key`.

Plaintext of a record (`ENTRY_VERSION = 1`):

```
version            u8        1
actor_kind         u8        0 = you, 1 = grant
  if grant:
    grant_name_len u32
    grant_name     UTF-8
    grant_id       16 bytes
when               u64       UTC seconds
action_len         u32
action             UTF-8
secret_count       u32       <= 64
  secret_name_len  u32
  secret_name      UTF-8
secrets_omitted    u32
has_folder         u8        0 or 1
  if 1:
    folder_len     u32
    folder         UTF-8
```

## Backup files

A backup (`.akcbak`) is a byte-for-byte copy of a `vault.bin` file. File names:

- local daily: `backups/vault-YYYY-MM-DD.akcbak`
- before restore: `backups/before-restore-<YYYY-MM-DD-HHMMSS>.akcbak`
- chosen folder: `akc-<8 hex of first 4 vault_id bytes>-YYYY-MM-DD.akcbak`

The backup settings file `<state_dir>/backup-settings` is UTF-8 text, one `key=value` per line,
starting with the line `akc v1 backup settings`:

```
akc v1 backup settings
chosen=<hex of UTF-8 path, or empty>
last_chosen=<hex of UTF-8 path, or empty>
missing_since=<u64 or 0>
failure_target=<hex of UTF-8 target, or empty>
failure_when=<u64 or 0>
failure_msg=<hex of UTF-8 message, or empty>
cleanup_pending=<0 or 1>
chosen_newest_name=<hex of UTF-8 name, or empty>
chosen_newest_modified=<u64 or 0>
chosen_newest_size=<u64 or 0>
```

## Folders file

`<state_dir>/folders` is at most 4 MiB:

```
magic                 8 bytes   "AKCF1\x00\x00\x00"
entry_count           u32       <= 4096
  entry:
    path              blob      UTF-8, <= 32 KiB
    project           blob      UTF-8, <= 256 bytes
    tag               blob      encrypted empty plaintext (nonce || tag)
```

The tag's key is the project key and its associated data is the folder associated data above.
