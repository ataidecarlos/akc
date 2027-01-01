# JSON output and exit codes

Commands that accept `--json` write exactly one JSON document to standard output and
nothing else. Warnings go to standard error. Field names are `snake_case`, times are UTC
in the form `2027-01-01T10:26:11Z`, missing values are `null`, and lists are always
present.

## Commands

### `akc get NAME --json`

```json
{"name":"api_key","project":"default","value":"secret-value"}
```

A value that is not valid UTF-8 is written as base64 with `value_base64` instead of
`value`.

```json
{"name":"binary_secret","project":"default","value_base64":"/wD+"}
```

### `akc list --json`

```json
{"project":"default","names":["api_key","db_password"]}
```

### `akc history NAME --json`

```json
{"project":"default","name":"api_key","current_version":3,"deleted_at":null,"versions":[{"version":2,"replaced_at":"2027-01-01T10:00:00Z"}]}
```

`deleted_at` is a UTC time when the secret is in the trash, otherwise `null`.

### `akc trash --json`

```json
{"project":"default","entries":[{"name":"old_key","deleted_at":"2027-01-01T10:26:11Z","days_left":30}]}
```

### `akc status --json`

```json
{"vault":"/home/me/.local/state/akc","projects":[{"project":"default","seconds_left":28799}],"activity_missing":false,"grants":1,"backup":{"local_dir":"/home/me/.local/state/akc/backups","local_newest":null,"chosen":null,"chosen_newest":null,"missing_since":null,"last_failure":null,"settings_unreadable":false,"advice":false}}
```

With no vault, `vault` is `null`, `projects` is empty, `grants` is `0`, and `backup` is
`null`.

### `akc folders --json`

```json
{"folders":[{"project":"default","path":"/home/me/code/app"}]}
```

`akc folders remove [PATH] --json`:

```json
{"removed":[{"project":"default","path":"/home/me/code/app"}]}
```

### `akc grants --json`

```json
{"grants":[{"name":"agent-1","project":"default","write":false,"expires_at":"2027-01-31T10:26:11Z","last_used":null}],"damaged":0}
```

`expires_at` and `last_used` are `null` when they do not apply.

### `akc activity --json`

```json
{"project":"default","entries":[{"when":"2027-01-01T10:26:11Z","who":"you","what":"get","secrets":["api_key"],"secrets_omitted":0,"folder":null}],"damaged":false,"missing":false,"changed":false}
```

### `akc backup --json`

```json
{"vault":"/home/me/.local/state/akc/vault.bin","local_dir":"/home/me/.local/state/akc/backups","local_newest":{"name":"vault-2027-01-01.akcbak","modified":"2027-01-01T10:26:11Z","size":913},"chosen":null,"chosen_newest":null,"missing_since":null,"last_failure":null,"settings_unreadable":false,"advice":false}
```

`last_failure` is `null` or `{"target":"local","when":"2027-01-01T10:26:11Z","message":"..."}`.

### `akc backup now --json`

```json
{"local":"/home/me/.local/state/akc/backups/vault-2027-01-01.akcbak","local_error":null,"chosen":null,"chosen_error":null,"chosen_not_finished":null}
```

`akc backup --to FOLDER --json` has the same fields plus `chosen_folder`. `akc backup
--to none --json` gives `{"chosen_folder":null}`.

### `akc set NAME --json`

```json
{"name":"api_key","project":"default","result":"saved"}
```

`result` is `saved`, `replaced`, or `unchanged`.

### `akc delete NAME --json`

```json
{"project":"default","name":"api_key","permanent":false}
```

`permanent` is `true` for `akc delete NAME --forever --json`.

### `akc undo NAME --json`

```json
{"project":"default","name":"api_key","restored_from":2,"new_version":4,"replaced_version":3}
```

When a deleted secret is brought back, `restored_from` and `replaced_version` are `null`
and `new_version` is its version number.

### `akc import FILE --json`

```json
{"project":"default","dry_run":false,"new":["NEW_ONE"],"replaced":["api_key"],"unchanged":[],"skipped_different":["db_password"],"skipped_too_long":[]}
```

With `--dry-run` the lists show what would happen and `dry_run` is `true`.

### `akc project add NAME --json`

```json
{"project":"web","approved_for_seconds":28800}
```

### `akc grant NAME --json`

```json
{"name":"agent-1","project":"web","write":false,"expires_at":"2027-01-31T10:26:11Z"}
```

`expires_at` is `null` when the grant never expires.

### `akc update --check --json`

```json
{"current":"7.0.0-preview.1","latest":"7.0.0","update_available":true}
```

`latest` is the newest full release tag on GitHub as a version (previews are not offered).
`--json` works only with `--check`; without `--check` it is a usage error.

## Errors

An error with `--json` is one document on standard error:

```json
{"error":{"code":"not_approved","message":"Project 'web' is not approved. Nothing was read.","fix":"akc approve web"}}
```

`fix` is one command that can be run as it is, or `null`.

Warnings and an error can both be written to standard error. The error document is always the
last line of standard error.

The fixed error codes are:

| Code | Meaning |
|---|---|
| `usage` | Wrong use of the command line |
| `failed` | The command failed |
| `no_vault` | No vault exists yet |
| `not_found` | A secret, grant, file, or folder permission was not found |
| `not_approved` | The project is not approved |
| `folder_not_allowed` | This folder may not use the project |
| `grant_refused` | The grant is unknown, damaged, expired, read-only, or for another project |
| `wrong_password` | The password did not unlock the vault |
| `cancelled` | The person cancelled (exit code 130) |
| `exists` | A secret, project, or grant with that name already exists |
| `old_process` | The background process runs another version of akc; run `akc lock` |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Done |
| 1 | Failed |
| 2 | Wrong use |
| 3 | Needs the person (not approved, folder not allowed, grant refused) |
| 130 | Cancelled |

`akc import` returns 3 when the project is not approved or a folder is refused, also when this
happens partway through the import. `akc approve` returns 3 when the project was approved but the
folder was not allowed. `akc restore` returns 130 when the confirmation is not `RESTORE`.
`akc backup now` and `akc backup --to` return 1 when the copy to the chosen folder failed, while
still reporting the local copy; a copy that is not finished yet returns 0.

`akc update` returns 130 when you answer no; without a terminal it needs `--yes` and returns 1.
`akc run` passes on the program's own exit code. `akc help exit-codes` prints the same
table.
