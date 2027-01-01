# Security policy

## Reporting a vulnerability

Report security problems through GitHub's private vulnerability reporting on this repository
(the **Security** tab, **Report a vulnerability**). Do not open a public issue for a
vulnerability. There is no e-mail address for reports.

## Which versions get fixes

Fixes go into the newest akc 7 release, previews included. No further akc 6 releases are planned.

The first preview, `7.0.0-preview.1`, is published without a minisign signature; check a download
with `checksums.txt` and `gh attestation verify FILE --repo ataidecarlos/akc`. Its build has no
release keys, so `akc update` refuses to install anything. The promise below is unchanged: a build
with release keys never accepts an update without a valid signature for the exact version.

## What counts

Please report anything that breaks the promises in [docs/SECURITY_DESIGN.md](docs/SECURITY_DESIGN.md)
or [docs/FORMAT.md](docs/FORMAT.md), for example:

- reading or changing secrets without the password, recovery code, an approval, or a valid grant;
- a grant reaching another project or working after it was revoked or expired;
- a folder using a project without the person's permission;
- a background process accepting another user's connection;
- a release or update that `akc update` accepts without a valid signature for the exact version, or
  any way for a download to leave a file beside the program before it is verified;
- a backup or restore that accepts damaged data or changes the vault when it says nothing changed.

The following are documented limits, not vulnerabilities: a program running as your user while a
project is approved; someone who has your password (or recovery code) and a copy of the vault;
losing both the password and the recovery code; a stolen device that was left unlocked; and a
hostile server in a future sync design. Also out of scope: denial of service on your own computer,
and problems in third-party dependencies without a concrete effect on akc's promises.

This file gives no response-time promise.
