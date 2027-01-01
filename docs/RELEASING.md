# Releasing akc

Releases are built on GitHub, but the list of checksums is signed on the maintainer's computer with
a minisign key that GitHub never sees. The workflow only makes a draft; for a signed release the
signing script publishes it. An unsigned preview, such as `7.0.0-preview.1`, is published by hand
after the checks below.

## The two keys

Make two minisign Ed25519 keys, one you use and one spare:

```text
minisign -G -E -p akc-release-1.pub -s akc-release-1.key
minisign -G -E -p akc-release-spare.pub -s akc-release-spare.key
```

minisign asks for a password for each secret key; use a strong one and store it apart from the key.
Put the base64 public key line (the second line of each `.pub` file) in `src/release_keys.rs`. The
list has room for both. The updater in every release trusts the keys in that file when it was
built, so both public keys must be in every build while both keys exist.

Keep the secret keys out of GitHub, out of this repository, and out of synced folders. Keep the
active key on the computer you release from and the spare key offline, for example on a USB stick
in a safe place. Never put a real secret key in a test or in this repository.

## Make a release

1. Change the version in `Cargo.toml` and add the section to `CHANGELOG.md`.
2. Commit, push and push the tag `vX.Y.Z`. Only a tag starts the release workflow; if a run
   fails, start it again with GitHub's "Re-run jobs".
3. The workflow checks that the tag is `v` plus the version in `Cargo.toml` and, for a full
   version tag (no `-`), that `src/release_keys.rs` has a key. A preview tag with `-` may be built
   with no release key. On every platform it runs fmt, clippy and the tests, builds the five
   assets, attests their build provenance, and uploads them with `checksums.txt` to a **draft**
   release. It never publishes and never marks a release as latest.
4. For an unsigned preview with no release key, check the draft yourself: the five assets,
   `checksums.txt` hashes and `gh attestation verify` for each program, then publish the draft by
   hand as a prerelease from the GitHub releases page (or `gh release edit vX.Y.Z --draft=false
   --prerelease --latest=false`). Do not run the signing script for it, and leave the release unsigned in the
   notes so users know to check `checksums.txt` and the attestations. A build made without release
   keys refuses `akc update`.
5. For a signed release, run the signing script from the repository root:

   ```text
   pwsh scripts/sign-release.ps1 -Tag vX.Y.Z -SecretKey D:\akc-release-1.key
   ```

   It needs `gh` (GitHub CLI) and `minisign`:
   `winget install GitHub.cli jedisct1.minisign`.
6. The script takes the commit from the local tag and stops if the local tag is missing or differs
   from the commit on GitHub, or if `src/release_keys.rs` has local changes against that commit:
   the signature says "this was built from the code on my computer", so the tag, the commit and
   the key list must match. It checks the draft files: exactly the five assets and `checksums.txt`,
   recomputes every SHA-256 itself, verifies `gh attestation verify` for each program from this
   workflow, tag and local commit, shows the tag, commit, files and hashes, and asks you to type
   the tag. It signs `checksums.txt` with the trusted comment `akc vX.Y.Z`, checks the signature
   against `src/release_keys.rs`, uploads `checksums.txt.minisig` (replacing an older upload),
   and asks a second time before publishing. A tag with `-` is published as a prerelease; any
   other tag is published as latest. It removes its temporary folder and never prints or copies
   the secret key.

For a local test of the file checks and signing without GitHub, use a throw-away key made in a
temporary folder (`minisign -G -E -W`) and `-Folder PATH` with `-KeysFile PATH`; the script then
does only its file, confirmation and signing steps on that folder.

## If a key is lost or stolen

- **Active key lost, spare safe:** sign the next release with the spare secret key. Old installs
  already trust its public key if it was listed in `src/release_keys.rs`. Add a new spare public
  key in that release's source before building it.
- **Active key stolen:** assume an attacker can sign a release that existing installs accept.
  Publish a new release signed with the spare key as soon as possible, with the stolen public key
  removed from `src/release_keys.rs`, and tell users to update. Installs that have not updated yet
  still trust the stolen key; only installing the new release removes it. A build from before this
  release cannot be stopped by the repository alone.
- **Both keys lost or stolen:** existing installs cannot trust a new key until they are replaced by
  hand with a build made from a checkout with new keys. Publish the new public keys and
  instructions, and say plainly that automatic updates are stopped until the manual update.
