/// Minisign (Ed25519) public keys that sign each release's `checksums.txt`.
///
/// Put the base64 line (the second line) of each minisign Ed25519 `.pub` file
/// here: the key in use and the spare key kept offline. An empty list means
/// this build cannot check signatures and will not install an update.
pub const PUBLIC_KEYS: &[&str] = &[];

#[cfg(test)]
mod tests {
    use super::PUBLIC_KEYS;

    #[test]
    fn every_release_key_can_be_read() {
        for key in PUBLIC_KEYS {
            assert!(
                minisign_verify::PublicKey::from_base64(key.trim()).is_ok(),
                "a key in src/release_keys.rs is not a minisign public key"
            );
        }
    }
}
