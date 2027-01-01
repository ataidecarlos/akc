use std::sync::atomic::{AtomicBool, Ordering};

pub(super) const USAGE: &str = "usage";
pub(super) const FAILED: &str = "failed";
pub(super) const NO_VAULT: &str = "no_vault";
pub(super) const NOT_FOUND: &str = "not_found";
pub(super) const NOT_APPROVED: &str = "not_approved";
pub(super) const FOLDER_NOT_ALLOWED: &str = "folder_not_allowed";
pub(super) const GRANT_REFUSED: &str = "grant_refused";
pub(super) const WRONG_PASSWORD: &str = "wrong_password";
pub(super) const CANCELLED: &str = "cancelled";
pub(super) const EXISTS: &str = "exists";
pub(super) const OLD_PROCESS: &str = "old_process";

pub const ERROR_CODES: &[&str] = &[
    USAGE,
    FAILED,
    NO_VAULT,
    NOT_FOUND,
    NOT_APPROVED,
    FOLDER_NOT_ALLOWED,
    GRANT_REFUSED,
    WRONG_PASSWORD,
    CANCELLED,
    EXISTS,
    OLD_PROCESS,
];

static JSON_MODE: AtomicBool = AtomicBool::new(false);

pub(super) fn set_mode(on: bool) {
    JSON_MODE.store(on, Ordering::Relaxed);
}

pub(super) fn mode() -> bool {
    JSON_MODE.load(Ordering::Relaxed)
}

pub(super) fn print_error(code: &str, message: &str, fix: Option<&str>) {
    let document = serde_json::json!({
        "error": {
            "code": code,
            "message": message,
            "fix": fix,
        }
    });
    eprintln!("{document}");
}

pub(super) fn print_document(value: &serde_json::Value) {
    println!(
        "{}",
        serde_json::to_string(value).expect("JSON values always serialize")
    );
}

pub(super) fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        out.push(TABLE[(first >> 2) as usize] as char);
        out.push(TABLE[(((first & 0x03) << 4) | (second >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((second & 0x0f) << 2) | (third >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(third & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_known_vectors() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(&[0xff, 0x00, 0xfe]), "/wD+");
    }

    #[test]
    fn error_code_list_is_unique() {
        let mut sorted = ERROR_CODES.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), ERROR_CODES.len());
    }
}
