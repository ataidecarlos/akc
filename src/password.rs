use std::sync::OnceLock;

use rand::RngCore;
use rand::rngs::OsRng;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

/// EFF large word list (7,776 words) from eff_large_wordlist.txt, used under CC BY 3.0 US.
/// Source: https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt
const WORDLIST_ATTRIBUTION: &str =
    "EFF large word list (7,776 words), https://www.eff.org/dice, CC BY 3.0 US";
const WORDS_TEXT: &str = include_str!("words.txt");

pub const MIN_PASSWORD_CHARS: usize = 15;

/// The words from the EFF large word list, in the same order as the published file.
pub fn wordlist() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| {
        let words: Vec<&str> = WORDS_TEXT.lines().collect();
        assert_eq!(
            words.len(),
            7776,
            "EFF large word list must have 7776 words"
        );
        words
    })
}

pub fn wordlist_attribution() -> &'static str {
    WORDLIST_ATTRIBUTION
}

pub fn normalize(password: &str) -> Zeroizing<String> {
    Zeroizing::new(password.nfkc().collect())
}

/// Five words joined with hyphens, chosen from the EFF large word list with the OS random
/// generator. The top four bits of each 16-bit draw are discarded (62,208 = 7,776 * 8) so every
/// word has the same probability.
pub fn suggest() -> Zeroizing<String> {
    let words = wordlist();
    let mut parts = Vec::with_capacity(5);
    for _ in 0..5 {
        let mut bytes = [0u8; 2];
        let index = loop {
            OsRng.fill_bytes(&mut bytes);
            let value = u16::from_be_bytes(bytes) as u32;
            if value < 7_776 * 8 {
                break (value % 7_776) as usize;
            }
        };
        parts.push(words[index]);
    }
    Zeroizing::new(parts.join("-"))
}

pub fn validate(password: &str) -> Result<(), &'static str> {
    let normalized = normalize(password);
    let chars: Vec<char> = normalized.chars().collect();
    if chars.len() < MIN_PASSWORD_CHARS {
        return Err("it needs at least 15 characters");
    }
    if chars.iter().all(|c| *c == chars[0]) {
        return Err("it is one repeated character");
    }
    if is_simple_sequence(&chars) {
        return Err("it is a simple sequence");
    }
    if is_well_known(&normalized) {
        return Err("it is a well-known password");
    }
    Ok(())
}

fn is_simple_sequence(chars: &[char]) -> bool {
    if chars.len() < 2 {
        return false;
    }
    // A short block repeated over and over, such as "abcabcabc..." or "12341234...".
    for period in 1..=chars.len() / 2 {
        if chars.len().is_multiple_of(period)
            && chars
                .iter()
                .enumerate()
                .all(|(i, c)| *c == chars[i % period])
        {
            return true;
        }
    }
    let ascending = chars
        .windows(2)
        .all(|pair| next_in_cycle(pair[0], pair[1], 1));
    let descending = chars
        .windows(2)
        .all(|pair| next_in_cycle(pair[0], pair[1], -1));
    ascending || descending
}

fn next_in_cycle(current: char, next: char, direction: i8) -> bool {
    let (start, span) = if current.is_ascii_digit() && next.is_ascii_digit() {
        (b'0', 10i16)
    } else if current.is_ascii_lowercase() && next.is_ascii_lowercase() {
        (b'a', 26i16)
    } else if current.is_ascii_uppercase() && next.is_ascii_uppercase() {
        (b'A', 26i16)
    } else {
        return false;
    };
    let a = (current as u8 - start) as i16;
    let b = (next as u8 - start) as i16;
    let expected = (a + i16::from(direction)).rem_euclid(span);
    b == expected
}

fn is_well_known(password: &str) -> bool {
    let compact: String = password
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect();
    let without_trailing_digits = compact.trim_end_matches(|c: char| c.is_ascii_digit());
    WELL_KNOWN.contains(&compact.as_str()) || WELL_KNOWN.contains(&without_trailing_digits)
}

const WELL_KNOWN: &[&str] = &[
    "password",
    "password1",
    "password123",
    "password123456",
    "passwordpassword",
    "passw0rd",
    "qwerty",
    "qwertyuiop",
    "qwertyuiopasdfgh",
    "qwertyuiopasdfghjkl",
    "asdfghjkl",
    "asdfghjklzxcvbn",
    "letmein",
    "letmeinletmein",
    "iloveyou",
    "iloveyouiloveyou",
    "welcome",
    "welcomewelcome",
    "welcome123456",
    "monkey",
    "monkeymonkey",
    "dragon",
    "dragondragon",
    "trustno1",
    "trustno1trustno1",
    "abc123",
    "abc123abc123",
    "secret",
    "secretsecret",
    "login",
    "logintologin",
    "admin",
    "administrator",
    "master",
    "mastermaster",
    "sunshine",
    "sunshinesunshine",
    "football",
    "footballfootball",
    "princess",
    "princessprincess",
    "thisisapassword",
    "correcthorsebatterystaple",
    "thequickbrownfox",
    "opensesame",
    "opensesameopensesame",
    "changeme",
    "changemechangeme",
    "defaultpassword",
    "passwordpassword123",
    "1234567890",
    "123456789012345",
    "1234567890123456",
    "0123456789012345",
];

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn wordlist_has_7776_unique_ascii_words_and_attribution() {
        let words = wordlist();
        assert_eq!(words.len(), 7776);
        let unique: HashSet<&str> = words.iter().copied().collect();
        assert_eq!(unique.len(), 7776);
        assert_eq!(words[0], "abacus");
        assert_eq!(words[7775], "zoom");
        assert!(
            words
                .iter()
                .all(|w| !w.is_empty() && w.chars().all(|c| c.is_ascii_lowercase() || c == '-'))
        );
        assert!(wordlist_attribution().contains("EFF"));
    }

    fn is_five_words(token: &str, words: &HashSet<&str>, remaining: usize) -> bool {
        if remaining == 0 {
            return token.is_empty();
        }
        for end in 1..=token.len() {
            if !token.is_char_boundary(end) {
                continue;
            }
            let (word, rest) = token.split_at(end);
            if !words.contains(word) {
                continue;
            }
            if remaining == 1 {
                if rest.is_empty() {
                    return true;
                }
            } else if let Some(rest) = rest.strip_prefix('-')
                && is_five_words(rest, words, remaining - 1)
            {
                return true;
            }
        }
        false
    }

    #[test]
    fn suggestion_has_five_words_from_the_list() {
        let suggestion = suggest();
        let words: HashSet<&str> = wordlist().iter().copied().collect();
        assert!(
            is_five_words(&suggestion, &words, 5),
            "not five EFF words: {}",
            suggestion.as_str()
        );
        assert!(!is_five_words(&suggestion, &words, 4));
        assert!(suggestion.chars().count() >= MIN_PASSWORD_CHARS);
    }

    #[test]
    fn normalization_uses_nfkc() {
        // U+FB01 LATIN SMALL LIGATURE FI -> "fi"
        let normalized = normalize("\u{fb01}n\u{e9}");
        assert_eq!(&*normalized, "fin\u{e9}");
        // Fullwidth characters become ASCII.
        let wide = normalize("ＰＡＳＳ");
        assert_eq!(&*wide, "PASS");
    }

    #[test]
    fn weak_passwords_are_refused() {
        assert_eq!(validate("short"), Err("it needs at least 15 characters"));
        assert_eq!(
            validate("aaaaaaaaaaaaaaaa"),
            Err("it is one repeated character")
        );
        assert_eq!(validate("abcdefghijklmnop"), Err("it is a simple sequence"));
        assert_eq!(validate("123456789012345"), Err("it is a simple sequence"));
        assert_eq!(
            validate("password1234567"),
            Err("it is a well-known password")
        );
        assert_eq!(
            validate("PASSWORD PASSWORD"),
            Err("it is a well-known password")
        );
        assert_eq!(
            validate("correct horse battery staple"),
            Err("it is a well-known password")
        );
    }

    #[test]
    fn ordinary_password_is_accepted() {
        assert!(validate("fake-strong-passphrase-42").is_ok());
        assert!(validate(&suggest()).is_ok());
    }
}
