use super::{Matcher, contains_folded};

/// The texts and queries of the substring table. The queries are in lowercase.
const CASES: [(&str, &str); 14] = [
    ("f0012", "f00"),
    ("F0012", "f00"),
    ("f0012", "0012"),
    ("f0012", "f0012"),
    ("f0012", "f00120"),
    ("", "a"),
    ("abc", ""),
    ("__printf_chk@plt", "printf"),
    ("__PRINTF_chk@PLT", "chk@plt"),
    ("ÄbC", "bc"),
    ("ÄbC", "äb"),
    ("xÄy", "Ä"),
    ("aaab", "aab"),
    ("abab", "bb"),
];

#[test]
fn regress_substr_matches_without_a_lowercase_copy() {
    for (text, lower) in CASES {
        let want = text.to_ascii_lowercase().contains(lower);
        assert_eq!(contains_folded(text, lower), want, "{text:?} {lower:?}");
        let m = Matcher::Substr(lower.to_owned());
        assert_eq!(m.matches(text), want, "{text:?} {lower:?}");
    }
}
