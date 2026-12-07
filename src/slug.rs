//! Shared identifier validation for lowercase kebab-case domain names.

pub(crate) const MAX_SLUG_BYTES: usize = 64;

/// Validates `^[a-z][a-z0-9-]{0,63}$`.
pub(crate) fn is_valid_slug(value: &str) -> bool {
    (1..=MAX_SLUG_BYTES).contains(&value.len())
        && value
            .bytes()
            .enumerate()
            .all(|(index, byte)| match (index, byte) {
                (0, b'a'..=b'z') => true,
                (0, _) => false,
                (_, b'a'..=b'z' | b'0'..=b'9' | b'-') => true,
                _ => false,
            })
}

#[cfg(test)]
mod tests {
    use super::{MAX_SLUG_BYTES, is_valid_slug};

    #[test]
    fn accepts_lowercase_kebab_case_within_length_bound() {
        assert!(is_valid_slug("a"));
        assert!(is_valid_slug("default"));
        assert!(is_valid_slug("prod-us-east-1"));
        assert!(is_valid_slug(&"a".repeat(MAX_SLUG_BYTES)));
    }

    #[test]
    fn rejects_empty_uppercase_leading_digit_symbols_and_oversize() {
        for invalid in [
            "",
            "Default",
            "1prod",
            "-prod",
            "prod_1",
            "prod.1",
            &"a".repeat(MAX_SLUG_BYTES + 1),
        ] {
            assert!(!is_valid_slug(invalid), "must reject {invalid:?}");
        }
    }
}
