//! Pure post-quantum age-recipient domain values shared by the manifest,
//! envelope, and cryptographic engine.
//!
//! Gitveil v2 accepts only canonical hybrid post-quantum `age1pq1...`
//! (`mlkem768x25519`) recipients and unconditionally rejects legacy pure-X25519
//! `age1...` recipients.

use std::collections::HashSet;
use std::fmt;

use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::slug::is_valid_slug;

const PQ_RECIPIENT_PREFIX: &str = "age1pq1";
const FINGERPRINT_PREFIX: &str = "fp:";
const FINGERPRINT_HEX_LEN: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AgeRecipient(String);

impl AgeRecipient {
    /// Parses and validates a canonical hybrid post-quantum `age1pq1...`
    /// recipient (`mlkem768x25519`), rejecting legacy pure-X25519 `age1...`
    /// keys, uppercase/non-canonical encodings, and non-contributory points.
    pub fn new(value: impl AsRef<str>) -> Result<Self, RecipientError> {
        let value = value.as_ref();
        if value.starts_with("age1") && !value.starts_with(PQ_RECIPIENT_PREFIX) {
            return Err(RecipientError::LegacyX25519Unsupported);
        }
        if value != value.to_ascii_lowercase() {
            return Err(RecipientError::NonCanonicalAgeRecipient);
        }
        let parsed: age::pq::Recipient = value
            .parse()
            .map_err(|_| RecipientError::InvalidAgeRecipient)?;
        let canonical = parsed.to_string();
        if canonical != value {
            return Err(RecipientError::NonCanonicalAgeRecipient);
        }
        Ok(Self(canonical))
    }

    pub fn from_pq(recipient: &age::pq::Recipient) -> Self {
        Self(recipient.to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Parses this validated recipient into an `age::pq::Recipient`.
    pub(crate) fn to_pq(&self) -> Result<age::pq::Recipient, RecipientError> {
        self.0
            .parse()
            .map_err(|_| RecipientError::InvalidAgeRecipient)
    }

    /// Returns a deterministic 32-byte SHA-256 digest of the canonical
    /// recipient string, used to bind wrapped data keys to their recipient.
    pub(crate) fn sha256(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.0.as_bytes());
        hasher.finalize().into()
    }

    /// Returns a compact, deterministic short fingerprint (`fp:<16-hex>`) for
    /// readable terminal output and command-line recipient selection.
    pub fn fingerprint(&self) -> String {
        let digest = self.sha256();
        let hex_digest = hex::encode(&digest[..FINGERPRINT_HEX_LEN / 2]);
        format!("{FINGERPRINT_PREFIX}{hex_digest}")
    }

    /// Returns `true` when `selector` matches either the full canonical
    /// `age1pq1...` string or the exact `fp:<16-hex>` fingerprint.
    pub(crate) fn matches_selector(&self, selector: &str) -> bool {
        self.0 == selector || self.fingerprint() == selector
    }
}

impl fmt::Display for AgeRecipient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PolicyName(String);

impl PolicyName {
    pub(crate) fn new(value: impl AsRef<str>) -> Result<Self, RecipientError> {
        let value = value.as_ref();
        if !is_valid_slug(value) {
            return Err(RecipientError::InvalidPolicyName);
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PolicyName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgeRecipientPolicy {
    name: PolicyName,
    recipients: Vec<AgeRecipient>,
}

impl AgeRecipientPolicy {
    pub fn new(name: PolicyName, recipients: Vec<AgeRecipient>) -> Result<Self, RecipientError> {
        if recipients.is_empty() {
            return Err(RecipientError::EmptyPolicy);
        }
        let mut seen = HashSet::with_capacity(recipients.len());
        if recipients
            .iter()
            .any(|recipient| !seen.insert(recipient.as_str()))
        {
            return Err(RecipientError::DuplicateAgeRecipient);
        }
        Ok(Self { name, recipients })
    }

    pub(crate) fn name(&self) -> &PolicyName {
        &self.name
    }

    pub fn recipients(&self) -> &[AgeRecipient] {
        &self.recipients
    }

    pub(crate) fn matches(&self, actual: &[AgeRecipient]) -> bool {
        self.diff(actual).is_empty()
    }

    pub(crate) fn diff(&self, actual: &[AgeRecipient]) -> RecipientSetDiff {
        let desired = self
            .recipients
            .iter()
            .map(AgeRecipient::as_str)
            .collect::<HashSet<_>>();
        let actual = actual
            .iter()
            .map(AgeRecipient::as_str)
            .collect::<HashSet<_>>();
        RecipientSetDiff {
            added: desired.difference(&actual).count(),
            removed: actual.difference(&desired).count(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecipientSetDiff {
    pub(crate) added: usize,
    pub(crate) removed: usize,
}

impl RecipientSetDiff {
    pub(crate) const fn is_empty(self) -> bool {
        self.added == 0 && self.removed == 0
    }
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum RecipientError {
    #[error("policy name must be lowercase kebab-case and at most 64 bytes")]
    InvalidPolicyName,
    #[error("post-quantum age recipient (`age1pq1...`) is invalid")]
    InvalidAgeRecipient,
    #[error(
        "legacy pure-X25519 `age1...` recipients are unsupported; generate a hybrid post-quantum `age1pq1...` identity with `gitveil identity generate`"
    )]
    LegacyX25519Unsupported,
    #[error("age recipient must use its canonical lowercase encoding")]
    NonCanonicalAgeRecipient,
    #[error("age recipient policy must contain at least one recipient")]
    EmptyPolicy,
    #[error("age recipient policy contains a duplicate recipient")]
    DuplicateAgeRecipient,
}

#[cfg(test)]
mod tests {
    use super::{AgeRecipient, RecipientError, RecipientSetDiff};

    /// Official C2SP hybrid post-quantum (`mlkem768x25519`) test vector.
    const TEST_PQ_RECIPIENT: &str = "age1pq1x34nzsvr0rxjsgdn8zgyhfe8j7ceq5r9rdelkjuh3y235jzxshfg87pzf5zrqtzdxz95paef6caq5aapdmwjjqpjfdyxnzr2zampc3uxy0dg4z2n2gm9su72p0pc3u0jvev55l694v78snxg3yzvcl7yda0eyytqj6a0ec477lnhcy5hzpz4zq3pxanve4cn62gqj3pjy5lqj9c6kyj4v2z8alktn8zh99970x79gjkv7522hv9kfz35zsnxhsx8wwtmu9cy3ftzjgwcp4sshn3llnylnpdsyz5jm72vefv4x5vfwytrefxg4wq3mv42wcrvkj742479zrxzpvp2p3e9fed9f0739vcu80r7ma28qfhnvlv4gfzel9q654dj3zmuvvz893azhxdvs9fxd0r7jzchzcfcs5mkyyjxhw0n2z6dvp9yn9qfdp29h0azxqyjw6v7fhyuzj7zel0uq6j9rd7wgrpz7mf5dnj43jwsgvrc8qcnhy7tu6dkdujuxzkp9xj43xe8h92ktre2a3u3s8mm5mrp9nr9pwkgtz4mdlq9hgn4fps4k57ff6wddn2fy23t47sm20r8km8sd2pcyyafnet8f0dajsrlyjeah4n3mssr6aseevuuskdvq5lzguyvpgwpta742c6698vgutzqgny8usfg0w2he7kq5vyxjd0f9hqg8xk26y9e4th0gezq92q4cpp5p2y9hf5f2cje5l0c3sa3a2qxmm38pxxvhxh99yzmfz0zk7r2s64nnwjhkfgfr3gf8xnmppcgmaykvh5sh6g7vk9790rf8ws0axmr2t7z8aae5fq2029uvcn2ghgt4fu4wgwdc0k0cz52qkvwmuzj8p8k5jgf3xzk5zmrkavjekjrpeq408xz3zxazwkc6tyfmhayrkfpjhwtz5mp8j8guqe43k2q6m2kte03vrw27y3wmqyu5etmt9dnkwcnnpmu9gz9dekfhdevf42ucshphnrk38ra6hx8w5f8q5ru0xdhrjxmwqf6cused7zc5xvq43r0zscjglpwlptpwydhqw64xz7ptjdyeyzpq2zkxtmzg29gzjpvzva4d3l0cenn9xs297wf4y4ukwrunf57xj6pm7nvrkwvtrt8hwcmgv8x7ajw7258ugf9wvkmk4052ekg87tw5vnx8nq2swyzv77v8yqlwsenvamr0zssknwts8rrhfuwj7ykysnq9jxy0uv3kuyt22djszjdtvpz6d0s0kwh8ryynddzud92emeyvvyqktd0jtj7rvvg5gch25v8smlvny3kvn5gagyz475ze2y6q466xqmz2n3hs77lddeqyta2nch5k2u5yacuk9ywnwfdzvyejnucz724hj77hrrmakm7pr3kxsrxq22ejexlud9fy2kdqmkg5yncz7jm5wv2qjk5w5kvcpqsry2yqffh2la52dxfjkjq5rzhjzeyn6dupn0qwtyv7s4lwg3xdarsdlwe2y3tujy480y7z39q259fzx6jhd2j0f5hagqpcpees7hzc2yrk5cy788uk3s7qvp5cpepx24gvws3m2g433exgwppnkjscec8qu4y9z9r7vccexjcjaen42245lmgmxmuavg9alej92322gvvyy2t6267v09ch64y0m53jff0vjj96s0ypk60hr3jw4myd6m5hpn3xjstx7tl2szhpr5qe8jj08ydjc4wy2rch2fhuy3pdfjax5awe9j99ly5hkntzz9fe5zatgjvzdd0kgtxs25njnajyf6ssekp7gelxquusn4pt25czh3scj68kq79wdn5tgm6yvm9nzavrg043x3msnygf8dweknw5jmqd0uvny6ttsn09508k0c55zfnegrm9efhxpfqdkmhh6gjtqmwze9pyyzk3tlhl53k2ykx3qheyty7saeq0d3fzv49zc0k";
    const LEGACY_X25519: &str = "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq";

    #[test]
    fn set_diff_emptiness_reflects_both_directions() {
        let drift = |added, removed| RecipientSetDiff { added, removed };
        assert!(drift(0, 0).is_empty());
        assert!(!drift(1, 0).is_empty());
        assert!(!drift(0, 1).is_empty());
        assert!(!drift(2, 1).is_empty());
    }

    #[test]
    fn accepts_canonical_post_quantum_recipient_and_computes_stable_fingerprint() {
        let recipient = AgeRecipient::new(TEST_PQ_RECIPIENT).expect("valid pq recipient");
        assert_eq!(recipient.as_str(), TEST_PQ_RECIPIENT);
        let fp = recipient.fingerprint();
        assert!(fp.starts_with("fp:"));
        assert_eq!(fp.len(), 3 + 16);
        assert!(recipient.matches_selector(TEST_PQ_RECIPIENT));
        assert!(recipient.matches_selector(&fp));
        assert!(!recipient.matches_selector("fp:0000000000000000"));
    }

    #[test]
    fn rejects_legacy_x25519_recipients_unconditionally() {
        assert_eq!(
            AgeRecipient::new(LEGACY_X25519),
            Err(RecipientError::LegacyX25519Unsupported)
        );
    }

    #[test]
    fn rejects_non_canonical_uppercase_and_malformed_recipients() {
        assert_eq!(
            AgeRecipient::new(TEST_PQ_RECIPIENT.to_uppercase()),
            Err(RecipientError::NonCanonicalAgeRecipient)
        );
        assert_eq!(
            AgeRecipient::new("not-an-age-recipient"),
            Err(RecipientError::InvalidAgeRecipient)
        );
        assert_eq!(
            AgeRecipient::new("age1pq1invalid"),
            Err(RecipientError::InvalidAgeRecipient)
        );
    }
}
