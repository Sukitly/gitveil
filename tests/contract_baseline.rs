use base64::Engine as _;
use gitveil::baseline::{BaselineRecord, CipherSummary, unit_view};
use gitveil::config::SourceFormat;
use gitveil::envelope::{CiphertextEnvelope, ENVELOPE_CIPHER, ENVELOPE_VERSION, RECIPIENT_SCHEME};
use gitveil::source::parse;

const SALT: [u8; 32] = [7; 32];
const CANARY: &str = "gitveil-baseline-canary-value";
const PQ_RECIPIENT: &str = "age1pq1x34nzsvr0rxjsgdn8zgyhfe8j7ceq5r9rdelkjuh3y235jzxshfg87pzf5zrqtzdxz95paef6caq5aapdmwjjqpjfdyxnzr2zampc3uxy0dg4z2n2gm9su72p0pc3u0jvev55l694v78snxg3yzvcl7yda0eyytqj6a0ec477lnhcy5hzpz4zq3pxanve4cn62gqj3pjy5lqj9c6kyj4v2z8alktn8zh99970x79gjkv7522hv9kfz35zsnxhsx8wwtmu9cy3ftzjgwcp4sshn3llnylnpdsyz5jm72vefv4x5vfwytrefxg4wq3mv42wcrvkj742479zrxzpvp2p3e9fed9f0739vcu80r7ma28qfhnvlv4gfzel9q654dj3zmuvvz893azhxdvs9fxd0r7jzchzcfcs5mkyyjxhw0n2z6dvp9yn9qfdp29h0azxqyjw6v7fhyuzj7zel0uq6j9rd7wgrpz7mf5dnj43jwsgvrc8qcnhy7tu6dkdujuxzkp9xj43xe8h92ktre2a3u3s8mm5mrp9nr9pwkgtz4mdlq9hgn4fps4k57ff6wddn2fy23t47sm20r8km8sd2pcyyafnet8f0dajsrlyjeah4n3mssr6aseevuuskdvq5lzguyvpgwpta742c6698vgutzqgny8usfg0w2he7kq5vyxjd0f9hqg8xk26y9e4th0gezq92q4cpp5p2y9hf5f2cje5l0c3sa3a2qxmm38pxxvhxh99yzmfz0zk7r2s64nnwjhkfgfr3gf8xnmppcgmaykvh5sh6g7vk9790rf8ws0axmr2t7z8aae5fq2029uvcn2ghgt4fu4wgwdc0k0cz52qkvwmuzj8p8k5jgf3xzk5zmrkavjekjrpeq408xz3zxazwkc6tyfmhayrkfpjhwtz5mp8j8guqe43k2q6m2kte03vrw27y3wmqyu5etmt9dnkwcnnpmu9gz9dekfhdevf42ucshphnrk38ra6hx8w5f8q5ru0xdhrjxmwqf6cused7zc5xvq43r0zscjglpwlptpwydhqw64xz7ptjdyeyzpq2zkxtmzg29gzjpvzva4d3l0cenn9xs297wf4y4ukwrunf57xj6pm7nvrkwvtrt8hwcmgv8x7ajw7258ugf9wvkmk4052ekg87tw5vnx8nq2swyzv77v8yqlwsenvamr0zssknwts8rrhfuwj7ykysnq9jxy0uv3kuyt22djszjdtvpz6d0s0kwh8ryynddzud92emeyvvyqktd0jtj7rvvg5gch25v8smlvny3kvn5gagyz475ze2y6q466xqmz2n3hs77lddeqyta2nch5k2u5yacuk9ywnwfdzvyejnucz724hj77hrrmakm7pr3kxsrxq22ejexlud9fy2kdqmkg5yncz7jm5wv2qjk5w5kvcpqsry2yqffh2la52dxfjkjq5rzhjzeyn6dupn0qwtyv7s4lwg3xdarsdlwe2y3tujy480y7z39q259fzx6jhd2j0f5hagqpcpees7hzc2yrk5cy788uk3s7qvp5cpepx24gvws3m2g433exgwppnkjscec8qu4y9z9r7vccexjcjaen42245lmgmxmuavg9alej92322gvvyy2t6267v09ch64y0m53jff0vjj96s0ypk60hr3jw4myd6m5hpn3xjstx7tl2szhpr5qe8jj08ydjc4wy2rch2fhuy3pdfjax5awe9j99ly5hkntzz9fe5zatgjvzdd0kgtxs25njnajyf6ssekp7gelxquusn4pt25czh3scj68kq79wdn5tgm6yvm9nzavrg043x3msnygf8dweknw5jmqd0uvny6ttsn09508k0c55zfnegrm9efhxpfqdkmhh6gjtqmwze9pyyzk3tlhl53k2ykx3qheyty7saeq0d3fzv49zc0k";

fn document(body: &str) -> gitveil::source::SourceDocument {
    parse(SourceFormat::Dotenv, body.as_bytes()).expect("document")
}

fn token(seed: u8) -> String {
    format!(
        "GV2[{}]",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([seed; 44])
    )
}

fn envelope(leaf_a: u8, leaf_b: u8, layout: u8) -> CiphertextEnvelope {
    let text = serde_json::json!({
        "version": ENVELOPE_VERSION,
        "format": "dotenv",
        "cipher": ENVELOPE_CIPHER,
        "recipients": [
            {
                "scheme": RECIPIENT_SCHEME,
                "recipient": PQ_RECIPIENT,
                "wrappedKey": "-----BEGIN AGE ENCRYPTED FILE-----\npayload\n-----END AGE ENCRYPTED FILE-----\n"
            }
        ],
        "data": {
            "A": token(leaf_a),
            "B": token(leaf_b)
        },
        "layout": token(layout),
        "mac": "0".repeat(64)
    })
    .to_string();
    CiphertextEnvelope::parse(text.as_bytes(), SourceFormat::Dotenv).expect("envelope")
}

fn summary() -> CipherSummary {
    CipherSummary::from_envelope(&envelope(1, 2, 3))
}

#[test]
fn capture_answers_key_and_layout_equivalence() {
    let base = document(&format!("# comment\nA={CANARY}\nB=two\n"));
    let record = BaselineRecord::capture(&base, &summary(), SALT);

    // Unchanged document matches everywhere.
    let same = document(&format!("# comment\nA={CANARY}\nB=two\n"));
    assert_eq!(
        record.unit_matches("A", unit_view(&same, "A").as_ref()),
        Some(true)
    );
    assert_eq!(
        record.unit_matches("B", unit_view(&same, "B").as_ref()),
        Some(true)
    );
    assert!(record.residual_layout_matches(&same));

    // A changed value is detected per unit.
    let changed = document("# comment\nA=changed\nB=two\n");
    assert_eq!(
        record.unit_matches("A", unit_view(&changed, "A").as_ref()),
        Some(false)
    );
    assert_eq!(
        record.unit_matches("B", unit_view(&changed, "B").as_ref()),
        Some(true)
    );

    // A comment attached to a key belongs to that key's unit.
    let comment_changed = document(&format!("# different comment\nA={CANARY}\nB=two\n"));
    assert_eq!(
        record.unit_matches("A", unit_view(&comment_changed, "A").as_ref()),
        Some(false)
    );
    assert!(record.residual_layout_matches(&comment_changed));

    // A trailing file comment is residual layout, not any key's unit.
    let tail_changed = document(&format!("# comment\nA={CANARY}\nB=two\n# tail\n"));
    assert_eq!(
        record.unit_matches("A", unit_view(&tail_changed, "A").as_ref()),
        Some(true)
    );
    assert!(!record.residual_layout_matches(&tail_changed));

    // Unknown keys answer None so callers can distinguish additions.
    assert_eq!(
        record.unit_matches("NEW", unit_view(&changed, "NEW").as_ref()),
        None
    );
    assert!(!record.has_key("NEW"));
    assert!(record.has_key("A"));
}

#[test]
fn digests_are_salt_dependent_and_leak_no_values() {
    let base = document(&format!("A={CANARY}\n"));
    let record = BaselineRecord::capture(&base, &summary(), SALT);
    let other_salt = BaselineRecord::capture(&base, &summary(), [9; 32]);

    let serialized = record.to_json().expect("serialize");
    let text = String::from_utf8(serialized.clone()).expect("utf-8");
    assert!(
        !text.contains(CANARY),
        "baseline must not contain plaintext values"
    );

    let restored = BaselineRecord::from_json(&serialized).expect("round trip");
    assert_eq!(
        restored.unit_matches("A", unit_view(&base, "A").as_ref()),
        Some(true)
    );

    let foreign = other_salt.to_json().expect("serialize");
    assert_ne!(
        serialized, foreign,
        "different salts must produce different digests"
    );
}

#[test]
fn cipher_side_diff_detects_unit_changes_without_decryption() {
    let base = document("A=1\nB=2\n");
    let record = BaselineRecord::capture(&base, &summary(), SALT);

    let same = CipherSummary::from_envelope(&envelope(1, 2, 3));
    assert!(record.diff_cipher(&same).is_empty());

    // One leaf re-encrypted: only that unit reports as changed.
    let changed = CipherSummary::from_envelope(&envelope(9, 2, 3));
    let diff = record.diff_cipher(&changed);
    assert_eq!(diff.changed, vec!["A".to_owned()]);
    assert!(diff.added.is_empty() && diff.removed.is_empty());
    assert!(!diff.layout_changed);

    // Layout ciphertext changed: reported as a layout change.
    let layout = CipherSummary::from_envelope(&envelope(1, 2, 8));
    assert!(record.diff_cipher(&layout).layout_changed);
}

#[test]
fn plain_side_diff_reports_changed_added_and_removed_keys() {
    let base = document("A=1\nB=2\n");
    let record = BaselineRecord::capture(&base, &summary(), SALT);
    let current = document("A=changed\nC=new\n");
    let diff = record.diff_plain(&current);
    assert_eq!(diff.changed, vec!["A".to_owned()]);
    assert_eq!(diff.added, vec!["C".to_owned()]);
    assert_eq!(diff.removed, vec!["B".to_owned()]);
    assert!(
        !diff.layout_changed,
        "per-key changes must not count as residual layout drift"
    );
}

#[test]
fn corrupt_serialized_records_are_rejected() {
    assert!(BaselineRecord::from_json(b"not json").is_err());
    assert!(BaselineRecord::from_json(br#"{"version":99}"#).is_err());
}

// A record whose salt does not decode to the 32 bytes every digest was
// computed with cannot arbitrate anything; it must be rejected at parse time
// instead of silently mismatching (or matching) every digest.
#[test]
fn records_with_a_corrupt_salt_are_rejected() {
    let with_salt = |salt: &str| {
        format!(
            r#"{{"version":3,"salt":"{salt}","keys":{{}},"layout":"","cipher_units":{{}},"cipher_layout":""}}"#
        )
    };
    assert!(
        BaselineRecord::from_json(with_salt("zz").as_bytes()).is_err(),
        "non-hexadecimal salt must be rejected"
    );
    assert!(
        BaselineRecord::from_json(with_salt("abcd").as_bytes()).is_err(),
        "a salt that is not 32 bytes must be rejected"
    );
    let valid = hex::encode([7_u8; 32]);
    assert!(BaselineRecord::from_json(with_salt(&valid).as_bytes()).is_ok());
}

#[test]
fn non_mapping_roots_fall_back_to_a_whole_document_unit() {
    let base = parse(SourceFormat::Json, b"[1, 2, 3]").expect("sequence document");
    let record = BaselineRecord::capture(&base, &summary(), SALT);
    let same = parse(SourceFormat::Json, b"[1, 2, 3]").expect("sequence document");
    let changed = parse(SourceFormat::Json, b"[1, 2, 4]").expect("sequence document");
    assert_eq!(
        record.unit_matches(
            BaselineRecord::ROOT_UNIT,
            unit_view(&same, BaselineRecord::ROOT_UNIT).as_ref()
        ),
        Some(true)
    );
    assert_eq!(
        record.unit_matches(
            BaselineRecord::ROOT_UNIT,
            unit_view(&changed, BaselineRecord::ROOT_UNIT).as_ref()
        ),
        Some(false)
    );
}
