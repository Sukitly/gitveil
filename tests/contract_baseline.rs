use base64::Engine as _;
use gitveil::baseline::{BaselineRecord, CipherSummary};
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

fn envelope_json(leaf_a: u8, leaf_b: u8, layout: u8) -> Vec<u8> {
    serde_json::json!({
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
    .to_string()
    .into_bytes()
}

fn envelope(leaf_a: u8, leaf_b: u8, layout: u8) -> CiphertextEnvelope {
    CiphertextEnvelope::parse(&envelope_json(leaf_a, leaf_b, layout), SourceFormat::Dotenv)
        .expect("envelope")
}

#[test]
fn plain_side_diff_distinguishes_key_attached_comments_from_file_headers_and_trailers() {
    let base = document(&format!("# header\n\n# for A\nA={CANARY}\nB=two\n"));
    let record = BaselineRecord::capture(&base, &envelope_json(1, 2, 3), SALT).expect("capture");

    // Unchanged document has an empty plain diff.
    let same = document(&format!("# header\n\n# for A\nA={CANARY}\nB=two\n"));
    assert!(record.diff_plain(&same).is_empty());

    // Editing a key's value or its attached comment marks only that key.
    let value_changed = document("# header\n\n# for A\nA=changed\nB=two\n");
    let diff = record.diff_plain(&value_changed);
    assert_eq!(diff.changed, vec!["A".to_owned()]);
    assert!(!diff.layout_changed);

    let attached_changed = document(&format!("# header\n\n# other for A\nA={CANARY}\nB=two\n"));
    let diff = record.diff_plain(&attached_changed);
    assert_eq!(diff.changed, vec!["A".to_owned()]);
    assert!(!diff.layout_changed);

    // Editing the blank-line-separated file header or trailing comment marks residual layout only.
    let header_changed = document(&format!("# edited header\n\n# for A\nA={CANARY}\nB=two\n"));
    let diff = record.diff_plain(&header_changed);
    assert!(diff.changed.is_empty());
    assert!(diff.layout_changed);

    let tail_changed = document(&format!("# header\n\n# for A\nA={CANARY}\nB=two\n# tail\n"));
    let diff = record.diff_plain(&tail_changed);
    assert!(diff.changed.is_empty());
    assert!(diff.layout_changed);
}

#[test]
fn digests_are_salt_dependent_and_leak_no_values() {
    let base = document(&format!("A={CANARY}\n"));
    let env_bytes = envelope_json(1, 2, 3);
    let record = BaselineRecord::capture(&base, &env_bytes, SALT).expect("capture");
    let other_salt = BaselineRecord::capture(&base, &env_bytes, [9; 32]).expect("capture");

    let serialized = record.to_json().expect("serialize");
    let text = String::from_utf8(serialized.clone()).expect("utf-8");
    assert!(
        !text.contains(CANARY),
        "baseline must not contain plaintext values"
    );

    let restored = BaselineRecord::from_json(&serialized).expect("round trip");
    assert!(restored.diff_plain(&base).is_empty());
    assert_eq!(restored.base_envelope(), env_bytes.as_slice());

    let foreign = other_salt.to_json().expect("serialize");
    assert_ne!(
        serialized, foreign,
        "different salts must produce different digests"
    );
}

#[test]
fn cipher_side_diff_derives_directly_from_recorded_envelope_without_decryption() {
    let base = document("A=1\nB=2\n");
    let record = BaselineRecord::capture(&base, &envelope_json(1, 2, 3), SALT).expect("capture");

    let same = CipherSummary::from_envelope(&envelope(1, 2, 3));
    assert!(record.diff_cipher(&same).is_empty());

    let changed = CipherSummary::from_envelope(&envelope(9, 2, 3));
    let diff = record.diff_cipher(&changed);
    assert_eq!(diff.changed, vec!["A".to_owned()]);
    assert!(diff.added.is_empty() && diff.removed.is_empty());
    assert!(!diff.layout_changed);

    let layout = CipherSummary::from_envelope(&envelope(1, 2, 8));
    assert!(record.diff_cipher(&layout).layout_changed);
}

#[test]
fn plain_side_diff_reports_changed_added_and_removed_keys() {
    let base = document("A=1\nB=2\n");
    let record = BaselineRecord::capture(&base, &envelope_json(1, 2, 3), SALT).expect("capture");
    let current = document("A=changed\nC=new\n");
    let diff = record.diff_plain(&current);
    assert_eq!(diff.changed, vec!["A".to_owned()]);
    assert_eq!(diff.added, vec!["C".to_owned()]);
    assert_eq!(diff.removed, vec!["B".to_owned()]);
    assert!(!diff.layout_changed);
}

#[test]
fn corrupt_records_salts_and_envelopes_are_rejected() {
    assert!(BaselineRecord::from_json(b"not json").is_err());
    assert!(BaselineRecord::from_json(br#"{"version":99}"#).is_err());
    assert!(BaselineRecord::capture(&document("A=1\n"), b"not an envelope", SALT).is_err());

    let valid_env = String::from_utf8(envelope_json(1, 2, 3)).expect("utf8");
    let make = |salt: &str, env: &str| {
        serde_json::json!({
            "version": 2,
            "salt": salt,
            "keys": {},
            "layout": "",
            "envelope": env,
        })
        .to_string()
        .into_bytes()
    };
    let valid_salt = hex::encode([7_u8; 32]);
    assert!(BaselineRecord::from_json(&make("zz", &valid_env)).is_err());
    assert!(BaselineRecord::from_json(&make("abcd", &valid_env)).is_err());
    assert!(BaselineRecord::from_json(&make(&valid_salt, "corrupt")).is_err());
    assert!(BaselineRecord::from_json(&make(&valid_salt, &valid_env)).is_ok());
}

#[test]
fn non_mapping_roots_fall_back_to_a_whole_document_unit() {
    let base = parse(SourceFormat::Json, b"[1, 2, 3]").expect("sequence document");
    let record = BaselineRecord::capture(&base, &envelope_json(1, 2, 3), SALT).expect("capture");
    let same = parse(SourceFormat::Json, b"[1, 2, 3]").expect("sequence document");
    let changed = parse(SourceFormat::Json, b"[1, 2, 4]").expect("sequence document");
    assert!(record.diff_plain(&same).is_empty());
    assert_eq!(
        record.diff_plain(&changed).changed,
        vec![BaselineRecord::ROOT_UNIT.to_owned()]
    );
}
