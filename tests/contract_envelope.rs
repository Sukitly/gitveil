use base64::Engine as _;
use gitveil::config::SourceFormat;
use gitveil::crypto;
use gitveil::envelope::{CiphertextEnvelope, ENVELOPE_CIPHER, ENVELOPE_VERSION, RECIPIENT_SCHEME};
use gitveil::recipient::{AgeRecipient, AgeRecipientPolicy};
use gitveil::source::parse;

const PQ_RECIPIENT: &str = "age1pq1x34nzsvr0rxjsgdn8zgyhfe8j7ceq5r9rdelkjuh3y235jzxshfg87pzf5zrqtzdxz95paef6caq5aapdmwjjqpjfdyxnzr2zampc3uxy0dg4z2n2gm9su72p0pc3u0jvev55l694v78snxg3yzvcl7yda0eyytqj6a0ec477lnhcy5hzpz4zq3pxanve4cn62gqj3pjy5lqj9c6kyj4v2z8alktn8zh99970x79gjkv7522hv9kfz35zsnxhsx8wwtmu9cy3ftzjgwcp4sshn3llnylnpdsyz5jm72vefv4x5vfwytrefxg4wq3mv42wcrvkj742479zrxzpvp2p3e9fed9f0739vcu80r7ma28qfhnvlv4gfzel9q654dj3zmuvvz893azhxdvs9fxd0r7jzchzcfcs5mkyyjxhw0n2z6dvp9yn9qfdp29h0azxqyjw6v7fhyuzj7zel0uq6j9rd7wgrpz7mf5dnj43jwsgvrc8qcnhy7tu6dkdujuxzkp9xj43xe8h92ktre2a3u3s8mm5mrp9nr9pwkgtz4mdlq9hgn4fps4k57ff6wddn2fy23t47sm20r8km8sd2pcyyafnet8f0dajsrlyjeah4n3mssr6aseevuuskdvq5lzguyvpgwpta742c6698vgutzqgny8usfg0w2he7kq5vyxjd0f9hqg8xk26y9e4th0gezq92q4cpp5p2y9hf5f2cje5l0c3sa3a2qxmm38pxxvhxh99yzmfz0zk7r2s64nnwjhkfgfr3gf8xnmppcgmaykvh5sh6g7vk9790rf8ws0axmr2t7z8aae5fq2029uvcn2ghgt4fu4wgwdc0k0cz52qkvwmuzj8p8k5jgf3xzk5zmrkavjekjrpeq408xz3zxazwkc6tyfmhayrkfpjhwtz5mp8j8guqe43k2q6m2kte03vrw27y3wmqyu5etmt9dnkwcnnpmu9gz9dekfhdevf42ucshphnrk38ra6hx8w5f8q5ru0xdhrjxmwqf6cused7zc5xvq43r0zscjglpwlptpwydhqw64xz7ptjdyeyzpq2zkxtmzg29gzjpvzva4d3l0cenn9xs297wf4y4ukwrunf57xj6pm7nvrkwvtrt8hwcmgv8x7ajw7258ugf9wvkmk4052ekg87tw5vnx8nq2swyzv77v8yqlwsenvamr0zssknwts8rrhfuwj7ykysnq9jxy0uv3kuyt22djszjdtvpz6d0s0kwh8ryynddzud92emeyvvyqktd0jtj7rvvg5gch25v8smlvny3kvn5gagyz475ze2y6q466xqmz2n3hs77lddeqyta2nch5k2u5yacuk9ywnwfdzvyejnucz724hj77hrrmakm7pr3kxsrxq22ejexlud9fy2kdqmkg5yncz7jm5wv2qjk5w5kvcpqsry2yqffh2la52dxfjkjq5rzhjzeyn6dupn0qwtyv7s4lwg3xdarsdlwe2y3tujy480y7z39q259fzx6jhd2j0f5hagqpcpees7hzc2yrk5cy788uk3s7qvp5cpepx24gvws3m2g433exgwppnkjscec8qu4y9z9r7vccexjcjaen42245lmgmxmuavg9alej92322gvvyy2t6267v09ch64y0m53jff0vjj96s0ypk60hr3jw4myd6m5hpn3xjstx7tl2szhpr5qe8jj08ydjc4wy2rch2fhuy3pdfjax5awe9j99ly5hkntzz9fe5zatgjvzdd0kgtxs25njnajyf6ssekp7gelxquusn4pt25czh3scj68kq79wdn5tgm6yvm9nzavrg043x3msnygf8dweknw5jmqd0uvny6ttsn09508k0c55zfnegrm9efhxpfqdkmhh6gjtqmwze9pyyzk3tlhl53k2ykx3qheyty7saeq0d3fzv49zc0k";

fn fake_token(fill: u8) -> String {
    let raw = vec![fill; 44];
    format!(
        "GV2[{}]",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw)
    )
}

fn valid_envelope_json(format: &str) -> String {
    serde_json::json!({
        "version": ENVELOPE_VERSION,
        "format": format,
        "cipher": ENVELOPE_CIPHER,
        "recipients": [
            {
                "scheme": RECIPIENT_SCHEME,
                "recipient": PQ_RECIPIENT,
                "wrappedKey": "-----BEGIN AGE ENCRYPTED FILE-----\npayload\n-----END AGE ENCRYPTED FILE-----\n"
            }
        ],
        "data": {
            "TOKEN_unencrypted": fake_token(1),
            "ENABLED": fake_token(2)
        },
        "layout": fake_token(3),
        "mac": "0".repeat(64)
    })
    .to_string()
}

#[test]
fn ciphertext_format_is_self_describing() {
    assert_eq!(
        CiphertextEnvelope::detect_format(valid_envelope_json("dotenv").as_bytes())
            .expect("detect"),
        SourceFormat::Dotenv
    );
    assert_eq!(
        CiphertextEnvelope::detect_format(valid_envelope_json("yaml").as_bytes()).expect("detect"),
        SourceFormat::Yaml
    );
    assert!(CiphertextEnvelope::detect_format(b"KEY=value\n").is_err());
    assert!(CiphertextEnvelope::detect_format(b"{not json").is_err());
}

#[test]
fn keyless_validation_accepts_only_full_post_quantum_v2_envelope() {
    let valid = valid_envelope_json("dotenv");
    let envelope =
        CiphertextEnvelope::parse(valid.as_bytes(), SourceFormat::Dotenv).expect("valid envelope");
    assert_eq!(envelope.format(), SourceFormat::Dotenv);
    assert_eq!(envelope.age_recipients().len(), 1);
    assert!(
        envelope
            .leaf_ciphertexts()
            .contains_key("$/k:TOKEN_unencrypted")
    );

    let legacy_x25519 = "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq";
    for malformed in [
        valid.replace(&fake_token(1), "plaintext"),
        valid.replace("\"version\":2", "\"version\":1"),
        valid.replace(ENVELOPE_CIPHER, "aes-256-gcm"),
        valid.replace(RECIPIENT_SCHEME, "age-x25519"),
        valid.replace(PQ_RECIPIENT, legacy_x25519),
        valid.replace(&"0".repeat(64), "shortmac"),
    ] {
        assert!(
            CiphertextEnvelope::parse(malformed.as_bytes(), SourceFormat::Dotenv).is_err(),
            "accepted malformed envelope:\n{malformed}"
        );
    }
}

#[test]
fn native_pq_encrypt_decrypt_round_trips_source_semantics_without_leaking_values() {
    let identity = age::pq::Identity::generate();
    let recipient = AgeRecipient::from_pq(&identity.to_public());
    let policy = AgeRecipientPolicy::new(
        gitveil::manifest::Manifest::parse(
            format!(
                r#"{{"version":2,"recipientPolicies":{{"team":{{"age":["{recipient}"]}}}},"files":[]}}"#
            )
            .as_bytes(),
        )
        .expect("manifest")
        .entries()
        .first()
        .map_or_else(
            || {
                let m = gitveil::manifest::Manifest::parse(
                    format!(
                        r#"{{"version":2,"recipientPolicies":{{"team":{{"age":["{recipient}"]}}}},"files":[{{"path":".env","format":"dotenv","recipientPolicy":"team"}}]}}"#
                    )
                    .as_bytes(),
                )
                .expect("manifest");
                m.entries()[0].recipient_policy().clone()
            },
            |e| e.recipient_policy().clone(),
        ),
        vec![recipient],
    )
    .expect("policy");

    let source = parse(
        SourceFormat::Dotenv,
        b"# private comment\nTOKEN=super-secret-canary\n",
    )
    .expect("source parses");
    let ciphertext = crypto::encrypt_new(&source, &policy).expect("encrypt");
    let text = String::from_utf8(ciphertext.clone()).expect("utf-8");
    assert!(!text.contains("super-secret-canary"));
    assert!(!text.contains("private comment"));

    let (restored, _, _) =
        crypto::decrypt(&ciphertext, SourceFormat::Dotenv, &[identity]).expect("decrypt");
    assert!(source.semantic_eq(&restored));
    assert!(
        String::from_utf8(restored.generate().expect("generate"))
            .expect("UTF-8")
            .contains("# private comment")
    );
}
