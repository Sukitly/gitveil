use gitveil::config::SourceFormat;
use gitveil::source::{Layout, LineEnding, Node, Scalar, SourceDocument, SourceError, parse};

#[test]
fn dotenv_preserves_comments_order_export_and_crlf() {
    let input = b"# database credential\r\nexport DATABASE_URL='postgres://secret' # primary\r\nENABLED=true\r\n";
    let document = parse(SourceFormat::Dotenv, input).expect("dotenv parses");

    let keys = document.root().mapping_keys().expect("mapping");
    assert_eq!(keys, vec!["DATABASE_URL", "ENABLED"]);
    assert_eq!(
        document.root().get("ENABLED").and_then(Node::scalar),
        Some(&Scalar::String("true".into()))
    );

    let generated = document.generate().expect("dotenv generates");
    assert!(generated.windows(2).all(|w| w != b"\n\n") || generated.contains(&b'\r'));
    let generated = String::from_utf8(generated).expect("UTF-8");
    assert!(generated.contains("# database credential\r\n"));
    assert!(generated.contains("export DATABASE_URL="));
    assert!(generated.contains("# primary\r\n"));
    assert!(generated.find("DATABASE_URL").unwrap() < generated.find("ENABLED").unwrap());
}

#[test]
fn json_preserves_order_and_scalar_types() {
    let document = parse(
        SourceFormat::Json,
        br#"{"string":"1","number":1,"bool":true,"none":null,"nested":{"z":2}}"#,
    )
    .expect("JSON parses");

    assert_eq!(
        document.root().mapping_keys().expect("mapping"),
        vec!["string", "number", "bool", "none", "nested"]
    );
    assert!(matches!(
        document.root().get("string").and_then(Node::scalar),
        Some(Scalar::String(_))
    ));
    assert!(matches!(
        document.root().get("number").and_then(Node::scalar),
        Some(Scalar::Integer(_))
    ));
    assert!(matches!(
        document.root().get("bool").and_then(Node::scalar),
        Some(Scalar::Bool(true))
    ));

    let reparsed = parse(SourceFormat::Json, &document.generate().expect("generate"))
        .expect("generated JSON parses");
    assert!(document.semantic_eq(&reparsed));
}

#[test]
fn yaml_preserves_comment_tag_anchor_alias_and_rejects_complex_key() {
    let input = br"# service secret
defaults: &defaults
  token: !secret abc
service:
  <<: *defaults
";
    let document = parse(SourceFormat::Yaml, input).expect("YAML parses");
    let generated = String::from_utf8(document.generate().expect("generate")).expect("UTF-8");
    assert!(generated.contains("# service secret"));
    assert!(generated.contains("&defaults"));
    assert!(generated.contains("*defaults"));
    assert!(generated.contains("!secret"));
    assert!(
        document
            .root()
            .get("service")
            .and_then(|service| service.get("<<"))
            .is_none(),
        "alias topology must not duplicate the anchor target in semantic data"
    );

    for invalid in [
        b"? [a, b]\n: secret\n".as_slice(),
        b"1: secret\n".as_slice(),
        b"true: secret\n".as_slice(),
        b"null: secret\n".as_slice(),
    ] {
        assert!(
            parse(SourceFormat::Yaml, invalid).is_err(),
            "accepted non-string YAML key: {:?}",
            String::from_utf8_lossy(invalid)
        );
    }
}

#[test]
fn yaml_preserves_flow_block_sequence_and_multi_document_layout() {
    let input = br#"---
root: { tagged: !secret "abc", list: [&item one, *item, two] } # inline
block: |
  first
  second
---
other:
  - true
  - null
"#;
    let document = parse(SourceFormat::Yaml, input).expect("YAML parses");
    let generated = String::from_utf8(document.generate().expect("generate")).expect("UTF-8");
    assert!(generated.contains("{ tagged:"));
    assert!(generated.contains("[&item one, *item, two]"));
    let list = document
        .root()
        .at_path(
            &gitveil::source::NodePath::root()
                .child_index(0)
                .child_key("root")
                .child_key("list"),
        )
        .expect("semantic list");
    assert!(matches!(list, gitveil::source::Node::Sequence(values) if values.len() == 2));
    assert!(generated.contains("# inline"));
    assert!(generated.contains("block: |"));
    assert_eq!(generated.matches("---").count(), 2);
    let reparsed = parse(SourceFormat::Yaml, generated.as_bytes()).expect("reparse");
    assert!(
        document.semantic_eq(&reparsed),
        "generated:\n{generated}\nbefore: {:?}\nafter: {:?}",
        document.root(),
        reparsed.root()
    );
}

#[test]
fn toml_preserves_comments_order_types_and_datetime() {
    let input = br#"# token
name = "secret" # inline
literal = 'quoted'
multiline = """line one
line two"""
literal_multiline = '''alpha
beta'''
count = 3
when = 1979-05-27T07:32:00Z

[service]
enabled = true
"#;
    let document = parse(SourceFormat::Toml, input).expect("TOML parses");
    let generated = String::from_utf8(document.generate().expect("generate")).expect("UTF-8");
    assert!(generated.contains("# token"));
    assert!(generated.contains("# inline"));
    assert!(generated.contains("literal = 'quoted'"));
    assert!(generated.contains("multiline = \"\"\""));
    assert!(generated.contains("literal_multiline = '''"));
    assert!(generated.find("name").unwrap() < generated.find("count").unwrap());
    assert!(generated.contains("1979-05-27T07:32:00Z"));
}

#[test]
fn every_adapter_rejects_duplicate_keys_and_non_utf8() {
    let duplicates: &[(SourceFormat, &[u8])] = &[
        (SourceFormat::Dotenv, b"A=one\nA=two\n"),
        (SourceFormat::Json, br#"{"a":1,"a":2}"#),
        (SourceFormat::Yaml, b"a: one\na: two\n"),
        (SourceFormat::Toml, b"a = 1\na = 2\n"),
    ];

    for (format, input) in duplicates {
        assert!(parse(*format, input).is_err(), "{format:?}");
    }

    for format in [
        SourceFormat::Dotenv,
        SourceFormat::Json,
        SourceFormat::Yaml,
        SourceFormat::Toml,
    ] {
        assert!(parse(format, &[0xff, 0xfe]).is_err(), "{format:?}");
    }
}

#[test]
fn dotenv_layout_merges_comments_attached_to_different_keys() {
    let base = parse(SourceFormat::Dotenv, b"# a base\nA=one\n# b base\nB=two\n").expect("base");
    let ours = parse(SourceFormat::Dotenv, b"# a ours\nA=one\n# b base\nB=two\n").expect("ours");
    let theirs = parse(
        SourceFormat::Dotenv,
        b"# a base\nA=one\n# b theirs\nB=two\n",
    )
    .expect("theirs");
    let layout =
        gitveil::source::Layout::merge_three_way(base.layout(), ours.layout(), theirs.layout())
            .expect("different comments merge");
    let merged =
        gitveil::source::SourceDocument::new(SourceFormat::Dotenv, base.root().clone(), layout);
    let generated = String::from_utf8(merged.generate().expect("generate")).expect("UTF-8");
    assert!(generated.contains("# a ours"));
    assert!(generated.contains("# b theirs"));
}

#[test]
fn dotenv_layout_merges_different_key_additions() {
    let base = parse(SourceFormat::Dotenv, b"A=one\n").expect("base");
    let ours = parse(SourceFormat::Dotenv, b"A=one\nB=two\n").expect("ours");
    let theirs = parse(SourceFormat::Dotenv, b"A=one\nC=three\n").expect("theirs");
    let layout =
        gitveil::source::Layout::merge_three_way(base.layout(), ours.layout(), theirs.layout())
            .expect("different additions merge");
    assert_eq!(
        layout
            .dotenv()
            .iter()
            .map(|entry| entry.key.as_str())
            .collect::<Vec<_>>(),
        vec!["A", "B", "C"]
    );
}

#[test]
fn toml_layout_merges_inline_comments_attached_to_different_keys() {
    let base = parse(
        SourceFormat::Toml,
        b"a = 'one' # a base\nb = 'two' # b base\n",
    )
    .expect("base");
    let ours = parse(
        SourceFormat::Toml,
        b"a = 'one' # a ours\nb = 'two' # b base\n",
    )
    .expect("ours");
    let theirs = parse(
        SourceFormat::Toml,
        b"a = 'one' # a base\nb = 'two' # b theirs\n",
    )
    .expect("theirs");
    let layout =
        gitveil::source::Layout::merge_three_way(base.layout(), ours.layout(), theirs.layout())
            .expect("different TOML comments merge");
    let merged =
        gitveil::source::SourceDocument::new(SourceFormat::Toml, base.root().clone(), layout);
    let generated = String::from_utf8(merged.generate().expect("generate")).expect("UTF-8");
    assert!(generated.contains("# a ours"));
    assert!(generated.contains("# b theirs"));
}

#[test]
fn comment_dividers_are_not_misidentified_as_conflict_markers() {
    let dotenv =
        parse(SourceFormat::Dotenv, b"# =======\nA=one\n").expect("dotenv comment divider");
    assert_eq!(dotenv.root().mapping_keys(), Some(vec!["A"]));

    let yaml = parse(SourceFormat::Yaml, b"# =======\na: one\n").expect("yaml comment divider");
    assert_eq!(yaml.root().mapping_keys(), Some(vec!["a"]));

    let toml =
        parse(SourceFormat::Toml, b"# =======\na = \"one\"\n").expect("toml comment divider");
    assert_eq!(toml.root().mapping_keys(), Some(vec!["a"]));
}

#[test]
fn debug_formatting_redacts_decrypted_comments_and_template_bodies() {
    let canary = "top-secret-comment-canary";
    let cases = [
        (
            SourceFormat::Dotenv,
            format!("# {canary}\nA=val # inline {canary}\n# tail {canary}\n"),
        ),
        (SourceFormat::Yaml, format!("# {canary}\na: val\n")),
        (SourceFormat::Toml, format!("# {canary}\na = \"val\"\n")),
    ];
    for (format, body) in cases {
        let doc = parse(format, body.as_bytes()).expect("parse");
        let debug_doc = format!("{doc:?}");
        let debug_layout = format!("{:?}", doc.layout());
        assert!(
            !debug_doc.contains(canary),
            "{format:?} SourceDocument Debug leaked comment: {debug_doc}"
        );
        assert!(
            !debug_layout.contains(canary),
            "{format:?} Layout Debug leaked comment: {debug_layout}"
        );
    }
}

#[test]
fn unresolved_conflict_markers_are_rejected() {
    let input = b"<<<<<<< ours\nA=one\n=======\nA=two\n>>>>>>> theirs\n";
    assert!(parse(SourceFormat::Dotenv, input).is_err());
}

#[test]
fn yaml_generate_without_layout_template_fails_closed() {
    // Every product path (parse, envelope restore, three-way layout merge)
    // carries a template; a template-less document is a contract violation
    // and must not fall back to a lossy serializer.
    let document = SourceDocument::new(
        SourceFormat::Yaml,
        Node::scalar_value(Scalar::String("secret".to_owned())),
        Layout::new(LineEnding::Lf, true),
    );
    assert!(matches!(
        document.generate(),
        Err(SourceError::Generate { .. })
    ));
}

#[test]
fn yaml_empty_document_round_trips_as_null_root() {
    let document = parse(SourceFormat::Yaml, b"").expect("empty yaml");
    let generated = document.generate().expect("generate empty yaml");
    let reparsed = parse(SourceFormat::Yaml, &generated).expect("reparse empty yaml");
    assert!(document.semantic_eq(&reparsed));
}

#[test]
fn dotenv_single_quotes_keep_backslashes_literal_and_support_tab_inline_comments() {
    let input = b"WIN='C:\\temp\\secret' # path\nTAB=value\t# tab comment\n";
    let parsed = parse(SourceFormat::Dotenv, input).expect("parse dotenv");
    assert_eq!(
        parsed.root().get("WIN").and_then(Node::scalar),
        Some(&Scalar::String("C:\\temp\\secret".to_owned()))
    );
    assert_eq!(
        parsed.root().get("TAB").and_then(Node::scalar),
        Some(&Scalar::String("value".to_owned()))
    );
    let rendered = String::from_utf8(parsed.generate().expect("generate")).expect("UTF-8");
    assert!(rendered.contains("WIN='C:\\temp\\secret' # path"));
    assert!(rendered.contains("# tab comment"));
}

#[test]
fn json_preserves_compact_four_space_and_tab_indentation() {
    for sample in [
        "{\"a\":1,\"b\":{\"c\":2}}",
        "{\n    \"a\": 1,\n    \"b\": {\n        \"c\": 2\n    }\n}\n",
        "{\n\t\"a\": 1,\n\t\"b\": {\n\t\t\"c\": 2\n\t}\n}\n",
    ] {
        let doc = parse(SourceFormat::Json, sample.as_bytes()).expect("parse json");
        let rendered = String::from_utf8(doc.generate().expect("generate")).expect("utf8");
        assert_eq!(rendered, sample);
    }
}

#[test]
fn toml_and_yaml_merge_concurrent_key_additions_while_preserving_comments() {
    // TOML concurrent key additions
    let base = parse(SourceFormat::Toml, b"# keep comment\na = \"base\"\n").expect("toml base");
    let ours = parse(
        SourceFormat::Toml,
        b"# keep comment\na = \"base\"\nb = \"ours\"\n",
    )
    .expect("toml ours");
    let theirs = parse(
        SourceFormat::Toml,
        b"# keep comment\na = \"base\"\nc = \"theirs\"\n",
    )
    .expect("toml theirs");
    let gitveil::semantic::MergeResult::Merged(root) =
        gitveil::semantic::merge(base.root(), ours.root(), theirs.root())
    else {
        panic!("TOML concurrent key additions must merge");
    };
    let layout = Layout::merge_three_way(base.layout(), ours.layout(), theirs.layout())
        .expect("TOML layouts merge");
    let merged = SourceDocument::new(SourceFormat::Toml, root, layout);
    let rendered = String::from_utf8(merged.generate().expect("generate toml")).expect("utf8");
    assert!(rendered.contains("# keep comment"), "rendered:\n{rendered}");
    assert!(rendered.contains("b = \"ours\""), "rendered:\n{rendered}");
    assert!(rendered.contains("c = \"theirs\""), "rendered:\n{rendered}");

    // YAML concurrent key additions
    let base = parse(SourceFormat::Yaml, b"# keep yaml comment\na: base\n").expect("yaml base");
    let ours = parse(
        SourceFormat::Yaml,
        b"# keep yaml comment\na: base\nb: ours\n",
    )
    .expect("yaml ours");
    let theirs = parse(
        SourceFormat::Yaml,
        b"# keep yaml comment\na: base\nc: theirs\n",
    )
    .expect("yaml theirs");
    let gitveil::semantic::MergeResult::Merged(root) =
        gitveil::semantic::merge(base.root(), ours.root(), theirs.root())
    else {
        panic!("YAML concurrent key additions must merge");
    };
    let layout = Layout::merge_three_way(base.layout(), ours.layout(), theirs.layout())
        .expect("YAML layouts merge");
    let merged = SourceDocument::new(SourceFormat::Yaml, root, layout);
    let rendered = String::from_utf8(merged.generate().expect("generate yaml")).expect("utf8");
    assert!(
        rendered.contains("# keep yaml comment"),
        "rendered:\n{rendered}"
    );
    assert!(rendered.contains("b: ours"), "rendered:\n{rendered}");
    assert!(rendered.contains("c: theirs"), "rendered:\n{rendered}");
}

#[test]
fn dotenv_unquoted_values_with_inner_quotes_render_verbatim() {
    // An unquoted value may contain quote characters, commas, and equals
    // signs; rendering must be a byte fixed point so a materialized file
    // re-parses to the identical document (and third-party dotenv loaders
    // never see gitveil-invented escaping).
    for text in [
        b"A=alice:\"tok=1\",bob:\"tok=2\"\n".as_slice(),
        b"A=it's-a-token\n".as_slice(),
        b"A=#leading-hash\n".as_slice(),
    ] {
        let parsed = parse(SourceFormat::Dotenv, text).expect("parse");
        let rendered = parsed.generate().expect("generate");
        assert_eq!(
            rendered.as_slice(),
            text,
            "unquoted value must render byte-identically"
        );
        let reparsed = parse(SourceFormat::Dotenv, &rendered).expect("reparse");
        assert!(parsed.semantic_eq(&reparsed));
    }
}

#[test]
fn dotenv_empty_unquoted_value_round_trips_byte_for_byte() {
    let input = b"A=1\nD=\nE=\"\"\n";
    let parsed = parse(SourceFormat::Dotenv, input).expect("parse dotenv");
    let (rendered, reparsed) = parsed.render_verified().expect("render_verified");
    assert_eq!(rendered, input);
    assert!(parsed.semantic_eq(&reparsed));
}

#[test]
fn yaml_nested_block_scalars_and_flow_multiline_strings_round_trip_and_edit_cleanly() {
    let input = "\
# TLS credentials
tls:
  cert: |
    -----BEGIN CERTIFICATE-----
    line1
    line2
    -----END CERTIFICATE-----
  quoted: \"l1\\nl2\"
  items: [1, \"l1\\nl2\"]
";
    let parsed = parse(SourceFormat::Yaml, input.as_bytes()).expect("parse yaml");
    let (rendered, reparsed) = parsed.render_verified().expect("round trip original");
    assert_eq!(
        String::from_utf8(rendered).expect("utf8"),
        input,
        "unchanged nested block scalars and flow strings must round-trip verbatim"
    );
    assert!(parsed.data_eq(&reparsed));

    // Modify both the nested block scalar and the flow-array multiline string,
    // keeping the original layout template.
    let edited_source = "\
# TLS credentials
tls:
  cert: |
    -----BEGIN CERTIFICATE-----
    updated-line-1
    updated-line-2
    -----END CERTIFICATE-----
  quoted: \"updated\\nquoted\"
  items: [1, \"flow\\nmultiline\"]
";
    let edited_root = parse(SourceFormat::Yaml, edited_source.as_bytes())
        .expect("parse edited")
        .root()
        .clone();
    let updated = SourceDocument::new(SourceFormat::Yaml, edited_root, parsed.layout().clone());
    let (updated_bytes, updated_reparsed) = updated
        .render_verified()
        .expect("edited nested block scalar and flow multiline string must re-parse");
    assert!(updated.data_eq(&updated_reparsed));
    let updated_text = String::from_utf8(updated_bytes).expect("utf8");
    assert!(
        updated_text.contains("    updated-line-1\n    updated-line-2"),
        "nested block scalar must stay indented under its key:\n{updated_text}"
    );
    assert!(
        updated_text.contains("items: [1, \"flow\\nmultiline\"]"),
        "flow sequence multiline string must stay single-line double-quoted:\n{updated_text}"
    );
}

#[test]
fn raw_scalar_formatting_is_preserved_across_yaml_toml_and_json() {
    // YAML: single quotes, hex, tilde null, scientific float, octal-looking 012
    let yaml_input = "\
# yaml formatting
quoted: 'single'
hex: 0x1F
empty: ~
sci: 1e3
octal_like: 012
";
    let yaml_doc = parse(SourceFormat::Yaml, yaml_input.as_bytes()).expect("parse yaml");
    let (yaml_out, _) = yaml_doc.render_verified().expect("verify yaml");
    assert_eq!(String::from_utf8(yaml_out).expect("utf8"), yaml_input);

    // TOML: multiline basic string and underscored integer
    let toml_input = "\
# toml formatting
cert = \"\"\"
line1
line2
\"\"\"
limit = 1_000
hex = 0x1f
";
    let toml_doc = parse(SourceFormat::Toml, toml_input.as_bytes()).expect("parse toml");
    let (toml_out, _) = toml_doc.render_verified().expect("verify toml");
    assert_eq!(String::from_utf8(toml_out).expect("utf8"), toml_input);

    // JSON: inline array, unicode escape, compact colon spacing
    let json_inline = "{\"a\": 1, \"arr\": [1, 2, 3], \"accent\": \"\\u00e9\"}\n";
    let json_doc = parse(SourceFormat::Json, json_inline.as_bytes()).expect("parse json");
    let (json_out, _) = json_doc.render_verified().expect("verify json");
    assert_eq!(String::from_utf8(json_out).expect("utf8"), json_inline);
}

#[test]
fn merge_template_preserves_theirs_comment_edit_and_conflicts_on_overlapping_edit() {
    // Main adds a key at the end while feat edits the top comment: both must survive.
    let base = parse(SourceFormat::Yaml, b"# top base\na: 1\n").expect("base");
    let ours = parse(SourceFormat::Yaml, b"# top base\na: 1\nb: 2\n").expect("ours");
    let theirs = parse(SourceFormat::Yaml, b"# top feat\na: 1\n").expect("theirs");
    let merged_layout = Layout::merge_three_way(base.layout(), ours.layout(), theirs.layout())
        .expect("non-overlapping comment edit and key addition must merge");
    let gitveil::semantic::MergeResult::Merged(root) =
        gitveil::semantic::merge(base.root(), ours.root(), theirs.root())
    else {
        panic!("semantic merge must succeed");
    };
    let merged = SourceDocument::new(SourceFormat::Yaml, root, merged_layout);
    let (bytes, _) = merged.render_verified().expect("merged yaml verifies");
    let text = String::from_utf8(bytes).expect("utf8");
    assert!(text.contains("# top feat"), "theirs comment lost:\n{text}");
    assert!(text.contains("b: 2"), "ours key lost:\n{text}");

    // Overlapping edit at the same region (ours inserts key + comment where
    // theirs edits comment) must report a layout conflict rather than dropping
    // theirs silently.
    let base2 = parse(SourceFormat::Yaml, b"a: 1\n# footer base\n").expect("base2");
    let ours2 = parse(SourceFormat::Yaml, b"a: 1\nb: 2\n# footer base\n").expect("ours2");
    let theirs2 = parse(SourceFormat::Yaml, b"a: 1\n# footer feat\n").expect("theirs2");
    assert!(
        Layout::merge_three_way(base2.layout(), ours2.layout(), theirs2.layout()).is_none(),
        "overlapping key insertion and comment edit must conflict instead of dropping theirs"
    );
}

#[test]
fn layout_serialization_and_debug_never_contain_raw_scalar_values() {
    let secret = "super-secret-raw-literal-canary";
    for (format, input) in [
        (SourceFormat::Yaml, format!("k: '{secret}'\n")),
        (SourceFormat::Toml, format!("k = '''{secret}'''\n")),
        (SourceFormat::Json, format!("{{\"k\": \"{secret}\"}}\n")),
    ] {
        let doc = parse(format, input.as_bytes()).expect("parse");
        let debug = format!("{doc:?}");
        assert!(
            !debug.contains(secret),
            "{format} Debug output leaked raw scalar literal: {debug}"
        );
        let serialized_layout = serde_json::to_string(doc.layout()).expect("serialize layout");
        assert!(
            !serialized_layout.contains(secret),
            "{format} serialized layout must never contain secret values: {serialized_layout}"
        );
    }
}
