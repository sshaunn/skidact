#![cfg(feature = "canonical")]

use skidact_core::auth::NodeKeypair;
use skidact_core::canonical::{
    MAX_JSON_BYTES, MAX_JSON_DEPTH, MAX_SAFE_INT, StrictJsonErrorKind, action_digest, action_topic,
    canonicalize_json_str, schema_hash,
};

#[test]
fn canonicalize_json_str_covers_all_types_escapes_and_errors() {
    let canon = canonicalize_json_str(
        r#" { "b": true, "f": false, "n": null, "i": -42, "fp": 1.5e2, "arr": [1, "x\n\t\r\b\f\"\\\/", "\u0041\uD83D\uDE00", "héllo🚀"] } "#,
    )
    .unwrap();
    assert!(canon.contains("\"arr\":[1,"));
    assert!(canon.contains("\"fp\":150"));

    assert_eq!(
        canonicalize_json_str(r#"{"a":1,"a":2}"#)
            .unwrap_err()
            .kind(),
        StrictJsonErrorKind::DuplicateKey
    );

    assert_eq!(
        canonicalize_json_str(&format!("{}", MAX_SAFE_INT + 1))
            .unwrap_err()
            .kind(),
        StrictJsonErrorKind::UnsafeNumber
    );
    assert_eq!(
        canonicalize_json_str(&format!("{}", -MAX_SAFE_INT - 1))
            .unwrap_err()
            .kind(),
        StrictJsonErrorKind::UnsafeNumber
    );
    assert_eq!(
        canonicalize_json_str("1e30").unwrap_err().kind(),
        StrictJsonErrorKind::UnsafeNumber
    );

    let oversized = format!("\"{}\"", "a".repeat(MAX_JSON_BYTES));
    assert_eq!(
        canonicalize_json_str(&oversized).unwrap_err().kind(),
        StrictJsonErrorKind::InputTooLarge
    );

    let mut deep = "[".repeat(MAX_JSON_DEPTH + 1);
    deep.push('1');
    deep.push_str(&"]".repeat(MAX_JSON_DEPTH + 1));
    assert_eq!(
        canonicalize_json_str(&deep).unwrap_err().kind(),
        StrictJsonErrorKind::DepthExceeded
    );

    let mut deep_obj = "{\"a\":".repeat(MAX_JSON_DEPTH + 1);
    deep_obj.push('1');
    deep_obj.push_str(&"}".repeat(MAX_JSON_DEPTH + 1));
    assert_eq!(
        canonicalize_json_str(&deep_obj).unwrap_err().kind(),
        StrictJsonErrorKind::DepthExceeded
    );

    for bad in [
        "",
        "nul",
        "tru",
        "fals",
        "123 trailing",
        "\"unterminated",
        "\"bad\\q\"",
        "\"bad\\u123\"",
        "\"bad\\uZZZZ\"",
        "\"bad\\uD800\"",
        "\"bad\\uD800\\u0041\"",
        "\"ctrl\x01\"",
        "01",
        "1.",
        "1e",
        "[1 2]",
        "{1:2}",
        "{\"a\" 1}",
        "{\"a\":1 \"b\":2}",
    ] {
        let err = canonicalize_json_str(bad).unwrap_err();
        assert!(!err.to_string().is_empty());
    }
}

#[test]
fn schema_hash_and_action_digest_are_deterministic() {
    let s1 =
        r#"{"type": "object", "properties": {"b": {"type": "string"}, "a": {"type": "number"}}}"#;
    let s2 =
        r#"{"properties": {"a": {"type": "number"}, "b": {"type": "string"}}, "type": "object"}"#;
    let h1 = schema_hash(s1).unwrap();
    let h2 = schema_hash(s2).unwrap();
    assert_eq!(h1, h2);

    let peer = NodeKeypair::generate().unwrap().id();
    let d1 = action_digest(&peer, "tool", &h1, "{\"x\":1}", "appr_1").unwrap();
    let d2 = action_digest(&peer, "tool", &h1, "{\"x\":2}", "appr_1").unwrap();
    assert_ne!(d1, d2);
    let topic = action_topic(&d1);
    assert!(topic.starts_with("a."));
    assert_eq!(topic.len(), 2 + 64);

    assert_ne!(
        action_digest(&peer, "tool", &h1, "ab", "c").unwrap(),
        action_digest(&peer, "tool", &h1, "a", "bc").unwrap()
    );
    assert_ne!(
        action_digest(&peer, "ab", &h1, "c", "id").unwrap(),
        action_digest(&peer, "a", &h1, "bc", "id").unwrap()
    );
}

#[test]
fn large_cjk_neg_zero_and_empty_depth_alignment() {
    let cjk = "汉字".repeat(43_691); // ~262 KiB UTF-8
    assert!(cjk.len() >= 256 * 1024);
    let raw = format!(r#"{{"text":"{cjk}"}}"#);
    let canon = canonicalize_json_str(&raw).unwrap();
    assert_eq!(canon, format!(r#"{{"text":"{cjk}"}}"#));

    assert_eq!(canonicalize_json_str("-0.0").unwrap(), "0");
    assert_eq!(canonicalize_json_str("1.0").unwrap(), "1");
    assert_eq!(canonicalize_json_str("1e2").unwrap(), "100");

    let exact_empty = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH),
        "]".repeat(MAX_JSON_DEPTH)
    );
    assert!(canonicalize_json_str(&exact_empty).is_ok());

    let too_deep_empty = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH + 1),
        "]".repeat(MAX_JSON_DEPTH + 1)
    );
    assert_eq!(
        canonicalize_json_str(&too_deep_empty).unwrap_err().kind(),
        StrictJsonErrorKind::DepthExceeded
    );
}

#[test]
fn jcs_underflow_and_action_digest_bounds() {
    for underflow in ["1e-500", "-1e-500", "1e-400", "1e-324"] {
        assert_eq!(
            canonicalize_json_str(underflow).unwrap_err().kind(),
            StrictJsonErrorKind::UnsafeNumber,
            "expected underflow rejection for {underflow}"
        );
    }
    for zero in ["0", "0.0", "-0.0", "0e0", "0.0e-500", "-0.0e+100"] {
        assert_eq!(canonicalize_json_str(zero).unwrap(), "0");
    }

    let peer = NodeKeypair::generate().unwrap().id();
    let sh = schema_hash("{}").unwrap();
    let oversized = "x".repeat(MAX_JSON_BYTES + 1);
    assert_eq!(
        action_digest(&peer, "tool", &sh, &oversized, "appr_1")
            .unwrap_err()
            .kind(),
        StrictJsonErrorKind::InputTooLarge
    );
    assert_eq!(
        action_digest(&peer, &oversized, &sh, "{}", "appr_1")
            .unwrap_err()
            .kind(),
        StrictJsonErrorKind::InputTooLarge
    );
    assert_eq!(
        action_digest(&peer, "tool", &sh, "{}", &oversized)
            .unwrap_err()
            .kind(),
        StrictJsonErrorKind::InputTooLarge
    );
}

#[test]
fn rfc8785_utf16_key_order_and_es_number_formatting() {
    // Supplementary plane U+1F600 (UTF-16 surrogate 0xD83D 0xDE00) must sort BEFORE BMP U+E000.
    let raw = "{\"\\uE000\":1,\"\u{1F600}\":2}";
    let canon = canonicalize_json_str(raw).unwrap();
    assert_eq!(canon, "{\"\u{1F600}\":2,\"\u{E000}\":1}");

    // ECMAScript Number.prototype.toString boundary formatting: 1e-6 (fixed), 1e-7 (sci), -0.0 -> 0.
    assert_eq!(canonicalize_json_str("1e-6").unwrap(), "0.000001");
    assert_eq!(canonicalize_json_str("1e-7").unwrap(), "1e-7");
    assert_eq!(canonicalize_json_str("-1e-7").unwrap(), "-1e-7");
    assert_eq!(canonicalize_json_str("-0.0").unwrap(), "0");

    // MAX_SAFE_INT strictness remains enforced for 1e20 / 1e21 inputs.
    assert_eq!(
        canonicalize_json_str("1e20").unwrap_err().kind(),
        StrictJsonErrorKind::UnsafeNumber
    );
    assert_eq!(
        canonicalize_json_str("1e21").unwrap_err().kind(),
        StrictJsonErrorKind::UnsafeNumber
    );
}
