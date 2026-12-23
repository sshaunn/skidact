#![cfg(feature = "canonical")]

use serde_json::json;
use skidact_core::auth::NodeKeypair;
use skidact_core::canonical::{
    action_digest, action_topic, canonicalize_json, parse_strict_json, schema_hash,
    StrictJsonError, MAX_JSON_DEPTH, MAX_SAFE_INT,
};

#[test]
fn parse_strict_json_covers_all_types_escapes_and_errors() {
    let v = parse_strict_json(
        r#" { "b": true, "f": false, "n": null, "i": -42, "fp": 1.5e2, "arr": [1, "x\n\t\r\b\f\"\\\/", "\u0041\uD83D\uDE00", "héllo🚀"] } "#,
    )
    .unwrap();
    let canon = canonicalize_json(&v).unwrap();
    assert!(canon.contains("\"arr\":[1,"));

    // Duplicate keys
    assert_eq!(
        parse_strict_json(r#"{"a":1,"a":2}"#),
        Err(StrictJsonError::DuplicateKey("a".into()))
    );

    // Unsafe integers and floats
    assert_eq!(
        parse_strict_json(&format!("{}", MAX_SAFE_INT + 1)),
        Err(StrictJsonError::UnsafeNumber)
    );
    assert_eq!(
        parse_strict_json(&format!("{}", -MAX_SAFE_INT - 1)),
        Err(StrictJsonError::UnsafeNumber)
    );
    assert_eq!(
        parse_strict_json("1e30"),
        Err(StrictJsonError::UnsafeNumber)
    );
    assert_eq!(
        canonicalize_json(&json!(MAX_SAFE_INT + 1)),
        Err(StrictJsonError::UnsafeNumber)
    );
    assert_eq!(
        canonicalize_json(&json!(-MAX_SAFE_INT - 1)),
        Err(StrictJsonError::UnsafeNumber)
    );

    // Depth exceeded
    let mut deep = "[".repeat(MAX_JSON_DEPTH + 1);
    deep.push('1');
    deep.push_str(&"]".repeat(MAX_JSON_DEPTH + 1));
    assert_eq!(
        parse_strict_json(&deep),
        Err(StrictJsonError::DepthExceeded)
    );

    let mut deep_obj = "{\"a\":".repeat(MAX_JSON_DEPTH + 1);
    deep_obj.push('1');
    deep_obj.push_str(&"}".repeat(MAX_JSON_DEPTH + 1));
    assert_eq!(
        parse_strict_json(&deep_obj),
        Err(StrictJsonError::DepthExceeded)
    );

    let mut val = json!(1);
    for _ in 0..=MAX_JSON_DEPTH {
        val = json!([val]);
    }
    assert_eq!(canonicalize_json(&val), Err(StrictJsonError::DepthExceeded));

    // Invalid syntax / trailing bytes / bad escapes / control chars / leading zero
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
        let err = parse_strict_json(bad).unwrap_err();
        assert!(!err.to_string().is_empty());
    }
}

#[test]
fn schema_hash_and_action_digest_are_deterministic() {
    let s1 =
        json!({"type": "object", "properties": {"b": {"type": "string"}, "a": {"type": "number"}}});
    let s2 =
        json!({"properties": {"a": {"type": "number"}, "b": {"type": "string"}}, "type": "object"});
    let h1 = schema_hash(&s1).unwrap();
    let h2 = schema_hash(&s2).unwrap();
    assert_eq!(h1, h2);

    let peer = NodeKeypair::generate().id();
    let d1 = action_digest(&peer, "tool", &h1, "{\"x\":1}", "appr_1");
    let d2 = action_digest(&peer, "tool", &h1, "{\"x\":2}", "appr_1");
    assert_ne!(d1, d2);
    let topic = action_topic(&d1);
    assert!(topic.starts_with("a."));
    assert_eq!(topic.len(), 2 + 64);

    // P1 #13: length-prefixing prevents concatenation collisions ("ab","c") vs ("a","bc")
    assert_ne!(
        action_digest(&peer, "tool", &h1, "ab", "c"),
        action_digest(&peer, "tool", &h1, "a", "bc")
    );
    assert_ne!(
        action_digest(&peer, "ab", &h1, "c", "id"),
        action_digest(&peer, "a", &h1, "bc", "id")
    );
}

#[test]
fn large_cjk_neg_zero_and_empty_depth_alignment() {
    // P0 #1: 256 KiB CJK string parses cleanly in O(n) without scanning to EOF per char
    let cjk = "汉字".repeat(43_691); // ~262 KiB UTF-8
    assert!(cjk.len() >= 256 * 1024);
    let raw = format!(r#"{{"text":"{cjk}"}}"#);
    let parsed = parse_strict_json(&raw).unwrap();
    let canon = canonicalize_json(&parsed).unwrap();
    assert_eq!(canon, format!(r#"{{"text":"{cjk}"}}"#));

    // P1 #17: -0.0 normalizes to 0 ("0")
    let neg_zero = parse_strict_json("-0.0").unwrap();
    assert_eq!(canonicalize_json(&neg_zero).unwrap(), "0");
    assert_eq!(canonicalize_json(&json!(-0.0)).unwrap(), "0");

    // P1 #17: empty array depth alignment at MAX_JSON_DEPTH vs MAX_JSON_DEPTH + 1
    let exact_empty = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH),
        "]".repeat(MAX_JSON_DEPTH)
    );
    let parsed_exact = parse_strict_json(&exact_empty).unwrap();
    assert!(canonicalize_json(&parsed_exact).is_ok());

    let too_deep_empty = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH + 1),
        "]".repeat(MAX_JSON_DEPTH + 1)
    );
    assert_eq!(
        parse_strict_json(&too_deep_empty),
        Err(StrictJsonError::DepthExceeded)
    );
    let mut val_deep_empty = json!([]);
    for _ in 0..MAX_JSON_DEPTH {
        val_deep_empty = json!([val_deep_empty]);
    }
    assert_eq!(
        canonicalize_json(&val_deep_empty),
        Err(StrictJsonError::DepthExceeded)
    );
}
