#![cfg(feature = "canonical")]

use proptest::prelude::*;
use serde_json::{Map, Number, Value};
use skidact_core::canonical::{
    MAX_JSON_BYTES, MAX_JSON_DEPTH, MAX_SAFE_INT, StrictJsonErrorKind, canonicalize_json_str,
};

fn arb_json_string() -> impl Strategy<Value = String> {
    let char_strat = prop_oneof![
        4 => prop::char::range('a', 'z'),
        2 => prop::char::range('0', '9'),
        2 => prop::char::any(),
        1 => Just('"'),
        1 => Just('\\'),
        1 => Just('\n'),
        1 => Just('\r'),
        1 => Just('\t'),
        1 => Just('\u{0008}'),
        1 => Just('\u{000C}'),
        1 => Just('\u{0000}'),
        1 => Just('\u{001F}'),
        1 => Just('中'),
        1 => Just('🚀'),
    ];
    prop::collection::vec(char_strat, 0..=24).prop_map(|chars| chars.into_iter().collect())
}

fn arb_safe_float() -> impl Strategy<Value = f64> {
    prop_oneof![
        Just(0.0),
        Just(-0.0),
        Just(0.1),
        Just(1e-6),
        Just(f64::from_bits(0x3eb0_c6f7_a0b5_ed8c)),
        Just(5e-7),
        Just("140737488355328.125".parse::<f64>().unwrap_or(0.0)),
        Just("1507408564916634.25".parse::<f64>().unwrap_or(0.0)),
        (-1e12f64..=1e12f64).prop_filter("finite", |x| x.is_finite()),
        (1e-12f64..=1e6f64).prop_filter("finite", |x| x.is_finite()),
    ]
}

fn arb_json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        (-MAX_SAFE_INT..=MAX_SAFE_INT).prop_map(|n| Value::Number(Number::from(n))),
        arb_safe_float().prop_filter_map("finite json float", |f| {
            Number::from_f64(f).map(Value::Number)
        }),
        arb_json_string().prop_map(Value::String),
    ];

    leaf.prop_recursive(6, 64, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..=6).prop_map(Value::Array),
            prop::collection::btree_map(arb_json_string(), inner, 0..=6).prop_map(|m| {
                let mut obj = Map::new();
                for (k, v) in m {
                    obj.insert(k, v);
                }
                Value::Object(obj)
            }),
        ]
    })
}

fn serialize_noncanonical(val: &Value, pad: &str) -> String {
    match val {
        Value::Null => format!("{pad}null{pad}"),
        Value::Bool(b) => format!("{pad}{b}{pad}"),
        Value::Number(n) => format!("{pad}{n}{pad}"),
        Value::String(s) => {
            let escaped = serde_json::to_string(s).unwrap_or_default();
            format!("{pad}{escaped}{pad}")
        }
        Value::Array(arr) => {
            let parts: Vec<String> = arr.iter().map(|v| serialize_noncanonical(v, pad)).collect();
            format!("{pad}[{}]{pad}", parts.join(", "))
        }
        Value::Object(map) => {
            // Emit keys in reverse order with whitespace to exercise sorting and trimming.
            let parts: Vec<String> = map
                .iter()
                .rev()
                .map(|(k, v)| {
                    let ek = serde_json::to_string(k).unwrap_or_default();
                    let ev = serialize_noncanonical(v, pad);
                    format!("{ek} : {ev}")
                })
                .collect();
            format!("{pad}{{{}}}{pad}", parts.join(" , "))
        }
    }
}

fn to_rfc8785_oracle(val: &Value) -> String {
    match val {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            serde_json::to_string(val).unwrap_or_default()
        }
        Value::Array(arr) => {
            let parts: Vec<String> = arr.iter().map(to_rfc8785_oracle).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            let parts: Vec<String> = entries
                .into_iter()
                .map(|(k, v)| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap_or_default(),
                        to_rfc8785_oracle(v)
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

fn values_equiv(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(l, r)| values_equiv(l, r))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.get(k).is_some_and(|rv| values_equiv(v, rv)))
        }
        _ => false,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn jcs_matches_serde_json_oracle_and_is_idempotent(val in arb_json_value()) {
        let oracle = to_rfc8785_oracle(&val);
        let noncanon = serialize_noncanonical(&val, " ");

        // For floats, serde_json uses ryu (different exponent threshold for 1e-6/-0.0),
        // so verify canonicalization succeeds, is idempotent, and round-trips numerically.
        let canon_from_shuffled = canonicalize_json_str(&noncanon)
            .expect("noncanonical shuffled JSON must canonicalize");
        if !oracle.contains('.') && !oracle.contains('e') && !oracle.contains('E') {
            prop_assert_eq!(&canon_from_shuffled, &oracle);
        } else {
            let parsed_canon: Value = serde_json::from_str(&canon_from_shuffled)
                .expect("canonical output must be valid JSON");
            let parsed_oracle: Value = serde_json::from_str(&oracle)
                .expect("oracle output must be valid JSON");
            prop_assert!(
                values_equiv(&parsed_canon, &parsed_oracle),
                "numeric mismatch: canon={canon_from_shuffled} oracle={oracle}"
            );
        }

        // Idempotence: canonical(canonical(x)) == canonical(x)
        let double_canon = canonicalize_json_str(&canon_from_shuffled)
            .expect("canonical JSON must re-parse cleanly");
        prop_assert_eq!(double_canon, canon_from_shuffled);
    }
}

#[test]
fn jcs_exact_1mib_and_depth_boundaries() {
    // Exact MAX_JSON_BYTES (1 MiB): 2 quote bytes + (MAX_JSON_BYTES - 2) 'a' bytes.
    let exact_inner = "a".repeat(MAX_JSON_BYTES - 2);
    let exact_1mib = format!("\"{exact_inner}\"");
    assert_eq!(exact_1mib.len(), MAX_JSON_BYTES);
    let canon = canonicalize_json_str(&exact_1mib).expect("exact 1 MiB must succeed");
    assert_eq!(canon.len(), MAX_JSON_BYTES);
    assert_eq!(canonicalize_json_str(&canon).unwrap(), canon);

    // MAX_JSON_BYTES + 1 must fail with InputTooLarge.
    let over_1mib = format!("\"{}a\"", exact_inner);
    assert_eq!(over_1mib.len(), MAX_JSON_BYTES + 1);
    assert_eq!(
        canonicalize_json_str(&over_1mib).unwrap_err().kind(),
        StrictJsonErrorKind::InputTooLarge
    );

    // Exact MAX_SAFE_INT and -MAX_SAFE_INT succeed; +/-1 beyond fails.
    assert_eq!(
        canonicalize_json_str(&MAX_SAFE_INT.to_string()).unwrap(),
        MAX_SAFE_INT.to_string()
    );
    assert_eq!(
        canonicalize_json_str(&(-MAX_SAFE_INT).to_string()).unwrap(),
        (-MAX_SAFE_INT).to_string()
    );
    assert_eq!(
        canonicalize_json_str(&(MAX_SAFE_INT + 1).to_string())
            .unwrap_err()
            .kind(),
        StrictJsonErrorKind::UnsafeNumber
    );
    assert_eq!(
        canonicalize_json_str(&(-MAX_SAFE_INT - 1).to_string())
            .unwrap_err()
            .kind(),
        StrictJsonErrorKind::UnsafeNumber
    );

    // Exact MAX_JSON_DEPTH succeeds; MAX_JSON_DEPTH + 1 fails.
    let exact_depth = format!(
        "{}1{}",
        "[".repeat(MAX_JSON_DEPTH),
        "]".repeat(MAX_JSON_DEPTH)
    );
    assert!(canonicalize_json_str(&exact_depth).is_ok());
    let over_depth = format!(
        "{}1{}",
        "[".repeat(MAX_JSON_DEPTH + 1),
        "]".repeat(MAX_JSON_DEPTH + 1)
    );
    assert_eq!(
        canonicalize_json_str(&over_depth).unwrap_err().kind(),
        StrictJsonErrorKind::DepthExceeded
    );
}

#[test]
fn jcs_midpoint_ties_to_even_and_boundaries() {
    let cases = [
        ("-0.0", "0"),
        ("140737488355328.125", "140737488355328.12"),
        ("1507408564916634.25", "1507408564916634.2"),
        ("0.000001", "0.000001"),
        ("1e-6", "0.000001"),
        ("9.999999999999997e-7", "9.999999999999997e-7"),
        ("5e-7", "5e-7"),
        ("5e-324", "5e-324"),
        ("5e-323", "5e-323"),
        ("1e-322", "1e-322"),
        ("2.2250738585072014e-308", "2.2250738585072014e-308"),
    ];
    for (input, expected) in cases {
        assert_eq!(
            canonicalize_json_str(input).unwrap(),
            expected,
            "for {input}"
        );
    }
    for bits in [
        0x4370_0000_0000_0029u64,
        0x437f_ffff_ffff_fffbu64,
        0x437f_ffff_ffff_fffcu64,
    ] {
        let s = format!("{}", f64::from_bits(bits));
        assert_eq!(
            canonicalize_json_str(&s).unwrap_err().kind(),
            StrictJsonErrorKind::UnsafeNumber,
            "expected UnsafeNumber for {s}"
        );
    }
}
