#![cfg(test)]

use skidact_wire::{
    decode_bind_pub, decode_err, decode_lagged, decode_sub_req, encode_bind_pub, encode_err,
    encode_lagged, encode_origin_tlv, encode_sub_req, parse_origin_tlv, topic_matches,
    validate_pattern, validate_topic_name, FrameHeader, FrameKind, TopicId, WireError,
    CRITICAL_FLAGS_MASK, FLAG_UNRELIABLE_OK, HEADER_LEN, MAX_PAYLOAD_LEN, MAX_PING_PAYLOAD_LEN,
    ORIGIN_TLV_LEN, TLV_ORIGIN_NODE_ID,
};

#[test]
fn golden_hex_vectors_match_wire_spec() {
    let data_hdr = FrameHeader {
        kind: FrameKind::Data,
        flags: FLAG_UNRELIABLE_OK,
        ext_len: 0,
        topic_id: TopicId(7),
        payload_len: 5,
        seq: 42,
    };
    let mut buf = [0u8; HEADER_LEN];
    data_hdr.encode(&mut buf).unwrap();
    let expected_data = [
        0x53, 0x4b, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00,
        0x00, 0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    assert_eq!(buf, expected_data);
    assert_eq!(FrameHeader::decode(&buf).unwrap(), data_hdr);

    let sub_hdr = FrameHeader {
        kind: FrameKind::Sub,
        flags: 0,
        ext_len: 0,
        topic_id: TopicId::CONTROL,
        payload_len: 14,
        seq: 9,
    };
    sub_hdr.encode(&mut buf).unwrap();
    let expected_sub = [
        0x53, 0x4b, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x00,
        0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    assert_eq!(buf, expected_sub);
    assert_eq!(FrameHeader::decode(&buf).unwrap(), sub_hdr);
}

#[test]
fn topic_validation_and_segment_wildcard_boundaries() {
    assert!(validate_topic_name("act.click"));
    assert!(validate_topic_name("a-1.b_2.c"));
    assert!(!validate_topic_name(""));
    assert!(!validate_topic_name(".act"));
    assert!(!validate_topic_name("act."));
    assert!(!validate_topic_name("act..click"));
    assert!(!validate_topic_name("Act.Click"));
    assert!(!validate_topic_name("act.*"));

    assert!(validate_pattern("*"));
    assert!(validate_pattern("act.*"));
    assert!(!validate_pattern("a.*.b"));
    assert!(!validate_pattern(".*"));

    assert!(topic_matches("*", "act.click"));
    assert!(topic_matches("act.*", "act.click"));
    assert!(topic_matches("act.*", "act.mouse.click"));
    assert!(!topic_matches("act.*", "act"));
    assert!(!topic_matches("act.*", "action"));
    assert!(!topic_matches("act.*", "action.click"));
}

#[test]
fn control_payload_roundtrip_and_limits() {
    let mut buf = [0u8; 128];
    let n = encode_bind_pub("bus.ping", &mut buf).unwrap();
    assert_eq!(decode_bind_pub(&buf[..n]).unwrap(), "bus.ping");

    let n = encode_sub_req("bus.ping", 5_000, &mut buf).unwrap();
    assert_eq!(decode_sub_req(&buf[..n]).unwrap(), ("bus.ping", 5_000));

    let lag = encode_lagged(77);
    assert_eq!(decode_lagged(&lag).unwrap(), 77);

    let n = encode_err(403, "forbidden", &mut buf).unwrap();
    assert_eq!(decode_err(&buf[..n]).unwrap(), (403, "forbidden"));

    let oversized = FrameHeader {
        kind: FrameKind::Data,
        flags: 0,
        ext_len: 0,
        topic_id: TopicId(1),
        payload_len: MAX_PAYLOAD_LEN + 1,
        seq: 1,
    };
    let mut hdr_buf = [0u8; HEADER_LEN];
    assert_eq!(
        oversized.encode(&mut hdr_buf),
        Err(WireError::PayloadTooLarge(MAX_PAYLOAD_LEN + 1))
    );
    let crit = FrameHeader {
        flags: CRITICAL_FLAGS_MASK,
        payload_len: 1,
        ..oversized
    };
    assert!(matches!(
        crit.encode(&mut hdr_buf),
        Err(WireError::UnknownCriticalFlags(_))
    ));
}

#[test]
fn adversarial_12k_malformed_bytes_never_panic() {
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut buf = [0u8; 64];
    for i in 0..12_000usize {
        for b in &mut buf {
            *b = (next_u64() & 0xff) as u8;
        }
        if i % 3 == 0 {
            buf[0] = b'S';
            buf[1] = b'K';
            buf[2] = 1;
        }
        if i % 5 == 0 {
            buf[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        }
        let len = (next_u64() as usize) % (buf.len() + 1);
        let slice = &buf[..len];
        let _ = FrameHeader::decode(slice);
        let _ = decode_bind_pub(slice);
        let _ = decode_sub_req(slice);
        let _ = decode_lagged(slice);
        let _ = decode_err(slice);
    }
}

#[test]
fn origin_tlv_roundtrip_and_reject_duplicates_or_malformed() {
    assert_eq!(MAX_PING_PAYLOAD_LEN, 64);
    assert_eq!(ORIGIN_TLV_LEN, 34);
    let node = [0xABu8; 32];
    let mut tlv = [0u8; 34];
    encode_origin_tlv(&node, &mut tlv);
    let mut pl = tlv.to_vec();
    pl.extend_from_slice(b"hello");
    let (orig, body) = parse_origin_tlv(ORIGIN_TLV_LEN, &pl).unwrap();
    assert_eq!(orig, Some(node));
    assert_eq!(body, b"hello");

    // Duplicate TLV_ORIGIN_NODE_ID must be rejected
    let mut dup = tlv.to_vec();
    dup.extend_from_slice(&tlv);
    assert_eq!(
        parse_origin_tlv(ORIGIN_TLV_LEN * 2, &dup),
        Err(WireError::InvalidExtLen)
    );

    // Wrong length (31 instead of 32)
    let mut bad_len = vec![TLV_ORIGIN_NODE_ID, 31];
    bad_len.extend_from_slice(&[1u8; 31]);
    assert_eq!(
        parse_origin_tlv(33, &bad_len),
        Err(WireError::InvalidExtLen)
    );

    // Truncated / ext_len > payload.len()
    assert_eq!(
        parse_origin_tlv(34, &pl[..10]),
        Err(WireError::InvalidExtLen)
    );
    assert_eq!(
        parse_origin_tlv(2, &[TLV_ORIGIN_NODE_ID, 32]),
        Err(WireError::InvalidExtLen)
    );
}
