use std::time::Instant;

use skidact_core::auth::{
    NodeKeypair, RevocationSet, UnverifiedTicket, VerifyOptions, random_ticket_id,
};

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = (self.next_u64() >> 56) as u8;
        }
    }
}

#[test]
fn fuzz_unverified_ticket_decode_and_verify() {
    let t0 = Instant::now();
    let mut rng = XorShift64(0x5EED_C0DE_0001_0001);
    let issuer = NodeKeypair::generate().unwrap();
    let peer = NodeKeypair::generate().unwrap();
    let rev = RevocationSet::new();

    let valid_raw = UnverifiedTicket::issue(
        &issuer,
        peer.id(),
        random_ticket_id().unwrap(),
        1_700_000_000,
        1_700_000_600,
        0,
        vec!["mcp".into()],
    );
    assert!(valid_raw.is_ok());
    let valid_bytes = valid_raw.as_ref().map(|s| s.expose_bytes()).unwrap_or(&[]);

    let mut buf = Vec::with_capacity(512);
    for i in 0..20_000usize {
        buf.clear();
        if i % 2 == 0 && !valid_bytes.is_empty() {
            // 10,000 valid-magic SKTK-mutated iterations.
            buf.extend_from_slice(valid_bytes);
            let flips = 1 + rng.next_usize(4);
            for _ in 0..flips {
                let idx = 4 + rng.next_usize(buf.len().saturating_sub(4));
                if let Some(slot) = buf.get_mut(idx) {
                    *slot ^= (rng.next_u64() as u8) | 1;
                }
            }
        } else {
            let len = rng.next_usize(384);
            buf.resize(len, 0);
            rng.fill_bytes(&mut buf);
        }

        if let Ok(unverified) = UnverifiedTicket::decode(&buf) {
            let _ = unverified.verify(
                &issuer.id(),
                &peer.id(),
                1_700_000_000,
                &rev,
                VerifyOptions::new().require_one_time(true),
            );
        }
    }

    assert!(t0.elapsed().as_secs() < 5, "ticket fuzz exceeded budget");
}

#[cfg(feature = "canonical")]
#[test]
fn fuzz_strict_json_and_canonicalize() {
    use skidact_core::canonical::canonicalize_json_str;

    let t0 = Instant::now();
    let mut rng = XorShift64(0x5EED_C0DE_0002_0002);

    let corpus: &[&str] = &[
        r#"{"a":1,"b":[true,false,null,"中文🚀"]}"#,
        r#"{"dup":1,"dup":2}"#,
        r#"{"surrogate":"\uD800"}"#,
        r#"{"low_surrogate":"\uDFFF"}"#,
        r#"{"pair":"\uD83D\uDE00"}"#,
        r#"{"bad_esc":"\x41"}"#,
        r#"{"short_u":"\u12"}"#,
        r#"{"hex_u":"\uZZZZ"}"#,
        r#"{"big":9007199254740992}"#,
        r#"{"neg":-9007199254740992}"#,
        r#"{"exp":1e30}"#,
        r#"{"cjk":"日本語テスト한국어"}"#,
    ];

    let deep_open = "[".repeat(80) + "1" + &"]".repeat(80);
    assert!(canonicalize_json_str(&deep_open).is_err());

    let mut mutated = String::with_capacity(256);
    for i in 0..12_000usize {
        mutated.clear();
        let base = corpus.get(i % corpus.len()).copied().unwrap_or("{}");
        if i % 3 == 0 {
            mutated.push_str(base);
        } else {
            let len = rng.next_usize(128);
            for _ in 0..len {
                let pick = rng.next_usize(20);
                let ch = match pick {
                    0 => '{',
                    1 => '}',
                    2 => '[',
                    3 => ']',
                    4 => '"',
                    5 => ':',
                    6 => ',',
                    7 => '\\',
                    8 => 'u',
                    9 => 'D',
                    10 => '8',
                    11 => '0',
                    12 => '-',
                    13 => 'e',
                    14 => '中',
                    15 => '🚀',
                    16 => '\n',
                    17 => ' ',
                    18 => '1',
                    _ => 'a',
                };
                mutated.push(ch);
            }
        }

        if let Ok(canon_str) = canonicalize_json_str(&mutated) {
            let reparsed = canonicalize_json_str(&canon_str);
            assert!(reparsed.is_ok(), "canonical JSON must re-parse");
        }
    }

    assert!(
        t0.elapsed().as_secs() < 5,
        "strict json fuzz exceeded budget"
    );
}

#[cfg(unix)]
fn test_crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
        }
    }
    !crc
}

#[cfg(unix)]
#[test]
fn fuzz_node_key_v1_and_wal_v1_disk_formats() {
    use skidact_core::auth::{TicketId, load_or_create_keypair};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let t0 = Instant::now();
    let mut rng = XorShift64(0x5EED_C0DE_0003_0003);
    let tmp = std::env::temp_dir().join(format!("skidact_fuzz_disk_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o700)).unwrap();

    let key_dir = tmp.join("kdir");
    fs::create_dir(&key_dir).unwrap();
    fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let key_path = key_dir.join("node.key");

    // Generate valid node.key v1 template (42 bytes).
    let _ = load_or_create_keypair(&key_dir).unwrap();
    let valid_key_v1 = fs::read(&key_path).unwrap();

    // Generate valid WAL v1 template (20B header + 2 * 36B records = 92 bytes).
    let wal_path = tmp.join("fuzz.wal");
    let now = 1_700_000_000u64;
    {
        let rev = RevocationSet::with_wal_at_capacity(&wal_path, now, 16).unwrap();
        rev.revoke(TicketId::from_bytes([0x11; 16]), now + 600, now)
            .unwrap();
        rev.revoke(TicketId::from_bytes([0x22; 16]), now + 600, now)
            .unwrap();
    }
    let valid_wal_v1 = fs::read(&wal_path).unwrap();

    let mut key_buf = Vec::with_capacity(128);
    let mut wal_buf = Vec::with_capacity(256);

    // >= 5,000 valid-magic / CRC-mutated iterations for node.key v0/v1 and WAL v1.
    for i in 0..5_500usize {
        // 1. node.key v0 (32B) and v1 (42B + valid/mutated CRC) fuzzing.
        key_buf.clear();
        match i % 5 {
            0 | 1 => {
                // Valid-magic SKKY v1 with random byte mutations + occasional valid CRC recompute.
                key_buf.extend_from_slice(&valid_key_v1);
                let idx = 4 + rng.next_usize(key_buf.len() - 4);
                key_buf[idx] ^= (rng.next_u64() as u8) | 1;
                if i % 2 == 0 && key_buf.len() == 42 {
                    let csum = test_crc32c(&key_buf[..38]);
                    key_buf[38..42].copy_from_slice(&csum.to_le_bytes());
                }
            }
            2 if i % 50 == 2 => {
                // Occasional 32-byte legacy v0 raw-seed key (exercises v0 -> v1 upgrade path).
                key_buf.resize(32, 0);
                rng.fill_bytes(&mut key_buf);
            }
            3 => {
                // Valid-magic SKKY with arbitrary length.
                let len = 4 + rng.next_usize(80);
                key_buf.resize(len, 0);
                rng.fill_bytes(&mut key_buf);
                key_buf[0..4].copy_from_slice(b"SKKY");
            }
            _ => {
                let len = rng.next_usize(96);
                key_buf.resize(len, 0);
                rng.fill_bytes(&mut key_buf);
            }
        }
        fs::write(&key_path, &key_buf).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        let _ = load_or_create_keypair(&key_dir);

        // 2. WAL v1 (SKWL) valid-magic / CRC-mutated fuzzing.
        wal_buf.clear();
        match i % 4 {
            0 | 1 => {
                // Valid-magic SKWL v1 with mutated header/records and occasional valid CRC recompute.
                wal_buf.extend_from_slice(&valid_wal_v1);
                let idx = 4 + rng.next_usize(wal_buf.len() - 4);
                wal_buf[idx] ^= (rng.next_u64() as u8) | 1;
                if i % 2 == 0 {
                    let hsum = test_crc32c(&wal_buf[..16]);
                    wal_buf[16..20].copy_from_slice(&hsum.to_le_bytes());
                    if wal_buf.len() >= 56 {
                        let rsum = test_crc32c(&wal_buf[20..52]);
                        wal_buf[52..56].copy_from_slice(&rsum.to_le_bytes());
                    }
                }
            }
            2 => {
                // Valid-magic SKWL with random length (avoid 0B to skip unnecessary fsync).
                let len = 4 + rng.next_usize(160);
                wal_buf.resize(len, 0);
                rng.fill_bytes(&mut wal_buf);
                wal_buf[0..4].copy_from_slice(b"SKWL");
            }
            _ => {
                let len = 1 + rng.next_usize(160);
                wal_buf.resize(len, 0);
                rng.fill_bytes(&mut wal_buf);
            }
        }
        fs::write(&wal_path, &wal_buf).unwrap();
        fs::set_permissions(&wal_path, fs::Permissions::from_mode(0o600)).unwrap();
        let _ = RevocationSet::with_wal_at_capacity(&wal_path, now, 16);
    }

    let _ = fs::remove_dir_all(&tmp);
    assert!(
        t0.elapsed().as_secs() < 30,
        "disk format fuzz exceeded budget"
    );
}
