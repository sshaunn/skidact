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
    for i in 0..12_000usize {
        buf.clear();
        if i % 4 == 0 && !valid_bytes.is_empty() {
            buf.extend_from_slice(valid_bytes);
            let flips = 1 + rng.next_usize(4);
            for _ in 0..flips {
                let idx = rng.next_usize(buf.len());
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
#[test]
fn fuzz_node_key_v1_and_wal_v1_disk_formats() {
    use skidact_core::auth::load_or_create_keypair;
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

    let wal_path = tmp.join("fuzz.wal");
    let mut buf = Vec::with_capacity(256);

    for i in 0..500usize {
        let len = match i % 4 {
            0 => 42,
            1 => 32,
            2 => 20,
            _ => rng.next_usize(160),
        };
        buf.resize(len, 0);
        rng.fill_bytes(&mut buf);
        if i % 4 == 0 && len >= 6 {
            buf[0..4].copy_from_slice(b"SKKY");
        }
        fs::write(&key_path, &buf).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        let _ = load_or_create_keypair(&key_dir);

        if i % 4 == 2 && len >= 20 {
            buf[0..4].copy_from_slice(b"SKWL");
        }
        fs::write(&wal_path, &buf).unwrap();
        fs::set_permissions(&wal_path, fs::Permissions::from_mode(0o600)).unwrap();
        let _ = RevocationSet::with_wal_at_capacity(&wal_path, 1_700_000_000, 4);
    }

    let _ = fs::remove_dir_all(&tmp);
    assert!(
        t0.elapsed().as_secs() < 5,
        "disk format fuzz exceeded budget"
    );
}
