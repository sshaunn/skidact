#![cfg(all(feature = "canonical", unix))]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use skidact_core::auth::{
    AuthErrorKind, FLAG_ONE_TIME, NodeId, NodeKeypair, RevocationSet, TicketId, UnverifiedTicket,
    VerifyOptions, encode_hex, load_or_create_keypair, write_secret_file,
};
use skidact_core::canonical::{
    MAX_JSON_BYTES, MAX_JSON_DEPTH, StrictJsonErrorKind, action_digest, canonicalize_json_str,
    schema_hash,
};

static NEXT_TMP: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(prefix: &str) -> std::io::Result<Self> {
        let id = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("skidact_wc_{prefix}_{}_{}", std::process::id(), id));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        Ok(Self(dir))
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

#[test]
fn golden_sktk_v2_and_canonical_json_v1_and_digests() {
    // 1. SKTK v2 deterministic wire vector
    let issuer = NodeKeypair::from_bytes(&[0x11u8; 32]);
    let subject = NodeKeypair::from_bytes(&[0x22u8; 32]).id();
    let tid = TicketId::from_bytes([0x33u8; 16]);
    let raw_tk = UnverifiedTicket::issue(
        &issuer,
        subject,
        tid,
        1_700_000_000,
        1_700_000_600,
        FLAG_ONE_TIME,
        vec!["a.deadbeef".into()],
    )
    .unwrap();
    assert_eq!(&raw_tk.expose_bytes()[0..4], b"SKTK");
    assert_eq!(raw_tk.expose_bytes()[4], 2);
    let rev = RevocationSet::new();
    let vt = UnverifiedTicket::decode(raw_tk.expose_bytes())
        .unwrap()
        .verify(
            &issuer.id(),
            &subject,
            1_700_000_010,
            &rev,
            VerifyOptions::new().require_one_time(true).burn(true),
        )
        .unwrap();
    assert_eq!(vt.ticket_id(), tid);

    // 2. Skidact Canonical JSON v1 immutable vectors
    assert_eq!(canonicalize_json_str("1.0").unwrap(), "1");
    assert_eq!(canonicalize_json_str("-0.0").unwrap(), "0");
    assert_eq!(canonicalize_json_str("0.0").unwrap(), "0");
    assert_eq!(canonicalize_json_str("1e2").unwrap(), "100");
    assert_eq!(canonicalize_json_str("1e15").unwrap(), "1000000000000000");
    assert_eq!(canonicalize_json_str("0.1").unwrap(), "0.1");
    assert_eq!(canonicalize_json_str("-0.5").unwrap(), "-0.5");
    assert_eq!(canonicalize_json_str("1.5").unwrap(), "1.5");
    assert_eq!(canonicalize_json_str("1e-7").unwrap(), "0.0000001");
    assert_eq!(
        canonicalize_json_str("1e-20").unwrap(),
        "0.00000000000000000001"
    );
    assert_eq!(canonicalize_json_str("0.000001").unwrap(), "0.000001");
    assert_eq!(
        canonicalize_json_str(r#"{"z":"\/\"\b\f\n\r\t\u0001\\","a":1}"#).unwrap(),
        r#"{"a":1,"z":"/\"\b\f\n\r\t\u0001\\"}"#
    );
    assert_eq!(
        canonicalize_json_str(&format!("\"{}\"", "x".repeat(MAX_JSON_BYTES)))
            .unwrap_err()
            .kind(),
        StrictJsonErrorKind::InputTooLarge
    );
    let deep = format!(
        "{}1{}",
        "[".repeat(MAX_JSON_DEPTH + 1),
        "]".repeat(MAX_JSON_DEPTH + 1)
    );
    assert_eq!(
        canonicalize_json_str(&deep).unwrap_err().kind(),
        StrictJsonErrorKind::DepthExceeded
    );
    let dup_err = canonicalize_json_str(r#"{"k":1,"k":2}"#).unwrap_err();
    assert_eq!(dup_err.kind(), StrictJsonErrorKind::DuplicateKey);
    assert_eq!(dup_err.duplicate_key(), Some("k"));
    assert_eq!(
        canonicalize_json_str(r#"{"k":1} x"#).unwrap_err().kind(),
        StrictJsonErrorKind::InvalidJson
    );

    // 3. Domain-separated schema_hash & action_digest golden vectors
    let sh = schema_hash(r#"{"type":"object","properties":{"a":{"type":"number"}}}"#).unwrap();
    assert_eq!(
        encode_hex(&sh),
        "a0883d4466b405904728caf1922c238c7ed12c03f79339b017fbe3382d462e6e"
    );
    let ad = action_digest(
        &NodeId::from_bytes([0x44u8; 32]),
        "tool.x",
        &sh,
        r#"{"a":1}"#,
        "appr_1",
    )
    .unwrap();
    assert_ne!(ad, [0u8; 32]);
}

#[test]
fn golden_node_key_v1_upgrade_ro_concurrent_and_bitflips() {
    // 4. Exact 42-byte node.key v1 golden layout
    let tmp = TempDir::new("node_key").unwrap();
    let seed = [0x5Au8; 32];
    let dir_v1 = tmp.0.join("v1");
    fs::create_dir(&dir_v1).unwrap();
    fs::set_permissions(&dir_v1, fs::Permissions::from_mode(0o700)).unwrap();

    let mut expected = [0u8; 42];
    expected[0..4].copy_from_slice(b"SKKY");
    expected[4] = 1;
    expected[5] = 1;
    expected[6..38].copy_from_slice(&seed);
    let csum = crc32c(&expected[0..38]);
    expected[38..42].copy_from_slice(&csum.to_le_bytes());

    let key_path = dir_v1.join("node.key");
    write_secret_file(&key_path, &expected).unwrap();
    let kp = load_or_create_keypair(&dir_v1).unwrap();
    assert_eq!(kp.id(), NodeKeypair::from_bytes(&seed).id());

    // 1-bit CRC32C / payload flip rejected
    let mut bad_crc = expected;
    bad_crc[39] ^= 0x01;
    write_secret_file(&key_path, &bad_crc).unwrap();
    assert_eq!(
        load_or_create_keypair(&dir_v1).unwrap_err().kind(),
        AuthErrorKind::BadFormat
    );

    // Unsupported version / alg_id rejected
    let mut bad_ver = expected;
    bad_ver[4] = 2;
    write_secret_file(&key_path, &bad_ver).unwrap();
    let ver_err = load_or_create_keypair(&dir_v1).unwrap_err();
    assert_eq!(ver_err.kind(), AuthErrorKind::UnsupportedVersion);
    assert_eq!(ver_err.unsupported_version(), Some(2));

    // Legacy 32B upgrade in 0o700 dir
    let dir_upg = tmp.0.join("upg");
    fs::create_dir(&dir_upg).unwrap();
    fs::set_permissions(&dir_upg, fs::Permissions::from_mode(0o700)).unwrap();
    write_secret_file(&dir_upg.join("node.key"), &seed).unwrap();
    let kp_upg = load_or_create_keypair(&dir_upg).unwrap();
    assert_eq!(kp_upg.id(), NodeKeypair::from_bytes(&seed).id());
    assert_eq!(fs::read(dir_upg.join("node.key")).unwrap(), expected);

    // Legacy 32B read-only import in 0o500 dir (file remains 32B)
    let dir_ro = tmp.0.join("ro");
    fs::create_dir(&dir_ro).unwrap();
    fs::set_permissions(&dir_ro, fs::Permissions::from_mode(0o700)).unwrap();
    write_secret_file(&dir_ro.join("node.key"), &seed).unwrap();
    fs::set_permissions(&dir_ro, fs::Permissions::from_mode(0o500)).unwrap();
    let kp_ro = load_or_create_keypair(&dir_ro).unwrap();
    assert_eq!(kp_ro.id(), NodeKeypair::from_bytes(&seed).id());
    assert_eq!(fs::metadata(dir_ro.join("node.key")).unwrap().len(), 32);
    fs::set_permissions(&dir_ro, fs::Permissions::from_mode(0o700)).unwrap();

    // Concurrent load_or_create_keypair race produces identical keypair
    let dir_race = Arc::new(tmp.0.join("race"));
    fs::create_dir(&*dir_race).unwrap();
    fs::set_permissions(&*dir_race, fs::Permissions::from_mode(0o700)).unwrap();
    let mut handles = Vec::new();
    for _ in 0..8 {
        let d = Arc::clone(&dir_race);
        handles.push(std::thread::spawn(move || {
            load_or_create_keypair(&d).unwrap().id()
        }));
    }
    let ids: Vec<NodeId> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    for id in &ids {
        assert_eq!(id, &ids[0]);
    }
}

#[test]
fn golden_wal_v1_rollback_bitflip_and_atomicity() {
    // 5. WAL v1 exact 20B header + 36B record + clock rollback + mid/tail bitflips + atomicity
    let tmp = TempDir::new("wal_v1").unwrap();
    let wal_path = tmp.0.join("state.wal");
    let t1 = TicketId::from_bytes([0xAAu8; 16]);
    let t2 = TicketId::from_bytes([0xBBu8; 16]);

    {
        let rev = RevocationSet::with_wal_at_capacity(&wal_path, 2000, 4).unwrap();
        rev.revoke(t1, 2500, 2100).unwrap();
        rev.revoke(t2, 2600, 2200).unwrap();
    }

    let raw = fs::read(&wal_path).unwrap();
    assert_eq!(&raw[0..4], b"SKWL");
    assert_eq!(raw[4], 1);
    assert_eq!(raw.len(), 20 + 2 * 36);

    // Cross-restart clock rollback: reload with now=100 < persisted_hw=2200
    let rev_rb = RevocationSet::with_wal_at_capacity(&wal_path, 100, 4).unwrap();
    assert_eq!(rev_rb.high_water_unix_s(), 2200);
    assert!(rev_rb.is_revoked(&t1));
    assert!(rev_rb.is_revoked(&t2));
    drop(rev_rb);

    // Mid-file record bitflip -> Fail-Closed BadFormat
    let mut mid_bad = raw.clone();
    mid_bad[20 + 5] ^= 0x01;
    let wal_mid = tmp.0.join("mid_bad.wal");
    write_secret_file(&wal_mid, &mid_bad).unwrap();
    assert_eq!(
        RevocationSet::with_wal_at_capacity(&wal_mid, 2200, 4)
            .unwrap_err()
            .kind(),
        AuthErrorKind::BadFormat
    );

    // Final-record bitflip -> Fail-Closed BadFormat (never treated as crash tail)
    let mut end_bad = raw.clone();
    let last = end_bad.len() - 1;
    end_bad[last] ^= 0x80;
    let wal_end = tmp.0.join("end_bad.wal");
    write_secret_file(&wal_end, &end_bad).unwrap();
    assert_eq!(
        RevocationSet::with_wal_at_capacity(&wal_end, 2200, 4)
            .unwrap_err()
            .kind(),
        AuthErrorKind::BadFormat
    );

    // Atomicity: if WAL compaction write fails (0o500 dir), high_water & entries are NOT mutated
    let dir_atom = tmp.0.join("atom");
    fs::create_dir(&dir_atom).unwrap();
    fs::set_permissions(&dir_atom, fs::Permissions::from_mode(0o700)).unwrap();
    let wal_atom = dir_atom.join("atom.wal");
    let rev_atom = RevocationSet::with_wal_at_capacity(&wal_atom, 1000, 1).unwrap();
    rev_atom.revoke(t1, 1200, 1000).unwrap();
    rev_atom.revoke(t1, 1200, 1000).unwrap();
    // Force compaction on next burn by setting dir read-only after wal_records reaches capacity*2:
    let rev_atom2 = RevocationSet::with_wal_at_capacity(&wal_atom, 2100, 2).unwrap();
    for i in 0..4u8 {
        let id = TicketId::from_bytes([i + 1; 16]);
        rev_atom2
            .revoke(id, 2200 + u64::from(i) * 100, 2100 + u64::from(i) * 100)
            .unwrap();
    }
    // Now wal_records == 4 (capacity*2), next revoke triggers compaction in dir_atom:
    fs::set_permissions(&dir_atom, fs::Permissions::from_mode(0o500)).unwrap();
    let hw_before = rev_atom2.high_water_unix_s();
    let ee_id = TicketId::from_bytes([0xEEu8; 16]);
    let err = rev_atom2.revoke(ee_id, 3000, 2500).unwrap_err();
    assert!(matches!(
        err.kind(),
        AuthErrorKind::InsecurePermissions | AuthErrorKind::Io
    ));
    assert_eq!(rev_atom2.high_water_unix_s(), hw_before);
    assert!(!rev_atom2.is_revoked(&ee_id));
    fs::set_permissions(&dir_atom, fs::Permissions::from_mode(0o700)).unwrap();
}
