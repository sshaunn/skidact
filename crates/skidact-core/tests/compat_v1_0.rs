//! Golden binary compatibility tests for frozen v1.0 `node.key` (v0/v1) and `WAL` v1 fixtures.

use std::path::PathBuf;

use skidact_core::auth::NodeKeypair;

const NODE_V0_BYTES: &[u8] = include_bytes!("fixtures/v1.0/node_v0.key");
const NODE_V1_BYTES: &[u8] = include_bytes!("fixtures/v1.0/node_v1.key");
const WAL_V1_BYTES: &[u8] = include_bytes!("fixtures/v1.0/revocation_v1.wal");
const VECTORS_JSON: &str = include_str!("fixtures/v1.0/vectors.json");

fn compat_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v1.0")
}

#[test]
fn compat_v1_0_fixture_headers_and_lengths_are_frozen() {
    assert_eq!(NODE_V0_BYTES.len(), 32);
    assert_eq!(NODE_V1_BYTES.len(), 42);
    assert_eq!(&NODE_V1_BYTES[..4], b"SKKY");
    assert_eq!(NODE_V1_BYTES[4], 1); // version 1
    assert_eq!(NODE_V1_BYTES[5], 1); // Ed25519

    // Header (20 bytes) + 3 records (3 * 36 bytes) = 128 bytes.
    assert_eq!(WAL_V1_BYTES.len(), 20 + 3 * 36);
    assert_eq!(&WAL_V1_BYTES[..4], b"SKWL");
    assert_eq!(WAL_V1_BYTES[4], 1); // version 1

    // Verify on-disk fixtures match embedded bytes.
    let dir = compat_dir();
    assert_eq!(
        std::fs::read(dir.join("node_v0.key")).ok().as_deref(),
        Some(NODE_V0_BYTES)
    );
    assert_eq!(
        std::fs::read(dir.join("node_v1.key")).ok().as_deref(),
        Some(NODE_V1_BYTES)
    );
    assert_eq!(
        std::fs::read(dir.join("revocation_v1.wal")).ok().as_deref(),
        Some(WAL_V1_BYTES)
    );

    // Deterministic seed check for v0 and v1.
    let v0_seed: [u8; 32] = core::array::from_fn(|i| 0x10 + i as u8);
    assert_eq!(NODE_V0_BYTES, &v0_seed);
    let v0_kp = NodeKeypair::from_bytes(&v0_seed);
    let sig = v0_kp.sign(b"skidact-compat-v1.0");
    assert!(v0_kp.id().verify(b"skidact-compat-v1.0", &sig).is_ok());

    let v1_seed: [u8; 32] = core::array::from_fn(|i| 0x20 + i as u8);
    assert_eq!(&NODE_V1_BYTES[6..38], &v1_seed);
    assert!(!VECTORS_JSON.is_empty());
}

#[cfg(feature = "canonical")]
#[test]
fn compat_v1_0_vectors_json_canonical_and_schema_hash() {
    use skidact_core::auth::encode_hex;
    use skidact_core::canonical::{StrictJsonErrorKind, canonicalize_json_str, schema_hash};

    let Ok(doc) = serde_json::from_str::<serde_json::Value>(VECTORS_JSON) else {
        panic!("vectors.json must be valid JSON");
    };

    let Some(valid_arr) = doc["canonical_json"]["valid"].as_array() else {
        panic!("vectors.json missing canonical_json.valid array");
    };
    assert!(!valid_arr.is_empty());
    for item in valid_arr {
        let Some(input) = item["input"].as_str() else {
            panic!("vector missing input");
        };
        let Some(expected) = item["expected"].as_str() else {
            panic!("vector missing expected");
        };
        let Ok(got) = canonicalize_json_str(input) else {
            panic!("canonicalize_json_str failed for {input:?}");
        };
        assert_eq!(got, expected, "mismatch for {input:?}");
    }

    let Some(invalid_arr) = doc["canonical_json"]["invalid"].as_array() else {
        panic!("vectors.json missing canonical_json.invalid array");
    };
    assert!(!invalid_arr.is_empty());
    for item in invalid_arr {
        let Some(input) = item["input"].as_str() else {
            panic!("invalid vector missing input");
        };
        let Some(expected_err) = item["error"].as_str() else {
            panic!("invalid vector missing error");
        };
        let Err(err) = canonicalize_json_str(input) else {
            panic!("expected error {expected_err} for {input:?}");
        };
        let expected_kind = match expected_err {
            "DuplicateKey" => StrictJsonErrorKind::DuplicateKey,
            "UnsafeNumber" => StrictJsonErrorKind::UnsafeNumber,
            "DepthExceeded" => StrictJsonErrorKind::DepthExceeded,
            "InvalidJson" => StrictJsonErrorKind::InvalidJson,
            "InputTooLarge" => StrictJsonErrorKind::InputTooLarge,
            other => panic!("unknown error kind in vectors.json: {other}"),
        };
        assert_eq!(err.kind(), expected_kind, "for {input:?}");
    }

    let Some(sh_input) = doc["blake3_schema_hash"]["input"].as_str() else {
        panic!("vectors.json missing blake3_schema_hash.input");
    };
    let Some(sh_expected) = doc["blake3_schema_hash"]["expected_hex"].as_str() else {
        panic!("vectors.json missing blake3_schema_hash.expected_hex");
    };
    let Ok(sh_bytes) = schema_hash(sh_input) else {
        panic!("schema_hash failed");
    };
    assert_eq!(encode_hex(&sh_bytes), sh_expected);

    let ad_vec = &doc["blake3_action_digest"];
    let ad = skidact_core::canonical::action_digest(
        &skidact_core::auth::NodeId::from_bytes([0x44u8; 32]),
        ad_vec["tool"].as_str().unwrap(),
        &sh_bytes,
        ad_vec["canon_args"].as_str().unwrap(),
        ad_vec["approval_id"].as_str().unwrap(),
    )
    .unwrap();
    let ad_hex = encode_hex(&ad);
    assert_eq!(ad_hex, ad_vec["expected_hex"].as_str().unwrap());
    assert_eq!(
        skidact_core::canonical::action_topic(&ad),
        ad_vec["expected_topic"].as_str().unwrap()
    );

    let tk_vec = &doc["sktk_v2"];
    let issuer = skidact_core::auth::NodeKeypair::from_bytes(&[0x11u8; 32]);
    let subject = skidact_core::auth::NodeKeypair::from_bytes(&[0x22u8; 32]).id();
    let tid = skidact_core::auth::TicketId::from_bytes([0x33u8; 16]);
    let raw_tk = skidact_core::auth::UnverifiedTicket::issue(
        &issuer,
        subject,
        tid,
        tk_vec["issued_at"].as_u64().unwrap(),
        tk_vec["expires_at"].as_u64().unwrap(),
        tk_vec["flags"].as_u64().unwrap() as u8,
        vec!["a.deadbeef".into()],
    )
    .unwrap();
    assert_eq!(
        encode_hex(raw_tk.expose_bytes()),
        tk_vec["raw_hex"].as_str().unwrap()
    );
}

#[cfg(unix)]
mod unix_compat {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use skidact_core::auth::{
        AuthErrorKind, FLAG_ONE_TIME, NodeKeypair, RevocationSet, TicketId, UnverifiedTicket,
        VerifyOptions, load_or_create_keypair,
    };

    use super::{NODE_V0_BYTES, NODE_V1_BYTES, WAL_V1_BYTES};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "skidact_compat_v1_0_{prefix}_{}_{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            assert!(fs::create_dir_all(&dir).is_ok());
            assert!(fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).is_ok());
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_mode_600(path: &Path, bytes: &[u8]) {
        assert!(fs::write(path, bytes).is_ok());
        assert!(fs::set_permissions(path, fs::Permissions::from_mode(0o600)).is_ok());
    }

    #[test]
    fn node_key_v0_loads_and_upgrades_to_v1_preserving_identity() {
        let dir = TempDirGuard::new("key_v0");
        let key_path = dir.path().join("node.key");
        write_mode_600(&key_path, NODE_V0_BYTES);

        let expected_seed: [u8; 32] = core::array::from_fn(|i| 0x10 + i as u8);
        let expected_id = NodeKeypair::from_bytes(&expected_seed).id();

        let Ok(loaded) = load_or_create_keypair(dir.path()) else {
            unreachable!("node_v0.key fixture must load cleanly");
        };
        assert_eq!(loaded.id(), expected_id);

        // Should have upgraded on disk to 42-byte v1 format.
        let Ok(upgraded_bytes) = fs::read(&key_path) else {
            unreachable!("upgraded node.key must be readable");
        };
        assert_eq!(upgraded_bytes.len(), 42);
        assert_eq!(&upgraded_bytes[..4], b"SKKY");
        assert_eq!(upgraded_bytes[4], 1);
        assert_eq!(upgraded_bytes[5], 1);

        // Reloading the upgraded file yields the exact same identity.
        let Ok(reloaded) = load_or_create_keypair(dir.path()) else {
            unreachable!("upgraded node.key must reload cleanly");
        };
        assert_eq!(reloaded.id(), expected_id);
    }

    #[test]
    fn node_key_v1_loads_and_signs_cleanly() {
        let dir = TempDirGuard::new("key_v1");
        let key_path = dir.path().join("node.key");
        write_mode_600(&key_path, NODE_V1_BYTES);

        let expected_seed: [u8; 32] = core::array::from_fn(|i| 0x20 + i as u8);
        let expected_id = NodeKeypair::from_bytes(&expected_seed).id();

        let Ok(loaded) = load_or_create_keypair(dir.path()) else {
            unreachable!("node_v1.key fixture must load cleanly");
        };
        assert_eq!(loaded.id(), expected_id);

        let sig = loaded.sign(b"compat-v1.0-sign-check");
        assert!(expected_id.verify(b"compat-v1.0-sign-check", &sig).is_ok());
    }

    #[test]
    fn wal_v1_loads_enforces_revocations_compacts_expired_and_appends() {
        let dir = TempDirGuard::new("wal_v1");
        let wal_path = dir.path().join("rev.wal");
        write_mode_600(&wal_path, WAL_V1_BYTES);

        let now_s = 1_700_000_100u64;
        let Ok(rev) = RevocationSet::with_wal_at(&wal_path, now_s) else {
            unreachable!("revocation_v1.wal fixture must load cleanly");
        };

        let issuer = NodeKeypair::from_bytes(&[0x44u8; 32]);
        let subject = NodeKeypair::from_bytes(&[0x55u8; 32]).id();

        // Live revoked TicketIds from the fixture (0xA1.. and 0xB2..) must be rejected.
        for byte in [0xA1u8, 0xB2u8] {
            let tid = TicketId::from_bytes([byte; 16]);
            let Ok(tk) = UnverifiedTicket::issue(
                &issuer,
                subject,
                tid,
                1_700_000_000,
                1_700_000_600,
                FLAG_ONE_TIME,
                vec!["compat.check".into()],
            ) else {
                unreachable!("ticket issue must succeed");
            };
            let Ok(unverified) = UnverifiedTicket::decode(tk.expose_bytes()) else {
                unreachable!("ticket decode must succeed");
            };
            let Err(err) = unverified.verify(
                &issuer.id(),
                &subject,
                now_s,
                &rev,
                VerifyOptions::new().require_one_time(true).burn(true),
            ) else {
                unreachable!("revoked ticket from WAL v1 fixture must be rejected");
            };
            assert_eq!(err.kind(), AuthErrorKind::RevokedOrReplayed);
        }

        // Unrevoked TicketId (0xD4..) must verify cleanly and burn.
        let fresh_tid = TicketId::from_bytes([0xD4u8; 16]);
        let Ok(fresh_tk) = UnverifiedTicket::issue(
            &issuer,
            subject,
            fresh_tid,
            1_700_000_000,
            1_700_000_600,
            FLAG_ONE_TIME,
            vec!["compat.check".into()],
        ) else {
            unreachable!("fresh ticket issue must succeed");
        };
        let Ok(unverified) = UnverifiedTicket::decode(fresh_tk.expose_bytes()) else {
            unreachable!("fresh ticket decode must succeed");
        };
        assert!(
            unverified
                .verify(
                    &issuer.id(),
                    &subject,
                    now_s,
                    &rev,
                    VerifyOptions::new().require_one_time(true).burn(true),
                )
                .is_ok()
        );

        // Reloading the compacted & appended WAL preserves all live revocations (0xA1, 0xB2, 0xD4).
        drop(rev);
        let Ok(reloaded) = RevocationSet::with_wal_at(&wal_path, now_s + 10) else {
            unreachable!("reloaded WAL must open cleanly");
        };
        let Ok(unverified_replay) = UnverifiedTicket::decode(fresh_tk.expose_bytes()) else {
            unreachable!("ticket decode must succeed");
        };
        let Err(err) = unverified_replay.verify(
            &issuer.id(),
            &subject,
            now_s + 10,
            &reloaded,
            VerifyOptions::new().require_one_time(true).burn(true),
        ) else {
            unreachable!("burned ticket must remain rejected after WAL reload");
        };
        assert_eq!(err.kind(), AuthErrorKind::RevokedOrReplayed);
    }
}
