#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use skidact_core::auth::{
    AuthErrorKind, FLAG_ONE_TIME, NodeKeypair, RevocationSet, TicketId, UnverifiedTicket,
    VerifyOptions, load_or_create_keypair,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("skidact_g04_{prefix}_{}_{seq}", std::process::id()));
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
fn node_key_v1_prefix_truncation_matrix() {
    let src_dir = TempDirGuard::new("key_src");
    let kp = load_or_create_keypair(src_dir.path()).unwrap();
    let key_bytes = fs::read(src_dir.path().join("node.key")).unwrap();
    assert_eq!(key_bytes.len(), 42);
    assert_eq!(&key_bytes[..4], b"SKKY");

    // Every prefix truncation 0..42:
    // - len != 32 must fail closed with AuthErrorKind::BadFormat (never panics, never accepts).
    // - len == 32 matches legacy v0 raw-seed length, which upgrades cleanly to a different keypair
    //   (never panics, never recovers the original v1 keypair).
    for len in 0..key_bytes.len() {
        let dir = TempDirGuard::new("key_trunc");
        let path = dir.path().join("node.key");
        write_mode_600(&path, &key_bytes[..len]);

        let res = load_or_create_keypair(dir.path());
        if len == 32 {
            let upgraded = res.expect("32-byte legacy v0 length should upgrade cleanly");
            assert_ne!(upgraded.id(), kp.id());
        } else {
            let err = res.expect_err("truncated node.key v1 must be rejected");
            assert_eq!(err.kind(), AuthErrorKind::BadFormat);
        }
    }

    // Full 42-byte keypair reloads identically.
    let reloaded = load_or_create_keypair(src_dir.path()).unwrap();
    assert_eq!(reloaded.id(), kp.id());
}

#[test]
fn node_key_v1_single_bit_flip_tamper_matrix() {
    let src_dir = TempDirGuard::new("key_flip_src");
    let _kp = load_or_create_keypair(src_dir.path()).unwrap();
    let key_bytes = fs::read(src_dir.path().join("node.key")).unwrap();
    assert_eq!(key_bytes.len(), 42);

    for byte_idx in 0..key_bytes.len() {
        for bit in 0..8u8 {
            let mut tampered = key_bytes.clone();
            tampered[byte_idx] ^= 1u8 << bit;

            let dir = TempDirGuard::new("key_flip");
            write_mode_600(&dir.path().join("node.key"), &tampered);

            let err = load_or_create_keypair(dir.path())
                .expect_err("1-bit tampered node.key v1 must be rejected");
            assert!(
                matches!(
                    err.kind(),
                    AuthErrorKind::BadFormat | AuthErrorKind::UnsupportedVersion
                ),
                "unexpected error kind {:?} at byte {byte_idx} bit {bit}",
                err.kind()
            );
        }
    }
}

fn setup_wal_with_3_records(now: u64) -> (TempDirGuard, Vec<u8>, [TicketId; 3]) {
    let dir = TempDirGuard::new("wal_src");
    let wal_path = dir.path().join("rev.wal");
    let Ok(rev) = RevocationSet::with_wal_at_capacity(&wal_path, now, 64) else {
        unreachable!("WAL creation must succeed");
    };

    let ids = [
        TicketId::from_bytes([0x11; 16]),
        TicketId::from_bytes([0x22; 16]),
        TicketId::from_bytes([0x33; 16]),
    ];
    for id in ids {
        assert!(rev.revoke(id, now + 600, now).is_ok());
    }
    drop(rev);

    let Ok(raw) = fs::read(&wal_path) else {
        unreachable!("WAL read must succeed");
    };
    // 20B header + 3 * 36B records = 128B.
    assert_eq!(raw.len(), 20 + 3 * 36);
    assert_eq!(raw.get(..4), Some(b"SKWL".as_slice()));
    (dir, raw, ids)
}

#[test]
fn wal_v1_prefix_truncation_and_torn_record_matrix() {
    let now = 1_700_000_000u64;
    let (_src_dir, raw, ids) = setup_wal_with_3_records(now);

    for len in 0..raw.len() {
        let dir = TempDirGuard::new("wal_trunc");
        let wal_path = dir.path().join("rev.wal");
        write_mode_600(&wal_path, &raw[..len]);

        let res = RevocationSet::with_wal_at_capacity(&wal_path, now, 64);
        if len == 0 {
            // 0-byte WAL initializes cleanly with 0 entries.
            let rev = res.expect("empty WAL should initialize cleanly");
            for id in ids {
                assert!(!rev.is_revoked(&id));
            }
        } else if len < 20 {
            // Partial header (< 20B) must fail closed with BadFormat.
            let err = res.expect_err("truncated WAL header must be rejected");
            assert_eq!(err.kind(), AuthErrorKind::BadFormat);
        } else {
            // Header + k complete records + optional torn trailing record:
            // Startup recovers cleanly without losing any previously committed entries.
            let rev = res.expect("WAL with torn trailing record must recover cleanly");
            let complete_records = (len - 20) / 36;
            for (idx, id) in ids.iter().enumerate() {
                if idx < complete_records {
                    assert!(
                        rev.is_revoked(id),
                        "committed record {idx} lost at truncation len {len}"
                    );
                } else {
                    assert!(!rev.is_revoked(id));
                }
            }
            // Reloading after compaction must also succeed cleanly.
            drop(rev);
            let reloaded = RevocationSet::with_wal_at_capacity(&wal_path, now, 64).unwrap();
            for (idx, id) in ids.iter().enumerate() {
                assert_eq!(reloaded.is_revoked(id), idx < complete_records);
            }
        }
    }
}

#[test]
fn wal_v1_trailing_all_zero_and_garbage_after_zero_records() {
    let now = 1_700_000_000u64;
    let (_src_dir, raw, ids) = setup_wal_with_3_records(now);

    // 36B all-zero trailing WAL record (preallocated/unflushed block after crash):
    // must recover all 3 committed entries and compact away the zero tail.
    let dir = TempDirGuard::new("wal_zero_36");
    let wal_path = dir.path().join("rev.wal");
    let mut with_zero = raw.clone();
    with_zero.extend_from_slice(&[0u8; 36]);
    write_mode_600(&wal_path, &with_zero);

    let rev = RevocationSet::with_wal_at_capacity(&wal_path, now, 64).unwrap();
    for id in ids {
        assert!(rev.is_revoked(&id));
    }
    drop(rev);
    let compacted = fs::read(&wal_path).unwrap();
    assert_eq!(compacted.len(), raw.len());

    // 36B all-zero followed by non-zero garbage must be rejected (BadFormat).
    let dir_bad = TempDirGuard::new("wal_zero_garbage");
    let bad_path = dir_bad.path().join("rev.wal");
    let mut with_zero_then_garbage = raw;
    with_zero_then_garbage.extend_from_slice(&[0u8; 36]);
    with_zero_then_garbage.extend_from_slice(&[0xAA; 16]);
    write_mode_600(&bad_path, &with_zero_then_garbage);

    let err = RevocationSet::with_wal_at_capacity(&bad_path, now, 64)
        .expect_err("non-zero bytes after all-zero WAL record must fail");
    assert_eq!(err.kind(), AuthErrorKind::BadFormat);
}

#[test]
fn wal_v1_single_bit_flip_tamper_matrix() {
    let now = 1_700_000_000u64;
    let (_src_dir, raw, _ids) = setup_wal_with_3_records(now);

    for byte_idx in 0..raw.len() {
        let mut tampered = raw.clone();
        tampered[byte_idx] ^= 0x01;

        let dir = TempDirGuard::new("wal_flip");
        let wal_path = dir.path().join("rev.wal");
        write_mode_600(&wal_path, &tampered);

        let err = RevocationSet::with_wal_at_capacity(&wal_path, now, 64)
            .expect_err("1-bit tampered WAL v1 must be rejected");
        assert!(
            matches!(
                err.kind(),
                AuthErrorKind::BadFormat | AuthErrorKind::UnsupportedVersion
            ),
            "unexpected error kind {:?} at byte {byte_idx}",
            err.kind()
        );
    }
}

#[test]
fn backward_wall_clock_jump_fails_closed() {
    let issuer = NodeKeypair::generate().unwrap();
    let peer = NodeKeypair::generate().unwrap();
    let t_high = 1_700_000_500u64;
    let t_jumped_back = 1_700_000_100u64;

    // 1. In-memory RevocationSet monotonic high-water mark.
    let mem_rev = RevocationSet::new();
    mem_rev
        .revoke(TicketId::from_bytes([0x01; 16]), t_high + 600, t_high)
        .unwrap();
    assert_eq!(mem_rev.high_water_unix_s(), t_high);

    // Ticket expired relative to high_water (exp = t_high - 100), even though
    // caller passes a jumped-back wall clock t_jumped_back < exp.
    let raw_ticket = UnverifiedTicket::issue(
        &issuer,
        peer.id(),
        TicketId::from_bytes([0x02; 16]),
        t_jumped_back - 60,
        t_high - 100,
        FLAG_ONE_TIME,
        vec!["mcp".into()],
    )
    .unwrap();
    let unverified = UnverifiedTicket::decode(raw_ticket.expose_bytes()).unwrap();
    let err = unverified
        .verify(
            &issuer.id(),
            &peer.id(),
            t_jumped_back,
            &mem_rev,
            VerifyOptions::new().require_one_time(true).burn(true),
        )
        .expect_err("backward wall-clock jump must fail closed against high_water_unix_s");
    assert_eq!(err.kind(), AuthErrorKind::Expired);
    assert_eq!(mem_rev.high_water_unix_s(), t_high);

    // 2. Persistent WAL high-water survives reload with jumped-back wall clock.
    let dir = TempDirGuard::new("wal_clock_jump");
    let wal_path = dir.path().join("rev.wal");
    let wal_rev = RevocationSet::with_wal_at_capacity(&wal_path, t_high, 64).unwrap();
    wal_rev
        .revoke(TicketId::from_bytes([0x03; 16]), t_high + 600, t_high)
        .unwrap();
    assert_eq!(wal_rev.high_water_unix_s(), t_high);
    drop(wal_rev);

    let reloaded = RevocationSet::with_wal_at_capacity(&wal_path, t_jumped_back, 64).unwrap();
    assert_eq!(reloaded.high_water_unix_s(), t_high);
    assert!(reloaded.is_revoked(&TicketId::from_bytes([0x03; 16])));

    let err_wal = unverified
        .verify(
            &issuer.id(),
            &peer.id(),
            t_jumped_back,
            &reloaded,
            VerifyOptions::new().require_one_time(true).burn(true),
        )
        .expect_err("reloaded WAL must fail closed on backward wall-clock jump");
    assert_eq!(err_wal.kind(), AuthErrorKind::Expired);
}
