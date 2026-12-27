#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(feature = "test-util")]
use std::sync::Arc;

use skidact_core::auth::{
    AuthErrorKind, FLAG_ONE_TIME, MAX_REVOCATIONS, NodeId, NodeKeypair, RevocationSet, TicketId,
    UnverifiedTicket, VerifyOptions, decode_hex, encode_hex, random_ticket_id, validate_topic_name,
};
#[cfg(unix)]
use skidact_core::auth::{load_or_create_keypair, read_secret_file, write_secret_file};
#[cfg(feature = "test-util")]
use skidact_core::clock::FakeClock;
use skidact_core::clock::{MonoClock, StdMonoClock};

#[cfg(unix)]
static NEXT_TMP: AtomicU64 = AtomicU64::new(1);

#[cfg(unix)]
struct TempDir(PathBuf);
#[cfg(unix)]
impl TempDir {
    fn new(tag: &str) -> Self {
        let id = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
        let p =
            std::env::temp_dir().join(format!("skidact-auth-{tag}-{}-{id}", std::process::id()));
        let _ = fs::create_dir_all(&p);
        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o700));
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
#[cfg(unix)]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn keypair_sign_verify_and_redacted_debug() {
    let kp = NodeKeypair::generate().unwrap();
    let other = NodeKeypair::generate().unwrap();
    assert_eq!(format!("{kp:?}"), "NodeKeypair([REDACTED])");
    let id = NodeId::from_hex(&kp.id().to_hex()).unwrap();
    assert_eq!(id, kp.id());
    assert_eq!(id.to_string(), kp.id().to_hex());

    let msg = b"hello skidact";
    let mut sig = kp.sign(msg);
    id.verify(msg, &sig).unwrap();
    assert_eq!(
        other.id().verify(msg, &sig).unwrap_err().kind(),
        AuthErrorKind::BadSignature
    );
    sig[0] ^= 0xff;
    assert_eq!(
        id.verify(msg, &sig).unwrap_err().kind(),
        AuthErrorKind::BadSignature
    );

    let kp_secret = kp.to_bytes();
    assert_eq!(format!("{kp_secret:?}"), "SecretBytes([REDACTED])");
    let kp_seed: [u8; 32] = kp_secret.expose_bytes().try_into().unwrap();
    let restored = NodeKeypair::from_bytes(&kp_seed);
    assert_eq!(restored.id(), kp.id());

    let shared = skidact_core::SharedBytes::from_static(b"abc");
    assert_eq!(format!("{shared:?}"), "SharedBytes(len=3)");
}

#[test]
fn topic_validation_and_hex_codec() {
    assert!(validate_topic_name("mcp"));
    assert!(validate_topic_name("skidact.approval"));
    assert!(validate_topic_name(&format!("a.{}", "ab".repeat(32))));
    assert!(!validate_topic_name(""));
    assert!(!validate_topic_name("a.*"));
    assert!(!validate_topic_name("bad topic!"));
    assert!(!validate_topic_name(&"x".repeat(69)));

    let raw = [0x0f, 0xa5, 0x99];
    assert_eq!(decode_hex(&encode_hex(&raw)).unwrap(), raw);
    assert_eq!(
        decode_hex("abc").unwrap_err().kind(),
        AuthErrorKind::BadFormat
    );
    assert_eq!(
        decode_hex("zzzz").unwrap_err().kind(),
        AuthErrorKind::BadFormat
    );
}

#[test]
fn ticket_verify_burn_and_replay_rejection() {
    let issuer = NodeKeypair::generate().unwrap();
    let subject = NodeKeypair::generate().unwrap();
    let wrong = NodeKeypair::generate().unwrap();
    let rev = RevocationSet::new();

    assert_eq!(
        UnverifiedTicket::issue(
            &issuer,
            subject.id(),
            random_ticket_id().unwrap(),
            1000,
            1000 + 86_401,
            FLAG_ONE_TIME,
            vec!["a.deadbeef".into()],
        )
        .unwrap_err()
        .kind(),
        AuthErrorKind::TtlExceeded
    );

    let raw = UnverifiedTicket::issue(
        &issuer,
        subject.id(),
        random_ticket_id().unwrap(),
        1000,
        1200,
        FLAG_ONE_TIME,
        vec!["a.deadbeef".into()],
    )
    .unwrap();
    let uv = UnverifiedTicket::decode(raw.expose_bytes()).unwrap();
    assert_eq!(uv.issuer_id(), issuer.id());
    let uv_dbg = format!("{uv:?}");
    assert!(uv_dbg.contains("allow_pub_len"));
    assert!(!uv_dbg.contains("a.deadbeef"));

    let opts_ro = VerifyOptions::new().require_one_time(true);
    let opts_burn = opts_ro.clone().burn(true);

    // Wrong issuer / subject / clock / policy
    assert_eq!(
        uv.verify(&wrong.id(), &subject.id(), 1050, &rev, opts_ro.clone())
            .unwrap_err()
            .kind(),
        AuthErrorKind::WrongIssuer
    );
    assert_eq!(
        uv.verify(&issuer.id(), &wrong.id(), 1050, &rev, opts_ro.clone())
            .unwrap_err()
            .kind(),
        AuthErrorKind::WrongSubject
    );
    assert_eq!(
        uv.verify(&issuer.id(), &subject.id(), 900, &rev, opts_ro.clone())
            .unwrap_err()
            .kind(),
        AuthErrorKind::NotYetValid
    );
    assert_eq!(
        uv.verify(&issuer.id(), &subject.id(), 1200, &rev, opts_ro.clone())
            .unwrap_err()
            .kind(),
        AuthErrorKind::Expired
    );

    // Dry-run does not burn
    let vt = uv
        .verify(&issuer.id(), &subject.id(), 1050, &rev, opts_ro.clone())
        .unwrap();
    assert!(vt.can_pub("a.deadbeef"));
    assert!(!vt.can_pub("a.other"));
    assert!(!rev.is_revoked(&vt.ticket_id()));

    // Burn succeeds once, then replay is rejected
    uv.verify(&issuer.id(), &subject.id(), 1050, &rev, opts_burn.clone())
        .unwrap();
    assert!(rev.is_revoked(&vt.ticket_id()));
    assert_eq!(
        uv.verify(&issuer.id(), &subject.id(), 1050, &rev, opts_burn)
            .unwrap_err()
            .kind(),
        AuthErrorKind::RevokedOrReplayed
    );

    // Session ticket fails require_one_time
    let sess = UnverifiedTicket::issue(
        &issuer,
        subject.id(),
        random_ticket_id().unwrap(),
        1000,
        1200,
        0,
        vec!["a.deadbeef".into()],
    )
    .unwrap();
    assert_eq!(
        UnverifiedTicket::decode(sess.expose_bytes())
            .unwrap()
            .verify(&issuer.id(), &subject.id(), 1050, &rev, opts_ro)
            .unwrap_err()
            .kind(),
        AuthErrorKind::PolicyDenied
    );
}

#[test]
fn ticket_decode_xorshift_fuzz_never_panics() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut buf = vec![0u8; 256];
    for _ in 0..10_000 {
        let len = (next_u64() as usize) % 256;
        for b in &mut buf[..len] {
            *b = next_u64() as u8;
        }
        let _ = UnverifiedTicket::decode(&buf[..len]);
    }
}

#[cfg(unix)]
#[test]
fn fs_unix_rejects_symlinks_hardlinks_bad_perms_and_persists_wal() {
    let tmp = TempDir::new("fs");
    let key_dir = tmp.path().join("keys");
    let kp1 = load_or_create_keypair(&key_dir).unwrap();
    let kp2 = load_or_create_keypair(&key_dir).unwrap();
    assert_eq!(kp1.id(), kp2.id());

    // Symlink rejected
    let sec_path = tmp.path().join("secret.txt");
    write_secret_file(&sec_path, b"hello").unwrap();
    let sec_str = read_secret_file(&sec_path).unwrap();
    assert_eq!(format!("{sec_str:?}"), "SecretString([REDACTED])");
    assert_eq!(sec_str.expose_str(), "hello");

    let sym = tmp.path().join("sym.txt");
    std::os::unix::fs::symlink(&sec_path, &sym).unwrap();
    assert!(read_secret_file(&sym).is_err());

    // Hardlink (nlink > 1) rejected
    let hard = tmp.path().join("hard.txt");
    fs::hard_link(&sec_path, &hard).unwrap();
    assert_eq!(
        read_secret_file(&sec_path).unwrap_err().kind(),
        AuthErrorKind::InsecurePermissions
    );
    fs::remove_file(&hard).unwrap();

    // Bad mode (0644) rejected
    fs::set_permissions(&sec_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        read_secret_file(&sec_path).unwrap_err().kind(),
        AuthErrorKind::InsecurePermissions
    );

    // WAL persistence + compaction
    let wal_path = tmp.path().join("wal/revocations.wal");
    let issuer = NodeKeypair::generate().unwrap();
    let subject = NodeKeypair::generate().unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let tik = UnverifiedTicket::issue(
        &issuer,
        subject.id(),
        random_ticket_id().unwrap(),
        now - 10,
        now + 120,
        FLAG_ONE_TIME,
        vec!["a.deadbeef".into()],
    )
    .unwrap();
    let uv = UnverifiedTicket::decode(tik.expose_bytes()).unwrap();
    let opts = VerifyOptions::new().require_one_time(true).burn(true);
    {
        let rev = RevocationSet::with_wal(&wal_path).unwrap();
        uv.verify(&issuer.id(), &subject.id(), now, &rev, opts.clone())
            .unwrap();
    }
    let rev2 = RevocationSet::with_wal(&wal_path).unwrap();
    assert_eq!(
        uv.verify(&issuer.id(), &subject.id(), now, &rev2, opts)
            .unwrap_err()
            .kind(),
        AuthErrorKind::RevokedOrReplayed
    );
}

#[cfg(unix)]
fn test_crc32c(data: &[u8]) -> u32 {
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

#[cfg(unix)]
fn test_wal_v1_header(hw: u64) -> [u8; 20] {
    let mut hdr = [0u8; 20];
    hdr[0..4].copy_from_slice(b"SKWL");
    hdr[4] = 1;
    hdr[8..16].copy_from_slice(&hw.to_le_bytes());
    let c = test_crc32c(&hdr[0..16]);
    hdr[16..20].copy_from_slice(&c.to_le_bytes());
    hdr
}

#[cfg(unix)]
fn test_wal_v1_rec(id: &[u8; 16], exp: u64, obs_now: u64) -> [u8; 36] {
    let mut rec = [0u8; 36];
    rec[0..16].copy_from_slice(id);
    rec[16..24].copy_from_slice(&exp.to_le_bytes());
    rec[24..32].copy_from_slice(&obs_now.to_le_bytes());
    let c = test_crc32c(&rec[0..32]);
    rec[32..36].copy_from_slice(&c.to_le_bytes());
    rec
}

#[test]
fn ntp_rollback_blocked_by_high_water() {
    let issuer = NodeKeypair::generate().unwrap();
    let subject = NodeKeypair::generate().unwrap();
    let now = 1_700_000_100u64;
    let exp_tik = UnverifiedTicket::issue(
        &issuer,
        subject.id(),
        random_ticket_id().unwrap(),
        now - 20,
        now + 5,
        FLAG_ONE_TIME,
        vec!["a.cafe".into()],
    )
    .unwrap();
    let rev3 = RevocationSet::new();
    let t_future = UnverifiedTicket::issue(
        &issuer,
        subject.id(),
        random_ticket_id().unwrap(),
        now + 10,
        now + 100,
        FLAG_ONE_TIME,
        vec!["a.beef".into()],
    )
    .unwrap();
    let opts = VerifyOptions::new().require_one_time(true).burn(true);
    UnverifiedTicket::decode(t_future.expose_bytes())
        .unwrap()
        .verify(&issuer.id(), &subject.id(), now + 20, &rev3, opts)
        .unwrap();
    assert_eq!(
        UnverifiedTicket::decode(exp_tik.expose_bytes())
            .unwrap()
            .verify(
                &issuer.id(),
                &subject.id(),
                now,
                &rev3,
                VerifyOptions::new().require_one_time(true),
            )
            .unwrap_err()
            .kind(),
        AuthErrorKind::Expired
    );
    assert_eq!(MAX_REVOCATIONS, 4096);
}

#[test]
fn clock_traits_and_fake_clock_work() {
    #[cfg(feature = "test-util")]
    {
        let fake = Arc::new(FakeClock::new(100, 500));
        assert_eq!(fake.now_unix_s(), 100);
        assert_eq!(fake.now_ms(), 500);
        fake.advance_s(5);
        assert_eq!(fake.now_unix_s(), 105);
        assert_eq!(fake.now_ms(), 5500);
        fake.advance_ms(1500);
        assert_eq!(fake.now_unix_s(), 106);
        assert_eq!(fake.now_ms(), 7000);
        fake.set_unix_s(200);
        fake.set_ms(9000);
        assert_eq!(fake.now_unix_s(), 200);
        assert_eq!(fake.now_ms(), 9000);
    }

    let mono = StdMonoClock::new();
    let mono_copy = mono;
    let _ = mono_copy.now_ms();
}

#[cfg(unix)]
#[test]
fn wal_skew_retention_online_compaction_and_large_expired_history() {
    use std::io::Write;

    let tmp = TempDir::new("wal_hardening");
    let issuer = NodeKeypair::generate().unwrap();
    let subject = NodeKeypair::generate().unwrap();
    let base_now = 1_700_000_000u64;

    // P1 #12: with_wal_at retains entries within MAX_CLOCK_SKEW_S (30s).
    let wal_skew = tmp.path().join("skew.wal");
    let tid_within = random_ticket_id().unwrap();
    let tid_expired = random_ticket_id().unwrap();
    {
        let rev = RevocationSet::with_wal_at(&wal_skew, base_now).unwrap();
        let t1 = UnverifiedTicket::issue(
            &issuer,
            subject.id(),
            tid_within,
            base_now - 10,
            base_now + 20,
            FLAG_ONE_TIME,
            vec!["a.one".into()],
        )
        .unwrap();
        let t2 = UnverifiedTicket::issue(
            &issuer,
            subject.id(),
            tid_expired,
            base_now - 10,
            base_now + 5,
            FLAG_ONE_TIME,
            vec!["a.two".into()],
        )
        .unwrap();
        let opts = VerifyOptions::new().require_one_time(true).burn(true);
        UnverifiedTicket::decode(t1.expose_bytes())
            .unwrap()
            .verify(&issuer.id(), &subject.id(), base_now, &rev, opts.clone())
            .unwrap();
        UnverifiedTicket::decode(t2.expose_bytes())
            .unwrap()
            .verify(&issuer.id(), &subject.id(), base_now, &rev, opts)
            .unwrap();
    }
    // Reload at base_now + 35: tid_expired (exp = base_now + 5, +30 = base_now + 35) is dropped,
    // tid_within (exp = base_now + 20, +30 = base_now + 50 > base_now + 35) is retained!
    let rev_reloaded = RevocationSet::with_wal_at(&wal_skew, base_now + 35).unwrap();
    assert!(rev_reloaded.is_revoked(&tid_within));
    assert!(!rev_reloaded.is_revoked(&tid_expired));

    // P0 #2: Online compaction in record_burn when wal_records >= 2 * MAX_REVOCATIONS.
    let wal_online = tmp.path().join("online.wal");
    let rev_online = RevocationSet::with_wal_at(&wal_online, base_now).unwrap();
    let total_burns = 2 * MAX_REVOCATIONS + 5;
    for i in 0..total_burns {
        let mut tid = [0u8; 16];
        tid[..8].copy_from_slice(&(i as u64).to_le_bytes());
        let step_now = base_now + (i as u64) * 100;
        let tik = UnverifiedTicket::issue(
            &issuer,
            subject.id(),
            TicketId::from_bytes(tid),
            step_now,
            step_now + 50,
            FLAG_ONE_TIME,
            vec!["a.online".into()],
        )
        .unwrap();
        UnverifiedTicket::decode(tik.expose_bytes())
            .unwrap()
            .verify(
                &issuer.id(),
                &subject.id(),
                step_now + 1,
                &rev_online,
                VerifyOptions::new().require_one_time(true).burn(true),
            )
            .unwrap();
    }
    let meta_after = fs::metadata(&wal_online).unwrap();
    assert!(
        meta_after.len() < (total_burns as u64) * 36,
        "expected online compaction to shrink WAL, got {} bytes",
        meta_after.len()
    );

    // P0 #2: > 65,536 expired records in WAL must drain cleanly without bricking startup.
    let wal_large = tmp.path().join("large_expired.wal");
    {
        fs::create_dir_all(wal_large.parent().unwrap()).unwrap();
        fs::set_permissions(
            wal_large.parent().unwrap(),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let mut f = fs::File::create(&wal_large).unwrap();
        fs::set_permissions(&wal_large, fs::Permissions::from_mode(0o600)).unwrap();
        let mut buf = Vec::with_capacity(20 + 70_000 * 36);
        buf.extend_from_slice(&test_wal_v1_header(base_now));
        for i in 0..70_000u64 {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&i.to_le_bytes());
            buf.extend_from_slice(&test_wal_v1_rec(&id, base_now - 100, base_now));
        }
        f.write_all(&buf).unwrap();
        f.sync_all().unwrap();
    }
    let rev_large = RevocationSet::with_wal_at(&wal_large, base_now).unwrap();
    assert!(!rev_large.is_revoked(&TicketId::from_bytes([0u8; 16])));
    assert_eq!(fs::metadata(&wal_large).unwrap().len(), 20);
}

#[test]
fn revocation_with_capacity_and_explicit_revoke() {
    let rev = RevocationSet::with_capacity(2);
    let id1 = TicketId::from_bytes([1u8; 16]);
    let id2 = TicketId::from_bytes([2u8; 16]);
    let id3 = TicketId::from_bytes([3u8; 16]);

    rev.revoke(id1, 1000, 900).unwrap();
    assert!(rev.is_revoked(&id1));
    // Idempotent re-revoke succeeds even when another slot remains.
    rev.revoke(id1, 1000, 900).unwrap();

    rev.revoke(id2, 1000, 900).unwrap();
    assert!(rev.is_revoked(&id2));

    // At capacity: third active revocation fails closed.
    assert_eq!(
        rev.revoke(id3, 1000, 900).unwrap_err().kind(),
        AuthErrorKind::RevocationFull
    );

    // Advancing past expiration + 30s clock skew prunes old entries and frees capacity.
    rev.revoke(id3, 1500, 1031).unwrap();
    assert!(!rev.is_revoked(&id1));
    assert!(rev.is_revoked(&id3));

    // Verify revoke() preserves burned entries still inside the 30s skew window.
    let skew_id = TicketId::from_bytes([9u8; 16]);
    let other_id = TicketId::from_bytes([8u8; 16]);
    let rev_skew = RevocationSet::with_capacity(4);
    rev_skew.revoke(skew_id, 1000, 999).unwrap();
    rev_skew.revoke(other_id, 1500, 1020).unwrap();
    assert!(rev_skew.is_revoked(&skew_id));

    // Verify a ticket signed for an explicit revoked id is rejected.
    let issuer = NodeKeypair::generate().unwrap();
    let subject = NodeKeypair::generate().unwrap();
    let tik = UnverifiedTicket::issue(
        &issuer,
        subject.id(),
        id3,
        1000,
        1500,
        0,
        vec!["a.deadbeef".into()],
    )
    .unwrap();
    assert_eq!(
        UnverifiedTicket::decode(tik.expose_bytes())
            .unwrap()
            .verify(
                &issuer.id(),
                &subject.id(),
                1100,
                &rev,
                VerifyOptions::new()
            )
            .unwrap_err()
            .kind(),
        AuthErrorKind::RevokedOrReplayed
    );
}

#[cfg(unix)]
#[test]
fn revocation_wal_capacity_enforced_and_persists() {
    let tmp = TempDir::new("rev_cap");
    let wal_path = tmp.path().join("cap.wal");
    let id1 = TicketId::from_bytes([10u8; 16]);
    let id2 = TicketId::from_bytes([11u8; 16]);
    let id3 = TicketId::from_bytes([12u8; 16]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    {
        let rev = RevocationSet::with_wal_capacity(&wal_path, 2).unwrap();
        rev.revoke(id1, now + 100, now).unwrap();
        rev.revoke(id2, now + 100, now).unwrap();
        assert_eq!(
            rev.revoke(id3, now + 100, now).unwrap_err().kind(),
            AuthErrorKind::RevocationFull
        );
    }

    let reloaded = RevocationSet::with_wal_capacity(&wal_path, 2).unwrap();
    assert!(reloaded.is_revoked(&id1));
    assert!(reloaded.is_revoked(&id2));
    assert_eq!(
        RevocationSet::with_wal_capacity(&wal_path, 1)
            .unwrap_err()
            .kind(),
        AuthErrorKind::RevocationFull
    );

    // Regression (A3): reloading a WAL with > 4096 live entries under capacity=5000 must succeed.
    let wal_big = tmp.path().join("big_5000.wal");
    {
        let mut buf = Vec::with_capacity(20 + 4100 * 36);
        buf.extend_from_slice(&test_wal_v1_header(now));
        for i in 0..4100u64 {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(i + 1).to_le_bytes());
            buf.extend_from_slice(&test_wal_v1_rec(&id, now + 600, now));
        }
        write_secret_file(&wal_big, &buf).unwrap();
    }
    let big_rev = RevocationSet::with_wal_capacity(&wal_big, 5000).unwrap();
    let mut probe = [0u8; 16];
    probe[..8].copy_from_slice(&4100u64.to_le_bytes());
    assert!(big_rev.is_revoked(&TicketId::from_bytes(probe)));
    big_rev
        .revoke(TicketId::from_bytes([0xAAu8; 16]), now + 600, now)
        .unwrap();
    drop(big_rev);
    let big_reloaded = RevocationSet::with_wal_capacity(&wal_big, 5000).unwrap();
    assert!(big_reloaded.is_revoked(&TicketId::from_bytes([0xAAu8; 16])));
}

#[cfg(unix)]
#[test]
fn v011_1_keypair_no_overwrite_and_wal_torn_tail_recovery() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let tmp = TempDir::new("v011_1_keypair_wal");
    let dir_sym = tmp.path().join("symdir");
    std::fs::create_dir(&dir_sym).unwrap();
    std::fs::set_permissions(&dir_sym, std::fs::Permissions::from_mode(0o700)).unwrap();
    symlink(tmp.path().join("nonexistent"), dir_sym.join("node.key")).unwrap();
    assert_eq!(
        load_or_create_keypair(&dir_sym).unwrap_err().kind(),
        AuthErrorKind::Io
    );
    assert!(std::fs::symlink_metadata(dir_sym.join("node.key")).is_ok());

    let wal_torn = tmp.path().join("torn.wal");
    let now = 1_000_000u64;
    let rec = test_wal_v1_rec(&[7u8; 16], now + 300, now);
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&test_wal_v1_header(now));
    bytes.extend_from_slice(&rec);
    bytes.extend_from_slice(&rec[..9]); // 9-byte crash-truncated tail
    write_secret_file(&wal_torn, &bytes).unwrap();
    let recovered = RevocationSet::with_wal_at_capacity(&wal_torn, now, 4).unwrap();
    assert!(recovered.is_revoked(&TicketId::from_bytes([7u8; 16])));
    assert_eq!(std::fs::metadata(&wal_torn).unwrap().len(), 20 + 36);
}

#[cfg(feature = "test-util")]
#[test]
fn v011_1_fake_clock_subsecond_accumulator() {
    let clock = skidact_core::clock::FakeClock::new(100, 0);
    clock.advance_ms(500);
    assert_eq!(clock.now_unix_s(), 100);
    clock.advance_ms(500);
    assert_eq!(clock.now_unix_s(), 101);
}

#[test]
fn wave1_revocation_with_capacity_clamps_bounds() {
    let rev_zero = RevocationSet::with_capacity(0);
    let id1 = TicketId::from_bytes([1u8; 16]);
    let id2 = TicketId::from_bytes([2u8; 16]);
    rev_zero.revoke(id1, 200, 100).unwrap();
    assert_eq!(
        rev_zero.revoke(id2, 200, 100).unwrap_err().kind(),
        AuthErrorKind::RevocationFull
    );

    let rev_huge = RevocationSet::with_capacity(usize::MAX);
    rev_huge.revoke(id1, 200, 100).unwrap();
    assert!(rev_huge.is_revoked(&id1));
}

#[cfg(unix)]
#[test]
fn concurrent_load_or_create_keypair_stress_and_persistent_hardlink_rejected() {
    let tmp = TempDir::new("race_stress");
    for round in 0..20 {
        let dir = std::sync::Arc::new(tmp.path().join(format!("r_{round}")));
        fs::create_dir(&*dir).unwrap();
        fs::set_permissions(&*dir, fs::Permissions::from_mode(0o700)).unwrap();
        let mut handles = Vec::new();
        for _ in 0..8 {
            let d = std::sync::Arc::clone(&dir);
            handles.push(std::thread::spawn(move || {
                load_or_create_keypair(&d).unwrap().id()
            }));
        }
        let ids: Vec<NodeId> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        for id in &ids {
            assert_eq!(id, &ids[0]);
        }
    }

    let hl_dir = tmp.path().join("r_0");
    fs::hard_link(hl_dir.join("node.key"), hl_dir.join("evil.link")).unwrap();
    assert_eq!(
        load_or_create_keypair(&hl_dir).unwrap_err().kind(),
        AuthErrorKind::InsecurePermissions
    );
}

#[cfg(unix)]
#[test]
fn concurrent_load_or_create_keypair_creates_missing_dir_safely() {
    let tmp = TempDir::new("race_mkdir");
    for round in 0..20 {
        let dir = std::sync::Arc::new(tmp.path().join(format!("missing_{round}")));
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let d = std::sync::Arc::clone(&dir);
            let b = std::sync::Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                load_or_create_keypair(&d).unwrap().id()
            }));
        }
        let ids: Vec<NodeId> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        for id in &ids {
            assert_eq!(id, &ids[0]);
        }
    }
}

#[test]
fn g01_g02_ticket_audit_getters_and_capacity() {
    let issuer = NodeKeypair::generate().unwrap();
    let subject = NodeKeypair::generate().unwrap();
    let tid = random_ticket_id().unwrap();
    let tik = UnverifiedTicket::issue(
        &issuer,
        subject.id(),
        tid,
        1000,
        1500,
        FLAG_ONE_TIME,
        vec!["z.topic".into(), "a.topic".into()],
    )
    .unwrap();
    let rev = RevocationSet::new();
    assert_eq!(rev.capacity(), MAX_REVOCATIONS);
    assert_eq!(RevocationSet::with_capacity(0).capacity(), 1);
    assert_eq!(RevocationSet::with_capacity(usize::MAX).capacity(), 65_536);

    let vt = UnverifiedTicket::decode(tik.expose_bytes())
        .unwrap()
        .verify(
            &issuer.id(),
            &subject.id(),
            1100,
            &rev,
            VerifyOptions::new().require_one_time(true),
        )
        .unwrap();
    assert_eq!(vt.issuer_id(), issuer.id());
    assert_eq!(vt.subject_id(), subject.id());
    assert_eq!(vt.ticket_id(), tid);
    assert_eq!(vt.iat_unix_s(), 1000);
    assert_eq!(vt.expires_at_unix_s(), 1500);
    assert_eq!(vt.flags(), FLAG_ONE_TIME);
    assert_eq!(
        vt.allow_pub(),
        &["a.topic".to_string(), "z.topic".to_string()]
    );
}

#[cfg(feature = "test-util")]
#[test]
fn g02_fake_clock_multithread_advance_ms_carry() {
    let clock = Arc::new(FakeClock::new(100, 0));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let c = Arc::clone(&clock);
        handles.push(std::thread::spawn(move || {
            for _ in 0..500 {
                c.advance_ms(333);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    // 8 * 500 * 333 ms = 1_332_000 ms = 1332 s exact
    assert_eq!(clock.now_ms(), 1_332_000);
    assert_eq!(clock.now_unix_s(), 100 + 1332);
}

#[cfg(unix)]
#[test]
fn g02_wal_36b_all_zero_trailing_record_recovery() {
    let tmp = TempDir::new("wal_zero_tail");
    let now = 1_000_000u64;
    let rec = test_wal_v1_rec(&[9u8; 16], now + 300, now);

    // 36B all-zero trailing record recovers cleanly and compacts.
    let wal_zero_tail = tmp.path().join("zero_tail.wal");
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&test_wal_v1_header(now));
    bytes.extend_from_slice(&rec);
    bytes.extend_from_slice(&[0u8; 36]);
    write_secret_file(&wal_zero_tail, &bytes).unwrap();
    let recovered = RevocationSet::with_wal_at_capacity(&wal_zero_tail, now, 4).unwrap();
    assert!(recovered.is_revoked(&TicketId::from_bytes([9u8; 16])));
    assert_eq!(std::fs::metadata(&wal_zero_tail).unwrap().len(), 20 + 36);

    // Mid-file 36B all-zero record followed by valid record must still fail closed.
    let wal_mid_zero = tmp.path().join("mid_zero.wal");
    let mut mid_bytes = Vec::new();
    mid_bytes.extend_from_slice(&test_wal_v1_header(now));
    mid_bytes.extend_from_slice(&[0u8; 36]);
    mid_bytes.extend_from_slice(&rec);
    write_secret_file(&wal_mid_zero, &mid_bytes).unwrap();
    assert_eq!(
        RevocationSet::with_wal_at_capacity(&wal_mid_zero, now, 4)
            .unwrap_err()
            .kind(),
        AuthErrorKind::BadFormat
    );
}

#[test]
fn p2_20_sig_before_revocation_epoch_noop_revoke_and_0400_key() {
    let issuer = NodeKeypair::generate().unwrap();
    let subject = NodeKeypair::generate().unwrap();
    let rev = RevocationSet::new();
    let tid = TicketId::from_bytes([42u8; 16]);
    let now = 1_000_000u64;

    // 1. revoke() is a no-op if exp_unix_s <= now_s (does not bump epoch or insert).
    assert_eq!(rev.revocation_epoch(), 0);
    rev.revoke(tid, now, now).unwrap();
    rev.revoke(tid, now - 1, now).unwrap();
    assert_eq!(rev.revocation_epoch(), 0);
    assert!(!rev.is_revoked(&tid));

    // 2. New revoke() bumps revocation_epoch(); idempotent repeat does not.
    rev.revoke(tid, now + 60, now).unwrap();
    assert_eq!(rev.revocation_epoch(), 1);
    assert!(rev.is_revoked(&tid));
    rev.revoke(tid, now + 60, now).unwrap();
    assert_eq!(rev.revocation_epoch(), 1);

    // 3. Forged/corrupted signature fails with BadSignature even when ticket_id is revoked & expired.
    let mut raw = UnverifiedTicket::issue(
        &issuer,
        subject.id(),
        tid,
        now - 10,
        now + 60,
        FLAG_ONE_TIME,
        vec!["a.test".into()],
    )
    .unwrap()
    .expose_bytes()
    .to_vec();
    let last = raw.len() - 1;
    raw[last] ^= 0xFF;
    let forged = UnverifiedTicket::decode(&raw).unwrap();
    assert_eq!(
        forged
            .verify(
                &issuer.id(),
                &subject.id(),
                now + 500,
                &rev,
                VerifyOptions::new().burn(true),
            )
            .unwrap_err()
            .kind(),
        AuthErrorKind::BadSignature
    );

    // 4. Owner read-only key file (0o400) is accepted, while group/world perms (0o440) are rejected.
    #[cfg(unix)]
    {
        let tmp = TempDir::new("ro_key_0400");
        let key_dir = tmp.path().join("keys");
        let kp = load_or_create_keypair(&key_dir).unwrap();
        let key_path = key_dir.join("node.key");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(load_or_create_keypair(&key_dir).unwrap().id(), kp.id());

        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o440)).unwrap();
        assert_eq!(
            load_or_create_keypair(&key_dir).unwrap_err().kind(),
            AuthErrorKind::InsecurePermissions
        );
        // Restore 0o600 so TempDir cleanup succeeds cleanly.
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }
}
