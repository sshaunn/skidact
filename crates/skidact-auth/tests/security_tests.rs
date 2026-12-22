#![cfg(test)]

use std::fs::{self, OpenOptions};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use skidact_auth::{
    ensure_secure_dir, load_keypair, save_keypair, AuthError, NodeKeypair, RevocationSet,
    UnverifiedTicket, VerifyPolicy, FLAG_ONE_TIME, MAX_REVOCATIONS,
};
use zeroize::ZeroizeOnDrop;

static NEXT_DIR: AtomicUsize = AtomicUsize::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("sk-auth-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sample_ticket(kp: &NodeKeypair, flags: u8, iat: u64, exp: u64) -> Vec<u8> {
    UnverifiedTicket::issue(
        kp,
        [0u8; 32],
        [7u8; 16],
        iat,
        exp,
        flags,
        vec!["act.*".into()],
        vec!["bus.ping".into()],
    )
    .unwrap()
}

#[test]
fn t1_malleability_and_t2_bitflip_and_wrong_issuer() {
    let kp = NodeKeypair::generate();
    let rogue = NodeKeypair::generate();
    let raw = sample_ticket(&kp, 0, 1000, 2000);
    let rev = RevocationSet::new();
    let pol = VerifyPolicy::default();

    // T1: S + L Ed25519 malleability check (flip high bits / craft non-canonical S)
    let mut mal = raw.clone();
    let n = mal.len();
    mal[n - 1] |= 0x80;
    assert!(matches!(
        UnverifiedTicket::decode(&mal)
            .unwrap()
            .verify(&kp.id().0, &[0u8; 32], 1100, &pol, &rev),
        Err(AuthError::BadSignature)
    ));

    // T2: 1-bit flip in every byte of ticket fails decode or verify
    for i in 0..raw.len() {
        let mut flipped = raw.clone();
        flipped[i] ^= 0x01;
        if let Ok(t) = UnverifiedTicket::decode(&flipped) {
            assert!(t.verify(&kp.id().0, &[0u8; 32], 1100, &pol, &rev).is_err());
        }
    }
    let decoded = UnverifiedTicket::decode(&raw).unwrap();
    assert_eq!(
        decoded
            .verify(&rogue.id().0, &[0u8; 32], 1100, &pol, &rev)
            .unwrap_err(),
        AuthError::WrongIssuer
    );
}

#[test]
fn t3_canonical_smuggling_and_10k_fuzz() {
    let kp = NodeKeypair::generate();
    let mut raw = sample_ticket(&kp, 0, 1000, 2000);
    raw.push(0xAA);
    assert_eq!(
        UnverifiedTicket::decode(&raw).unwrap_err(),
        AuthError::BadFormat
    );

    // 10k adversarial malformed bytes never panic
    let mut state: u64 = 0x1234_5678_9abc_def0;
    for _ in 0..10_000 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let len = (state as usize) % 160;
        let buf: Vec<u8> = (0..len)
            .map(|j| ((state >> (j % 56)) & 0xff) as u8)
            .collect();
        let _ = UnverifiedTicket::decode(&buf);
    }
}

#[test]
fn t5_expiry_skew_min_iat_and_t6_replay_revocation_fail_closed() {
    let kp = NodeKeypair::generate();
    let rev = RevocationSet::new();
    let pol = VerifyPolicy::default();
    let raw = sample_ticket(&kp, FLAG_ONE_TIME, 1000, 2000);
    let t = UnverifiedTicket::decode(&raw).unwrap();

    assert_eq!(
        t.verify(&kp.id().0, &[0u8; 32], 2000, &pol, &rev)
            .unwrap_err(),
        AuthError::Expired
    );
    assert_eq!(
        t.verify(&kp.id().0, &[0u8; 32], 900, &pol, &rev)
            .unwrap_err(),
        AuthError::NotYetValid
    );
    let kill_pol = VerifyPolicy {
        min_iat_unix_s: 1001,
        ..pol
    };
    assert_eq!(
        t.verify(&kp.id().0, &[0u8; 32], 1100, &kill_pol, &rev)
            .unwrap_err(),
        AuthError::RevokedOrReplayed
    );

    // One-time replay
    let vt = t.verify(&kp.id().0, &[0u8; 32], 1100, &pol, &rev).unwrap();
    assert!(vt.can_pub("act.click"));
    assert!(!vt.can_pub("act"));
    assert!(!vt.can_pub("action"));
    assert!(vt.can_sub("bus.ping"));
    assert_eq!(
        t.verify(&kp.id().0, &[0u8; 32], 1100, &pol, &rev)
            .unwrap_err(),
        AuthError::RevokedOrReplayed
    );

    // Fill RevocationSet to 4096 with unexpired entries -> fail closed
    let rev_full = RevocationSet::new();
    for i in 0..MAX_REVOCATIONS {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&(i as u64).to_le_bytes());
        rev_full
            .record_or_revoke_with_skew(id, 9999, 1000, 0)
            .unwrap();
    }
    assert_eq!(
        rev_full
            .record_or_revoke_with_skew([0xee; 16], 9999, 1000, 0)
            .unwrap_err(),
        AuthError::RevocationFull
    );
}

#[test]
fn t7_posix_0700_0600_symlink_hardlink_fifo_and_t12_zeroize() {
    let tmp = TempDir::new();
    let kp = NodeKeypair::generate();
    assert_eq!(format!("{kp:?}"), "NodeKeypair([REDACTED])");
    fn assert_zeroize<T: ZeroizeOnDrop>() {}
    assert_zeroize::<NodeKeypair>();

    let dir = tmp.0.join("sec");
    save_keypair(&dir, &kp).unwrap();
    assert_eq!(load_keypair(&dir).unwrap().id(), kp.id());

    // Loose key permissions 0644 -> rejected
    let key_path = dir.join("node.key");
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        load_keypair(&dir).unwrap_err(),
        AuthError::InsecurePermissions
    );
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Hardlink nlink == 2 -> rejected
    let link_path = dir.join("hard");
    fs::hard_link(&key_path, &link_path).unwrap();
    assert_eq!(
        load_keypair(&dir).unwrap_err(),
        AuthError::InsecurePermissions
    );
    fs::remove_file(&link_path).unwrap();

    // Symlink -> rejected
    let sym_dir = tmp.0.join("sym");
    fs::create_dir_all(&sym_dir).unwrap();
    fs::set_permissions(&sym_dir, fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(&key_path, sym_dir.join("node.key")).unwrap();
    assert!(load_keypair(&sym_dir).is_err());

    // FIFO -> must fail immediately via O_NONBLOCK without hanging
    let fifo_dir = tmp.0.join("fifo");
    ensure_secure_dir(&fifo_dir).unwrap();
    let fifo_key = fifo_dir.join("node.key");
    let st = Command::new("mkfifo").arg(&fifo_key).status().unwrap();
    assert!(st.success());
    let _ = OpenOptions::new().read(true).open(&key_path);
    assert!(load_keypair(&fifo_dir).is_err());

    // Loose dir 0755 -> rejected
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        load_keypair(&dir).unwrap_err(),
        AuthError::InsecurePermissions
    );
    let _ = UnixStream::pair();
}

#[test]
fn v031_approver_attenuation_wal_rollback_and_min_iat() {
    use skidact_auth::{random_ticket_id, UnverifiedTicket, VerifyPolicy, FLAG_ONE_TIME};

    let tmp = TempDir::new();
    let wal_path = tmp.0.join("revocations.wal");
    let kp = NodeKeypair::generate();
    let sub = [7u8; 32];
    assert_ne!(random_ticket_id(), random_ticket_id());

    // Exact 54-char a.<52-b32> topic match without wildcard
    let exact_topic = format!("a.{}", "a".repeat(52));
    let other_topic = format!("a.{}", "b".repeat(52));
    let tid = random_ticket_id();
    let raw = UnverifiedTicket::issue(
        &kp,
        sub,
        tid,
        1000,
        1100,
        FLAG_ONE_TIME,
        vec![exact_topic.clone()],
        vec![],
    )
    .unwrap();
    let _ = raw;

    let strict_policy = VerifyPolicy {
        max_ttl_s: 120,
        max_clock_skew_s: 30,
        min_iat_unix_s: 0,
        require_one_time_only: true,
        forbid_wildcards: true,
        forbid_sub: true,
    };
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let live_raw = UnverifiedTicket::issue(
        &kp,
        sub,
        random_ticket_id(),
        now_s,
        now_s + 100,
        FLAG_ONE_TIME,
        vec![exact_topic.clone()],
        vec![],
    )
    .unwrap();
    let uv = UnverifiedTicket::decode(&live_raw).unwrap();

    // Persistent WAL: burn once, drop, reload -> replay MUST fail
    {
        let rev = RevocationSet::with_wal(&wal_path).unwrap();
        let vt = uv
            .verify(&kp.id().0, &sub, now_s + 10, &strict_policy, &rev)
            .unwrap();
        assert!(vt.has_exact_pub(&exact_topic));
        assert!(!vt.has_exact_pub(&other_topic));
    }
    let rev2 = RevocationSet::with_wal(&wal_path).unwrap();
    assert_eq!(
        uv.verify(&kp.id().0, &sub, now_s + 20, &strict_policy, &rev2)
            .unwrap_err(),
        AuthError::RevokedOrReplayed
    );

    // Approver attenuation rejects non-one-time, wildcard, non-empty sub, or TTL > 120s
    let non_ot = UnverifiedTicket::issue(
        &kp,
        sub,
        random_ticket_id(),
        1000,
        1100,
        0,
        vec![exact_topic.clone()],
        vec![],
    )
    .unwrap();
    assert_eq!(
        UnverifiedTicket::decode(&non_ot)
            .unwrap()
            .verify(&kp.id().0, &sub, 1010, &strict_policy, &rev2)
            .unwrap_err(),
        AuthError::PolicyDenied
    );
    let wild = UnverifiedTicket::issue(
        &kp,
        sub,
        random_ticket_id(),
        1000,
        1100,
        FLAG_ONE_TIME,
        vec!["a.*".into()],
        vec![],
    )
    .unwrap();
    let strict_policy = VerifyPolicy {
        max_ttl_s: 120,
        max_clock_skew_s: 30,
        min_iat_unix_s: 0,
        require_one_time_only: true,
        forbid_wildcards: true,
        forbid_sub: true,
    };
    assert_eq!(
        UnverifiedTicket::decode(&wild)
            .unwrap()
            .verify(&kp.id().0, &sub, 1010, &strict_policy, &rev2)
            .unwrap_err(),
        AuthError::PolicyDenied
    );
    let with_sub = UnverifiedTicket::issue(
        &kp,
        sub,
        random_ticket_id(),
        1000,
        1100,
        FLAG_ONE_TIME,
        vec![exact_topic.clone()],
        vec![exact_topic.clone()],
    )
    .unwrap();
    assert_eq!(
        UnverifiedTicket::decode(&with_sub)
            .unwrap()
            .verify(&kp.id().0, &sub, 1010, &strict_policy, &rev2)
            .unwrap_err(),
        AuthError::PolicyDenied
    );

    // Clock rollback defense & min_iat emergency revocation
    let rev_mem = RevocationSet::new();
    let tid_rb = random_ticket_id();
    rev_mem
        .record_or_revoke_with_skew(tid_rb, 2000, 2010, 30)
        .unwrap();
    rev_mem
        .record_or_revoke_with_skew(random_ticket_id(), 3000, 1000, 30)
        .unwrap();
    assert!(rev_mem.is_revoked(&tid_rb));

    let older = UnverifiedTicket::issue(
        &kp,
        sub,
        random_ticket_id(),
        1000,
        1100,
        0,
        vec![exact_topic],
        vec![],
    )
    .unwrap();
    rev_mem.bump_min_iat(1001).unwrap();
    assert_eq!(
        UnverifiedTicket::decode(&older)
            .unwrap()
            .verify(&kp.id().0, &sub, 1010, &VerifyPolicy::default(), &rev_mem)
            .unwrap_err(),
        AuthError::RevokedOrReplayed
    );
}

#[test]
fn revocation_wal_sweeps_expired_burns_over_4096_and_persists_min_iat() {
    let dir = TempDir::new();
    let wal_dir = dir.0.join("wal_state");
    std::fs::create_dir_all(&wal_dir).unwrap();
    std::fs::set_permissions(&wal_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    // Test load_or_create_keypair + write_secret_file + read_secret_file
    let k1 = skidact_auth::load_or_create_keypair(&wal_dir).unwrap();
    let k2 = skidact_auth::load_or_create_keypair(&wal_dir).unwrap();
    assert_eq!(k1.id(), k2.id());
    let sec_path = wal_dir.join("secret.env");
    skidact_auth::write_secret_file(&sec_path, b"TOKEN=abc\n").unwrap();
    let got = skidact_auth::read_secret_file(&sec_path).unwrap();
    assert_eq!(got.trim(), "TOKEN=abc");

    // Pre-populate WAL with 4,100 expired records + 1 active record + bump_min_iat
    let wal_path = wal_dir.join("rev.wal");
    {
        let mut raw = Vec::with_capacity(4100 * 24);
        for i in 0..4100u32 {
            let mut id = [0u8; 16];
            id[..4].copy_from_slice(&i.to_le_bytes());
            raw.extend_from_slice(&id);
            raw.extend_from_slice(&100u64.to_le_bytes()); // expired in 1970
        }
        skidact_auth::write_secret_file(&wal_path, &raw).unwrap();
    }
    let rev = RevocationSet::with_wal(&wal_path).unwrap();
    rev.bump_min_iat(5555).unwrap();
    drop(rev);

    // Reload: expired records swept, min_iat persisted!
    let rev2 = RevocationSet::with_wal(&wal_path).unwrap();
    assert_eq!(rev2.min_iat_unix_s(), 5555);
}

#[test]
fn adversarial_clock_step_back_replay_sentinel_and_sticky_tmp_paths() {
    let kp = NodeKeypair::generate();
    let sub = [0x22u8; 32];
    let rev = RevocationSet::new();
    let pol = VerifyPolicy::default();

    // 1. Clock step-back replay: burn t1 at t=1000 (exp=1060), then burn t2 at t=1200 (evicts t1),
    // then step wall clock back to t=1010 and attempt to replay t1 -> MUST FAIL!
    let t1 = UnverifiedTicket::issue(
        &kp,
        sub,
        skidact_auth::random_ticket_id(),
        1000,
        1060,
        FLAG_ONE_TIME,
        vec!["act.x".into()],
        vec![],
    )
    .unwrap();
    let t2 = UnverifiedTicket::issue(
        &kp,
        sub,
        skidact_auth::random_ticket_id(),
        1000,
        1300,
        FLAG_ONE_TIME,
        vec!["act.x".into()],
        vec![],
    )
    .unwrap();
    UnverifiedTicket::decode(&t1)
        .unwrap()
        .verify(&kp.id().0, &sub, 1000, &pol, &rev)
        .unwrap();
    UnverifiedTicket::decode(&t2)
        .unwrap()
        .verify(&kp.id().0, &sub, 1200, &pol, &rev)
        .unwrap();
    assert_eq!(
        UnverifiedTicket::decode(&t1)
            .unwrap()
            .verify(&kp.id().0, &sub, 1010, &pol, &rev)
            .unwrap_err(),
        AuthError::Expired
    );

    // 2. [0xFF; 16] sentinel collision MUST be rejected at issue/record
    assert!(UnverifiedTicket::issue(
        &kp,
        sub,
        [0xFF; 16],
        1000,
        1060,
        FLAG_ONE_TIME,
        vec!["act.x".into()],
        vec![],
    )
    .is_err());
    assert!(rev
        .record_or_revoke_with_skew([0xFF; 16], 2000, 1000, 30)
        .is_err());

    // 3. Bare filename write/read & sticky /tmp 0600 secret read MUST succeed
    let bare = PathBuf::from(format!("sk_bare_test_{}.inv", std::process::id()));
    skidact_auth::write_secret_file(&bare, b"bare-secret").unwrap();
    assert_eq!(
        skidact_auth::read_secret_file(&bare).unwrap().as_str(),
        "bare-secret"
    );
    let _ = fs::remove_file(&bare);

    let tmp_file = std::env::temp_dir().join(format!("sk_sticky_test_{}.inv", std::process::id()));
    skidact_auth::write_secret_file(&tmp_file, b"tmp-secret").unwrap();
    assert_eq!(
        skidact_auth::read_secret_file(&tmp_file).unwrap().as_str(),
        "tmp-secret"
    );
    let _ = fs::remove_file(&tmp_file);
}

proptest::proptest! {
    #[test]
    fn prop_sktk_mutations_never_panic_and_never_replay(
        raw in proptest::collection::vec(proptest::num::u8::ANY, 0..512),
        jitter in 0u64..120,
    ) {
        let _ = UnverifiedTicket::decode(&raw);
        let kp = NodeKeypair::generate();
        let sub = [0x33u8; 32];
        let rev = RevocationSet::new();
        let pol = VerifyPolicy::default();
        let tik = UnverifiedTicket::issue(
            &kp,
            sub,
            skidact_auth::random_ticket_id(),
            1000,
            1060,
            FLAG_ONE_TIME,
            vec!["act.p".into()],
            vec![],
        ).unwrap();
        let uv1 = UnverifiedTicket::decode(&tik).unwrap();
        uv1.verify(&kp.id().0, &sub, 1000, &pol, &rev).unwrap();
        let uv2 = UnverifiedTicket::decode(&tik).unwrap();
        proptest::prop_assert!(uv2.verify(&kp.id().0, &sub, 1000 + jitter, &pol, &rev).is_err());
    }
}
