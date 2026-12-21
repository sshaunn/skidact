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
        rev_full.record_or_revoke(id, 9999, 1000).unwrap();
    }
    assert_eq!(
        rev_full
            .record_or_revoke([0xee; 16], 9999, 1000)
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
