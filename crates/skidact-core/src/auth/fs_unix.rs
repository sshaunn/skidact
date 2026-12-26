use std::error::Error;
use std::fs::{DirBuilder, File, Metadata, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use zeroize::{Zeroize, Zeroizing};

use crate::SecretString;
use crate::auth::crc32c::crc32c;
use crate::auth::{
    AuthError, AuthErrorKind, NodeKeypair, encode_hex, put_slice, random_ticket_id, take_arr,
    take_u8,
};

const MAX_SECRET_FILE_BYTES: usize = 64 * 1024;
const KEY_MAGIC: &[u8; 4] = b"SKKY";
const KEY_VERSION: u8 = 1;
const KEY_ALG_ED25519: u8 = 1;
const KEY_V1_LEN: usize = 42;
const KEY_LEGACY_LEN: usize = 32;

fn nofollow_opts() -> OpenOptions {
    let mut opts = OpenOptions::new();
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    opts
}

fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

fn check_secure_meta(meta: &Metadata, expected_uid: Option<u32>) -> Result<(), AuthError> {
    if !meta.is_file() || (meta.mode() & 0o7777) != 0o600 || meta.nlink() != 1 {
        return Err(AuthError::new(AuthErrorKind::InsecurePermissions));
    }
    if expected_uid.is_some_and(|uid| meta.uid() != uid) {
        return Err(AuthError::new(AuthErrorKind::InsecurePermissions));
    }
    Ok(())
}

fn ensure_secure_dir_readable(dir: &Path) -> Result<(u32, u32), AuthError> {
    if !dir.exists() {
        DirBuilder::new().mode(0o700).create(dir)?;
    }
    let meta = nofollow_opts().read(true).open(dir)?.metadata()?;
    let mode = meta.mode() & 0o7777;
    if !meta.is_dir() || (mode != 0o700 && mode != 0o500) {
        return Err(AuthError::new(AuthErrorKind::InsecurePermissions));
    }
    Ok((meta.uid(), mode))
}

fn ensure_secure_dir(dir: &Path) -> Result<u32, AuthError> {
    let (uid, mode) = ensure_secure_dir_readable(dir)?;
    if mode != 0o700 {
        return Err(AuthError::new(AuthErrorKind::InsecurePermissions));
    }
    Ok(uid)
}

fn encode_keypair_v1(keypair: &NodeKeypair) -> Zeroizing<[u8; KEY_V1_LEN]> {
    let seed = keypair.to_bytes();
    let mut buf = Zeroizing::new([0u8; KEY_V1_LEN]);
    put_slice(&mut *buf, 0, KEY_MAGIC);
    put_slice(&mut *buf, 4, &[KEY_VERSION, KEY_ALG_ED25519]);
    put_slice(&mut *buf, 6, seed.expose_bytes());
    let csum = crc32c(buf.get(0..38).unwrap_or(&[]));
    put_slice(&mut *buf, 38, &csum.to_le_bytes());
    buf
}

fn decode_keypair_v1(buf: &[u8; KEY_V1_LEN]) -> Result<NodeKeypair, AuthError> {
    if take_arr::<4>(buf, 0)? != *KEY_MAGIC {
        return Err(AuthError::new(AuthErrorKind::BadFormat));
    }
    let ver = take_u8(buf, 4)?;
    if ver != KEY_VERSION {
        return Err(AuthError::unsupported_version_err(ver));
    }
    let alg = take_u8(buf, 5)?;
    if alg != KEY_ALG_ED25519 {
        return Err(AuthError::unsupported_version_err(alg));
    }
    let expected_crc = u32::from_le_bytes(take_arr(buf, 38)?);
    let actual_crc = crc32c(
        buf.get(0..38)
            .ok_or_else(|| AuthError::new(AuthErrorKind::BadFormat))?,
    );
    if actual_crc != expected_crc {
        return Err(AuthError::new(AuthErrorKind::BadFormat));
    }
    let seed = Zeroizing::new(take_arr::<32>(buf, 6)?);
    Ok(NodeKeypair::from_bytes(&seed))
}

enum SaveErr {
    AlreadyExists,
    Auth(AuthError),
}

fn create_synced_temp(dir: &Path, prefix: &str, bytes: &[u8]) -> Result<PathBuf, AuthError> {
    ensure_secure_dir(dir)?;
    let tid = random_ticket_id()?;
    let tmp = dir.join(format!("{prefix}{}", encode_hex(tid.as_bytes())));
    let mut f = nofollow_opts()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let write_res = (|| -> Result<(), std::io::Error> {
        f.write_all(bytes)?;
        f.sync_all()
    })();
    drop(f);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(tmp)
}

fn save_keypair_exclusive(dir: &Path, keypair: &NodeKeypair) -> Result<(), SaveErr> {
    let encoded = encode_keypair_v1(keypair);
    let tmp = create_synced_temp(dir, ".sk-key-", &*encoded).map_err(SaveErr::Auth)?;
    let path = dir.join("node.key");
    let link_res = std::fs::hard_link(&tmp, &path);
    let _ = std::fs::remove_file(&tmp);
    match link_res {
        Ok(()) => {
            sync_parent_dir(&path).map_err(SaveErr::Auth)?;
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Err(SaveErr::AlreadyExists),
        Err(e) => Err(SaveErr::Auth(e.into())),
    }
}

fn open_settled_keypair(path: &Path, dir_uid: u32) -> Result<Option<(File, Metadata)>, AuthError> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(200);
    loop {
        let f = match nofollow_opts().read(true).open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(AuthError::io(e)),
        };
        let meta = f.metadata()?;
        if check_secure_meta(&meta, Some(dir_uid)).is_ok() {
            return Ok(Some((f, meta)));
        }
        let transient_link = meta.is_file()
            && (meta.mode() & 0o7777) == 0o600
            && meta.uid() == dir_uid
            && (meta.nlink() == 2 || meta.nlink() == 0);
        if !transient_link || std::time::Instant::now() >= deadline {
            check_secure_meta(&meta, Some(dir_uid))?;
        }
        std::thread::yield_now();
    }
}

fn load_keypair(dir: &Path) -> Result<Option<NodeKeypair>, AuthError> {
    let (dir_uid, dir_mode) = ensure_secure_dir_readable(dir)?;
    let path = dir.join("node.key");
    let Some((mut f, meta)) = open_settled_keypair(&path, dir_uid)? else {
        return Ok(None);
    };
    let len = meta.len();
    if len == KEY_V1_LEN as u64 {
        let mut buf = Zeroizing::new([0u8; KEY_V1_LEN]);
        f.read_exact(&mut *buf)?;
        return decode_keypair_v1(&buf).map(Some);
    }
    if len == KEY_LEGACY_LEN as u64 {
        let mut seed = Zeroizing::new([0u8; KEY_LEGACY_LEN]);
        f.read_exact(&mut *seed)?;
        drop(f);
        let kp = NodeKeypair::from_bytes(&seed);
        if dir_mode == 0o700 {
            let upgraded = encode_keypair_v1(&kp);
            if let Err(err) = write_secret_file(&path, &*upgraded) {
                let ignorable = err
                    .source()
                    .and_then(|s| s.downcast_ref::<std::io::Error>())
                    .is_some_and(|e| {
                        matches!(
                            e.kind(),
                            ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
                        )
                    });
                if !ignorable {
                    return Err(err);
                }
            }
        }
        return Ok(Some(kp));
    }
    Err(AuthError::new(AuthErrorKind::BadFormat))
}

/// Loads an existing keypair from `dir` or generates and saves a `0600` `node.key` v1 keypair.
pub fn load_or_create_keypair(dir: &Path) -> Result<NodeKeypair, AuthError> {
    if let Some(k) = load_keypair(dir)? {
        return Ok(k);
    }
    let k = NodeKeypair::generate()?;
    match save_keypair_exclusive(dir, &k) {
        Ok(()) => Ok(k),
        Err(SaveErr::AlreadyExists) => {
            load_keypair(dir)?.ok_or_else(|| AuthError::new(AuthErrorKind::BadFormat))
        }
        Err(SaveErr::Auth(e)) => Err(e),
    }
}

/// Atomically writes secret bytes (`0600` + `O_NOFOLLOW`) via a temp file + rename.
pub fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<(), AuthError> {
    let tmp = create_synced_temp(parent_dir(path), ".sk-tmp-", bytes)?;
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    sync_parent_dir(path)
}

/// Reads a `0600` regular non-symlink secret file (`<= 64 KiB`) into a `SecretString`.
pub fn read_secret_file(path: &Path) -> Result<SecretString, AuthError> {
    let parent = parent_dir(path);
    let dir_meta = nofollow_opts().read(true).open(parent)?.metadata()?;
    let mut f = nofollow_opts().read(true).open(path)?;
    let meta = f.metadata()?;
    let expected_uid = ((dir_meta.mode() & 0o1000) == 0).then_some(dir_meta.uid());
    check_secure_meta(&meta, expected_uid)?;
    if meta.len() > MAX_SECRET_FILE_BYTES as u64 {
        return Err(AuthError::new(AuthErrorKind::BadFormat));
    }
    let mut raw = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    let mut chunk = Zeroizing::new([0u8; 4096]);
    loop {
        let n = f.read(&mut *chunk)?;
        if n == 0 {
            break;
        }
        if raw.len().saturating_add(n) > MAX_SECRET_FILE_BYTES {
            return Err(AuthError::new(AuthErrorKind::BadFormat));
        }
        if let Some(slice) = chunk.get(..n) {
            raw.extend_from_slice(slice);
        }
    }
    let text = String::from_utf8(std::mem::take(&mut *raw)).map_err(|e| {
        let mut bytes = e.into_bytes();
        bytes.zeroize();
        AuthError::new(AuthErrorKind::BadFormat)
    })?;
    Ok(SecretString::new(text))
}

pub(crate) fn open_wal_file(path: &Path) -> Result<File, AuthError> {
    let parent = parent_dir(path);
    let dir_uid = ensure_secure_dir(parent)?;
    let f = nofollow_opts()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .open(path)?;
    check_secure_meta(&f.metadata()?, Some(dir_uid))?;
    Ok(f)
}

pub(crate) fn sync_parent_dir(path: &Path) -> Result<(), AuthError> {
    let dir = nofollow_opts().read(true).open(parent_dir(path))?;
    dir.sync_all()?;
    Ok(())
}
