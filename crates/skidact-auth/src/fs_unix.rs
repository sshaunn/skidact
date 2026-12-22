use std::fs::{DirBuilder, Metadata, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

use zeroize::Zeroizing;

use crate::{AuthError, NodeKeypair};

const MAX_SECRET_FILE_BYTES: usize = 64 * 1024;

#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86", target_arch = "x86_64", target_arch = "riscv64")
))]
const O_NOFOLLOW: i32 = 0x20000;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW: i32 = 0x10000;
#[cfg(not(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "riscv64",
            target_arch = "aarch64",
            target_arch = "arm"
        )
    )
)))]
compile_error!("unsupported unix target for O_NOFOLLOW");

#[cfg(target_os = "macos")]
const O_NONBLOCK: i32 = 0x0004;
#[cfg(target_os = "linux")]
const O_NONBLOCK: i32 = 0x0800;

fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

fn check_secure_meta(
    meta: &Metadata,
    expected_uid: Option<u32>,
    expected_len: Option<u64>,
) -> Result<(), AuthError> {
    if !meta.is_file() || (meta.mode() & 0o7777) != 0o600 || meta.nlink() != 1 {
        return Err(AuthError::InsecurePermissions);
    }
    if let Some(uid) = expected_uid {
        if meta.uid() != uid {
            return Err(AuthError::InsecurePermissions);
        }
    }
    if let Some(len) = expected_len {
        if meta.len() != len {
            return Err(AuthError::InsecurePermissions);
        }
    }
    Ok(())
}

/// Ensures `dir` exists with strict `0700` permissions, rejecting symlinks (`O_NOFOLLOW`),
/// and returns the directory owner's UID. Requires non-root execution for POSIX DAC.
pub fn ensure_secure_dir(dir: &Path) -> Result<u32, AuthError> {
    if !dir.exists() {
        DirBuilder::new().mode(0o700).create(dir)?;
    }
    let meta = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(dir)?
        .metadata()?;
    if !meta.is_dir() || (meta.mode() & 0o7777) != 0o700 {
        return Err(AuthError::InsecurePermissions);
    }
    Ok(meta.uid())
}

/// Atomically writes `node.key` with `0600` mode (`create_new(true)` + `O_NOFOLLOW`).
pub fn save_keypair(dir: &Path, keypair: &NodeKeypair) -> Result<(), AuthError> {
    let _ = ensure_secure_dir(dir)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(dir.join("node.key"))?;
    let seed = keypair.to_bytes();
    f.write_all(&*seed)?;
    f.sync_all()?;
    Ok(())
}

/// Loads an existing keypair from `dir` or generates and saves a `0600` keypair.
pub fn load_or_create_keypair(dir: &Path) -> Result<NodeKeypair, AuthError> {
    match load_keypair(dir) {
        Ok(k) => Ok(k),
        Err(AuthError::Io(_)) => {
            let k = NodeKeypair::generate();
            save_keypair(dir, &k)?;
            Ok(k)
        }
        Err(e) => Err(e),
    }
}

/// Atomically writes secret bytes (`0600` + `O_NOFOLLOW`) via a temp file + rename.
pub fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<(), AuthError> {
    let parent = parent_dir(path);
    if !parent.exists() {
        DirBuilder::new().mode(0o700).create(parent)?;
    }
    let tmp = parent.join(format!(
        ".sk-tmp-{}",
        crate::ticket::encode_hex(&crate::keypair::random_ticket_id())
    ));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(&tmp)?;
    let res = (|| -> Result<(), AuthError> {
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        sync_parent_dir(path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

/// Reads a `0600` regular non-symlink secret file (`<= 64 KiB`) into a `Zeroizing<String>`.
pub fn read_secret_file(path: &Path) -> Result<Zeroizing<String>, AuthError> {
    let parent = parent_dir(path);
    let dir_meta = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(parent)?
        .metadata()?;
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)?;
    let meta = f.metadata()?;
    let expected_uid = ((dir_meta.mode() & 0o1000) == 0).then_some(dir_meta.uid());
    check_secure_meta(&meta, expected_uid, None)?;
    if meta.len() > MAX_SECRET_FILE_BYTES as u64 {
        return Err(AuthError::BadFormat);
    }
    let mut raw = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    let mut chunk = [0u8; 4096];
    loop {
        let n = f.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        if raw.len().saturating_add(n) > MAX_SECRET_FILE_BYTES {
            return Err(AuthError::BadFormat);
        }
        if let Some(slice) = chunk.get(..n) {
            raw.extend_from_slice(slice);
        }
    }
    let text = String::from_utf8(std::mem::take(&mut *raw)).map_err(|_| AuthError::BadFormat)?;
    Ok(Zeroizing::new(text))
}

/// Loads `node.key` after verifying via `fstat` (`fd.metadata()`) that it is a regular
/// `0600` file with `nlink == 1`, `len == 32`, and matching owner UID (0-TOCTOU).
pub fn load_keypair(dir: &Path) -> Result<NodeKeypair, AuthError> {
    let dir_uid = ensure_secure_dir(dir)?;
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(dir.join("node.key"))?;
    check_secure_meta(&f.metadata()?, Some(dir_uid), Some(32))?;
    let mut seed = Zeroizing::new([0u8; 32]);
    f.read_exact(&mut *seed)?;
    Ok(NodeKeypair::from_bytes(&seed))
}

/// Opens or creates a `0600` append-only WAL file with `O_NOFOLLOW` inside a `0700` directory.
pub fn open_wal_file(path: &Path) -> Result<std::fs::File, AuthError> {
    let parent = parent_dir(path);
    let dir_uid = ensure_secure_dir(parent)?;
    let f = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)?;
    check_secure_meta(&f.metadata()?, Some(dir_uid), None)?;
    Ok(f)
}

/// Fsyncs the parent directory of `path` using `O_NOFOLLOW` (zero unsafe).
pub fn sync_parent_dir(path: &Path) -> Result<(), AuthError> {
    let parent = parent_dir(path);
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(parent)?;
    dir.sync_all()?;
    Ok(())
}
