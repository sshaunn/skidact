use std::fs::{DirBuilder, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

use zeroize::Zeroizing;

use crate::{AuthError, NodeKeypair};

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
    let parent = path.parent().ok_or(AuthError::BadFormat)?;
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

/// Reads a `0600` regular non-symlink secret file into a `Zeroizing<String>`.
pub fn read_secret_file(path: &Path) -> Result<Zeroizing<String>, AuthError> {
    let parent = path.parent().ok_or(AuthError::BadFormat)?;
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
    if !meta.is_file()
        || (meta.mode() & 0o7777) != 0o600
        || meta.nlink() != 1
        || meta.uid() != dir_meta.uid()
    {
        return Err(AuthError::InsecurePermissions);
    }
    let mut buf = Zeroizing::new(String::new());
    f.read_to_string(&mut buf)?;
    Ok(buf)
}

/// Loads `node.key` after verifying via `fstat` (`fd.metadata()`) that it is a regular
/// `0600` file with `nlink == 1`, `len == 32`, and matching owner UID (0-TOCTOU).
pub fn load_keypair(dir: &Path) -> Result<NodeKeypair, AuthError> {
    let dir_uid = ensure_secure_dir(dir)?;
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(dir.join("node.key"))?;
    let meta = f.metadata()?;
    if !meta.is_file()
        || (meta.mode() & 0o7777) != 0o600
        || meta.nlink() != 1
        || meta.uid() != dir_uid
        || meta.len() != 32
    {
        return Err(AuthError::InsecurePermissions);
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    f.read_exact(&mut *seed)?;
    Ok(NodeKeypair::from_bytes(&seed))
}

/// Opens or creates a `0600` append-only WAL file with `O_NOFOLLOW` inside a `0700` directory.
pub fn open_wal_file(path: &Path) -> Result<std::fs::File, AuthError> {
    let parent = path.parent().ok_or(AuthError::BadFormat)?;
    let dir_uid = ensure_secure_dir(parent)?;
    let f = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file()
        || (meta.mode() & 0o7777) != 0o600
        || meta.nlink() != 1
        || meta.uid() != dir_uid
    {
        return Err(AuthError::InsecurePermissions);
    }
    Ok(f)
}

/// Fsyncs the parent directory of `path` using `O_NOFOLLOW` (zero unsafe).
pub fn sync_parent_dir(path: &Path) -> Result<(), AuthError> {
    let parent = path.parent().ok_or(AuthError::BadFormat)?;
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(parent)?;
    dir.sync_all()?;
    Ok(())
}
