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
        DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|e| AuthError::Io(e.to_string()))?;
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(dir)
        .map_err(|e| AuthError::Io(e.to_string()))?;
    let meta = f.metadata().map_err(|e| AuthError::Io(e.to_string()))?;
    if !meta.is_dir() || (meta.mode() & 0o7777) != 0o700 {
        return Err(AuthError::InsecurePermissions);
    }
    Ok(meta.uid())
}

/// Atomically writes `node.key` with `0600` mode (`create_new(true)` + `O_NOFOLLOW`).
pub fn save_keypair(dir: &Path, keypair: &NodeKeypair) -> Result<(), AuthError> {
    let _ = ensure_secure_dir(dir)?;
    let path = dir.join("node.key");
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
        .map_err(|e| AuthError::Io(e.to_string()))?;
    let seed = Zeroizing::new(keypair.to_bytes());
    f.write_all(&*seed)
        .map_err(|e| AuthError::Io(e.to_string()))?;
    f.sync_all().map_err(|e| AuthError::Io(e.to_string()))?;
    Ok(())
}

/// Loads `node.key` after verifying via `fstat` (`fd.metadata()`) that it is a regular
/// `0600` file with `nlink == 1`, `len == 32`, and matching owner UID (0-TOCTOU).
pub fn load_keypair(dir: &Path) -> Result<NodeKeypair, AuthError> {
    let dir_uid = ensure_secure_dir(dir)?;
    let path = dir.join("node.key");
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
        .map_err(|e| AuthError::Io(e.to_string()))?;
    let meta = f.metadata().map_err(|e| AuthError::Io(e.to_string()))?;
    if !meta.is_file()
        || (meta.mode() & 0o7777) != 0o600
        || meta.nlink() != 1
        || meta.uid() != dir_uid
        || meta.len() != 32
    {
        return Err(AuthError::InsecurePermissions);
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    f.read_exact(&mut *seed)
        .map_err(|e| AuthError::Io(e.to_string()))?;
    Ok(NodeKeypair::from_bytes(&seed))
}
