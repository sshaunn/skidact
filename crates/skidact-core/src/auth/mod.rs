//! Ed25519 identity, 0-unsafe POSIX key storage, and Typestate binary tickets.

#[cfg(any(unix, test))]
mod crc32c;
mod error;
#[cfg(unix)]
mod fs_unix;
mod keypair;
mod revocation;
mod ticket;
#[cfg(unix)]
mod wal;

#[cfg(not(unix))]
mod fs_stub {
    use std::path::Path;

    use crate::SecretString;
    use crate::auth::{AuthError, AuthErrorKind, NodeKeypair};

    /// Returns `AuthErrorKind::UnsupportedPlatform` on non-Unix targets.
    pub fn load_or_create_keypair(_dir: &Path) -> Result<NodeKeypair, AuthError> {
        Err(AuthError::new(AuthErrorKind::UnsupportedPlatform))
    }

    /// Returns `AuthErrorKind::UnsupportedPlatform` on non-Unix targets.
    pub fn write_secret_file(_path: &Path, _bytes: &[u8]) -> Result<(), AuthError> {
        Err(AuthError::new(AuthErrorKind::UnsupportedPlatform))
    }

    /// Returns `AuthErrorKind::UnsupportedPlatform` on non-Unix targets.
    pub fn read_secret_file(_path: &Path) -> Result<SecretString, AuthError> {
        Err(AuthError::new(AuthErrorKind::UnsupportedPlatform))
    }
}

pub use error::{AuthError, AuthErrorKind};
#[cfg(not(unix))]
pub use fs_stub::{load_or_create_keypair, read_secret_file, write_secret_file};
#[cfg(unix)]
pub use fs_unix::{load_or_create_keypair, read_secret_file, write_secret_file};
#[cfg(unix)]
pub(crate) use fs_unix::{open_wal_file, sync_parent_dir};
pub use keypair::{NodeId, NodeKeypair, TicketId, random_ticket_id};
pub use revocation::{MAX_REVOCATIONS, RevocationSet};
pub(crate) use ticket::MAX_CLOCK_SKEW_S;
pub use ticket::{
    FLAG_ONE_TIME, MAX_TICKET_BYTES, MAX_TOPIC_LEN, TICKET_MAGIC, TICKET_VERSION, UnverifiedTicket,
    VerifiedTicket, VerifyOptions, validate_topic_name,
};

/// Encodes `bytes` as lowercase hexadecimal.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(b & 0x0f), 16).unwrap_or('0'));
    }
    out
}

/// Decodes a lowercase or uppercase hexadecimal string into bytes.
pub fn decode_hex(s: &str) -> Result<Vec<u8>, AuthError> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return Err(AuthError::new(AuthErrorKind::BadFormat));
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for &[a, c] in b.as_chunks::<2>().0 {
        let hi = (a as char)
            .to_digit(16)
            .ok_or_else(|| AuthError::new(AuthErrorKind::BadFormat))? as u8;
        let lo = (c as char)
            .to_digit(16)
            .ok_or_else(|| AuthError::new(AuthErrorKind::BadFormat))? as u8;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

pub(crate) fn take_arr<const N: usize>(buf: &[u8], off: usize) -> Result<[u8; N], AuthError> {
    off.checked_add(N)
        .and_then(|end| buf.get(off..end))
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| AuthError::new(AuthErrorKind::BadFormat))
}

pub(crate) fn take_u8(buf: &[u8], off: usize) -> Result<u8, AuthError> {
    buf.get(off)
        .copied()
        .ok_or_else(|| AuthError::new(AuthErrorKind::BadFormat))
}

#[cfg(unix)]
pub(crate) fn put_slice(buf: &mut [u8], off: usize, src: &[u8]) {
    if let Some(end) = off.checked_add(src.len())
        && let Some(dst) = buf.get_mut(off..end)
    {
        dst.copy_from_slice(src);
    }
}
