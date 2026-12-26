//! Ed25519 identity, 0-unsafe POSIX key storage, and Typestate binary tickets.

mod crc32c;
mod error;
#[cfg(unix)]
mod fs_unix;
mod keypair;
mod revocation;
mod ticket;
#[cfg(unix)]
mod wal;

pub use error::{AuthError, AuthErrorKind};
#[cfg(unix)]
pub use fs_unix::{load_or_create_keypair, read_secret_file, write_secret_file};
#[cfg(unix)]
pub(crate) use fs_unix::{open_wal_file, sync_parent_dir};
pub use keypair::{NodeId, NodeKeypair, TicketId, random_ticket_id};
pub use revocation::{MAX_REVOCATIONS, RevocationSet};
pub(crate) use ticket::MAX_CLOCK_SKEW_S;
pub use ticket::{
    FLAG_ONE_TIME, MAX_TICKET_BYTES, MAX_TOPIC_LEN, TICKET_MAGIC, TICKET_VERSION, UnverifiedTicket,
    VerifiedTicket, decode_hex, encode_hex, validate_topic_name,
};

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
