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
pub use keypair::{random_ticket_id, NodeId, NodeKeypair, TicketId};
pub use revocation::{RevocationSet, MAX_REVOCATIONS};
pub(crate) use ticket::MAX_CLOCK_SKEW_S;
pub use ticket::{
    decode_hex, encode_hex, validate_topic_name, UnverifiedTicket, VerifiedTicket, FLAG_ONE_TIME,
    MAX_TICKET_BYTES, MAX_TOPIC_LEN, TICKET_MAGIC, TICKET_VERSION,
};
