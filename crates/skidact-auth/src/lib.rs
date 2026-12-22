//! Ed25519 identity, 0-unsafe POSIX key storage, and Typestate binary tickets.

#[cfg(unix)]
mod fs_unix;
mod keypair;
mod revocation;
mod ticket;
mod topic;

use core::fmt;

#[cfg(unix)]
pub use fs_unix::{
    ensure_secure_dir, load_keypair, load_or_create_keypair, open_wal_file, read_secret_file,
    save_keypair, sync_parent_dir, write_secret_file,
};
pub use keypair::{random_ticket_id, NodeId, NodeKeypair};
pub use revocation::{RevocationSet, MAX_REVOCATIONS};
pub use ticket::{
    decode_hex, encode_hex, UnverifiedTicket, VerifiedTicket, VerifyPolicy, FLAG_ONE_TIME,
    MAX_PATTERNS, MAX_TICKET_BYTES, TICKET_MAGIC, TICKET_VERSION,
};
pub use topic::{topic_matches, validate_pattern, validate_topic_name, MAX_TOPIC_LEN};

/// Authentication, ticket, and key-storage errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    BadFormat,
    UnsupportedVersion(u8),
    InvalidPattern,
    TooManyPatterns,
    NonCanonicalOrder,
    BadSignature,
    WrongIssuer,
    WrongSubject,
    Expired,
    NotYetValid,
    TtlExceeded,
    RevokedOrReplayed,
    RevocationFull,
    PolicyDenied,
    InsecurePermissions,
    Io(String),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for AuthError {}

impl From<std::io::Error> for AuthError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}
