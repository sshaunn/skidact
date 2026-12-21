//! Ed25519 identity and scoped binary ticket verification for `skidact`.

/// Ticket format magic prefix (`"SKTK"`).
pub const TICKET_MAGIC: [u8; 4] = *b"SKTK";
