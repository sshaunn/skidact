#![no_std]

//! Wire protocol primitives for `skidact`.

/// Protocol magic bytes (`"SK"`).
pub const MAGIC: [u8; 2] = *b"SK";
