use core::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroize;

use crate::auth::{decode_hex, encode_hex, AuthError, AuthErrorKind};
use crate::SecretBytes;

/// 128-bit opaque capability ticket identifier.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TicketId([u8; 16]);

impl TicketId {
    /// Wraps raw 16 bytes into a `TicketId`.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Returns the underlying 16-byte array reference.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Parses a 32-char hex string into a `TicketId`.
    pub fn from_hex(s: &str) -> Result<Self, AuthError> {
        let bytes = decode_hex(s)?;
        let arr: [u8; 16] = bytes
            .try_into()
            .map_err(|_| AuthError::new(AuthErrorKind::BadFormat))?;
        Ok(Self(arr))
    }

    /// Encodes the `TicketId` as lowercase hex.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }
}

impl fmt::Debug for TicketId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TicketId({})", self.to_hex())
    }
}

impl fmt::Display for TicketId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Generates a 128-bit cryptographically random `TicketId` from OS CSPRNG.
pub fn random_ticket_id() -> Result<TicketId, AuthError> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|_| AuthError::new(AuthErrorKind::RngFailed))?;
    Ok(TicketId(id))
}

/// 32-byte opaque Ed25519 public node identifier.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId([u8; 32]);

impl NodeId {
    /// Wraps raw 32 bytes into a `NodeId`.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the underlying 32-byte array reference.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Parses a 64-char hex string into a `NodeId`.
    pub fn from_hex(s: &str) -> Result<Self, AuthError> {
        let bytes = decode_hex(s)?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| AuthError::new(AuthErrorKind::BadFormat))?;
        Ok(Self(arr))
    }

    /// Encodes the `NodeId` as lowercase hex.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    /// Verifies an Ed25519 signature strictly (anti-malleability) against this `NodeId`.
    pub fn verify(&self, msg: &[u8], sig: &[u8; 64]) -> Result<(), AuthError> {
        let vk = VerifyingKey::from_bytes(&self.0)
            .map_err(|_| AuthError::new(AuthErrorKind::BadSignature))?;
        vk.verify_strict(msg, &Signature::from_bytes(sig))
            .map_err(|_| AuthError::new(AuthErrorKind::BadSignature))
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({})", self.to_hex())
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Ed25519 node signing keypair with redacted `Debug` and drop-time scrubbing.
pub struct NodeKeypair(SigningKey);

impl fmt::Debug for NodeKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NodeKeypair([REDACTED])")
    }
}

impl NodeKeypair {
    /// Generates a fresh random Ed25519 keypair from OS CSPRNG.
    pub fn generate() -> Result<Self, AuthError> {
        let mut seed = [0u8; 32];
        let res = getrandom::fill(&mut seed);
        if res.is_err() {
            seed.zeroize();
            return Err(AuthError::new(AuthErrorKind::RngFailed));
        }
        let kp = Self(SigningKey::from_bytes(&seed));
        seed.zeroize();
        Ok(kp)
    }

    /// Constructs a keypair from a 32-byte secret seed.
    #[must_use]
    pub fn from_bytes(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(seed))
    }

    /// Returns the public `NodeId`.
    #[must_use]
    pub fn id(&self) -> NodeId {
        NodeId(self.0.verifying_key().to_bytes())
    }

    /// Returns a drop-scrubbed `SecretBytes` copy of the 32-byte secret seed.
    #[must_use]
    pub fn to_bytes(&self) -> SecretBytes {
        SecretBytes::from_array(self.0.to_bytes())
    }

    /// Signs `msg` with this node's Ed25519 key.
    #[must_use]
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.0.sign(msg).to_bytes()
    }
}
