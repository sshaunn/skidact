use core::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::auth::{decode_hex, encode_hex, AuthError};

/// Generates a 128-bit cryptographically random ticket ID from OS CSPRNG.
pub fn random_ticket_id() -> Result<[u8; 16], AuthError> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|_| AuthError::RngFailed)?;
    Ok(id)
}

/// 32-byte Ed25519 public node identifier.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(pub [u8; 32]);

impl NodeId {
    /// Parses a 64-char hex string into a `NodeId`.
    pub fn from_hex(s: &str) -> Result<Self, AuthError> {
        let bytes = decode_hex(s)?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| AuthError::BadFormat)?;
        Ok(Self(arr))
    }

    /// Encodes the `NodeId` as lowercase hex.
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    /// Verifies an Ed25519 signature strictly (anti-malleability) against this `NodeId`.
    pub fn verify(&self, msg: &[u8], sig: &[u8; 64]) -> Result<(), AuthError> {
        let vk = VerifyingKey::from_bytes(&self.0).map_err(|_| AuthError::BadSignature)?;
        vk.verify_strict(msg, &Signature::from_bytes(sig))
            .map_err(|_| AuthError::BadSignature)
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

impl ZeroizeOnDrop for NodeKeypair {}

impl fmt::Debug for NodeKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NodeKeypair([REDACTED])")
    }
}

impl NodeKeypair {
    /// Generates a fresh random Ed25519 keypair from OS CSPRNG.
    pub fn generate() -> Result<Self, AuthError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed).map_err(|_| AuthError::RngFailed)?;
        Ok(Self(SigningKey::from_bytes(&seed)))
    }

    /// Constructs a keypair from a 32-byte secret seed.
    pub fn from_bytes(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(seed))
    }

    /// Returns the public `NodeId`.
    pub fn id(&self) -> NodeId {
        NodeId(self.0.verifying_key().to_bytes())
    }

    /// Returns a zeroizing copy of the 32-byte secret seed.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }

    /// Signs `msg` with this node's Ed25519 key.
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.0.sign(msg).to_bytes()
    }
}
