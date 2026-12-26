use core::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::SecretBytes;
use crate::auth::{AuthError, AuthErrorKind, decode_hex, encode_hex};

fn decode_hex_array<const N: usize>(s: &str) -> Result<[u8; N], AuthError> {
    decode_hex(s)?
        .try_into()
        .map_err(|_| AuthError::new(AuthErrorKind::BadFormat))
}

macro_rules! define_hex_id {
    (
        $(#[$meta:meta])*
        pub struct $name:ident([u8; $len:literal]);
        from_hex_doc = $from_hex_doc:literal;
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; $len]);

        impl $name {
            /// Wraps raw bytes into this identifier.
            #[must_use]
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// Returns the underlying byte array reference.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            #[doc = $from_hex_doc]
            pub fn from_hex(s: &str) -> Result<Self, AuthError> {
                Ok(Self(decode_hex_array(s)?))
            }

            /// Encodes this identifier as lowercase hex.
            #[must_use]
            pub fn to_hex(&self) -> String {
                encode_hex(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.to_hex())
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.to_hex())
            }
        }
    };
}

define_hex_id! {
    /// 128-bit opaque capability ticket identifier.
    pub struct TicketId([u8; 16]);
    from_hex_doc = "Parses a 32-char hex string into a `TicketId`.";
}

/// Generates a 128-bit cryptographically random `TicketId` from OS CSPRNG.
pub fn random_ticket_id() -> Result<TicketId, AuthError> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|_| AuthError::new(AuthErrorKind::RngFailed))?;
    Ok(TicketId(id))
}

define_hex_id! {
    /// 32-byte opaque Ed25519 public node identifier.
    pub struct NodeId([u8; 32]);
    from_hex_doc = "Parses a 64-char hex string into a `NodeId`.";
}

impl NodeId {
    /// Verifies an Ed25519 signature strictly (anti-malleability) against this `NodeId`.
    pub fn verify(&self, msg: &[u8], sig: &[u8; 64]) -> Result<(), AuthError> {
        let vk = VerifyingKey::from_bytes(&self.0)
            .map_err(|_| AuthError::new(AuthErrorKind::BadSignature))?;
        vk.verify_strict(msg, &Signature::from_bytes(sig))
            .map_err(|_| AuthError::new(AuthErrorKind::BadSignature))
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
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed).map_err(|_| AuthError::new(AuthErrorKind::RngFailed))?;
        Ok(Self(SigningKey::from_bytes(&seed)))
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
