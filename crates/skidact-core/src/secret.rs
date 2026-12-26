//! Drop-scrubbed secret containers with constant-time equality and redacted `Debug`.

use core::fmt;
use zeroize::Zeroize;

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}

/// Heap-backed secret bytes scrubbed on drop, `!Copy`, constant-time `Eq`, and redacted `Debug`.
#[derive(Clone)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Wraps `bytes` in a drop-scrubbing secret container.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Wraps a fixed-size secret array in a drop-scrubbing container.
    #[must_use]
    pub fn from_array<const N: usize>(mut arr: [u8; N]) -> Self {
        let out = Self(arr.to_vec());
        arr.zeroize();
        out
    }

    /// Exposes the underlying secret bytes for explicit cryptographic use.
    #[must_use]
    pub fn expose_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns the secret length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self::new(bytes)
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_bytes(&self.0, &other.0)
    }
}

impl Eq for SecretBytes {}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

/// Heap-backed secret UTF-8 string scrubbed on drop, `!Copy`, constant-time `Eq`, redacted `Debug`.
#[derive(Clone)]
pub struct SecretString(String);

impl SecretString {
    /// Wraps `s` in a drop-scrubbing secret container.
    #[must_use]
    pub fn new(s: String) -> Self {
        Self(s)
    }

    /// Exposes the underlying secret string for explicit use.
    #[must_use]
    pub fn expose_str(&self) -> &str {
        &self.0
    }

    /// Returns the secret length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for SecretString {
    fn from(s: String) -> Self {
        Self::new(s)
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_bytes(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for SecretString {}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::{SecretBytes, SecretString};

    #[test]
    fn redacted_debug_and_ct_eq() {
        let a = SecretBytes::from_array([0xAAu8; 32]);
        let b = SecretBytes::new(vec![0xAAu8; 32]);
        let c = SecretBytes::new(vec![0xABu8; 32]);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 32);
        assert!(!a.is_empty());
        assert_eq!(format!("{a:?}"), "SecretBytes([REDACTED])");

        let s1 = SecretString::from("super-secret-token".to_string());
        let s2 = SecretString::new("super-secret-token".to_string());
        let s3 = SecretString::new("other".to_string());
        assert_eq!(s1, s2);
        assert_ne!(s1, s3);
        assert_eq!(s1.expose_str(), "super-secret-token");
        assert_eq!(format!("{s1:?}"), "SecretString([REDACTED])");
    }
}
