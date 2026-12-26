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

macro_rules! define_secret_wrapper {
    (
        $(#[$meta:meta])*
        pub struct $name:ident($inner:ty);
        expose = $expose:ident -> $expose_ret:ty;
        expose_doc = $expose_doc:literal;
        new_doc = $new_doc:literal;
    ) => {
        $(#[$meta])*
        #[derive(Clone)]
        pub struct $name($inner);

        impl $name {
            #[doc = $new_doc]
            #[must_use]
            pub fn new(val: $inner) -> Self {
                Self(val)
            }

            #[doc = $expose_doc]
            #[must_use]
            pub fn $expose(&self) -> $expose_ret {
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

        impl From<$inner> for $name {
            fn from(val: $inner) -> Self {
                Self::new(val)
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                self.0.zeroize();
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                ct_eq_bytes(self.0.as_ref(), other.0.as_ref())
            }
        }

        impl Eq for $name {}

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
    };
}

define_secret_wrapper! {
    /// Heap-backed secret bytes scrubbed on drop, `!Copy`, constant-time `Eq`, and redacted `Debug`.
    pub struct SecretBytes(Vec<u8>);
    expose = expose_bytes -> &[u8];
    expose_doc = "Exposes the underlying secret bytes for explicit cryptographic use.";
    new_doc = "Wraps `bytes` in a drop-scrubbing secret container.";
}

impl SecretBytes {
    /// Wraps a fixed-size secret array in a drop-scrubbing container.
    #[must_use]
    pub fn from_array<const N: usize>(mut arr: [u8; N]) -> Self {
        let out = Self(arr.to_vec());
        arr.zeroize();
        out
    }
}

define_secret_wrapper! {
    /// Heap-backed secret UTF-8 string scrubbed on drop, `!Copy`, constant-time `Eq`, redacted `Debug`.
    pub struct SecretString(String);
    expose = expose_str -> &str;
    expose_doc = "Exposes the underlying secret string for explicit use.";
    new_doc = "Wraps `s` in a drop-scrubbing secret container.";
}
