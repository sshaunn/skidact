//! Zero-dependency, zero-copy reference-counted byte buffer (`SharedBytes`).

use core::fmt;
use core::hash::{Hash, Hasher};
use core::ops::{Deref, Range};
use std::sync::Arc;

#[derive(Clone)]
enum Backing {
    Static(&'static [u8]),
    Slice(Arc<[u8]>),
    Owner(Arc<dyn AsRef<[u8]> + Send + Sync>),
}

/// Zero-copy, thread-safe, immutable byte slice with O(1) cloning and slicing.
#[derive(Clone)]
pub struct SharedBytes {
    backing: Backing,
    range: Range<usize>,
}

impl SharedBytes {
    /// Creates an empty `SharedBytes`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            backing: Backing::Static(b""),
            range: 0..0,
        }
    }

    /// Wraps a `'static` byte slice with zero allocations.
    #[must_use]
    pub const fn from_static(bytes: &'static [u8]) -> Self {
        Self {
            backing: Backing::Static(bytes),
            range: 0..bytes.len(),
        }
    }

    /// Wraps an arbitrary owned byte container without copying.
    #[must_use]
    pub fn from_owner<T: AsRef<[u8]> + Send + Sync + 'static>(owner: T) -> Self {
        let len = owner.as_ref().len();
        Self {
            backing: Backing::Owner(Arc::new(owner)),
            range: 0..len,
        }
    }

    /// Allocates a new `SharedBytes` by copying `bytes`.
    #[must_use]
    pub fn copy_from_slice(bytes: &[u8]) -> Self {
        let arc: Arc<[u8]> = Arc::from(bytes);
        let len = arc.len();
        Self {
            backing: Backing::Slice(arc),
            range: 0..len,
        }
    }

    fn full_slice(&self) -> &[u8] {
        match &self.backing {
            Backing::Static(s) => s,
            Backing::Slice(s) => s,
            Backing::Owner(o) => (**o).as_ref(),
        }
    }

    /// Returns the viewed byte slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.full_slice().get(self.range.clone()).unwrap_or(&[])
    }

    /// Returns the number of bytes in this view.
    #[must_use]
    pub fn len(&self) -> usize {
        self.as_slice().len()
    }

    /// Returns `true` if `self.len() == 0`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.as_slice().is_empty()
    }

    /// Returns a sub-view without copying, or `None` if `range` is out of bounds.
    #[must_use]
    pub fn try_slice(&self, range: Range<usize>) -> Option<Self> {
        if range.start > range.end || range.end > self.len() {
            return None;
        }
        let start = self.range.start.checked_add(range.start)?;
        let end = self.range.start.checked_add(range.end)?;
        Some(Self {
            backing: self.backing.clone(),
            range: start..end,
        })
    }

    /// Copies the viewed bytes into a fresh `Vec<u8>`.
    #[must_use]
    pub fn to_vec(&self) -> Vec<u8> {
        self.as_slice().to_vec()
    }
}

impl Default for SharedBytes {
    fn default() -> Self {
        Self::new()
    }
}

impl Deref for SharedBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl AsRef<[u8]> for SharedBytes {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl From<Vec<u8>> for SharedBytes {
    fn from(v: Vec<u8>) -> Self {
        Self::from_owner(v)
    }
}

impl From<&'static [u8]> for SharedBytes {
    fn from(s: &'static [u8]) -> Self {
        Self::from_static(s)
    }
}

impl From<Arc<[u8]>> for SharedBytes {
    fn from(arc: Arc<[u8]>) -> Self {
        let len = arc.len();
        Self {
            backing: Backing::Slice(arc),
            range: 0..len,
        }
    }
}

impl From<Box<[u8]>> for SharedBytes {
    fn from(b: Box<[u8]>) -> Self {
        Self::from_owner(b)
    }
}

impl PartialEq for SharedBytes {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for SharedBytes {}

impl Hash for SharedBytes {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

impl fmt::Debug for SharedBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SharedBytes(len={})", self.len())
    }
}

#[cfg(test)]
mod tests {
    use super::SharedBytes;

    #[test]
    fn zero_copy_vec_clone_and_try_slice() {
        let v = vec![10u8, 20, 30, 40, 50];
        let ptr = v.as_ptr();
        let sb = SharedBytes::from(v);
        assert_eq!(sb.as_ptr(), ptr);
        let cloned = sb.clone();
        assert_eq!(cloned.as_ptr(), ptr);
        let sub = sb.try_slice(1..4).unwrap();
        assert_eq!(sub.as_slice(), &[20, 30, 40]);
        assert_eq!(sub.as_ptr(), unsafe_free_offset(ptr, 1));
        let bad_start = 3usize;
        assert!(sb.try_slice(bad_start..2).is_none());
        assert!(sb.try_slice(0..6).is_none());
        assert_eq!(format!("{sb:?}"), "SharedBytes(len=5)");

        let boxed: Box<[u8]> = vec![7u8, 8, 9].into_boxed_slice();
        let boxed_ptr = boxed.as_ptr();
        let sb_box = SharedBytes::from(boxed);
        assert_eq!(sb_box.as_ptr(), boxed_ptr);
    }

    fn unsafe_free_offset(base: *const u8, off: usize) -> *const u8 {
        base.wrapping_add(off)
    }
}
