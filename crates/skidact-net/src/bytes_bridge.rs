use skidact_core::SharedBytes;

/// Zero-copy bridge from `skidact_core::SharedBytes` to `bytes::Bytes`.
#[inline]
pub(crate) fn to_bytes(sb: SharedBytes) -> bytes::Bytes {
    bytes::Bytes::from_owner(sb)
}

/// Zero-copy bridge from `bytes::Bytes` to `skidact_core::SharedBytes`.
#[inline]
pub(crate) fn from_bytes(b: bytes::Bytes) -> SharedBytes {
    SharedBytes::from_owner(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_copy_pointer_identity_preserved() {
        let v = vec![10u8, 20, 30, 40, 50];
        let orig_ptr = v.as_ptr();
        let sb = SharedBytes::from(v);
        assert_eq!(sb.as_ptr(), orig_ptr);

        let b = to_bytes(sb);
        assert_eq!(b.as_ptr(), orig_ptr);

        let sb2 = from_bytes(b);
        assert_eq!(sb2.as_ptr(), orig_ptr);

        let b2 = bytes::Bytes::from_static(b"hello-world");
        let sliced = b2.slice(2..7);
        let sliced_ptr = sliced.as_ptr();
        let sb_sliced = from_bytes(sliced);
        assert_eq!(sb_sliced.as_ptr(), sliced_ptr);
        assert_eq!(sb_sliced.as_slice(), b"llo-w");
    }
}
