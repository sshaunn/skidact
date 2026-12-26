//! Pure safe Rust Castagnoli CRC32C (`0x82F6_3B78` reflected polynomial).

const fn entry(idx: u32) -> u32 {
    let mut crc = idx;
    let mut bit = 0;
    while bit < 4 {
        crc = if (crc & 1) != 0 {
            (crc >> 1) ^ 0x82F6_3B78
        } else {
            crc >> 1
        };
        bit += 1;
    }
    crc
}

const CRC32C_TABLE: [u32; 16] = [
    entry(0),
    entry(1),
    entry(2),
    entry(3),
    entry(4),
    entry(5),
    entry(6),
    entry(7),
    entry(8),
    entry(9),
    entry(10),
    entry(11),
    entry(12),
    entry(13),
    entry(14),
    entry(15),
];

use crate::auth::{AuthError, AuthErrorKind};

/// Computes the Castagnoli CRC32C checksum of `data`.
pub(crate) fn crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..2 {
            if let Some(&val) = CRC32C_TABLE.get((crc & 0x0F) as usize) {
                crc = (crc >> 4) ^ val;
            }
        }
    }
    !crc
}

/// Computes CRC32C over `buf[..len - 4]` and writes it as little-endian into `buf[len - 4..]`.
pub(crate) fn stamp_crc32c(buf: &mut [u8]) {
    let Some(split) = buf.len().checked_sub(4) else {
        return;
    };
    let (payload, tail) = buf.split_at_mut(split);
    tail.copy_from_slice(&crc32c(payload).to_le_bytes());
}

/// Verifies that the trailing 4 little-endian bytes of `buf` match the CRC32C of `buf[..len - 4]`.
pub(crate) fn verify_crc32c(buf: &[u8]) -> Result<(), AuthError> {
    let split = buf
        .len()
        .checked_sub(4)
        .ok_or_else(|| AuthError::new(AuthErrorKind::BadFormat))?;
    let (payload, tail) = buf.split_at(split);
    let expected = tail
        .try_into()
        .map(u32::from_le_bytes)
        .map_err(|_| AuthError::new(AuthErrorKind::BadFormat))?;
    if crc32c(payload) != expected {
        return Err(AuthError::new(AuthErrorKind::BadFormat));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::crc32c;

    #[test]
    fn rfc3720_vectors() {
        assert_eq!(crc32c(b""), 0x0000_0000);
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(&[0u8; 32]), 0x8A91_36AA);
        assert_eq!(crc32c(&[0xFFu8; 32]), 0x62A8_AB43);
        let inc: Vec<u8> = (0u8..32).collect();
        assert_eq!(crc32c(&inc), 0x46DD_794E);
    }
}
