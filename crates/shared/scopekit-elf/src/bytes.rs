//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Shared little-endian field readers for the bounded span parsers.
//! One owner for what `read_elf_needed`, the retained-interpreter
//! reader and the layout probe each did inline: exact-size slices
//! only, so a short slice panics instead of decoding garbage (all
//! in-crate callers pass exact slices; verified by review and by the
//! differential suites never panicking).

/// Two bytes, little-endian. Panics unless `bytes` is exactly 2 bytes.
pub(crate) fn le_u16(bytes: &[u8]) -> u16 {
    u16::from_le_bytes(bytes.try_into().expect("a two-byte ELF field"))
}

/// Four bytes, little-endian. Panics unless `bytes` is exactly 4 bytes.
pub(crate) fn le_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("a four-byte ELF field"))
}

/// Eight bytes, little-endian. Panics unless `bytes` is exactly 8 bytes.
pub(crate) fn le_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().expect("an eight-byte ELF field"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_little_endian_fields() {
        assert_eq!(le_u16(&[0x34, 0x12]), 0x1234);
        assert_eq!(le_u32(&[0x78, 0x56, 0x34, 0x12]), 0x12345678);
        assert_eq!(
            le_u64(&[0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01]),
            0x0123456789abcdef
        );
    }

    #[test]
    #[should_panic(expected = "a two-byte ELF field")]
    fn short_slices_panic_loudly_u16() {
        le_u16(&[0x01]);
    }

    #[test]
    #[should_panic(expected = "a four-byte ELF field")]
    fn short_slices_panic_loudly_u32() {
        le_u32(&[0x01, 0x02, 0x03]);
    }

    #[test]
    #[should_panic(expected = "an eight-byte ELF field")]
    fn short_slices_panic_loudly_u64() {
        le_u64(&[0x01; 7]);
    }
}
