//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Lowercase hex rendering of digest bytes, verbatim from the in-tree
//! `hex`: two hex digits per byte, no prefix, empty in means empty out.

/// Renders bytes as lowercase hex (`[0xab, 0x01]` → `"ab01"`).
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_renders_lowercase_without_prefix() {
        assert_eq!(hex(&[]), "");
        assert_eq!(hex(&[0x00]), "00");
        assert_eq!(hex(&[0xab, 0x01, 0xf0]), "ab01f0");
        assert_eq!(hex(&[0xde, 0xad, 0xbe, 0xef]), "deadbeef");
    }

    #[test]
    fn hex_covers_every_byte_value() {
        let all: Vec<u8> = (0..=255u32).map(|b| b as u8).collect();
        let rendered = hex(&all);
        assert_eq!(rendered.len(), 512);
        for (index, chunk) in rendered.as_bytes().chunks(2).enumerate() {
            assert_eq!(
                u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap() as usize,
                index
            );
        }
    }
}
