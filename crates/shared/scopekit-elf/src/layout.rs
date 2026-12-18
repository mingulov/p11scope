//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The acquired-table layout probe: 20 header bytes to a conventional
//! ABI. The brackets, budget and opens stay with the caller; this is
//! the pure byte decision (magic, endianness, version, and the exact
//! class/machine pairs).

use std::fmt::{Display, Formatter};

use crate::bytes::le_u16;
use crate::classify::ElfAbi;

/// Why 20 header bytes prove no conventional layout. New stable
/// vocabulary: the in-tree site collapses every defect to its own
/// unreadable refusal, so no legacy text exists to preserve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutError {
    /// Fewer than 20 bytes.
    Short,
    /// Missing ELF magic.
    NotElf,
    /// Big-endian header.
    BigEndian,
    /// `EI_VERSION` is not 1.
    BadVersion,
    /// Anything but `(1, 3)` and `(2, 62)` class/machine pairs.
    Unconventional,
}

impl LayoutError {
    /// Stable reason text (new vocabulary, see the enum docs).
    pub fn reason(&self) -> &'static str {
        match self {
            LayoutError::Short => "header shorter than 20 bytes",
            LayoutError::NotElf => "missing ELF magic",
            LayoutError::BigEndian => "big-endian ELF header",
            LayoutError::BadVersion => "unsupported ELF version",
            LayoutError::Unconventional => "not a conventional class/machine pair",
        }
    }
}

impl Display for LayoutError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.reason())
    }
}

impl std::error::Error for LayoutError {}

/// The conventional ABI of 20 ELF header bytes: `(class 1, machine 3)`
/// is 32-bit, `(class 2, machine 62)` is 64-bit, anything else refuses.
/// Only the first 20 bytes are examined; longer inputs' tails are
/// ignored, shorter inputs refuse without consulting the bytes.
pub fn conventional_layout(header: &[u8]) -> Result<ElfAbi, LayoutError> {
    if header.len() < 20 {
        return Err(LayoutError::Short);
    }
    if &header[..4] != b"\x7fELF" {
        return Err(LayoutError::NotElf);
    }
    if header[5] != 1 {
        return Err(LayoutError::BigEndian);
    }
    if header[6] != 1 {
        return Err(LayoutError::BadVersion);
    }
    match (header[4], le_u16(&header[18..20])) {
        (1, 3) => Ok(ElfAbi::Ilp32),
        (2, 62) => Ok(ElfAbi::Lp64),
        _ => Err(LayoutError::Unconventional),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> [u8; 20] {
        let mut header = [0u8; 20];
        header[0..4].copy_from_slice(b"\x7fELF");
        header[4] = 2;
        header[5] = 1;
        header[6] = 1;
        header[18] = 62;
        header
    }

    #[test]
    fn classifies_both_conventional_pairs() {
        assert_eq!(conventional_layout(&header()), Ok(ElfAbi::Lp64));
        let mut ilp32 = header();
        ilp32[4] = 1;
        ilp32[18] = 3;
        ilp32[19] = 0;
        assert_eq!(conventional_layout(&ilp32), Ok(ElfAbi::Ilp32));
    }

    #[test]
    fn refuses_each_defect_with_its_reason() {
        assert_eq!(
            conventional_layout(&header()[..19]),
            Err(LayoutError::Short)
        );
        assert_eq!(conventional_layout(&[]), Err(LayoutError::Short));
        let mut bad_magic = header();
        bad_magic[0] = 0;
        assert_eq!(conventional_layout(&bad_magic), Err(LayoutError::NotElf));
        let mut big_endian = header();
        big_endian[5] = 2;
        assert_eq!(
            conventional_layout(&big_endian),
            Err(LayoutError::BigEndian)
        );
        let mut bad_version = header();
        bad_version[6] = 2;
        assert_eq!(
            conventional_layout(&bad_version),
            Err(LayoutError::BadVersion)
        );
        // Class/machine mismatch in both directions: pairs, not gates.
        let mut mismatch = header();
        mismatch[4] = 1;
        assert_eq!(
            conventional_layout(&mismatch),
            Err(LayoutError::Unconventional)
        );
        let mut mismatch = header();
        mismatch[18] = 3;
        assert_eq!(
            conventional_layout(&mismatch),
            Err(LayoutError::Unconventional)
        );
        let mut foreign = header();
        foreign[18] = 40;
        assert_eq!(
            conventional_layout(&foreign),
            Err(LayoutError::Unconventional)
        );
    }

    #[test]
    fn checks_run_short_magic_endian_version_pair() {
        // Doubly defective inputs pin the precedence: the first failing
        // check wins.
        let mut bytes = header();
        bytes[0] = 0;
        bytes[5] = 2;
        bytes[6] = 2;
        bytes[4] = 9;
        assert_eq!(conventional_layout(&bytes), Err(LayoutError::NotElf));
        let mut bytes = header();
        bytes[5] = 2;
        bytes[6] = 2;
        bytes[4] = 9;
        assert_eq!(conventional_layout(&bytes), Err(LayoutError::BigEndian));
        let mut bytes = header();
        bytes[6] = 2;
        bytes[4] = 9;
        assert_eq!(conventional_layout(&bytes), Err(LayoutError::BadVersion));
        assert_eq!(conventional_layout(&header()[..4]), Err(LayoutError::Short));
    }

    #[test]
    fn longer_prefixes_read_the_first_twenty_bytes() {
        let mut long = vec![0u8; 64];
        long[..20].copy_from_slice(&header());
        assert_eq!(conventional_layout(&long), Ok(ElfAbi::Lp64));
    }

    #[test]
    fn reasons_are_stable_text() {
        assert_eq!(LayoutError::Short.reason(), "header shorter than 20 bytes");
        assert_eq!(LayoutError::NotElf.reason(), "missing ELF magic");
        assert_eq!(LayoutError::BigEndian.reason(), "big-endian ELF header");
        assert_eq!(LayoutError::BadVersion.reason(), "unsupported ELF version");
        assert_eq!(
            LayoutError::Unconventional.reason(),
            "not a conventional class/machine pair"
        );
        assert_eq!(
            LayoutError::BadVersion.to_string(),
            "unsupported ELF version"
        );
    }
}
