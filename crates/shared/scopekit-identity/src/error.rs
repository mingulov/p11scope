//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Typed refusals from identity conversions. Each module adds its own
//! error type here (or in its file, re-exported from the crate root) as
//! its lane lands; this skeleton carries the device-domain refusal only.

use std::fmt;

/// A rendered pair that does not fit the userspace `st_dev` word.
///
/// `libc::makedev` takes `(u32, u32)`; a pair carried from a maps row or
/// a stat decode can hold wider values (`parse_hex` accepts the full
/// `u64` range, and [`crate::dev::MapsDev`] carries it like the in-tree
/// `Device` does). The in-tree bridge answers "not this file" there
/// (`key_is_identity`); this error is that refusal, typed, naming the
/// offending component. Major is checked before minor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevError {
    /// The major number exceeds `u32::MAX`.
    MajorOutOfRange {
        /// The offending major number.
        value: u64,
    },
    /// The minor number exceeds `u32::MAX`.
    MinorOutOfRange {
        /// The offending minor number.
        value: u64,
    },
}

impl fmt::Display for DevError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MajorOutOfRange { value } => {
                write!(formatter, "device major {value} exceeds u32::MAX")
            }
            Self::MinorOutOfRange { value } => {
                write!(formatter, "device minor {value} exceeds u32::MAX")
            }
        }
    }
}

impl std::error::Error for DevError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_names_the_component_and_value() {
        assert_eq!(
            DevError::MajorOutOfRange { value: 1 << 33 }.to_string(),
            "device major 8589934592 exceeds u32::MAX"
        );
        assert_eq!(
            DevError::MinorOutOfRange { value: u64::MAX }.to_string(),
            format!("device minor {} exceeds u32::MAX", u64::MAX)
        );
    }

    #[test]
    fn variants_are_distinct() {
        assert_ne!(
            DevError::MajorOutOfRange { value: 1 },
            DevError::MinorOutOfRange { value: 1 }
        );
    }
}
