//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Typed errors for bounded `/proc` reads. No `Result<_, String>` in any
//! public signature: failures carry their kind, and `Display` keeps the
//! stable message text the in-tree call sites matched on.

use std::fmt;

/// What a `/proc` text parser rejected, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    /// The item that failed, e.g. `"stat starttime"` or `"maps line 3"`.
    /// Built from a small set of static shapes; never caller text.
    item: ParseItem,
    kind: ParseKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParseItem {
    Static(&'static str),
    Line { file: &'static str, line: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseKind {
    Missing,
    Invalid,
    NotUtf8,
}

impl ParseError {
    /// A required field or line is absent.
    pub fn missing(item: &'static str) -> Self {
        Self {
            item: ParseItem::Static(item),
            kind: ParseKind::Missing,
        }
    }

    /// A present field or line does not parse.
    pub fn invalid(item: &'static str) -> Self {
        Self {
            item: ParseItem::Static(item),
            kind: ParseKind::Invalid,
        }
    }

    /// A numbered text line does not parse.
    pub fn invalid_line(file: &'static str, line: usize) -> Self {
        Self {
            item: ParseItem::Line { file, line },
            kind: ParseKind::Invalid,
        }
    }

    /// Bytes that must be UTF-8 are not.
    pub fn not_utf8(item: &'static str) -> Self {
        Self {
            item: ParseItem::Static(item),
            kind: ParseKind::NotUtf8,
        }
    }

    /// True when the item was absent rather than malformed.
    pub fn is_missing(&self) -> bool {
        self.kind == ParseKind::Missing
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.item {
            ParseItem::Static(item) => match self.kind {
                ParseKind::Missing => write!(f, "missing {item}"),
                ParseKind::Invalid => write!(f, "invalid {item}"),
                ParseKind::NotUtf8 => write!(f, "{item} is not UTF-8"),
            },
            ParseItem::Line { file, line } => {
                write!(f, "invalid {file} line {line}")
            }
        }
    }
}

impl std::error::Error for ParseError {}

/// Which bound a bounded read hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitKind {
    /// More bytes than the bound.
    Bytes { max: u64 },
    /// More entries (mappings, mounts, rows) than the bound.
    Entries { max: usize },
}

impl fmt::Display for LimitKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bytes { max } => write!(f, "byte limit of {max} exceeded"),
            Self::Entries { max } => write!(f, "entry limit of {max} exceeded"),
        }
    }
}

/// A failed `/proc` read. A failed call proves nothing about the process
/// (see [`crate::metered`]): only the limit and malformed arms carry facts.
#[derive(Debug)]
pub enum ProcError {
    /// The call failed; the target state is unknown. The error is kept
    /// for its message only.
    Unproven(std::io::Error),
    /// The input exceeded its bound.
    Limit(LimitKind),
    /// The input was malformed.
    Malformed(ParseError),
    /// The caller-supplied byte bound itself was invalid (zero or above
    /// the retained-read ceiling), refused before any I/O. Distinct from
    /// [`LimitKind::Bytes`], which fires when input exceeds a valid bound.
    InvalidBound { bound: usize },
}

impl ProcError {
    /// The raw OS error of an unproven failure, for message text only.
    pub fn raw_os_error(&self) -> Option<i32> {
        match self {
            Self::Unproven(error) => error.raw_os_error(),
            Self::Limit(_) | Self::Malformed(_) | Self::InvalidBound { .. } => None,
        }
    }

    /// True when permission was refused (`EACCES`/`EPERM`): for capability
    /// notes only, never for an exit or absence verdict.
    pub fn denied(&self) -> bool {
        match self {
            Self::Unproven(error) => {
                matches!(error.raw_os_error(), Some(libc::EACCES | libc::EPERM))
            }
            Self::Limit(_) | Self::Malformed(_) | Self::InvalidBound { .. } => false,
        }
    }
}

impl fmt::Display for ProcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unproven(error) => write!(f, "{error}"),
            Self::Limit(limit) => write!(f, "{limit}"),
            Self::Malformed(error) => write!(f, "{error}"),
            Self::InvalidBound { bound } => write!(f, "invalid byte bound {bound}"),
        }
    }
}

impl std::error::Error for ProcError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unproven(error) => Some(error),
            Self::Malformed(error) => Some(error),
            Self::Limit(_) | Self::InvalidBound { .. } => None,
        }
    }
}

impl From<ParseError> for ProcError {
    fn from(error: ParseError) -> Self {
        Self::Malformed(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_missing_distinguishes_absence_from_malformation() {
        assert!(ParseError::missing("NSpid").is_missing());
        assert!(!ParseError::invalid("NSpid").is_missing());
        assert!(!ParseError::not_utf8("status text").is_missing());
        assert!(!ParseError::invalid_line("/proc maps", 3).is_missing());
    }

    #[test]
    fn messages_name_the_item() {
        assert_eq!(ParseError::missing("NSpid").to_string(), "missing NSpid");
        assert_eq!(
            ParseError::invalid("stat starttime").to_string(),
            "invalid stat starttime"
        );
        assert_eq!(
            ParseError::invalid_line("/proc maps", 3).to_string(),
            "invalid /proc maps line 3"
        );
        assert_eq!(
            ParseError::not_utf8("status text").to_string(),
            "status text is not UTF-8"
        );
        assert_eq!(
            ProcError::Limit(LimitKind::Bytes { max: 4096 }).to_string(),
            "byte limit of 4096 exceeded"
        );
    }

    #[test]
    fn denied_reads_only_the_errno() {
        let denied = ProcError::Unproven(std::io::Error::from_raw_os_error(libc::EACCES));
        assert!(denied.denied());
        let denied = ProcError::Unproven(std::io::Error::from_raw_os_error(libc::EPERM));
        assert!(denied.denied());
        let missing = ProcError::Unproven(std::io::Error::from_raw_os_error(libc::ENOENT));
        assert!(!missing.denied());
        assert!(!ProcError::Limit(LimitKind::Entries { max: 1 }).denied());
    }
}
