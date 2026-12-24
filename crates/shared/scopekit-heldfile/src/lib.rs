//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Held regular files: safe opens, bounded positional reads, content hashes.
//!
//! This crate owns one job: opening a regular file safely (an `O_PATH` pin,
//! a regular-file check, then a readable reopen of that same inode, so a
//! FIFO never blocks the open and a pathname swap cannot mix two files in
//! one read), reading a held descriptor back positionally in bounded
//! chunks, and hashing exactly the bytes read. It never maps the file and
//! never follows a pathname twice. [`publish`] is the other direction: the
//! rename that gives a finished temporary file its name in a held directory,
//! shared by the observer's reports and the discover tool's manifest.
//!
//! The logic is ported from `p11scope-manifest`'s `identity` module
//! (`open_object`, `open_regular`, the whole-file read core and `hex`) and
//! from the rooted/host opens in `src/process/view_filesystem.rs` at
//! v0.7.2: same bounds, same refusals, same streaming shape. The
//! read core follows the bounded-read contract (read to EOF under
//! the retained bound, clamped over-reports, capped interrupts;
//! see `read` and the mirror/delta rows in `CALLERS.md`). The
//! differences are the ones the modularization design requires of
//! every shared crate:
//! typed errors instead of `Result<_, String>`, no PKCS#11 or manifest
//! vocabulary, and no dependency beyond `std`, `libc`, `sha2` and the
//! `scopekit-credit` probe-accounting edge (`budget` re-exports it).
//!
//! Deliberate collapses, all decided by the design's crate map:
//!
//! * The `open_object` / `open_object_errno` split collapses: the in-tree
//!   pair exists because a `String` cannot carry an errno, while
//!   [`HeldError`] always does ([`HeldError::errno`]). Every `open_object`
//!   and `open_object_errno` caller is served by [`open_object`], every
//!   `open_regular` and `open_regular_errno` caller by [`open_regular`].
//! * The `_object` twins (`open_rooted_object_detailed`,
//!   `open_host_object`) are the same opens under distinguishable names
//!   since the object size cap retired; the crate offers one [`open_rooted`]
//!   and one [`open_host_regular`], and the app keeps its entry names.
//! * `inspect_file*` composes this crate's bytes-plus-digest with ELF
//!   classification, which belongs to `scopekit-elf`. That composition
//!   stays in `p11scope-manifest` until the switchover; see `CALLERS.md`.
//!
//! Charging stays with the caller, as today: the read functions take the
//! caller's reader closure (`FnMut(&File, &mut [u8], u64) ->
//! io::Result<usize>`), which enforces its own time/progress budget and
//! reports read failures. The pin-before/after discipline around the read
//! stays with the caller too. (A `scopekit-credit` permit parameter is the
//! switchover's mechanical follow-up once that crate lands; the reader seam
//! keeps its shape.)

pub mod budget;
pub mod capped;
pub mod hash;
pub mod open;
pub mod publish;
pub mod read;
pub mod rooted;

pub use budget::{ProbeBudget, UnboundedProbeBudget};
pub use capped::{
    CappedRead, loop_read_capped_at, read_object_bytes_capped, read_object_bytes_capped_with_digest,
};
pub use hash::hex;
pub use open::{OpenError, OpenKind, open_object, open_regular};
pub use read::{
    MAX_CONSECUTIVE_INTERRUPTED_READS, MAX_RETAINED_OBJECT_BYTES, READ_CHUNK_BYTES, ReadError,
    ReadKind, eof_at, read_object_bytes, read_object_bytes_with, read_object_bytes_with_digest,
};
pub use rooted::{
    NamespaceId, RootedOpenError, RootedOpenKind, TRANSIENT_PROBE_RETRIES, fallback_allowed,
    host_fallback_allowed, is_resolution_errno, is_transient_probe_error, open_host_regular,
    open_rooted, path_needs_absolute_no_traversal, pin_rooted_regular, reopen_pinned_regular,
    retry_transient_open,
};

use std::fmt::{Display, Formatter};

/// Every refusal this crate reports: an open refusal or a read refusal.
/// `Display` renders the historical reason text, byte-identical to the
/// `String` the in-tree functions report for the same failure, so log
/// output and gap text survive the switchover unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeldError {
    /// An [`open_regular`]/[`open_object`] refusal.
    Open(OpenError),
    /// A [`read_object_bytes`]/[`read_object_bytes_with`] refusal.
    Read(ReadError),
    /// A rooted/host open refusal ([`open_rooted`], [`open_host_regular`]).
    Rooted(RootedOpenError),
}

impl HeldError {
    /// The historical reason text, byte-identical to the in-tree `String`
    /// for the same failure.
    pub fn reason(&self) -> &str {
        match self {
            HeldError::Open(error) => error.reason(),
            HeldError::Read(error) => error.reason(),
            HeldError::Rooted(error) => error.reason(),
        }
    }

    /// The open(2)-family errno when the failure came from a syscall.
    /// Type refusals (`NotRegular`) carry none and never classify as
    /// exhaustion, exactly as today; read refusals carry none either.
    pub fn errno(&self) -> Option<i32> {
        match self {
            HeldError::Open(error) => error.errno(),
            HeldError::Read(_) => None,
            HeldError::Rooted(error) => error.errno(),
        }
    }
}

impl Display for HeldError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason())
    }
}

impl std::error::Error for HeldError {}

/// Callers that report reasons as text take them through `?`.
impl From<HeldError> for String {
    fn from(error: HeldError) -> Self {
        error.reason().to_owned()
    }
}

impl From<OpenError> for HeldError {
    fn from(error: OpenError) -> Self {
        HeldError::Open(error)
    }
}

impl From<ReadError> for HeldError {
    fn from(error: ReadError) -> Self {
        HeldError::Read(error)
    }
}

impl From<RootedOpenError> for HeldError {
    fn from(error: RootedOpenError) -> Self {
        HeldError::Rooted(error)
    }
}
