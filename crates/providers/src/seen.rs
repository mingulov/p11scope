//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What the rule wants to know about a file.

use scopekit_identity::file::Sameness;

/// A file that is held open, or was opened just now. Some answers are asked of
/// the kernel; each is asked for only when it decides something.
pub trait SeenFile {
    /// Whether the bytes were read.
    fn has_digest(&self) -> bool;

    fn has_the_bytes_of(&self, other: &Self) -> bool;

    /// Whether its path is on an overlay, where a change makes a copy.
    fn is_on_an_overlay(&self) -> bool;

    /// Whether a scan proved this to be the file below a changed copy.
    fn is_below_a_copy(&self) -> bool;

    /// Whether the file is as it was when its bytes were read.
    fn stands(&self) -> bool;

    /// Whether `other` is this file with the same bytes, or passes for it.
    fn is_known_as(&self, other: &Self) -> bool;

    /// Whether `newer` is this very file, written over.
    fn was_rewritten_as(&self, newer: &Self) -> bool;

    /// Whether both are one file, whatever the bytes.
    fn sameness(&self, other: &Self) -> Sameness;

    /// Whether the kernel said that these are two files. Numbers alone do not
    /// count.
    fn kernel_tells_apart(&self, other: &Self) -> bool;
}
