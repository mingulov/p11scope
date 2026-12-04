// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Rendering breadth: qualifier spellings, doc-comment rules and the
//! textual side passes (trait aliases, `extern crate`). Shapes the
//! real tree never shows, pinned here instead of by the prover.

// Qualifier spellings survive into signatures.
pub async fn async_thing() -> u32 {
    7
}
pub unsafe fn unsafe_thing() -> u32 {
    8
}
pub extern "C" fn extern_thing() -> u32 {
    9
}

/// Kept outer doc.
pub const DOC_KEPT: u32 = 1;

//// Dropped: four slashes is not a doc comment.
pub const DOC_DROPPED4: u32 = 2;

/** Kept block doc. */
pub const DOC_KEPT_BLOCK: u32 = 3;

/*** Dropped: three stars is not a doc comment. */
pub const DOC_DROPPED_BLOCK: u32 = 4;

// Dropped plain line comment.
pub const DOC_DROPPED_LINE: u32 = 5;

/* Dropped plain block comment. */
pub const DOC_DROPPED_PLAIN: u32 = 6;

// Trait aliases list from the side pass (hir has no definition for
// them); only the public one.
pub trait AliasKept = Send;
trait AliasDropped = Send;

// `extern crate` lists under its rename; only the public one.
pub extern crate core as core_kept;
extern crate alloc as alloc_dropped;

// Anonymous constants list under `_`.
pub const _: u32 = 10;

// A glob inside a configuration-inactive module skips silently: the
// module is not compiled, so there is nothing to refuse.
#[cfg(windows)]
mod win {
    pub use super::*;
}
