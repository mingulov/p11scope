//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Probe-manifest schema v5 — the contract between `p11scope-discover`
//! (writer) and `p11scope` (reader). Offsets are ELF object-file byte
//! offsets; see docs/notes/aya-offset-semantics.md.

#[cfg(feature = "identify")]
pub mod elf;
#[cfg(feature = "identify")]
pub(crate) mod elf_agreement;
#[cfg(feature = "identify")]
pub(crate) mod elf_exports;
#[cfg(feature = "identify")]
pub(crate) mod elf_hash;
#[cfg(feature = "identify")]
pub(crate) mod elf_needed;
#[cfg(feature = "identify")]
pub(crate) mod elf_rawscan;
#[cfg(feature = "identify")]
pub(crate) mod elf_snapshot;
#[cfg(feature = "identify")]
pub(crate) mod elf_tables;
pub mod identity;
pub mod io_capped;
#[cfg(feature = "identify")]
pub mod loader_view;
pub mod manifest;
#[cfg(feature = "identify")]
pub mod maps;
#[cfg(feature = "identify")]
pub(crate) mod ranged;
#[cfg(feature = "identify")]
pub(crate) mod ranged_walk;
#[cfg(feature = "identify")]
pub mod target_abi;
pub mod validate;

pub use identity::{IdentityKind, ObjectIdentity};
pub use manifest::*;
