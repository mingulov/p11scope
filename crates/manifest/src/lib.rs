//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Probe-manifest schema v5 — the contract between `p11scope-manifest`
//! (writer) and `p11scope` (reader). Offsets are ELF object-file byte
//! offsets; see docs/notes/aya-offset-semantics.md.

pub mod identity;
pub mod manifest;
#[cfg(feature = "identify")]
pub mod validate;

pub use identity::{IdentityKind, ObjectIdentity};
pub use manifest::*;
