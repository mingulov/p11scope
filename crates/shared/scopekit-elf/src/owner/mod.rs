//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The v0.8.1 ELF owner, re-extracted. Every sibling file is generated
//! by `scripts/vendor-owner.py` from `VENDORED.toml` and proven equal to
//! the owner by `--check` (a crate test runs it); the crate's public API
//! in the parent modules serves its answers from these items, so the
//! crate's semantics are the owner's by construction.
//!
//! The copy carries owner items no crate entry reaches yet (they stay
//! byte-equal to the owner rather than trimmed), hence the dead-code
//! allowance on this subtree only. rustfmt skips the generated files:
//! the declared path rewrites lengthen lines, and reformatting them
//! would break the byte proof.

#![allow(dead_code, unused_imports)]

#[rustfmt::skip]
pub(crate) mod elf;
#[rustfmt::skip]
pub(crate) mod elf_agreement;
#[rustfmt::skip]
pub(crate) mod elf_exports;
#[rustfmt::skip]
pub(crate) mod elf_hash;
#[rustfmt::skip]
pub(crate) mod elf_needed;
#[rustfmt::skip]
pub(crate) mod elf_rawscan;
#[rustfmt::skip]
pub(crate) mod elf_snapshot;
#[rustfmt::skip]
pub(crate) mod elf_tables;
#[rustfmt::skip]
pub(crate) mod identity;
#[rustfmt::skip]
pub(crate) mod io_capped;
#[rustfmt::skip]
pub(crate) mod loader_view;
#[rustfmt::skip]
pub(crate) mod ranged;
#[rustfmt::skip]
pub(crate) mod ranged_walk;
