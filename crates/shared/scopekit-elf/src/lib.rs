//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! ELF facts the observer needs about an object's *bytes*: class, kind,
//! interpreter, exported symbols, file offsets, build-id, needed
//! libraries, and loader symbols. Offsets are ELF object-file byte
//! offsets — the same domain manifest records use, so a scanned
//! offset and a manifest offset are directly comparable.
//!
//! This crate owns the parse. Whole-file reads stay with the byte owner
//! (`scopekit-heldfile` at the switch-over): [`ElfSnapshot`] builds from
//! already-read bytes ([`ElfSnapshot::from_vec`]), the demand-paged
//! queries map the file exactly where the in-tree code maps it today,
//! and every other file-taking entry reads only bounded parser-driven
//! spans. Callers charge the returned table bounds, structural bytes
//! and work units against their own budgets, exactly as today.
//!
//! Every refusal is a typed [`ElfError`] variant; [`ElfError::reason`]
//! reproduces the legacy message text byte for byte, so a refusal keeps
//! its gap identity across the switch-over. The crate names no PKCS#11
//! symbols: walks that report caller-chosen names take them as
//! parameters (see [`ExportWalk::presence_present`]).
//!
//! See `CALLERS.md` beside this crate for the per-site map: every
//! in-tree caller, what it needs, and what its switch-over does.

mod bounds;
mod bytes;
mod classify;
mod error;
mod exports;
mod interp;
mod layout;
mod mapped;
mod needed;
mod snapshot;
mod strtab;

pub use bounds::{
    ElfTableBounds, MAX_PROGRAM_TABLE_BYTES, MAX_SECTION_TABLE_BYTES, read_table_bounds,
    read_table_bounds_with, table_bounds_from_header,
};
pub use classify::{ElfAbi, SymbolFact, ValidatedObject, is_conventional_elf};
pub use error::{ElfError, StrtabPhase};
pub use exports::{ExportWalk, RawScanElfFacts};
pub use interp::read_bounded_interpreter;
pub use layout::{LayoutError, conventional_layout};
pub use mapped::{
    needed_libraries, read_export_facts, read_export_facts_bounded, read_raw_scan_facts_bounded,
};
pub use needed::{NeededError, NeededFacts, NeededLimits, read_needed};
pub use snapshot::ElfSnapshot;
pub use strtab::may_export_names;

#[cfg(test)]
#[path = "../tests/support/fixture.rs"]
pub(crate) mod fixture;
