//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan.rs

use super::*;

mod maps;
mod maps_acquire;
mod mountinfo;
mod scan_io;
pub(crate) use self::maps::*;
pub(in crate::discovery::scan) use self::maps_acquire::*;
pub(crate) use self::mountinfo::*;
pub(crate) use self::scan_io::*;

pub(super) const READ_CHUNK: usize = 1024 * 1024;

pub(super) const MAX_MAPS_BYTES: u64 = 64 * 1024 * 1024;

pub(super) const MAX_MAP_ENTRIES: usize = 1_048_576;

pub(super) const MAX_MOUNTINFO_BYTES: u64 = 64 * 1024 * 1024;

pub(super) const MAX_MOUNTINFO_ENTRIES: usize = 1_048_576;

/// Mount-table lines charged per credit (INV-2): one positive credit is
/// one bounded step of at most 64 leaf units, with a stop poll between
/// strides. Shared by the table reader below and the exact-mount-id
/// scan in `identity`, so both halves of a resolution stride alike.
pub(crate) const MOUNTINFO_STRIDE: usize = 64;

/// Mount-table bytes scanned per byte credit (INV-2 companion): at most
/// 8 KiB scanned per credit, with a stop poll between strides, so a
/// 1 MiB chunk without newlines cannot scan unbounded for one line
/// credit. 8 KiB matches the member-stop per-read poll precedent;
/// normal 64-line strides (~2-4 KiB) never hit it.
pub(crate) const MOUNTINFO_BYTE_STRIDE: usize = 8 * 1024;

pub(crate) const MAPS_CEILING_REASON: &str =
    "capture /proc maps byte ceiling reached; remaining mappings were not read";

pub(crate) const MAPS_ENTRY_CEILING_REASON: &str =
    "capture /proc maps entry ceiling reached; remaining mappings were not read";

pub(crate) const MOUNTINFO_CEILING_REASON: &str =
    "capture mountinfo byte ceiling reached; the incomplete mount table was refused";

pub(crate) const MOUNTINFO_ENTRY_CEILING_REASON: &str =
    "capture mountinfo entry ceiling reached; the incomplete mount table was refused";

mod empty_maps;
pub(super) use self::empty_maps::{EmptyMapsClass, classify_empty_maps_snapshot};
