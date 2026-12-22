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

pub(crate) const MAPS_CEILING_REASON: &str = scopekit_procfs::maps_read::MAPS_CEILING_REASON;

pub(crate) const MAPS_ENTRY_CEILING_REASON: &str =
    scopekit_procfs::maps_read::MAPS_ENTRY_CEILING_REASON;

mod empty_maps;
pub(super) use self::empty_maps::{EmptyMapsClass, classify_empty_maps_snapshot};
