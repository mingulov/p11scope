//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The one lookup by name of each BPF map that more than one part of the
//! program uses. A map's name is private to its owner here, so every user
//! comes through the owner; `tests` refuses a second lookup by name. A map
//! used by one file only keeps its lookup in that file.
//!
//! The owners hand out the loaded map as the loader holds it. Each caller
//! keeps its own typed view and its own failure wording.

pub(crate) mod call_starts;
pub(crate) mod config;
pub(crate) mod count_only;
pub(crate) mod counter_banks;
pub(crate) mod counters;
pub(crate) mod descriptors;
pub(crate) mod identity_controls;
pub(crate) mod instance;
#[allow(dead_code, unused_imports, unused_macros)] // Used from the next step on.
pub(crate) mod keys;
#[allow(dead_code)] // Used from the next step on.
mod loaded;
pub(crate) mod rings;
pub(crate) mod scope_bitmap;
pub(crate) mod scope_filter;

#[allow(unused_imports)]
pub use loaded::Ebpf as LoadedEbpf;

use anyhow::{Context as _, Result};
use aya::Ebpf;
use aya::maps::{Array, Map};

/// Any map, read only, for the steps that validate maps from a table of
/// names. Nothing written through this: it lends no writable handle.
pub(crate) fn for_table_read<'a>(ebpf: &'a Ebpf, name: &str) -> Option<&'a Map> {
    ebpf.map(name)
}

/// Cell 0 of one `Array` control map, when the loaded object carries it.
pub(crate) fn report_cell_of<T: aya::Pod>(map: Option<&Map>, name: &str) -> Result<Option<T>> {
    let Some(map) = map else {
        return Ok(None);
    };
    let cell: Array<_, T> = Array::try_from(map).with_context(|| format!("{name} control map"))?;
    Ok(Some(
        cell.get(&0, 0)
            .with_context(|| format!("{name} control cell"))?,
    ))
}

#[cfg(test)]
mod tests;
