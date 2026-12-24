//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The owners of the BPF maps, and the loaded object that keeps its maps
//! from everybody else. [`Ebpf`] gives a map only for a key, and `keys`
//! makes a key only in the home of the map, so a second lookup elsewhere
//! does not compile. A map that more than one part of the program uses has
//! its home here; a map with one user keeps it in that file.
//!
//! An owner writes its map itself. To others it hands out a [`ReadMap`],
//! which cannot write, and each caller keeps its own failure wording.
//!
//! aya can also reopen a map by its number, a descriptor or a pinned path.
//! clippy.toml refuses that everywhere but in the two ring readers.

pub(crate) mod call_starts;
pub(crate) mod config;
pub(crate) mod count_only;
pub(crate) mod counter_banks;
pub(crate) mod counters;
pub(crate) mod descriptors;
pub(crate) mod identity_controls;
pub(crate) mod instance;
pub(crate) mod keys;
mod loaded;
pub(crate) mod rings;
pub(crate) mod scope_bitmap;
pub(crate) mod scope_filter;
#[cfg(test)]
mod tests;

pub(crate) use keys::map_key;
pub use loaded::Ebpf;
pub(crate) use loaded::{ReadMap, Shape, Variant, prepare_example_identity};

use anyhow::{Context as _, Result};
use aya::maps::Array;
use keys::Key;

/// Cell 0 of one `Array` control map, when the loaded object carries it.
fn report_cell_of<T: aya::Pod>(ebpf: &Ebpf, key: Key) -> Result<Option<T>> {
    let Some(map) = ebpf.map(key) else {
        return Ok(None);
    };
    let cell: Array<_, T> = Array::try_from(map).with_context(|| format!("{key} control map"))?;
    Ok(Some(
        cell.get(&0, 0)
            .with_context(|| format!("{key} control cell"))?,
    ))
}
