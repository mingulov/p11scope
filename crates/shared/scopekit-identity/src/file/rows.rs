//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Does a maps row mean the file held open?
//!
//! A row names a file by the device of the mount's superblock and an inode
//! number ([`ObjectKey`]). On btrfs, and on overlayfs before Linux 6.8, these
//! are not the numbers an opened file has, so the kernel is asked how it
//! renders this very file ([`SelfMappingProbe`]).

use crate::dev::StatDev;
use crate::file::probe::{SelfMappingProbe, has_mappable_bytes};
use scopekit_heldfile::ProbeBudget;
use scopekit_procfs::maps::ObjectKey;
use std::os::unix::fs::MetadataExt as _;

/// The row key an opened file would have if rows showed the numbers of
/// `fstat`. Only a hint for looking up: on btrfs and overlayfs the row shows
/// others, and [`row_means`] decides.
pub fn row_hint(file: &std::fs::File) -> std::io::Result<ObjectKey> {
    file.metadata().map(|metadata| ObjectKey {
        device: StatDev::from_word(metadata.dev()).decode(),
        inode: metadata.ino(),
    })
}

/// Whether the maps row `row` means the held `file`. `key` is the file's own
/// key, from the mount table or, where that cannot be read, [`row_hint`].
///
/// Equal keys accept without asking. Different ones refuse where a row shows
/// what `fstat` does; anywhere else one page is mapped and read back, and the
/// row must be the one the kernel renders for exactly this file. A probe
/// without an answer refuses.
///
/// A row key is not one file (see [`ObjectKey`]): a caller that has only the
/// row must prove the mapping itself too (`guard`).
pub fn row_means(
    row: ObjectKey,
    key: ObjectKey,
    file: &std::fs::File,
    budget: &mut dyn ProbeBudget,
    probe: &impl SelfMappingProbe,
) -> bool {
    row == key
        || (!probe.row_shows_fstat_numbers(file)
            && has_mappable_bytes(file)
            && probe.kernel_maps_key(file, budget) == Some(row))
}

/// [`row_means`], refusing with the text that names both keys.
pub fn check_row_means(
    row: ObjectKey,
    key: ObjectKey,
    file: &std::fs::File,
    budget: &mut dyn ProbeBudget,
    probe: &impl SelfMappingProbe,
) -> Result<(), String> {
    if row_means(row, key, file, budget, probe) {
        return Ok(());
    }
    Err(format!(
        "opened object identity {}:{} inode {} does not match mapped object {}:{} inode {}",
        key.device.major,
        key.device.minor,
        key.inode,
        row.device.major,
        row.device.minor,
        row.inode
    ))
}
