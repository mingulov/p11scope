//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Keymeta Task 7 (spec §17.4) INFO manifest rows: the FULL manifest
//! gains the `INFO_START` stash, the `INFO_LIVE` live-slot sets, the
//! `INFO` ring, the `INFO_KIND` publication and the `INFO_EVIDENCE`
//! cells. The P0 manifest keeps the pre-info set.

#[cfg(not(feature = "stub-object-attributes"))]
use crate::attach::bpf_sys::BPF_F_RDONLY_PROG;
#[cfg(not(feature = "stub-object-attributes"))]
use std::num::NonZeroU32;

#[cfg(not(feature = "stub-object-attributes"))]
use aya::maps::MapType;

#[cfg(not(feature = "stub-object-attributes"))]
use super::super::{ExactMapMetadata, map_metadata};
#[cfg(not(feature = "stub-object-attributes"))]
use super::{EXPECTED_INVENTORY_INFO_BYTES, InventoryMapKind};

/// The five INFO rows for a FULL manifest at `capacity`.
#[cfg(not(feature = "stub-object-attributes"))]
pub(super) fn info_manifest_rows(
    capacity: NonZeroU32,
) -> [(&'static str, InventoryMapKind, ExactMapMetadata); 5] {
    use InventoryMapKind as K;
    [
        (
            "INFO_START",
            K::Hash,
            map_metadata(MapType::Hash, 16, 32, 1024, 0),
        ),
        (
            "INFO_LIVE",
            K::Hash,
            map_metadata(MapType::Hash, 16, 32, 1024, 0),
        ),
        (
            "INFO",
            K::RingBuf,
            map_metadata(MapType::RingBuf, 0, 0, EXPECTED_INVENTORY_INFO_BYTES, 0),
        ),
        (
            "INFO_KIND",
            K::Array,
            map_metadata(MapType::Array, 4, 8, capacity.get(), BPF_F_RDONLY_PROG),
        ),
        (
            "INFO_EVIDENCE",
            K::PerCpuArray,
            map_metadata(MapType::PerCpuArray, 4, 8, 6, 0),
        ),
    ]
}
