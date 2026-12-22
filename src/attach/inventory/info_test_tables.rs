//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Shared Keymeta Task 7 INFO table for inventory tests: the
//! fixture rows and the manifest expectations read the same five
//! rows so the two cannot drift apart.

use crate::attach::bpf_sys::BPF_F_RDONLY_PROG;
use aya::maps::MapType;

use super::{EXPECTED_INVENTORY_INFO_BYTES, InventoryMapKind};

/// The five INFO map names, fixture and manifest order.
pub(super) const INFO_TEST_NAMES: [&str; 5] = [
    "INFO_START",
    "INFO_LIVE",
    "INFO",
    "INFO_KIND",
    "INFO_EVIDENCE",
];

/// The five INFO rows: (name, kind, type, key, value, entries,
/// flags). `INFO_KIND` spans the endpoint capacity `n`.
pub(super) fn info_test_rows(
    n: u32,
) -> [(&'static str, InventoryMapKind, MapType, u32, u32, u32, u32); 5] {
    use InventoryMapKind as K;
    [
        ("INFO_START", K::Hash, MapType::Hash, 16, 32, 1024, 0),
        ("INFO_LIVE", K::Hash, MapType::Hash, 16, 32, 1024, 0),
        (
            "INFO",
            K::RingBuf,
            MapType::RingBuf,
            0,
            0,
            EXPECTED_INVENTORY_INFO_BYTES,
            0,
        ),
        (
            "INFO_KIND",
            K::Array,
            MapType::Array,
            4,
            8,
            n,
            BPF_F_RDONLY_PROG,
        ),
        (
            "INFO_EVIDENCE",
            K::PerCpuArray,
            MapType::PerCpuArray,
            4,
            8,
            6,
            0,
        ),
    ]
}
