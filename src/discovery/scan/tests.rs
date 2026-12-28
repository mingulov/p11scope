//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/scan.rs

use scopekit_procfs::maps_read::{
    MAX_MAP_ENTRIES, MAX_MAPS_BYTES, MapsReadBuffers, MapsReadLimits, read_maps_bytes_with_buffers,
    read_maps_checked, read_maps_or_refuse, read_maps_or_refuse_with_buffers,
    read_maps_with_limits,
};

use scopekit_procfs::mountinfo::{
    MAX_MOUNTINFO_BYTES, MAX_MOUNTINFO_ENTRIES, MOUNTINFO_BYTE_STRIDE, MOUNTINFO_CEILING_REASON,
    MOUNTINFO_ENTRY_CEILING_REASON, MOUNTINFO_STRIDE, MountStopReason, MountinfoProgress,
    MountinfoStep, read_mountinfo_resumable_with, read_mountinfo_with,
    test_hook::{
        bytes_scanned as reader_bytes_scanned_for_test,
        newlines_scanned as reader_newlines_scanned_for_test,
        reset_scanned as reset_reader_scan_counters_for_test,
    },
};

mod mountinfo_interrupt;
mod proof_meter;
mod resume_matrix;
mod static_pie;
mod tables_in_code;
mod unfinished_tables;
include!("tests/part_001.rs");
include!("tests/part_002.rs");
include!("tests/part_003.rs");
include!("tests/part_004.rs");
include!("tests/part_005.rs");
include!("tests/part_006.rs");
include!("tests/part_007.rs");
include!("tests/part_008.rs");
include!("tests/part_009.rs");
include!("tests/part_010.rs");
include!("tests/part_011.rs");
include!("tests/part_012.rs");
include!("tests/part_013.rs");
include!("tests/part_014.rs");
include!("tests/part_015.rs");
include!("tests/part_016.rs");
include!("tests/part_017.rs");
include!("tests/part_018.rs");
include!("tests/part_019.rs");
include!("tests/part_020.rs");
include!("tests/part_021.rs");
include!("tests/part_022.rs");
include!("tests/part_023.rs");
include!("tests/part_024.rs");
include!("tests/part_025.rs");
include!("tests/part_026.rs");
include!("tests/part_027.rs");
include!("tests/part_028.rs");
include!("tests/part_029.rs");
include!("tests/part_030.rs");
include!("tests/part_031.rs");

mod witness;
