//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/identity.rs

use scopekit_procfs::mountinfo::{mount_super_options, mount_super_options_for_tmpfs_device};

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
include!("tests/part_026.rs");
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

/// Shared-raw scrub, stale-claim site: a view that filed a raw and
/// then refused it, with a fresh peer sharing the raw, loses its own
/// claim on the object with its custody row. The peer keeps both.
mod refusal_shield;
