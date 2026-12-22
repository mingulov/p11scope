//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs

use super::publish_and_freeze_object_descriptors_with;
use crate::attach::bpf_sys::{BPF_F_MMAPABLE, BPF_F_RDONLY_PROG, BPF_NOEXIST};
use crate::attach::capture::NativeDomainId;
use crate::fixture_guard::DieWithParent as _;
use crate::inventory_semantics::SemanticRefusal;
mod nest_slot_object_cells;
include!("tests/part_001.rs");
include!("tests/part_002.rs");
include!("tests/part_003.rs");
include!("tests/part_004.rs");
include!("tests/part_005.rs");
include!("tests/part_006.rs");
include!("tests/part_007.rs");
include!("tests/part_008.rs");

mod slot_fixtures;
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

// ------------------------------------------------------------------
// Length per-group routing (v0.8.0 keymeta Task 2, spec §8.6).
// ------------------------------------------------------------------

mod length_group_fixtures;
include!("tests/part_019.rs");
