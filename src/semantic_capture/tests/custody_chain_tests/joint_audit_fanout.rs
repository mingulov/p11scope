//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Genuine prior sealed history, retained by the canonical owner and pool.

use super::audit_handoff::{acquire, attachment, claim_and_finish};
use super::*;
use crate::discovery::engine::inventory_coordinator::InventoryScope;
use crate::events::BoundedRecordSource;
use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
include!("joint_audit_fanout/part_001.rs");
include!("joint_audit_fanout/part_002.rs");
include!("joint_audit_fanout/part_003.rs");
include!("joint_audit_fanout/part_004.rs");
include!("joint_audit_fanout/part_005.rs");
include!("joint_audit_fanout/part_006.rs");
include!("joint_audit_fanout/part_007.rs");
include!("joint_audit_fanout/part_008.rs");
include!("joint_audit_fanout/part_009.rs");
include!("joint_audit_fanout/part_010.rs");
include!("joint_audit_fanout/part_011.rs");
include!("joint_audit_fanout/part_012.rs");
include!("joint_audit_fanout/part_013.rs");
include!("joint_audit_fanout/part_014.rs");
include!("joint_audit_fanout/part_015.rs");
include!("joint_audit_fanout/part_016.rs");
include!("joint_audit_fanout/part_017.rs");
include!("joint_audit_fanout/part_018.rs");
include!("joint_audit_fanout/part_019.rs");
include!("joint_audit_fanout/part_020.rs");
include!("joint_audit_fanout/part_021.rs");
include!("joint_audit_fanout/part_022.rs");
include!("joint_audit_fanout/part_023.rs");
include!("joint_audit_fanout/part_024.rs");
include!("joint_audit_fanout/part_025.rs");
include!("joint_audit_fanout/part_026.rs");
include!("joint_audit_fanout/part_027.rs");
include!("joint_audit_fanout/part_028.rs");
include!("joint_audit_fanout/part_029.rs");
include!("joint_audit_fanout/part_030.rs");
include!("joint_audit_fanout/part_031.rs");
include!("joint_audit_fanout/part_032.rs");
include!("joint_audit_fanout/part_033.rs");
include!("joint_audit_fanout/part_034.rs");
include!("joint_audit_fanout/part_035.rs");
include!("joint_audit_fanout/part_036.rs");
include!("joint_audit_fanout/part_037.rs");
include!("joint_audit_fanout/part_038.rs");
include!("joint_audit_fanout/part_039.rs");
include!("joint_audit_fanout/part_040.rs");
include!("joint_audit_fanout/part_041.rs");
include!("joint_audit_fanout/part_042.rs");
include!("joint_audit_fanout/part_043.rs");
include!("joint_audit_fanout/part_044.rs");
include!("joint_audit_fanout/part_045.rs");
include!("joint_audit_fanout/part_046.rs");
include!("joint_audit_fanout/part_047.rs");
include!("joint_audit_fanout/part_048.rs");
include!("joint_audit_fanout/part_049.rs");
include!("joint_audit_fanout/part_050.rs");
include!("joint_audit_fanout/part_051.rs");
include!("joint_audit_fanout/part_052.rs");
include!("joint_audit_fanout/part_053.rs");
include!("joint_audit_fanout/part_054.rs");
include!("joint_audit_fanout/part_055.rs");
include!("joint_audit_fanout/part_056.rs");

#[path = "joint_cells_machine.rs"]
mod cells;
include!("joint_audit_fanout/part_057.rs");
include!("joint_audit_fanout/part_058.rs");
include!("joint_audit_fanout/part_059.rs");
include!("joint_audit_fanout/part_060.rs");
include!("joint_audit_fanout/part_061.rs");
include!("joint_audit_fanout/part_062.rs");
include!("joint_audit_fanout/part_063.rs");
include!("joint_audit_fanout/part_064.rs");
include!("joint_audit_fanout/part_065.rs");
include!("joint_audit_fanout/part_066.rs");
include!("joint_audit_fanout/part_067.rs");
include!("joint_audit_fanout/part_068.rs");
#[path = "joint_audit_fanout/skipped_hooks.rs"]
mod skipped_hooks;
#[path = "joint_audit_fanout/unknown_calls.rs"]
mod unknown_calls;

#[path = "joint_births_tail_meter.rs"]
mod births_tail_meter;
