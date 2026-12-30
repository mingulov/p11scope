//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Machine-home joint cells (§8.7): J0–J8, J10 × {stop, deadline,
//! capture_error, sink_failure}. Each cell builds its state through
//! `scene_for`, applies its event, and proves the table's codes: R
//! (the same phase/raw resumes to Q, Finish once), O (owners kept),
//! E (the first error kept), P (no replay, one attempt), G (terminal
//! I/O exactly once). N is Finish published exactly once; the detach
//! suffix is the J14×stop Native cell.

use super::*;
use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
include!("joint_cells_machine/part_001.rs");
include!("joint_cells_machine/part_002.rs");
include!("joint_cells_machine/part_003.rs");
include!("joint_cells_machine/part_004.rs");
include!("joint_cells_machine/part_005.rs");
include!("joint_cells_machine/part_006.rs");
include!("joint_cells_machine/part_007.rs");
include!("joint_cells_machine/part_008.rs");
include!("joint_cells_machine/part_009.rs");
include!("joint_cells_machine/part_010.rs");
include!("joint_cells_machine/unseen_calls.rs");
