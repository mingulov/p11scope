//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Actual collected H0, current validation and original prepared admissions.
//! No object bootstrap or ordinary Joint activation is supplied by this seam.

use super::*;
use crate::attach::SessionDrainProducers;
use crate::events::{EventDrain, EventsDomain, ScriptedRecords, record_bytes};
include!("joint_handoff/part_001.rs");

#[path = "joint_audit_handoff.rs"]
mod audit_handoff;
#[path = "joint_audit_fanout.rs"]
mod fanout;
include!("joint_handoff/part_002.rs");
include!("joint_handoff/part_003.rs");
include!("joint_handoff/part_004.rs");
include!("joint_handoff/part_005.rs");
include!("joint_handoff/part_006.rs");
include!("joint_handoff/part_007.rs");
