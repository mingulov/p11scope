//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Real attested held files and H0 decisions through substituted map I/O.
//! These tests establish source behavior, not native attachment qualification.

use super::*;
use crate::discovery::caller_registry::instance_input::{InstanceLifecycle, InstanceReason};
include!("semantic_validation/part_001.rs");

#[path = "joint_handoff.rs"]
mod joint_handoff;
#[path = "owner_admission.rs"]
mod owner_admission;
#[path = "sem1_feed.rs"]
mod sem1_feed;
#[path = "sem2_feed.rs"]
mod sem2_feed;
#[path = "sem3_feed.rs"]
mod sem3_feed;
#[path = "sem4_feed.rs"]
mod sem4_feed;
#[path = "sem5_feed.rs"]
mod sem5_feed;
include!("semantic_validation/part_002.rs");
include!("semantic_validation/part_003.rs");
include!("semantic_validation/part_004.rs");
