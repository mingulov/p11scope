//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::demand::*;
use super::*;
use crate::attach::BackendSelection;
use crate::attach::Scope;
use crate::discovery::caller_registry::GapClass;
use crate::discovery::caller_registry::NoteKind;
use crate::discovery::caller_registry::OsProcessSource;
use crate::discovery::caller_registry::SuccessorAdmission;
use crate::discovery::hooks::HookRegistry;
use crate::discovery::unbound_exe::real_maps_identity;
use crate::fixture_guard::DieWithParent as _;
use crate::inventory_semantics::AttestedSemanticLane;
use crate::semantics_objects::journal::joint_driver::RawJointQuantum;
use crate::semantics_objects::journal::joint_driver::decoded_record_for_test;
use std::collections::BTreeSet;

include!("demand_tests/part_001.rs");
include!("demand_tests/part_002.rs");
include!("demand_tests/part_003.rs");
include!("demand_tests/part_004.rs");
