//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/joint_driver.rs

use super::*;
use crate::attach::capture::NativeDomainId;
use crate::events::{EventsDomain, ScriptedRecords};
use crate::semantics_edge::resources::{SEMANTIC_TRANSITION_SCRATCH, SemanticResourcePool};
use p11scope_ebpf_common::Event;
use p11scope_ebpf_common::object_wire::publish_object_descriptors;
use std::cell::Cell;
include!("tests/part_001.rs");
include!("tests/part_002.rs");
include!("tests/part_003.rs");
