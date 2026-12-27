//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Native-owner admission through the real retained-root cgroup transaction.
//! The owned child, provider mappings, process custody and membership samples
//! are real. Only native record transport is scripted; the temporary directory
//! containing cgroup.procs is not a mounted cgroupv2 qualification.

use super::super::inventory::image_guard::{ImageAcquisition, ScriptedAcquisition};
use super::step_trace_test;
use super::*;
use crate::attach::capture::{AttachedEndpoint, ExecCoverage};
use crate::discovery::caller_registry::OsProcessSource;
use crate::discovery::inventory_attach_set::{AttachObjectId, EndpointId};
use crate::discovery::native_binding::BoundImage;
use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
use crate::inspect_system::inventory_cgroup::ScopedCollectionGap;
use crate::process::PidPin;
use p11scope_ebpf_common::{DISCOVERY_KIND_EXEC, DiscoveryRecord};
use scopekit_cgroup::walk::CollectionStop;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
include!("cgroup_native_owner_tests/part_001.rs");
include!("cgroup_native_owner_tests/part_002.rs");
include!("cgroup_native_owner_tests/part_003.rs");
include!("cgroup_native_owner_tests/part_004.rs");
include!("cgroup_native_owner_tests/part_005.rs");
include!("cgroup_native_owner_tests/part_006.rs");
include!("cgroup_native_owner_tests/part_007.rs");
include!("cgroup_native_owner_tests/part_008.rs");
