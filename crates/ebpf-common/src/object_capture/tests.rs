//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! H7 slice-C protocol tests: host executions of the production core with
//! injected read spies. Every test asserts exact read sets (addresses and
//! sizes) and proves forbidden fields unread via the read log.

use super::*;
use crate::object_policy::{self, ScalarDeriveMechanism};
use crate::object_wire::{
    ObjectAttributeListWire, ObjectAttributeSlot, ObjectAttributeWire, ObjectCallWire,
    ObjectDescriptorWire, OBJECT_ACTION_CREATE, OBJECT_ACTION_DERIVE, OBJECT_ACTION_FIND,
    OBJECT_GUARD_NAMED,
};
use crate::{LinuxLayout, ARG_NONE};
use core::cell::RefCell;
include!("tests/part_001.rs");
include!("tests/part_002.rs");
include!("tests/part_003.rs");
include!("tests/part_004.rs");
include!("tests/part_005.rs");
include!("tests/part_006.rs");
include!("tests/part_007.rs");
include!("tests/part_008.rs");
include!("tests/running.rs");
include!("tests/model.rs");
include!("tests/boundaries.rs");
include!("tests/product.rs");
