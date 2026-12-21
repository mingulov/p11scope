//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use super::*;
use crate::capacity::InventoryBudget;
use p11scope_ebpf_common::{InventoryUsageConfig, ThreadOwnerControl};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::rc::Rc;
include!("tests/part_001.rs");
include!("tests/part_002.rs");
