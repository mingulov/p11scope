//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;
use crate::attach::capture::{ExecCoverage, NativeDomainId, ReadWindow};
use crate::discovery::engine::inventory::image_guard::ScriptedAcquisition;
use crate::discovery::engine::tests::DiscoveryLifecycleFixture;
use crate::discovery::native_binding::{BinderLimits, NativeBinder};
use crate::discovery::scan::{InventoryRetainedLimits, InventoryWindowLimits, WindowId};
use crate::process::PidPin;
use std::sync::Arc;
use std::time::{Duration, Instant};
include!("inventory_owner_tests/part_001.rs");
include!("inventory_owner_tests/part_002.rs");
