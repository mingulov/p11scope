//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/capture.rs
use super::*;
use crate::attach::capture::{CaptureHealth, CapturePhase, ExecCoverage};
use crate::discovery::identity::RetainedInventoryTarget;
use crate::discovery::inventory_attach_set::AttachObjectId;
use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
include!("stop_latch_tests/part_001.rs");
include!("stop_latch_tests/part_002.rs");
