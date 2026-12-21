//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use super::*;
use crate::events::{EventDrain, LIVE_POLL_QUANTUM, ScriptedRecords};
use crate::observer_fatal::ObserverFatal;
use p11scope_ebpf_common::{Event, capture, event_type};
#[path = "capture_loop_tests_terminal_seal.rs"]
mod terminal_seal;

#[path = "capture_loop_tests/loss_tests.rs"]
mod loss_tests;
#[path = "capture_loop_tests/prearm_tests.rs"]
mod prearm_tests;
#[path = "capture_loop_tests/prearm_wiring.rs"]
mod prearm_wiring;
include!("capture_loop_tests/part_001.rs");
include!("capture_loop_tests/part_002.rs");
include!("capture_loop_tests/part_003.rs");
include!("capture_loop_tests/part_004.rs");
include!("capture_loop_tests/part_005.rs");
include!("capture_loop_tests/part_006.rs");
