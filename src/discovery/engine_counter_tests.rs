//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Engine wiring for counter captures: preflight, pool and growth staging.

use super::session_fixture::ScriptedSession;
use super::*;
use crate::attach::counter_banks::{BankExtent, BankPublication, BankRefusal};
use crate::attach::{BackendSelection, CapturePolicy};
use crate::discovery::identity::PinnedObjectId;
use crate::test_support::split_sources;
#[path = "engine_counter_tests_routing.rs"]
mod routing;
include!("engine_counter_tests/part_001.rs");
include!("engine_counter_tests/part_002.rs");
