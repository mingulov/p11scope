//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Private acceptance tests: actual reducers/drains, only task membership injected.
use super::*;
use crate::events::{EventDrain, ScriptedRecords};
use crate::history::{Membership, TaskMembership};
use p11scope_ebpf_common::{Event, ImageIdentity, capture, event_type};
include!("history_tests/part_001.rs");
#[path = "history_tests_first_call.rs"]
mod first_call;
include!("history_tests/part_002.rs");
include!("history_tests/part_003.rs");
include!("history_tests/part_004.rs");
include!("history_tests/part_005.rs");
include!("history_tests/part_006.rs");
