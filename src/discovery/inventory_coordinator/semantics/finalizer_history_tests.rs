//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator/semantics.rs

//! Receiptless Joined calls are historical evidence: the finalizer
//! admits them history-only instead of refusing coverage.
use super::*;
use crate::attach::capture::NativeDomainId;
use crate::attach::inventory_semantics_tests::ProviderFixture;
use crate::attach::{BackendSelection, Scope};
use crate::discovery::caller_registry::instance_input::InstanceReason;
include!("finalizer_history_tests/part_001.rs");
include!("finalizer_history_tests/part_002.rs");
include!("finalizer_history_tests/part_003.rs");
include!("finalizer_history_tests/part_005.rs");
include!("finalizer_history_tests/part_004.rs");
