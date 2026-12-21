//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run.rs

use super::*;
use crate::attach::detailed_identity::ProofSession;
use crate::discovery::engine::tests::copy_executable_via_waited_child;
use crate::discovery::engine::tests::detailed_proof_driver as driver;
use crate::events::{EventDrain, EventsDomain, ScriptedRecords};
use crate::fixture_guard::DieWithParent as _;
use crate::trace_identity::TraceIdentityStore;
use p11scope_ebpf_common::{Event, ImageIdentity, capture, event_type};
include!("trace_identity_consumer_tests/part_001.rs");
include!("trace_identity_consumer_tests/part_002.rs");
