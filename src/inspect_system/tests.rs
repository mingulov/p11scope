//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inspect_system.rs

use super::{
    IdentityNumbering, IdentityRunShared, IdentityShared, IdentityUnavailable, LiveIdentityChecks,
    PassAttempt, ProbeDir, ScriptedIdentityChecks, apply_kernel_fallback, decide_pass_attempt,
    forced_kernel_refusal, no_route_userspace_witness, preflight_forced_kernel,
    runtime_fallback_label, take_session_for_pass,
};
use crate::cli::IdentityBackendSelection;
use std::sync::atomic::Ordering;
include!("tests/part_001.rs");
include!("tests/part_002.rs");
include!("tests/part_003.rs");

mod c1b {
    include!("tests/part_004.rs");
    include!("tests/part_005.rs");
    include!("tests/part_006.rs");
}
include!("tests/part_007.rs");
include!("tests/part_008.rs");
