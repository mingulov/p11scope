//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_edge.rs

use super::cursors::{EdgeRetireCursor, EdgeRetireScope, PendingAdmissionCursor, SessionPost};
use super::work::CallWork;
use super::*;
use p11scope_ebpf_common::{direct, transition};
include!("tests/part_001.rs");
include!("tests/part_002.rs");
include!("tests/session_ends.rs");
