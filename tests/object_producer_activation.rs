//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! H7 slice D: reviewed finite object capture activation gates.
//!
//! Production publication lifts ONLY on the reviewed allowlisted attested
//! lane: BPF emits 608-byte records for marker-bound calls, userspace
//! decodes them against the frozen receipt-bound table and carries the
//! private validated tail through the owned H3 routed call into the
//! consuming admission result. No model construction, no public object
//! projection. These tests pin the emission preconditions (a)-(d), the
//! lane gate and the absence properties; the full-record cursor/pending
//! behavior lives in `object_producer_full_record_mixed_cursor_and_pending`.

use object_producer_strip_lexer::strip_rust_prose;
use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "support/object_adapter.rs"]
mod adapter;
#[path = "support/transport_boundaries.rs"]
mod transport_boundaries;

mod object_producer_strip_lexer;
#[path = "../src/test_support/split_sources.rs"]
mod split_sources;
include!("object_producer_activation/part_001.rs");
include!("object_producer_activation/part_002.rs");
include!("object_producer_activation/part_003.rs");
include!("object_producer_activation/part_004.rs");
include!("object_producer_activation/part_005.rs");
include!("object_producer_activation/part_006.rs");
