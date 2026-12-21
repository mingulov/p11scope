//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! End-to-end regression cells for the v0.7.0 -> v0.7.1 admission/counting
//! regression: `profile --system` undercounts short-lived callers by
//! ~25-30% with zero loss counters, newcomer admission stalls and slots
//! retire (`active_slots` 0 vs 68), and `inventory --system` entry counting
//! stops ~1 min into a 1/s short-lived stream.
//!
//! Each cell drives a deterministic workload with a known exact call count
//! under the real observer binary ([`observer_binary`]: `P11SCOPE_E2E_OBSERVER`
//! when set, else the `p11scope` sibling of this test binary) and asserts:
//! counted calls == driver calls exactly for every exercised endpoint, zero
//! errors, the view never stops (trailing-cohort calls are counted, which an
//! exact total proves), and no unnamed loss: on a mismatch the cell prints
//! every schema loss counter and fails, because no counter today counts
//! never-observed calls. A future fix that names its misses in a
//! calls-denominated counter extends [`NAMED_CALL_LOSS_COUNTERS`]; queue/pid
//! counters never qualify.
//!
//! RED contract: every cell FAILS on the buggy build (2234b514f) with an
//! exact-count mismatch / retired view for the right reason, and PASSES on
//! v0.7.0. The cells run in the curated privileged campaign (default lane,
//! exact selectors, nonzero selection) and take <= 5 min each.
//!
//! - (a) `..._bigchild_kills_exact_lp64`: N 1 GiB children in 2-way
//!   bursts with K call rounds each, plus an exact C_GetSlotList poll
//!   control and fork noise. R071A lines.
//! - (b) `..._newcomer_flood_exact_lp64`: 2-way sync bursts of 1 GiB
//!   children with K call rounds plus loader churn. R071B lines.
//! - (c) `..._shortlived_stream_exact_lp64`: `inventory --system` with a
//!   1/s short-lived stream. R071C lines.
//! - (d) `..._bind_mount_two_view_exact_lp64`: flood children alternating
//!   two views of one provider file on a private ext4 loop mount,
//!   bind-mounted into the workload dir. R071D lines.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, ensure};

use crate::fixture_guard::DieWithParent as _;

#[path = "regress071_weak_seed_tests.rs"]
mod weak_seed_tests;
include!("regress071_privileged_tests/part_001.rs");
include!("regress071_privileged_tests/part_002.rs");
include!("regress071_privileged_tests/part_003.rs");
include!("regress071_privileged_tests/part_004.rs");
include!("regress071_privileged_tests/part_005.rs");
mod evidence_env;
mod hash;
include!("regress071_privileged_tests/part_006.rs");
