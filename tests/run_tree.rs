//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Run-tree CLI cells: `p11scope run` follows the command's process
//! tree (v0.7.0). Each cell runs a shell wrapper or a fork/daemonize
//! fixture under `run` against SoftHSM and asserts the descendants'
//! calls land in the profile with ledger-exact counts. The direct
//! child never maps the provider itself, so every observed provider
//! call proves a descendant was followed. Most cells pre-arm SoftHSM
//! and pin the deterministic ledger-exact shape; the unprearmed
//! shortlived cells instead prove the run learns the provider file
//! from its own short-lived descendants, judged by exact per-call
//! accounting: only a call that entered before or during its
//! function's first attach may be missed (the disclosed first-use
//! window); every later call is counted. Workloads are
//! runtime-generated C (P2-7 `TARGET_C` precedent), so no committed
//! fixtures and no license row.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
#[path = "../src/test_support/split_sources.rs"]
mod split_sources;
include!("run_tree/part_001.rs");
include!("run_tree/part_002.rs");
include!("run_tree/part_003.rs");
include!("run_tree/part_004.rs");
