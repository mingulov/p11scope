//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Public-command breadth matrix: scale and churn workloads through the
//! real `p11scope inventory` binary over owned fixtures, asserting
//! ledger agreement at command level with the harness's public API,
//! plus slow-output backpressure, unwritable-`-o` honesty, and
//! SIGKILL-mid-run atomicity.

use p11scope::discovery::inventory_workload::{FdScope, assert_settled, assert_subset_ledger};
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::{Read as _, Seek as _};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use support::DieWithParent as _;
#[allow(dead_code)]
mod support;
include!("inventory_scale/part_001.rs");

#[path = "support/multi_host.rs"]
mod multi_host;
include!("inventory_scale/part_002.rs");
include!("inventory_scale/part_003.rs");
include!("inventory_scale/part_004.rs");
include!("inventory_scale/part_005.rs");
