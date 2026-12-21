//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! P2-8 CLI cells: `--prearm-module` exactness through the real command
//! line against SoftHSM. A GO-gated workload maps SoftHSM and issues a
//! scripted call sequence only after the capture prints its ready line;
//! the profile must then show `unobserved_windows: []` with per-function
//! call counts exactly equal to the workload LEDGER. A twin runs the
//! workload before the capture and expects the exact `pre_attach` window.
//! The workload C is runtime-generated (P2-7 `TARGET_C` precedent), so no
//! committed fixture and no license row.

use std::collections::BTreeMap;
use std::os::unix::io::AsRawFd as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
include!("prearm_witness_cli/part_001.rs");
include!("prearm_witness_cli/part_002.rs");
include!("prearm_witness_cli/part_003.rs");
include!("prearm_witness_cli/part_004.rs");

#[path = "prearm_witness_cli/workload_ledger.rs"]
mod workload_ledger;
include!("prearm_witness_cli/part_005.rs");
