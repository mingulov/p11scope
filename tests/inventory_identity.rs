//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! D3d identity-backend integration: bounded real-CLI sweep cells.
//!
//! Every behavior is asserted through the public `p11scope inventory`
//! command over owned fixtures, reading the public JSON independently:
//! the userspace sweep cell proves the exact ledgered process/provider
//! edges with zero false edges (byte-identical different-file and
//! data-only negatives included); auto without proof stays
//! userspace/null without loading; forced kernel either proves the full
//! ledgered set through the kernel backend (byte-identical and data-only
//! negatives, all module edges enumerated, per-range coverage over a
//! proof-requiring btrfs fixture) or refuses with its named line before
//! any sink exists; explicit selection outside `--system` is a usage
//! error; `--pid` carries no identity key; stdout and `-o` bytes agree.
//! The ignored `kernel_identity_positive_cell_rejects_refusal` runs the
//! same sweep as a positive-required campaign cell: a refusal fails it,
//! so test success there always means kernel-positive proof.
//!
//! System sweep fixtures run under `inventory-identity-observe.sh`,
//! which execs the observer as their parent: under ptrace_scope=1
//! only a descendant's map_files are readable, so sweep proof
//! requires the observer to be an ancestor of every fixture.
//!
//! `P11SCOPE_IDENTITY_FIXTURE_DIR`, when set, pins the per-cell fixture
//! roots (binaries, providers, READY markers, observer stdout) under it
//! instead of `$CARGO_TARGET_TMPDIR`; the kernel-positive cell asserts
//! that root is a proof-requiring (btrfs) filesystem before its edge,
//! coverage and disclosure assertions can pass.
//!
//! D3a ABBA performance gate (measured 2026-10-10, small sweep cells,
//! forced kernel vs forced userspace on the same host): kernel pass p95
//! is roughly 80% slower than the matched userspace pass, which blocks
//! default-kernel progression under the over-5% rule. Automatic
//! threshold gating is unaffected (below-threshold segments stay
//! userspace by policy, not by timing). No D3a-named artifact path
//! exists for performance gates; this cell file records the outcome.
//!
//! D3d brief item 6 native-lane coverage: pending (scan lane only).

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use support::DieWithParent as _;
#[allow(dead_code)]
mod support;
include!("inventory_identity/part_001.rs");
include!("inventory_identity/part_002.rs");
include!("inventory_identity/part_003.rs");
