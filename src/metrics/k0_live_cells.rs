//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! K0 live cells: `--select-endpoint` detail from the broad counter on
//! a real SoftHSM workload (root). Every cell runs the real observer
//! binary (`P11SCOPE_E2E_OBSERVER` or the `p11scope` sibling of this
//! test binary) with `--mode metrics --counter-mode counts
//! --select-endpoint C_Sign` against a gate-synchronized ledger
//! workload, then compares the `-o` report with the workload's own
//! exact ledger. `profile --pid` and owned `run` positives pin a known
//! call count with the target held alive through close; the exec
//! negative execs mid-window through the ledger's exec-chain mode and
//! pins the caller-changed void; the two exit cells let the watched
//! process exit inside the window (owned `run` without `--hold`, and a
//! `--pid` target that ends before the duration) and pin what an exit
//! does to the detail; the gate-less cell runs a short owned child
//! with no test synchronization and pins that a render loses no
//! call the main report saw past the opening reading, while a
//! fail-closed `broad_stopping` void with same-report truncation (same
//! constraint as the exec cell) or a torn window is also accepted.
//!
//! Gate discipline (no sleeps on the critical path): every phase the
//! test drives waits on a workload line (`READY`, `WATCH_READY`,
//! `DONE`) or the observer's `capturing` readiness line (it proves
//! attach plus discovery plus the pre-loop selection read; live
//! frames are TTY-only, so a function row never lands in the log),
//! each under an outer deadline that fails loudly. In the positives
//! `--hold` keeps the watched pid alive through close, so the window
//! closes on the observer's duration rather than on an exit.

use anyhow::{Context as _, Result, bail, ensure};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
include!("k0_live_cells/part_001.rs");
include!("k0_live_cells/part_002.rs");

#[cfg(test)]
mod tests;
