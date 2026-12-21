//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! BPF load feasibility measurements (parallel loading, resident service).
//!
//! Ignored privileged cells, run by hand as root under the privileged lock:
//! per-program load cost (wall time, verifier-reported processed
//! instructions where the kernel exposes them), parallel-load overlap, and
//! resident-service cost parts. Uses the embedded objects through the
//! existing `pub` statics only; never changes product code paths. Nothing
//! is attached, pinned, executed or retained: every load is dropped at the
//! end of its trial. The page-cache drop behind cache-cold trial 0 is
//! system-wide: it runs only with `P11SCOPE_FEASIBILITY_DROP_CACHES=1`
//! in an exclusive window; the default labels trial 0
//! fresh-process-first-trial without touching the cache.
//!
//! Rows go to stdout as JSONL and, when `P11SCOPE_FEASIBILITY_OUT` names a
//! directory, are appended to `<dir>/<cell>.jsonl` with a `run_id` per
//! process. `P11SCOPE_FEASIBILITY_TRIALS` overrides the trial counts
//! (default 10 for the per-program cell, 5 for the parallel cell); the
//! cleanup twin always runs once.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::os::fd::RawFd;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
include!("bpf_load_feasibility/part_001.rs");
include!("bpf_load_feasibility/part_002.rs");
