//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Pre-arm witness privileged behavior cells (WU-13 P-C phase 2, P2-7):
//! the binding §11 matrix through the live driver on real kernels.
//! Fixture children re-exec this test binary into
//! `witness_fixture_entrypoint` (manifest-helper precedent); the watched
//! target is a private fixture `.so` (nobody else maps it, so Clean and
//! Latched positives are deterministic on busy hosts). Cells serialize
//! on `CELL_LOCK`: system-scope witnesses share global departure state,
//! so the held-teardown cells would otherwise unbalance every concurrently
//! active witness. Every child interaction carries a timeout; nothing
//! here can hang, only fail loudly.

use super::{FileVerdict, FinalizeBackend, KeepReason, Unavailable, WitnessVerdict};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};
include!("prearm_witness_tests/part_001.rs");
include!("prearm_witness_tests/part_002.rs");
