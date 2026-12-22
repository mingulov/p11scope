//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Usability journey baseline pins (Task 1 of the 2026-09-17 usability pass).
//!
//! Each test scripts one baseline probe (B1–B7) or journey step (J1–J6) as a
//! subprocess trial and asserts the behavior observed on 2026-09-17. These
//! pins PASS on current behavior by design: where the observed behavior is a
//! friction, the test pins it (with its F-number) so the fixing task REDs the
//! pin first and then flips it. Each test's comments retain the original
//! observation and expected public-command behavior.
//!
//! Unprivileged-safe only: environment-dependent refusals branch on the
//! observer's own doctor verdict instead of assuming this host's capture lane.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use support::DieWithParent as _;

#[path = "support/multi_host.rs"]
mod multi_host;
#[path = "../src/test_support/split_sources.rs"]
mod split_sources;
#[allow(dead_code)]
mod support;
include!("ux_journeys/part_001.rs");
include!("ux_journeys/part_002.rs");
