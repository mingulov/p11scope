//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/process.rs

use super::*;
use crate::fixture_guard::{DieWithParent as _, RetainCoverageProfile as _};
use scopekit_procfs::stat::{
    read_stat_bytes, start_time_from_stat, stat_pair_from_stat, stat_state_is_dead,
    stat_state_live_word,
};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::os::unix::process::ExitStatusExt as _;
use std::process::Command;
use std::time::{Duration, Instant};
include!("tests/part_001.rs");
include!("tests/part_002.rs");
include!("tests/part_003.rs");
include!("tests/part_004.rs");
