//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/process/leader_exit.rs

use super::*;
use scopekit_procfs::stat::PF_EXITING;
include!("tests/part_001.rs");
include!("tests/part_002.rs");
