//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/unbound_exe.rs

use super::*;
use scopekit_procfs::maps::Device;
use std::cell::Cell;
use std::os::unix::fs::MetadataExt as _;
include!("tests/part_001.rs");
include!("tests/part_002.rs");
