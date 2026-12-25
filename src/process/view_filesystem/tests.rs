//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/process/view_filesystem.rs

use super::*;
use crate::process::cold_view_tests::ColdLeaderSubject;
use std::os::fd::FromRawFd as _;
include!("tests/part_001.rs");
include!("tests/part_002.rs");
