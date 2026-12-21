//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;
use std::io::Read as _;
use std::os::unix::net::UnixStream;
use std::time::Duration;
include!("tests/part_001.rs");
include!("tests/part_002.rs");
