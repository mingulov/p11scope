//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/object_stop.rs

use super::*;
use aya::maps::{Array, MapData};
use p11scope_ebpf_common::STOP_GATE_STOP;
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::sync::LazyLock;
include!("tests/part_001.rs");
include!("tests/part_002.rs");
