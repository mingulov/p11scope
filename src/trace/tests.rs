//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/trace.rs

use super::slot_report::slot_report;
use super::*;
use p11scope_ebpf_common::{MECH_NONE, USER_TYPE_NONE, capture, shape};
include!("tests/part_001.rs");
include!("tests/part_002.rs");
