//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/mod.rs

//! The seal-readiness line (T6): the startup notes one stderr
//! line when the semantic lane seals, so users and scripts know
//! from when newly started programs are covered. The scripted
//! startups drive the real match arms without manifests or BPF.
use super::promotion_driver_tests::{WindDownIo, joint_lane, wind_down_lane};
use super::*;
include!("seal_readiness_tests/part_001.rs");
include!("seal_readiness_tests/part_002.rs");
include!("seal_readiness_tests/part_003.rs");
include!("seal_readiness_tests/part_004.rs");
include!("seal_readiness_tests/part_005.rs");
include!("seal_readiness_tests/part_006.rs");
include!("seal_readiness_tests/part_007.rs");
include!("seal_readiness_tests/part_008.rs");
