//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov

use super::*;
use crate::attach::ProducerProgram;
use crate::attach::pid_continuity::tests::fixture;
use p11scope_providers::guard::Hook;
use std::fs::File;
use std::sync::mpsc;
use std::time::{Duration, Instant};
include!("native_retirement_tests/part_001.rs");
include!("native_retirement_tests/part_002.rs");
include!("native_retirement_tests/part_003.rs");
include!("native_retirement_tests/part_004.rs");
