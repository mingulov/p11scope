//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use super::*;
use crate::attach::{OwnedLink, ProducerProgram, RetirementFixture};
use crate::discovery::scheduler::{MAX_NEW_VIEWS_PER_TICK, MAX_NEWCOMER_ADMISSIONS_PER_TICK};
use std::cell::RefCell;
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};
include!("async_global_tests/part_001.rs");
include!("async_global_tests/part_002.rs");
include!("async_global_tests/part_003.rs");
include!("async_global_tests/part_004.rs");
include!("async_global_tests/part_005.rs");
include!("async_global_tests/part_006.rs");
