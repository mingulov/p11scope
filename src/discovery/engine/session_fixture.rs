//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;
use crate::attach::attachment_admission;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
include!("session_fixture/part_001.rs");
include!("session_fixture/part_002.rs");
