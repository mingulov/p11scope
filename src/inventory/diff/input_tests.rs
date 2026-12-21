//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Reader contract tests use complete producer-shaped inputs and real files.

use super::input::*;
use crate::fixture_guard::DieWithParent as _;
use serde_json::{Value, json};
use std::sync::LazyLock;
use std::{fs, os::unix::fs::MetadataExt};
include!("input_tests/part_001.rs");
include!("input_tests/part_002.rs");
