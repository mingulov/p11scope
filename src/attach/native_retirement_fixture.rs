//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Engine controls mint tickets only through real held ownership and worker closes.

use super::*;
use crate::discovery::identity::PinnedObjects;
use std::fs::File;
include!("native_retirement_fixture/part_001.rs");
include!("native_retirement_fixture/part_002.rs");
