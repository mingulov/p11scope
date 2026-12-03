// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture path-mapped module directory (layers_path_attr).

pub mod helper;

use crate::mapped::Thing;

pub fn assist() -> u64 {
    let _ = Thing;
    0
}
