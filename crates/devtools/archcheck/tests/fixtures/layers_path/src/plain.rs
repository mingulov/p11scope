// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture plain module (layers_path_attr).

use crate::mapped::Thing;

pub fn run() -> u64 {
    let _ = Thing;
    crate::mapped::count()
}
