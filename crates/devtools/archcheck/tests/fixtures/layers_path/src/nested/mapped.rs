// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture path-mapped module (layers_path_attr).

use crate::plain::run;

pub struct Thing;

pub fn count() -> u64 {
    let _ = run();
    1
}
