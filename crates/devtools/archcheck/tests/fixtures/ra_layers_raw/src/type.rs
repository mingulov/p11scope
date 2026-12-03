// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Raw-identifier module naming the higher layer.

use crate::inspect_system::count;

pub fn go() -> u32 {
    count() + crate::inspect_system::count()
}
