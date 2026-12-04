// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! First fragment: public re-export, private import, anchor.

pub use crate::target as public_alias;

use crate::target as private_alias;

pub fn anchor() -> u32 {
    1
}
