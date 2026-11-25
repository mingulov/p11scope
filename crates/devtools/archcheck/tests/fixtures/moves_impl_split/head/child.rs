// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture: the post-split child (moves_accepts_impl_split).

use super::*;

fn helper(value: u64) -> u64 {
    value + 1
}

impl Engine {
    fn rest(&self) -> u64 {
        helper(self.tick)
    }
}
