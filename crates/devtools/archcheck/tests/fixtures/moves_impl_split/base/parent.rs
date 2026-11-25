// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture: the pre-split parent (moves_accepts_impl_split).

pub struct Engine {
    pub tick: u64,
}

fn helper(value: u64) -> u64 {
    value + 1
}

impl Engine {
    pub fn new() -> Engine {
        Engine { tick: 0 }
    }

    fn step(&mut self) {
        self.tick += 1;
    }

    fn rest(&self) -> u64 {
        helper(self.tick)
    }
}
