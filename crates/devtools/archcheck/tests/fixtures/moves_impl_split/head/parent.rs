// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture: the post-split parent (moves_accepts_impl_split).

mod child;

pub struct Engine {
    pub tick: u64,
}

impl Engine {
    pub fn new() -> Engine {
        Engine { tick: 0 }
    }

    fn step(&mut self) {
        self.tick += 1;
    }
}
