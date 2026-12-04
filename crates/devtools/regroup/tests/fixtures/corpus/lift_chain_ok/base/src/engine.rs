//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct Engine {
    keep: u32,
    ta: u32,
}
impl Engine {
    fn empty() -> Self {
        Self {
            keep: 0,
            ta: 1,
        }
    }
    fn get(&self) -> u32 {
        self
            .ta
            .wrapping_add(1)
    }
    fn total(&self) -> u32 {
        self.get() + self.keep
    }
}
