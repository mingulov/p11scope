//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod prearm_watch;
pub struct Engine {
    keep: u32,
    prearm: u32,
}
impl Engine {
    fn empty() -> Self {
        Self {
            keep: 0,
            prearm: 1,
        }
    }
    fn sum(&self) -> u32 {
        self.prearm + self.keep
    }
}
