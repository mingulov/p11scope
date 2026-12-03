//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct Engine {
    keep: u32,
    /// The a counter.
    ta: u32,
    // A divider that stays with the region.
    #[cfg(test)]
    tb: u32,
}
impl Engine {
    fn empty() -> Self {
        Self {
            keep: 0,
            ta: 1,
            #[cfg(test)]
            tb: 2,
        }
    }
}
