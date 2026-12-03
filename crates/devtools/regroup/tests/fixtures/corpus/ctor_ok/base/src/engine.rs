//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct Engine {
    keep: u32,
    ta: Vec<u32>,
    tb: Option<String>,
}
impl Engine {
    fn empty() -> Self {
        Self {
            keep: 0,
            ta: Vec::from([
                1,
                2,
            ]),
            tb: None,
        }
    }
}
