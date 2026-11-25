// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture command module (layers_counts_upward_edges).

use crate::discovery::scan;

#[derive(Default)]
pub struct Catalog {
    pub rows: u64,
}

pub fn count() -> u64 {
    let _ = scan();
    3
}
