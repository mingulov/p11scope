// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture observer child module (layers_counts_upward_edges).

pub fn more() -> u64 {
    crate::inspect_system::count() + 1
}
