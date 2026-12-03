// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture: the test module file (moves_keeps_cfg_test_items).

/// The widget cache.
#[derive(Clone, Debug)]
pub struct Widget {
    pub hits: u64,
}

#[cfg(test)]
mod tests;
