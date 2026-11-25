// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture: the generic child impl (moves_generic_impl).

use super::*;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    pub fn second(&self) -> u64 {
        self.source.load() + 1
    }
}
