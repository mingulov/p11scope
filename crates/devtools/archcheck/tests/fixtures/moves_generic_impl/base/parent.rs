// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture: the generic impl before the split (moves_generic_impl).

pub trait ProcessSource {
    fn load(&self) -> u64;
}

pub struct InventoryCoordinator<Source> {
    pub source: Source,
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    pub fn first(&self) -> u64 {
        self.source.load()
    }

    pub fn second(&self) -> u64 {
        self.source.load() + 1
    }
}
