// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture deep child naming a higher layer through `super::` chains
//! (layers_resolves_super_and_self_edges).

use super::super::super::inspect_system::Catalog;
use super::helper;
use self::local;

fn local() -> u64 {
    0
}

pub fn tick() -> u64 {
    let _ = Catalog::default();
    let _ = super::super::super::inspect_system::count();
    local() + helper()
}

pub mod inner {
    pub fn deep() -> u64 {
        super::super::super::super::inspect_system::count()
    }
}
