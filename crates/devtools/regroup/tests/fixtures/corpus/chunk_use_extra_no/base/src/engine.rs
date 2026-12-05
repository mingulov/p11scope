//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use super::keys::SeedId;
use std::collections::BTreeMap;
use std::io::Read;
pub struct Engine {
    keep: u32,
    ta: BTreeMap<u32, u32>,
    tb: SeedId,
}
impl Engine {
    fn empty() -> Self {
        Self {
            keep: 0,
            ta: BTreeMap::new(),
            tb: SeedId(0),
        }
    }
}
