// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture optional owner (census_reports_optional_collections).

use std::collections::{BTreeMap, HashMap};

use crate::credit::Metered;

pub struct Engine {
    pub optional: Option<BTreeMap<u32, u32>>,
    pub direct: BTreeMap<u32, u32>,
    pub maybe_metered: Option<Metered<HashMap<u32, u32>>>,
    pub tick: u64,
}
