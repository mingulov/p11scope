// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture paced owner (census_lists_collection_fields).

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use crate::credit::Metered;

pub struct CallerRegistry {
    pub edges: BTreeMap<EdgeId, Edge>,
    pub pending: Metered<VecDeque<Work>>,
    pub seen: HashSet<ImageId>,
    pub order: BTreeSet<u64>,
}

pub struct Unowned {
    pub cache: HashMap<String, String>,
}

pub fn drain(admit: &mut dyn FnMut() -> bool) -> bool {
    admit()
}
