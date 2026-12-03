// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture tuple and enum owners (census_reports_tuple_and_enum_fields).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

pub struct Engine(pub Vec<u8>, pub Option<BTreeMap<u32, u32>>);

pub struct Named {
    pub direct: Vec<u8>,
}

pub enum Load {
    Table(HashMap<String, String>),
    Named {
        seen: HashSet<u64>,
        pending: VecDeque<u8>,
    },
    Empty,
}
