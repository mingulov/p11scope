// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture paced owner (census_lists_collection_fields).

use std::collections::HashMap;

use crate::credit::Metered;

pub struct Engine {
    pub modules: HashMap<ModuleId, Module>,
    pub callers: Metered<HashMap<CallerId, Caller>>,
    pub retired: Vec<ProcessViewId>,
    pub tick: u64,
    pub name: String,
}

impl Engine {
    pub fn poll(&mut self, admit: &mut dyn FnMut() -> bool) -> bool {
        admit()
    }

    pub fn peek(&self, check: &dyn Fn() -> bool) -> bool {
        check()
    }
}
