//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Small shared steps of the two projections.

use std::collections::BTreeSet;

pub(super) fn add_dependency(dependencies: &mut Vec<(String, String)>, from: &str, to: &str) {
    if from != to {
        dependencies.push((from.to_string(), to.to_string()));
    }
}

pub(in crate::inventory_cbom) fn join_bounded(items: &BTreeSet<String>, limit: usize) -> String {
    let mut parts: Vec<String> = items.iter().take(limit).cloned().collect();
    if items.len() > limit {
        parts.push(format!("+{} more", items.len() - limit));
    }
    parts.join(",")
}
