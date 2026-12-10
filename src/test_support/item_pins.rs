//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Item-pinned source assertions: presence lives in `item_body`
//! reads; this module proves the absence half (no occurrence outside
//! the pinned items), so whole-closure counts are never needed.

use crate::test_support::split_sources as ss;

/// Absence-everywhere-else: `needle` occurs nowhere in the run
/// production closure except inside `pinned` items (item paths as
/// `item_body` takes them: `fn name`, `Type::method`, `struct Name`
/// and the other free kinds). `impl` blocks are skipped: their
/// methods enumerate separately right after, so every call-shaped
/// occurrence is still attributed. Full-line comments are ignored;
/// duplicate definitions would not compile, so body coverage is
/// complete for call-shaped needles (the run closure defines zero
/// `macro_rules!`, and `use` lines never hold a call shape).
pub(crate) fn absent_elsewhere(needle: &str, pinned: &[&str], what: &str) {
    for item in ss::production_items_in("src/run.rs") {
        let key = match (item.kind.as_str(), item.ty.as_deref()) {
            ("fn", Some(ty)) => format!("{ty}::{name}", name = item.name),
            ("impl", _) => continue,
            (kind, _) => format!("{kind} {name}", name = item.name),
        };
        if pinned.contains(&key.as_str()) {
            continue;
        }
        let code: Vec<&str> = item
            .body
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect();
        assert!(
            !code.iter().any(|line| line.contains(needle)),
            "{what}: stray `{needle}` in {key} ({}:{})",
            item.file,
            item.line
        );
    }
}
