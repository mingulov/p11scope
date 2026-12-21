//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

#[test]
fn view_log_records_allocations_and_releases_with_gapless_ordinals() {
    let mut engine = Engine::empty();
    assert!(engine.view_log().is_empty());
    let first = engine.allocate_view_id().unwrap();
    let second = engine.allocate_view_id().unwrap();
    assert_eq!(engine.view_log().len(), 2);
    let ordinals: Vec<usize> = engine
        .view_log()
        .iter()
        .map(|entry| entry.ordinal)
        .collect();
    assert_eq!(ordinals, vec![1, 2]);
    assert!(
        engine
            .view_log()
            .iter()
            .all(|entry| entry.kind == ViewLogKind::Allocated)
    );
    assert!(
        engine
            .view_log()
            .iter()
            .all(|entry| entry.armed == ViewLogArmed::Unarmed)
    );
    engine.release_view_id(first);
    engine.release_view_id(second);
    assert_eq!(engine.view_log().len(), 4);
    let kinds: Vec<ViewLogKind> = engine.view_log().iter().map(|entry| entry.kind).collect();
    assert_eq!(
        kinds,
        vec![
            ViewLogKind::Allocated,
            ViewLogKind::Allocated,
            ViewLogKind::Released,
            ViewLogKind::Released,
        ]
    );
    let ordinals: Vec<usize> = engine
        .view_log()
        .iter()
        .map(|entry| entry.ordinal)
        .collect();
    assert_eq!(ordinals, vec![1, 2, 3, 4]);
}
