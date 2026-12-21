//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

fn read(count: u64, anchor_ns: u64, usable: bool) -> PairCount {
    PairCount {
        count,
        first_ns: anchor_ns,
        anchor_ns,
        last_ns: anchor_ns,
        retirement_usable: usable,
        diagnostic_observation: 0,
        diagnostic_transition: 0,
    }
}

/// Post-scan reads stage past a base the predating reads disclose.
#[test]
fn split_orders_historical_reads_by_anchor() {
    let tags = [read(7, 500, true), read(12, 3000, true)];
    let (base, since, top) = split_withheld_growth(1, 100, &tags, None, 2001);
    assert_eq!((base, since), (7, 500));
    assert_eq!(top.map(|top| top.count), Some(12));
}

/// Unusable reads never stage; predating ones still disclose.
#[test]
fn split_skips_unusable_reads() {
    let tags = [read(12, 3000, false)];
    let (base, since, top) =
        split_withheld_growth(1, 100, &tags, Some(read(12, 3000, false)), 2001);
    assert_eq!((base, since), (1, 100));
    assert!(top.is_none());
}

/// The held cumulative read stages on mapping-stability even when
/// its anchor predates the resolving scan: it is current evidence
/// (latest batch), and the carrier guard already confined this
/// path to the unchanged mapping.
#[test]
fn split_stages_stale_held_on_mapping_stability() {
    let (base, since, top) = split_withheld_growth(23, 900, &[], Some(read(44, 1000, true)), 2001);
    assert_eq!((base, since), (23, 900));
    assert_eq!(top.map(|top| top.count), Some(44));
}
