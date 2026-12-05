//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::*;

/// A payload-only charge misses empty buckets and the control group; an
/// unchecked multiplication can otherwise turn an oversized request small.
#[test]
fn joint_grant_checked_geometry_rejects_overflow() {
    for (entries, buckets, capacity) in [
        (0, 0, 0),
        (1, 4, 3),
        (3, 4, 3),
        (4, 8, 7),
        (7, 8, 7),
        (8, 16, 14),
        (14, 16, 14),
        (15, 32, 28),
        (3584, 4096, 3584),
        (3585, 8192, 7168),
        (4096, 8192, 7168),
    ] {
        let layout = JointGrantTableAllocation::for_entries(entries).unwrap();
        assert_eq!((layout.buckets, layout.capacity), (buckets, capacity));
    }
    assert!(JointGrantTableAllocation::for_entries(usize::MAX).is_none());
    assert!(JointGrantTableAllocation::for_entries(usize::MAX / 8 + 1).is_none());
    let empty = JointGrantTableAllocation::for_entries(0).unwrap();
    let first = JointGrantTableAllocation::for_entries(1).unwrap();
    assert_eq!((empty.requested_bytes, empty.charge_bytes()), (0, Some(0)));
    assert!(empty.resize_peak_charge(first, usize::MAX, 2).is_none());
    assert!(empty.resize_peak_charge(first, 1, usize::MAX).is_none());
    let maximum = JointGrantTableAllocation::for_entries(MAX_REGISTRY_INSTANCES).unwrap();
    assert_eq!(maximum.next_growth(4096).unwrap().capacity, 14336);
    assert!(maximum.next_growth(usize::MAX).is_none());
}
