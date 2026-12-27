//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The resumable cursor read over ordered maps and sets.

use std::collections::{BTreeMap, BTreeSet};

/// The first entry of an ordered map past `after` (`None` starts at the
/// first): the resumable cursor read every recovery phase shares.
pub(in crate::semantics_objects) fn next_after<K: Ord + Copy, V>(
    map: &BTreeMap<K, V>,
    after: Option<K>,
) -> Option<(K, &V)> {
    match after {
        None => map.iter().next(),
        Some(last) => map
            .range((std::ops::Bound::Excluded(last), std::ops::Bound::Unbounded))
            .next(),
    }
    .map(|(key, value)| (*key, value))
}

/// The first member of an ordered set past `after`.
pub(in crate::semantics_objects) fn next_member_after<K: Ord + Copy>(
    set: &BTreeSet<K>,
    after: Option<K>,
) -> Option<K> {
    match after {
        None => set.iter().next(),
        Some(last) => set
            .range((std::ops::Bound::Excluded(last), std::ops::Bound::Unbounded))
            .next(),
    }
    .copied()
}
