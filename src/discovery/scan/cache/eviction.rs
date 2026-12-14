//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Cache eviction helpers.
use super::*;

/// Entries the current pass looked up or inserted are never candidates,
/// so a pass that stops early keeps what it used. A key only the previous
/// pass used is still dead for this pass, but a member walked later may
/// still reach it, so it is reclaimed only when no key is dead in both
/// passes. Deterministic `BTreeMap` order with the key as the tie-breaker.
pub(crate) fn evict_untouched<K, V>(
    map: &mut BTreeMap<K, V>,
    touched: &BTreeSet<K>,
    touched_previous: &BTreeSet<K>,
    bytes_of: &impl Fn(&K, &V) -> u64,
) -> Option<u64>
where
    K: Ord + Clone,
{
    let key = map
        .keys()
        .find(|key| !touched.contains(*key) && !touched_previous.contains(*key))
        .or_else(|| map.keys().find(|key| !touched.contains(*key)))
        .cloned()?;
    let value = map.remove(&key)?;
    Some(bytes_of(&key, &value))
}

/// One file-fact map's touch bookkeeping: keys this pass used and keys
/// the previous pass used. Reclamation never takes a current key, and it
/// prefers a key the previous pass did not use either.
pub(crate) struct TouchedKeys<'a, K> {
    pub(crate) current: &'a mut BTreeSet<K>,
    pub(crate) previous: &'a BTreeSet<K>,
}
