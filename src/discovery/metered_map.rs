//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Ordered map whose iteration is the metered operation.
//!
//! Births-path tables wrap their `BTreeMap` in [`MeteredMap`]: every
//! row an iteration yields (a range walk, a `retain` sweep) counts
//! into a test-only meter that the map owns, so a new scan over the
//! table cannot be added without the meter seeing it. Point
//! operations (`get`, `insert`, `remove`, `contains_key`) are probes
//! and never count. There is deliberately no unmetered iteration
//! API. Outside tests the meter compiles out and the wrapper is a
//! plain `BTreeMap`.

use std::collections::BTreeMap;
use std::ops::RangeBounds;

/// A `BTreeMap` whose iterations count their yielded rows (see the
/// module docs).
pub(crate) struct MeteredMap<K, V> {
    map: BTreeMap<K, V>,
    /// Test-only rows yielded by iterations over this map. Atomic:
    /// the owning router is shared across threads.
    #[cfg(test)]
    visits: std::sync::atomic::AtomicUsize,
}

impl<K: Ord, V> MeteredMap<K, V> {
    pub(crate) fn new() -> Self {
        Self {
            map: BTreeMap::new(),
            #[cfg(test)]
            visits: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }

    pub(crate) fn contains_key(&self, key: &K) -> bool {
        self.map.contains_key(key)
    }

    pub(crate) fn get(&self, key: &K) -> Option<&V> {
        self.map.get(key)
    }

    pub(crate) fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.map.get_mut(key)
    }

    pub(crate) fn insert(&mut self, key: K, value: V) -> Option<V> {
        self.map.insert(key, value)
    }

    pub(crate) fn remove(&mut self, key: &K) -> Option<V> {
        self.map.remove(key)
    }

    /// Metered range walk: every yielded row counts one visit.
    pub(crate) fn range<R: RangeBounds<K>>(&self, range: R) -> MeteredRange<'_, K, V> {
        MeteredRange {
            inner: self.map.range(range),
            #[cfg(test)]
            visits: &self.visits,
        }
    }

    /// Metered sweep: every examined row counts one visit.
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        #[cfg(test)]
        let visits = &self.visits;
        self.map.retain(|key, value| {
            #[cfg(test)]
            visits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            keep(key, value)
        });
    }

    /// Test-only reading of this map's iteration meter.
    #[cfg(test)]
    pub(crate) fn visits_for_test(&self) -> usize {
        self.visits.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Test-only reset of this map's iteration meter.
    #[cfg(test)]
    pub(crate) fn reset_visits_for_test(&self) {
        self.visits.store(0, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Range iterator over a [`MeteredMap`] that counts each yielded row.
pub(crate) struct MeteredRange<'a, K, V> {
    inner: std::collections::btree_map::Range<'a, K, V>,
    #[cfg(test)]
    visits: &'a std::sync::atomic::AtomicUsize,
}

impl<'a, K, V> Iterator for MeteredRange<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        let item = self.inner.next();
        #[cfg(test)]
        if item.is_some() {
            self.visits
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        item
    }
}

#[cfg(test)]
mod tests {
    use super::MeteredMap;

    /// Every iteration form counts exactly the rows it yields or
    /// examines; point operations never count.
    #[test]
    fn metered_map_counts_iteration_rows_only() {
        let mut map = MeteredMap::new();
        for key in 0..10u32 {
            map.insert(key, key * 2);
        }
        assert!(map.contains_key(&3));
        assert_eq!(map.get(&4), Some(&8));
        *map.get_mut(&5).expect("present") += 1;
        assert_eq!(map.remove(&9), Some(18));
        assert_eq!(map.len(), 9);
        assert_eq!(map.visits_for_test(), 0, "point operations are probes");
        let walked: Vec<u32> = map.range(2..5).map(|(key, _)| *key).collect();
        assert_eq!(walked, vec![2, 3, 4]);
        assert_eq!(map.visits_for_test(), 3, "a range counts its yielded rows");
        // A partly consumed range counts only what it yielded.
        assert_eq!(map.range(..).take(2).count(), 2);
        assert_eq!(map.visits_for_test(), 5);
        map.reset_visits_for_test();
        map.retain(|key, _| key % 2 == 0);
        assert_eq!(
            map.visits_for_test(),
            9,
            "a sweep counts every examined row"
        );
        assert_eq!(map.len(), 5);
    }
}
