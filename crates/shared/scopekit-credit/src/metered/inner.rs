//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The trusted core: the only place bare container values exist.
//!
//! The raw container lives here as [`Inner`], whose field is private to
//! this module, so code outside it — including the rest of `metered.rs`
//! — can never obtain a bare container to iterate. Table iteration
//! requires the table's container, hence unmetered table iteration is
//! unwritable outside this file: inherent iteration (`.iter()`,
//! `.range()`, `IntoIterator`, indexing) needs a bare container value,
//! and none exists out there. (Iterating a freshly created container
//! out there visits no table entries and is harmless by definition.)
//!
//! What crosses the boundary, and nothing else:
//!
//! - [`Inner`]'s point-operation forwarders (`pub(super)`): single
//!   lookups, inserts, removals, pushes, pops, clears, lengths. Each
//!   body is one delegation call; none iterates, none returns more
//!   than one entry.
//! - The paid whole-table methods, as inherent `pub` methods on
//!   [`Metered`](super::Metered): every produced entry is debited and
//!   fired before the visitor runs.
//! - Nothing else: [`Visits`], [`drive`], and the table impls' raw
//!   bodies are fully private. Making this module `pub` would change
//!   nothing, since every sensitive item is private or `pub(super)`
//!   pinned to the parent.
//!
//! Growth here is deliberate: the structural guard pins this file's
//! exact function set, and every paid path has hook tests plus
//! mutants. See the compile-fail proofs on [`Table`](super::Table)
//! and [`Metered`](super::Metered).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::Hash;

use super::{
    Clock, Credit, Cursor, Exhausted, IndexCursor, MemoryOnly, Metered, Step, Table, Walk,
};

/// The raw container, visible only as an opaque wrapper: the field is
/// private to this module, so only this file's paid methods and
/// point-operation forwarders ever touch the bare container.
pub(super) struct Inner<C>(C);

impl<C: Table> Inner<C> {
    /// Entry count, O(1) metadata, without charging.
    pub(super) fn len_inner(&self) -> usize {
        self.0.len_inner()
    }
}

impl<K, V> Inner<HashMap<K, V>> {
    /// Reads the entry without charging.
    pub(super) fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Eq + Hash + std::borrow::Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.0.get(key)
    }

    /// Reads the entry mutably without charging.
    pub(super) fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Eq + Hash + std::borrow::Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.0.get_mut(key)
    }

    /// Inserts without charging.
    pub(super) fn insert(&mut self, key: K, value: V) -> Option<V>
    where
        K: Eq + Hash,
    {
        self.0.insert(key, value)
    }

    /// Removes without charging.
    pub(super) fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Eq + Hash + std::borrow::Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.0.remove(key)
    }

    /// The entry API, without charging.
    pub(super) fn entry(&mut self, key: K) -> std::collections::hash_map::Entry<'_, K, V>
    where
        K: Eq + Hash,
    {
        self.0.entry(key)
    }

    /// Membership without charging.
    pub(super) fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Eq + Hash + std::borrow::Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.0.contains_key(key)
    }

    /// Drops every entry without charging. Only for [`MemoryOnly`]
    /// tables (see `clear_memory_only`).
    pub(super) fn clear(&mut self) {
        self.0.clear();
    }
}

impl<K, V> Inner<BTreeMap<K, V>> {
    /// Reads the entry without charging.
    pub(super) fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Ord + std::borrow::Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.0.get(key)
    }

    /// Reads the entry mutably without charging.
    pub(super) fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Ord + std::borrow::Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.0.get_mut(key)
    }

    /// Inserts without charging.
    pub(super) fn insert(&mut self, key: K, value: V) -> Option<V>
    where
        K: Ord,
    {
        self.0.insert(key, value)
    }

    /// Removes without charging.
    pub(super) fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Ord + std::borrow::Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.0.remove(key)
    }

    /// The entry API, without charging.
    pub(super) fn entry(&mut self, key: K) -> std::collections::btree_map::Entry<'_, K, V>
    where
        K: Ord,
    {
        self.0.entry(key)
    }

    /// Membership without charging.
    pub(super) fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Ord + std::borrow::Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.0.contains_key(key)
    }

    /// The first entry in key order, without charging.
    pub(super) fn first(&self) -> Option<(&K, &V)>
    where
        K: Ord,
    {
        self.0.first_key_value()
    }

    /// Removes and returns the first entry in key order, without
    /// charging.
    pub(super) fn pop_first(&mut self) -> Option<(K, V)>
    where
        K: Ord,
    {
        self.0.pop_first()
    }

    /// Drops every entry without charging. Only for [`MemoryOnly`]
    /// tables (see `clear_memory_only`).
    pub(super) fn clear(&mut self) {
        self.0.clear();
    }
}

impl<T> Inner<HashSet<T>> {
    /// Reads the element without charging.
    pub(super) fn get<Q>(&self, value: &Q) -> Option<&T>
    where
        T: Eq + Hash + std::borrow::Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.0.get(value)
    }

    /// Inserts without charging.
    pub(super) fn insert(&mut self, value: T) -> bool
    where
        T: Eq + Hash,
    {
        self.0.insert(value)
    }

    /// Removes without charging.
    pub(super) fn remove<Q>(&mut self, value: &Q) -> bool
    where
        T: Eq + Hash + std::borrow::Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.0.remove(value)
    }

    /// Membership without charging.
    pub(super) fn contains<Q>(&self, value: &Q) -> bool
    where
        T: Eq + Hash + std::borrow::Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.0.contains(value)
    }

    /// Drops every element without charging. Only for [`MemoryOnly`]
    /// tables (see `clear_memory_only`).
    pub(super) fn clear(&mut self) {
        self.0.clear();
    }
}

impl<T> Inner<BTreeSet<T>> {
    /// Reads the element without charging.
    pub(super) fn get<Q>(&self, value: &Q) -> Option<&T>
    where
        T: Ord + std::borrow::Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.0.get(value)
    }

    /// Inserts without charging.
    pub(super) fn insert(&mut self, value: T) -> bool
    where
        T: Ord,
    {
        self.0.insert(value)
    }

    /// Removes without charging.
    pub(super) fn remove<Q>(&mut self, value: &Q) -> bool
    where
        T: Ord + std::borrow::Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.0.remove(value)
    }

    /// Membership without charging.
    pub(super) fn contains<Q>(&self, value: &Q) -> bool
    where
        T: Ord + std::borrow::Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.0.contains(value)
    }

    /// The first element in order, without charging.
    pub(super) fn first(&self) -> Option<&T>
    where
        T: Ord,
    {
        self.0.first()
    }

    /// Removes and returns the first element in order, without charging.
    pub(super) fn pop_first(&mut self) -> Option<T>
    where
        T: Ord,
    {
        self.0.pop_first()
    }

    /// Drops every element without charging. Only for [`MemoryOnly`]
    /// tables (see `clear_memory_only`).
    pub(super) fn clear(&mut self) {
        self.0.clear();
    }
}

impl<T> Inner<Vec<T>> {
    /// Reads the element without charging.
    pub(super) fn get(&self, index: usize) -> Option<&T> {
        self.0.get(index)
    }

    /// Reads the element mutably without charging.
    pub(super) fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        self.0.get_mut(index)
    }

    /// Pushes without charging.
    pub(super) fn push(&mut self, value: T) {
        self.0.push(value);
    }

    /// Pops without charging.
    pub(super) fn pop(&mut self) -> Option<T> {
        self.0.pop()
    }

    /// The first element, without charging.
    pub(super) fn first(&self) -> Option<&T> {
        self.0.first()
    }

    /// The last element, without charging.
    pub(super) fn last(&self) -> Option<&T> {
        self.0.last()
    }

    /// Drops every element without charging. Only for [`MemoryOnly`]
    /// tables (see `clear_memory_only`).
    pub(super) fn clear(&mut self) {
        self.0.clear();
    }
}

impl<T> Inner<VecDeque<T>> {
    /// Reads the element without charging.
    pub(super) fn get(&self, index: usize) -> Option<&T> {
        self.0.get(index)
    }

    /// Reads the element mutably without charging.
    pub(super) fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        self.0.get_mut(index)
    }

    /// Pushes at the back without charging.
    pub(super) fn push_back(&mut self, value: T) {
        self.0.push_back(value);
    }

    /// Pushes at the front without charging.
    pub(super) fn push_front(&mut self, value: T) {
        self.0.push_front(value);
    }

    /// Pops from the back without charging.
    pub(super) fn pop_back(&mut self) -> Option<T> {
        self.0.pop_back()
    }

    /// Pops from the front without charging.
    pub(super) fn pop_front(&mut self) -> Option<T> {
        self.0.pop_front()
    }

    /// The first element, without charging.
    pub(super) fn first(&self) -> Option<&T> {
        self.0.front()
    }

    /// The last element, without charging.
    pub(super) fn last(&self) -> Option<&T> {
        self.0.back()
    }

    /// Drops every element without charging. Only for [`MemoryOnly`]
    /// tables (see `clear_memory_only`).
    pub(super) fn clear(&mut self) {
        self.0.clear();
    }
}

/// The per-pass visit driver: the only path from a whole-table loop to
/// a visit. Fully private to this module.
#[derive(Debug, Default)]
struct Visits {
    #[cfg(feature = "test-hook")]
    fired: u64,
}

impl Visits {
    fn new() -> Self {
        Self {
            #[cfg(feature = "test-hook")]
            fired: 0,
        }
    }

    /// Debit one unit for one visit, then fire the hook with the pass's
    /// one-based visit number. Move payments are bare debits, not
    /// visits (see the index retains), and never fire.
    fn one<K: Clock>(&mut self, credit: &mut Credit<K>) -> Result<(), Exhausted> {
        credit.try_unit()?;
        #[cfg(feature = "test-hook")]
        {
            self.fired += 1;
            crate::test_hook::fire(self.fired);
        }
        Ok(())
    }
}

/// Drive paid visits over a raw container iterator: each produced
/// entry is debited and fired before the visitor runs, and an unpaid
/// entry ends the pass as [`Walk::Yielded`] without reaching the
/// visitor. Fully private: callers pass the iterator, never receive
/// one.
fn drive<I, K: Clock, F>(iter: I, credit: &mut Credit<K>, mut visit: F) -> Walk
where
    I: Iterator,
    F: FnMut(I::Item) -> Step,
{
    let mut visits = Visits::new();
    for item in iter {
        if visits.one(credit).is_err() {
            return Walk::Yielded;
        }
        if matches!(visit(item), Step::Stop) {
            return Walk::Stopped;
        }
    }
    Walk::Completed
}

impl<K, V> Table for HashMap<K, V> {
    type Item<'a>
        = (&'a K, &'a V)
    where
        Self: 'a;
    type ItemMut<'a>
        = (&'a K, &'a mut V)
    where
        Self: 'a;

    fn len_inner(&self) -> usize {
        self.len()
    }

    fn paid_scan<'t, C: Clock>(
        &'t self,
        credit: &mut Credit<C>,
        visit: impl FnMut(Self::Item<'t>) -> Step,
    ) -> Walk {
        drive(self.iter(), credit, visit)
    }

    fn paid_scan_mut<'t, C: Clock>(
        &'t mut self,
        credit: &mut Credit<C>,
        visit: impl FnMut(Self::ItemMut<'t>) -> Step,
    ) -> Walk {
        drive(self.iter_mut(), credit, visit)
    }
}

impl<K, V> Table for BTreeMap<K, V> {
    type Item<'a>
        = (&'a K, &'a V)
    where
        Self: 'a;
    type ItemMut<'a>
        = (&'a K, &'a mut V)
    where
        Self: 'a;

    fn len_inner(&self) -> usize {
        self.len()
    }

    fn paid_scan<'t, C: Clock>(
        &'t self,
        credit: &mut Credit<C>,
        visit: impl FnMut(Self::Item<'t>) -> Step,
    ) -> Walk {
        drive(self.iter(), credit, visit)
    }

    fn paid_scan_mut<'t, C: Clock>(
        &'t mut self,
        credit: &mut Credit<C>,
        visit: impl FnMut(Self::ItemMut<'t>) -> Step,
    ) -> Walk {
        drive(self.iter_mut(), credit, visit)
    }
}

impl<T> Table for HashSet<T> {
    type Item<'a>
        = &'a T
    where
        Self: 'a;
    type ItemMut<'a>
        = &'a T
    where
        Self: 'a;

    fn len_inner(&self) -> usize {
        self.len()
    }

    fn paid_scan<'t, C: Clock>(
        &'t self,
        credit: &mut Credit<C>,
        visit: impl FnMut(Self::Item<'t>) -> Step,
    ) -> Walk {
        drive(self.iter(), credit, visit)
    }

    fn paid_scan_mut<'t, C: Clock>(
        &'t mut self,
        credit: &mut Credit<C>,
        visit: impl FnMut(Self::ItemMut<'t>) -> Step,
    ) -> Walk {
        drive(self.iter(), credit, visit)
    }
}

impl<T> Table for BTreeSet<T> {
    type Item<'a>
        = &'a T
    where
        Self: 'a;
    type ItemMut<'a>
        = &'a T
    where
        Self: 'a;

    fn len_inner(&self) -> usize {
        self.len()
    }

    fn paid_scan<'t, C: Clock>(
        &'t self,
        credit: &mut Credit<C>,
        visit: impl FnMut(Self::Item<'t>) -> Step,
    ) -> Walk {
        drive(self.iter(), credit, visit)
    }

    fn paid_scan_mut<'t, C: Clock>(
        &'t mut self,
        credit: &mut Credit<C>,
        visit: impl FnMut(Self::ItemMut<'t>) -> Step,
    ) -> Walk {
        drive(self.iter(), credit, visit)
    }
}

impl<T> Table for Vec<T> {
    type Item<'a>
        = &'a T
    where
        Self: 'a;
    type ItemMut<'a>
        = &'a mut T
    where
        Self: 'a;

    fn len_inner(&self) -> usize {
        self.len()
    }

    fn paid_scan<'t, C: Clock>(
        &'t self,
        credit: &mut Credit<C>,
        visit: impl FnMut(Self::Item<'t>) -> Step,
    ) -> Walk {
        drive(self.iter(), credit, visit)
    }

    fn paid_scan_mut<'t, C: Clock>(
        &'t mut self,
        credit: &mut Credit<C>,
        visit: impl FnMut(Self::ItemMut<'t>) -> Step,
    ) -> Walk {
        drive(self.iter_mut(), credit, visit)
    }
}

impl<T> Table for VecDeque<T> {
    type Item<'a>
        = &'a T
    where
        Self: 'a;
    type ItemMut<'a>
        = &'a mut T
    where
        Self: 'a;

    fn len_inner(&self) -> usize {
        self.len()
    }

    fn paid_scan<'t, C: Clock>(
        &'t self,
        credit: &mut Credit<C>,
        visit: impl FnMut(Self::Item<'t>) -> Step,
    ) -> Walk {
        drive(self.iter(), credit, visit)
    }

    fn paid_scan_mut<'t, C: Clock>(
        &'t mut self,
        credit: &mut Credit<C>,
        visit: impl FnMut(Self::ItemMut<'t>) -> Step,
    ) -> Walk {
        drive(self.iter_mut(), credit, visit)
    }
}

/// One placed element costs two units (both entries relocate), paid in
/// unit steps so a pass with any positive credit makes progress: it
/// either decides a new element or pays toward the owed move.
const MOVE_COST: u8 = 2;

impl<C> Metered<C> {
    /// Wrap the table the site uses today.
    pub fn new(table: C) -> Self {
        Self {
            inner: Inner(table),
        }
    }
}

impl<C: Default> Default for Metered<C> {
    fn default() -> Self {
        Self::new(C::default())
    }
}

impl<C: Table> Metered<C> {
    /// Visit every entry in container order, pre-debiting one unit per
    /// entry. Stops with [`Walk::Yielded`] when the credit is spent
    /// (entries past the spent unit are not visited) or
    /// [`Walk::Stopped`] when the visitor stops early. With the
    /// `test-hook` feature, fires the visit hook once per visited entry
    /// with the pass's one-based visit number, after the debit.
    pub fn scan<K: Clock>(
        &self,
        credit: &mut Credit<K>,
        visit: impl FnMut(C::Item<'_>) -> Step,
    ) -> Walk {
        self.inner.0.paid_scan(credit, visit)
    }

    /// Visit and change every entry in container order, pre-debiting one
    /// unit per entry. For idempotent visits: a yielded walk reports
    /// [`Walk::Yielded`] without a resume position, so the retry
    /// re-visits from the start. Resumable mutation over an ordered
    /// table uses the `BTreeMap` `walk`; everywhere else a yielded
    /// mutation must tolerate re-visiting its prefix. With the
    /// `test-hook` feature, fires the visit hook once per visited entry
    /// with the pass's one-based visit number, after the debit.
    pub fn scan_mut<K: Clock>(
        &mut self,
        credit: &mut Credit<K>,
        visit: impl FnMut(C::ItemMut<'_>) -> Step,
    ) -> Walk {
        self.inner.0.paid_scan_mut(credit, visit)
    }
}

impl<K: Ord + Clone, V> Metered<BTreeMap<K, V>> {
    /// Visit entries in key order from `from`, pre-debiting one unit per
    /// entry, and advance `from` past every visited entry. A yielded or
    /// stopped walk resumes where it left off; a completed walk leaves
    /// `from` past the last key, so the caller resets it for a fresh
    /// pass. Removals happen between walks (collect-then-remove, as the
    /// in-tree folds do), never under the visiting borrow. With the
    /// `test-hook` feature, fires the visit hook once per visited entry
    /// with the pass's one-based visit number, after the debit.
    pub fn walk<C: Clock>(
        &self,
        from: &mut Cursor<K>,
        credit: &mut Credit<C>,
        mut visit: impl FnMut(&K, &V) -> Step,
    ) -> Walk {
        use std::ops::Bound::{Excluded, Unbounded};
        let range = match from.position() {
            Some(after) => self.inner.0.range((Excluded(after), Unbounded)),
            None => self.inner.0.range(..),
        };
        drive(range, credit, |(key, value)| {
            let step = visit(key, value);
            from.after = Some(key.clone());
            step
        })
    }
}

impl<K: Ord + Clone, V> Metered<BTreeMap<K, V>> {
    /// Decide every entry from `from` in key order, pre-debiting one unit
    /// per entry, dropping rejected entries and advancing `from` past
    /// every decided entry. A yielded pass resumes where it left off, so
    /// a table larger than one allowance finishes over passes; a
    /// completed pass leaves `from` past the last key, so the caller
    /// resets it for a fresh sweep. Every paid entry is decided in its
    /// own pass, so no entry is ever double-charged. Do not insert keys
    /// at or before the cursor between passes of one sweep. Dropped keys
    /// and values are freed in place, so they must be [`MemoryOnly`].
    /// With the `test-hook` feature, fires the visit hook once per
    /// decided entry with the pass's one-based visit number, after the
    /// debit.
    pub fn retain<C: Clock>(
        &mut self,
        from: &mut Cursor<K>,
        credit: &mut Credit<C>,
        mut keep: impl FnMut(&K, &mut V) -> bool,
    ) -> Walk
    where
        K: MemoryOnly,
        V: MemoryOnly,
    {
        // Phase 1: collect the pass's keys, one paid unit each. The pass
        // is bounded by the credit: it ends at the first refusal.
        use std::ops::Bound::{Excluded, Unbounded};
        let range = match from.position() {
            Some(after) => self.inner.0.range((Excluded(after), Unbounded)),
            None => self.inner.0.range(..),
        };
        let mut batch = Vec::new();
        let walk = drive(range, credit, |(key, _)| {
            batch.push(key.clone());
            Step::Continue
        });
        let exhausted = walk == Walk::Yielded;
        // Phase 2: decide the paid batch. Removals never disturb the key
        // order of what remains, so the cursor stays sound.
        for key in &batch {
            let drop = self
                .inner
                .0
                .get_mut(key)
                .is_some_and(|value| !keep(key, value));
            if drop {
                let _ = self.inner.0.remove(key);
            }
            from.after = Some(key.clone());
        }
        if exhausted {
            Walk::Yielded
        } else {
            Walk::Completed
        }
    }
}

impl<T: Ord + Clone> Metered<BTreeSet<T>> {
    /// Decide every element from `from` in order, pre-debiting one unit
    /// per element, dropping rejected elements and advancing `from` past
    /// every decided element. A yielded pass resumes where it left off,
    /// so a set larger than one allowance finishes over passes; a
    /// completed pass leaves `from` past the last element, so the caller
    /// resets it for a fresh sweep. Every paid element is decided in its
    /// own pass, so none is ever double-charged. Do not insert elements
    /// at or before the cursor between passes of one sweep. Dropped
    /// elements are freed in place, so they must be [`MemoryOnly`].
    /// With the `test-hook` feature, fires the visit hook once per
    /// decided element with the pass's one-based visit number, after the
    /// debit.
    pub fn retain<C: Clock>(
        &mut self,
        from: &mut Cursor<T>,
        credit: &mut Credit<C>,
        mut keep: impl FnMut(&T) -> bool,
    ) -> Walk
    where
        T: MemoryOnly,
    {
        // Phase 1: collect the pass's elements, one paid unit each.
        use std::ops::Bound::{Excluded, Unbounded};
        let range = match from.position() {
            Some(after) => self.inner.0.range((Excluded(after), Unbounded)),
            None => self.inner.0.range(..),
        };
        let mut batch = Vec::new();
        let walk = drive(range, credit, |element| {
            batch.push(element.clone());
            Step::Continue
        });
        let exhausted = walk == Walk::Yielded;
        // Phase 2: decide the paid batch.
        for element in &batch {
            if !keep(element) {
                self.inner.0.remove(element);
            }
            from.after = Some(element.clone());
        }
        if exhausted {
            Walk::Yielded
        } else {
            Walk::Completed
        }
    }
}

impl<T> Metered<Vec<T>> {
    /// Decide every element from `index` in order, pre-debiting one unit
    /// per visit and two units per element placed (each swap relocates
    /// two entries), paid in unit steps so any positive credit makes
    /// progress, dropping rejected elements by incremental compaction,
    /// so the order of what remains never changes. A yielded pass
    /// resumes where it left off (a decided move is never re-decided),
    /// so a vector larger than one allowance finishes over
    /// passes; a completed pass truncates to the kept elements, so the
    /// caller resets the cursor for a fresh sweep. Dropped values are
    /// freed in place, so they must be [`MemoryOnly`]: nothing dropped
    /// here may close, join or do I/O. Between passes the table is
    /// mid-compaction (see [`IndexCursor`]). With the `test-hook`
    /// feature, fires the visit hook once per visited element with the
    /// pass's one-based visit number, after the debit (moves are
    /// charged, not visited, so they never fire).
    pub fn retain<C: Clock>(
        &mut self,
        index: &mut IndexCursor,
        credit: &mut Credit<C>,
        mut keep: impl FnMut(&mut T) -> bool,
    ) -> Walk
    where
        T: MemoryOnly,
    {
        let mut visits = Visits::new();
        loop {
            if index.read >= self.inner.0.len() {
                self.inner.0.truncate(index.write);
                return Walk::Completed;
            }
            if index.owed == 0 {
                if visits.one(credit).is_err() {
                    return Walk::Yielded;
                }
                if !keep(&mut self.inner.0[index.read]) {
                    index.read += 1;
                    continue;
                }
                if index.write == index.read {
                    index.write += 1;
                    index.read += 1;
                    continue;
                }
                index.owed = MOVE_COST;
            }
            // Pay one unit toward the owed move; the swap lands once
            // fully paid, so a pass with any positive credit makes
            // progress. Moves are charged, not visited, so they never
            // fire the hook.
            if credit.try_unit().is_err() {
                return Walk::Yielded;
            }
            index.owed -= 1;
            if index.owed == 0 {
                self.inner.0.swap(index.write, index.read);
                index.write += 1;
                index.read += 1;
            }
        }
    }
}

impl<T> Metered<VecDeque<T>> {
    /// Decide every element from `index` in order, pre-debiting one unit
    /// per visit and two units per element placed (each swap relocates
    /// two entries), paid in unit steps so any positive credit makes
    /// progress, dropping rejected elements by incremental compaction,
    /// so the order of what remains never changes. A yielded pass
    /// resumes where it left off (a decided move is never re-decided),
    /// so a deque larger than one allowance finishes over
    /// passes; a completed pass truncates to the kept elements, so the
    /// caller resets the cursor for a fresh sweep. Dropped values are
    /// freed in place, so they must be [`MemoryOnly`]: nothing dropped
    /// here may close, join or do I/O. Between passes the table is
    /// mid-compaction (see [`IndexCursor`]). With the `test-hook`
    /// feature, fires the visit hook once per visited element with the
    /// pass's one-based visit number, after the debit (moves are
    /// charged, not visited, so they never fire).
    pub fn retain<C: Clock>(
        &mut self,
        index: &mut IndexCursor,
        credit: &mut Credit<C>,
        mut keep: impl FnMut(&mut T) -> bool,
    ) -> Walk
    where
        T: MemoryOnly,
    {
        let mut visits = Visits::new();
        loop {
            if index.read >= self.inner.0.len() {
                self.inner.0.truncate(index.write);
                return Walk::Completed;
            }
            if index.owed == 0 {
                if visits.one(credit).is_err() {
                    return Walk::Yielded;
                }
                if !keep(&mut self.inner.0[index.read]) {
                    index.read += 1;
                    continue;
                }
                if index.write == index.read {
                    index.write += 1;
                    index.read += 1;
                    continue;
                }
                index.owed = MOVE_COST;
            }
            // Pay one unit toward the owed move; the swap lands once
            // fully paid, so a pass with any positive credit makes
            // progress. Moves are charged, not visited, so they never
            // fire the hook.
            if credit.try_unit().is_err() {
                return Walk::Yielded;
            }
            index.owed -= 1;
            if index.owed == 0 {
                self.inner.0.swap(index.write, index.read);
                index.write += 1;
                index.read += 1;
            }
        }
    }
}
