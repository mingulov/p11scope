//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Metered tables: free point operations, charged whole-table walks.
//!
//! A long-lived collection whose size is bounded by a product limit
//! above 64 is declared [`Metered`], wrapping the container the table
//! uses today. The container never changes, so the visiting order never
//! changes: a `HashMap` stays a `HashMap`. Point operations stay free
//! and cost what they cost today. Every whole-table operation takes
//! `&mut Credit`, pre-debits one unit per entry and stops when the
//! credit is spent. There is deliberately no `iter`, `values`, `keys`,
//! `drain`, `Clone` or entry-printing `Debug` without a credit: even
//! diagnostics must not scan entries for free.
//!
//! Walks that outgrow one allowance resume across passes from a cursor,
//! so a table larger than any single credit still finishes (budgets
//! resume; no constant is raised to fit a table). Ordered tables resume
//! by key ([`Cursor`]), index tables by position ([`IndexCursor`]).
//! Unordered (`HashMap`/`HashSet`) tables offer no resumable mutation:
//! without an order there is no bounded resume position, so the census
//! converts departure-swept hash tables to an ordered container or an
//! index instead of wrapping a starving API.
//!
//! Movement accounting: a unit is one entry visited, one row parsed, or
//! one element moved. Index compaction places kept elements with swaps
//! and charges two units per swap (both entries relocate), paid in unit
//! steps across passes; each move is pre-debited and resumable, so no
//! pass hides a whole-tail shift and any positive credit makes progress.
//! Representation churn under point operations (tree node surgery, hash
//! probes) stays free by design, exactly like the point operations
//! themselves. Values dropped by a sweep are freed in place, so every
//! `retain` requires [`MemoryOnly`] values: a table holding descriptors
//! closes them through explicit permit-charged loops instead.
//!
//! Where a walk is the wrong answer, the owner keeps a maintained
//! counter or an index instead (the in-tree folds already do both).
//!
//! With the `test-hook` feature, every whole-table visit fires the
//! visit hook with the pass's one-based visit number, so twins prove
//! that no scan runs unmetered. All visits go through the private
//! `Visits` driver (one debit plus one fire per visit), and raw
//! container iteration is constructed only in its constructors, so a
//! new method cannot scan the inner table unmetered. Without the
//! feature the fires compile out and scans keep their exact current
//! cost.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::Hash;

use crate::Clock;
use crate::credit::{Credit, Exhausted};

/// What one visited entry tells the walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Keep visiting.
    Continue,
    /// Stop the walk here; the walk reports [`Walk::Stopped`].
    Stop,
}

/// What a whole-table operation did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Walk {
    /// Every entry was visited.
    Completed,
    /// The visitor stopped the walk early; entries past the stop were
    /// not visited.
    Stopped,
    /// The credit ran out first; entries past the spent unit were not
    /// visited. The caller resumes with a fresh credit.
    Yielded,
}

impl From<Exhausted> for Walk {
    fn from(_: Exhausted) -> Self {
        Walk::Yielded
    }
}

/// A value a bulk clear may drop in one step: no destructor that
/// closes, joins or does I/O. Freeing plain memory is allowed, so
/// `String`, `Vec` and the containers themselves qualify when their
/// contents do.
///
/// # Safety
///
/// Implementing this is a proof obligation: every `Drop` in the value
/// (including transitively held values) must only free memory. A value
/// that owns a descriptor, a thread or any I/O-performing guard must
/// never implement this trait.
pub unsafe trait MemoryOnly {}

// SAFETY: no destructor at all.
unsafe impl MemoryOnly for () {}
// SAFETY: no destructor at all.
unsafe impl MemoryOnly for bool {}
// SAFETY: no destructor at all.
unsafe impl MemoryOnly for char {}
// SAFETY: no destructor at all.
unsafe impl MemoryOnly for u8 {}
// SAFETY: no destructor at all.
unsafe impl MemoryOnly for u16 {}
// SAFETY: no destructor at all.
unsafe impl MemoryOnly for u32 {}
// SAFETY: no destructor at all.
unsafe impl MemoryOnly for u64 {}
// SAFETY: no destructor at all.
unsafe impl MemoryOnly for u128 {}
// SAFETY: no destructor at all.
unsafe impl MemoryOnly for usize {}
// SAFETY: no destructor at all.
unsafe impl MemoryOnly for i8 {}
// SAFETY: no destructor at all.
unsafe impl MemoryOnly for i16 {}
// SAFETY: no destructor at all.
unsafe impl MemoryOnly for i32 {}
// SAFETY: no destructor at all.
unsafe impl MemoryOnly for i64 {}
// SAFETY: no destructor at all.
unsafe impl MemoryOnly for i128 {}
// SAFETY: no destructor at all.
unsafe impl MemoryOnly for isize {}
// SAFETY: no destructor at all.
unsafe impl MemoryOnly for f32 {}
// SAFETY: no destructor at all.
unsafe impl MemoryOnly for f64 {}
// SAFETY: freeing the buffer is plain memory release.
unsafe impl MemoryOnly for String {}
// SAFETY: dropping the elements (each memory-only) and freeing the
// buffer is plain memory release.
unsafe impl<T: MemoryOnly> MemoryOnly for Vec<T> {}
// SAFETY: dropping the elements (each memory-only) and freeing the
// buffer is plain memory release.
unsafe impl<T: MemoryOnly> MemoryOnly for VecDeque<T> {}
// SAFETY: dropping a memory-only value is memory-only.
unsafe impl<T: MemoryOnly> MemoryOnly for Option<T> {}
// SAFETY: dropping a memory-only boxed value frees memory only.
unsafe impl<T: MemoryOnly> MemoryOnly for Box<T> {}
// SAFETY: both sides drop memory-only values.
unsafe impl<A: MemoryOnly, B: MemoryOnly> MemoryOnly for (A, B) {}
// SAFETY: all sides drop memory-only values.
unsafe impl<A: MemoryOnly, B: MemoryOnly, C: MemoryOnly> MemoryOnly for (A, B, C) {}
// SAFETY: dropping memory-only keys and values frees memory only.
unsafe impl<K: MemoryOnly, V: MemoryOnly> MemoryOnly for HashMap<K, V> {}
// SAFETY: dropping memory-only keys and values frees memory only.
unsafe impl<K: MemoryOnly, V: MemoryOnly> MemoryOnly for BTreeMap<K, V> {}
// SAFETY: dropping memory-only elements frees memory only.
unsafe impl<T: MemoryOnly> MemoryOnly for HashSet<T> {}
// SAFETY: dropping memory-only elements frees memory only.
unsafe impl<T: MemoryOnly> MemoryOnly for BTreeSet<T> {}

mod sealed {
    use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

    pub trait Sealed {}
    impl<K, V> Sealed for HashMap<K, V> {}
    impl<K, V> Sealed for BTreeMap<K, V> {}
    impl<T> Sealed for HashSet<T> {}
    impl<T> Sealed for BTreeSet<T> {}
    impl<T> Sealed for Vec<T> {}
    impl<T> Sealed for VecDeque<T> {}
}

/// A container a [`Metered`] table may wrap: exactly the six the
/// in-tree tables use today. Sealed: no other container may join
/// without a review of its visiting order and its point-operation
/// costs.
pub trait Table: sealed::Sealed {
    /// One shared visit.
    type Item<'a>
    where
        Self: 'a;
    /// One mutable visit. For sets this is still shared: set elements
    /// cannot be mutably borrowed without breaking their hash or order.
    type ItemMut<'a>
    where
        Self: 'a;
    /// The container's own shared iterator, in container order.
    type Scan<'a>: Iterator<Item = Self::Item<'a>>
    where
        Self: 'a;
    /// The container's own mutable iterator, in container order.
    type ScanMut<'a>: Iterator<Item = Self::ItemMut<'a>>
    where
        Self: 'a;

    /// Iterate in container order.
    fn scan_iter(&self) -> Self::Scan<'_>;
    /// Iterate mutably in container order.
    fn scan_iter_mut(&mut self) -> Self::ScanMut<'_>;
    /// Entry count, O(1) metadata, without charging.
    fn len_inner(&self) -> usize;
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
    type Scan<'a>
        = std::collections::hash_map::Iter<'a, K, V>
    where
        Self: 'a;
    type ScanMut<'a>
        = std::collections::hash_map::IterMut<'a, K, V>
    where
        Self: 'a;

    fn scan_iter(&self) -> Self::Scan<'_> {
        self.iter()
    }

    fn scan_iter_mut(&mut self) -> Self::ScanMut<'_> {
        self.iter_mut()
    }

    fn len_inner(&self) -> usize {
        self.len()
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
    type Scan<'a>
        = std::collections::btree_map::Iter<'a, K, V>
    where
        Self: 'a;
    type ScanMut<'a>
        = std::collections::btree_map::IterMut<'a, K, V>
    where
        Self: 'a;

    fn scan_iter(&self) -> Self::Scan<'_> {
        self.iter()
    }

    fn scan_iter_mut(&mut self) -> Self::ScanMut<'_> {
        self.iter_mut()
    }

    fn len_inner(&self) -> usize {
        self.len()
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
    type Scan<'a>
        = std::collections::hash_set::Iter<'a, T>
    where
        Self: 'a;
    type ScanMut<'a>
        = std::collections::hash_set::Iter<'a, T>
    where
        Self: 'a;

    fn scan_iter(&self) -> Self::Scan<'_> {
        self.iter()
    }

    fn scan_iter_mut(&mut self) -> Self::ScanMut<'_> {
        self.iter()
    }

    fn len_inner(&self) -> usize {
        self.len()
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
    type Scan<'a>
        = std::collections::btree_set::Iter<'a, T>
    where
        Self: 'a;
    type ScanMut<'a>
        = std::collections::btree_set::Iter<'a, T>
    where
        Self: 'a;

    fn scan_iter(&self) -> Self::Scan<'_> {
        self.iter()
    }

    fn scan_iter_mut(&mut self) -> Self::ScanMut<'_> {
        self.iter()
    }

    fn len_inner(&self) -> usize {
        self.len()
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
    type Scan<'a>
        = std::slice::Iter<'a, T>
    where
        Self: 'a;
    type ScanMut<'a>
        = std::slice::IterMut<'a, T>
    where
        Self: 'a;

    fn scan_iter(&self) -> Self::Scan<'_> {
        self.iter()
    }

    fn scan_iter_mut(&mut self) -> Self::ScanMut<'_> {
        self.iter_mut()
    }

    fn len_inner(&self) -> usize {
        self.len()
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
    type Scan<'a>
        = std::collections::vec_deque::Iter<'a, T>
    where
        Self: 'a;
    type ScanMut<'a>
        = std::collections::vec_deque::IterMut<'a, T>
    where
        Self: 'a;

    fn scan_iter(&self) -> Self::Scan<'_> {
        self.iter()
    }

    fn scan_iter_mut(&mut self) -> Self::ScanMut<'_> {
        self.iter_mut()
    }

    fn len_inner(&self) -> usize {
        self.len()
    }
}

/// The per-pass visit driver: the only path from a whole-table loop to
/// a visit. `one` debits one unit and fires the hook for a single
/// visit (index loops); the `over` constructors wrap a raw container
/// iterator so each produced entry is debited and fired before it is
/// yielded (iterator loops). Raw container iteration (`scan_iter`,
/// `scan_iter_mut`, `range`) is constructed only in the four
/// constructors below — the structural guard pins that — so a new
/// whole-table method cannot iterate the inner table without debiting
/// and firing.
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

    /// Paid visits over a shared full-container scan.
    fn over<'t, 'c, C: Table, K: Clock>(
        table: &'t C,
        credit: &'c mut Credit<K>,
    ) -> Paid<'c, C::Scan<'t>, K> {
        Paid {
            iter: table.scan_iter(),
            credit,
            visits: Visits::new(),
            exhausted: false,
        }
    }

    /// Paid visits over a mutable full-container scan.
    fn over_mut<'t, 'c, C: Table, K: Clock>(
        table: &'t mut C,
        credit: &'c mut Credit<K>,
    ) -> Paid<'c, C::ScanMut<'t>, K> {
        Paid {
            iter: table.scan_iter_mut(),
            credit,
            visits: Visits::new(),
            exhausted: false,
        }
    }

    /// Paid visits over a map range past `after` (`None` starts before
    /// the first key).
    fn btree_from<'t, 'c, K: Ord, V, C: Clock>(
        table: &'t BTreeMap<K, V>,
        after: Option<&K>,
        credit: &'c mut Credit<C>,
    ) -> Paid<'c, std::collections::btree_map::Range<'t, K, V>, C> {
        use std::ops::Bound::{Excluded, Unbounded};
        let range = match after {
            Some(after) => table.range((Excluded(after), Unbounded)),
            None => table.range(..),
        };
        Paid {
            iter: range,
            credit,
            visits: Visits::new(),
            exhausted: false,
        }
    }

    /// Paid visits over a set range past `after` (`None` starts before
    /// the first element).
    fn set_from<'t, 'c, T: Ord, C: Clock>(
        table: &'t BTreeSet<T>,
        after: Option<&T>,
        credit: &'c mut Credit<C>,
    ) -> Paid<'c, std::collections::btree_set::Range<'t, T>, C> {
        use std::ops::Bound::{Excluded, Unbounded};
        let range = match after {
            Some(after) => table.range((Excluded(after), Unbounded)),
            None => table.range(..),
        };
        Paid {
            iter: range,
            credit,
            visits: Visits::new(),
            exhausted: false,
        }
    }
}

/// Paid whole-table iteration: each `next` debits one unit and fires
/// the hook before yielding the entry. A spent credit ends the
/// iteration without producing the unpaid entry, and `exhausted` tells
/// the caller whether the shortfall or the last entry ended it.
struct Paid<'c, I, K: Clock> {
    iter: I,
    credit: &'c mut Credit<K>,
    visits: Visits,
    exhausted: bool,
}

impl<I: Iterator, K: Clock> Paid<'_, I, K> {
    /// Whether a spent credit (rather than the last entry) ended the
    /// iteration.
    fn exhausted(&self) -> bool {
        self.exhausted
    }
}

impl<I: Iterator, K: Clock> Iterator for Paid<'_, I, K> {
    type Item = I::Item;

    fn next(&mut self) -> Option<I::Item> {
        let item = self.iter.next()?;
        if self.visits.one(self.credit).is_err() {
            self.exhausted = true;
            return None;
        }
        Some(item)
    }
}

/// A paced table over the container `C`: the container the table uses
/// today, unchanged, so the visiting order never changes.
///
/// Deliberately neither `Clone` nor entry-printing `Debug`: cloning or
/// formatting a table visits every entry, which is whole-table work and
/// therefore takes a credit. Diagnostics use the bounded `Debug` below
/// (entry count only, O(1) metadata); whole-table copies go through a
/// charged walk.
pub struct Metered<C> {
    inner: C,
}

impl<C: Table> std::fmt::Debug for Metered<C> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("Metered")
            .field("len", &self.inner.len_inner())
            .finish_non_exhaustive()
    }
}

impl<C> Metered<C> {
    /// Wrap the table the site uses today.
    pub fn new(inner: C) -> Self {
        Self { inner }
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
        mut visit: impl FnMut(C::Item<'_>) -> Step,
    ) -> Walk {
        let mut paid = Visits::over(&self.inner, credit);
        for item in &mut paid {
            if matches!(visit(item), Step::Stop) {
                return Walk::Stopped;
            }
        }
        if paid.exhausted() {
            Walk::Yielded
        } else {
            Walk::Completed
        }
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
        mut visit: impl FnMut(C::ItemMut<'_>) -> Step,
    ) -> Walk {
        let mut paid = Visits::over_mut(&mut self.inner, credit);
        for item in &mut paid {
            if matches!(visit(item), Step::Stop) {
                return Walk::Stopped;
            }
        }
        if paid.exhausted() {
            Walk::Yielded
        } else {
            Walk::Completed
        }
    }
}

/// Resume position of an ordered walk: the last visited key, exclusive.
/// A fresh cursor starts before the first key.
#[derive(Debug, Clone, Default)]
pub struct Cursor<K> {
    after: Option<K>,
}

impl<K> Cursor<K> {
    /// A cursor before the first key.
    pub fn new() -> Self {
        Self { after: None }
    }

    /// The last visited key, if the walk visited any.
    pub fn position(&self) -> Option<&K> {
        self.after.as_ref()
    }
}

/// Resume position of an index sweep: the scan frontier (`read`), the
/// compaction frontier (`write`), and the still-unpaid units of the
/// decided move (`owed`, zero when no move is owed). A fresh cursor
/// starts at zero. Between passes the table is mid-compaction: the
/// caller may append (new elements are visited) or continue the sweep,
/// and nothing else — any other use observes mid-compaction order or
/// corrupts the cursor. Every sweep must run to completion; abandoning
/// one leaves duplicates behind the frontier.
#[derive(Debug, Clone, Copy, Default)]
pub struct IndexCursor {
    read: usize,
    write: usize,
    owed: u8,
}

/// One placed element costs two units (both entries relocate), paid in
/// unit steps so a pass with any positive credit makes progress: it
/// either decides a new element or pays toward the owed move.
const MOVE_COST: u8 = 2;

impl IndexCursor {
    /// A cursor before the first element.
    pub fn new() -> Self {
        Self {
            read: 0,
            write: 0,
            owed: 0,
        }
    }

    /// The next position to visit (the element under decision when a
    /// move is owed).
    pub fn position(&self) -> usize {
        self.read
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
        let mut paid = Visits::btree_from(&self.inner, from.position(), credit);
        for (key, value) in &mut paid {
            let step = visit(key, value);
            from.after = Some(key.clone());
            if matches!(step, Step::Stop) {
                return Walk::Stopped;
            }
        }
        if paid.exhausted() {
            Walk::Yielded
        } else {
            Walk::Completed
        }
    }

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
        let mut paid = Visits::btree_from(&self.inner, from.position(), credit);
        let mut batch = Vec::new();
        for (key, _) in &mut paid {
            batch.push(key.clone());
        }
        let exhausted = paid.exhausted();
        // Phase 2: decide the paid batch. Removals never disturb the key
        // order of what remains, so the cursor stays sound.
        for key in &batch {
            let drop = self
                .inner
                .get_mut(key)
                .is_some_and(|value| !keep(key, value));
            if drop {
                let _ = self.inner.remove(key);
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

impl<K: Eq + Hash, V> Metered<HashMap<K, V>> {
    // No retain: without an order there is no bounded resume position,
    // and an all-or-nothing retain starves any table larger than one
    // allowance. Departure-swept hash tables convert to an ordered
    // container or an index at the census (see the module docs).

    /// Drop the whole table in one step. Only for [`MemoryOnly`] keys
    /// and values: nothing dropped here may close, join or do I/O.
    pub fn clear_memory_only(&mut self)
    where
        K: MemoryOnly,
        V: MemoryOnly,
    {
        self.inner.clear();
    }
}

impl<K: Ord, V> Metered<BTreeMap<K, V>> {
    /// Drop the whole table in one step. Only for [`MemoryOnly`] keys
    /// and values: nothing dropped here may close, join or do I/O.
    pub fn clear_memory_only(&mut self)
    where
        K: MemoryOnly,
        V: MemoryOnly,
    {
        self.inner.clear();
    }
}

impl<T: Eq + Hash> Metered<HashSet<T>> {
    // No retain: without an order there is no bounded resume position,
    // and an all-or-nothing retain starves any set larger than one
    // allowance. Departure-swept hash sets convert to an ordered
    // container or an index at the census (see the module docs).

    /// Drop the whole set in one step. Only for [`MemoryOnly`]
    /// elements: nothing dropped here may close, join or do I/O.
    pub fn clear_memory_only(&mut self)
    where
        T: MemoryOnly,
    {
        self.inner.clear();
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
        let mut paid = Visits::set_from(&self.inner, from.position(), credit);
        let mut batch = Vec::new();
        for element in &mut paid {
            batch.push(element.clone());
        }
        let exhausted = paid.exhausted();
        // Phase 2: decide the paid batch.
        for element in &batch {
            if !keep(element) {
                self.inner.remove(element);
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

impl<T: Ord> Metered<BTreeSet<T>> {
    /// Drop the whole set in one step. Only for [`MemoryOnly`]
    /// elements: nothing dropped here may close, join or do I/O.
    pub fn clear_memory_only(&mut self)
    where
        T: MemoryOnly,
    {
        self.inner.clear();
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
            if index.read >= self.inner.len() {
                self.inner.truncate(index.write);
                return Walk::Completed;
            }
            if index.owed == 0 {
                if visits.one(credit).is_err() {
                    return Walk::Yielded;
                }
                if !keep(&mut self.inner[index.read]) {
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
                self.inner.swap(index.write, index.read);
                index.write += 1;
                index.read += 1;
            }
        }
    }

    /// Drop the whole vector in one step. Only for [`MemoryOnly`]
    /// elements: nothing dropped here may close, join or do I/O.
    pub fn clear_memory_only(&mut self)
    where
        T: MemoryOnly,
    {
        self.inner.clear();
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
            if index.read >= self.inner.len() {
                self.inner.truncate(index.write);
                return Walk::Completed;
            }
            if index.owed == 0 {
                if visits.one(credit).is_err() {
                    return Walk::Yielded;
                }
                if !keep(&mut self.inner[index.read]) {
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
                self.inner.swap(index.write, index.read);
                index.write += 1;
                index.read += 1;
            }
        }
    }

    /// Drop the whole deque in one step. Only for [`MemoryOnly`]
    /// elements: nothing dropped here may close, join or do I/O.
    pub fn clear_memory_only(&mut self)
    where
        T: MemoryOnly,
    {
        self.inner.clear();
    }
}

// Point operations: free, same cost and same order as today. Each
// forwards to the wrapped container unchanged.

impl<K: Eq + Hash, V> Metered<HashMap<K, V>> {
    /// Reads the entry without charging.
    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: std::borrow::Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.inner.get(key)
    }

    /// Reads the entry mutably without charging.
    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: std::borrow::Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.inner.get_mut(key)
    }

    /// Inserts without charging.
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        self.inner.insert(key, value)
    }

    /// Removes without charging.
    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: std::borrow::Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.inner.remove(key)
    }

    /// The entry API, without charging.
    pub fn entry(&mut self, key: K) -> std::collections::hash_map::Entry<'_, K, V> {
        self.inner.entry(key)
    }

    /// Membership without charging.
    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: std::borrow::Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.inner.contains_key(key)
    }

    /// Entry count, O(1) metadata, without charging.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Whether no entries are held, without charging.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl<K: Ord, V> Metered<BTreeMap<K, V>> {
    /// Reads the entry without charging.
    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: std::borrow::Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.inner.get(key)
    }

    /// Reads the entry mutably without charging.
    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: std::borrow::Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.inner.get_mut(key)
    }

    /// Inserts without charging.
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        self.inner.insert(key, value)
    }

    /// Removes without charging.
    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: std::borrow::Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.inner.remove(key)
    }

    /// The entry API, without charging.
    pub fn entry(&mut self, key: K) -> std::collections::btree_map::Entry<'_, K, V> {
        self.inner.entry(key)
    }

    /// Membership without charging.
    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: std::borrow::Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.inner.contains_key(key)
    }

    /// The first entry in key order, without charging.
    pub fn first(&self) -> Option<(&K, &V)> {
        self.inner.first_key_value()
    }

    /// Removes and returns the first entry in key order, without
    /// charging.
    pub fn pop_first(&mut self) -> Option<(K, V)> {
        self.inner.pop_first()
    }

    /// Entry count, O(1) metadata, without charging.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Whether no entries are held, without charging.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl<T: Eq + Hash> Metered<HashSet<T>> {
    /// Reads the element without charging.
    pub fn get<Q>(&self, value: &Q) -> Option<&T>
    where
        T: std::borrow::Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.inner.get(value)
    }

    /// Inserts without charging.
    pub fn insert(&mut self, value: T) -> bool {
        self.inner.insert(value)
    }

    /// Removes without charging.
    pub fn remove<Q>(&mut self, value: &Q) -> bool
    where
        T: std::borrow::Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.inner.remove(value)
    }

    /// Membership without charging.
    pub fn contains<Q>(&self, value: &Q) -> bool
    where
        T: std::borrow::Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.inner.contains(value)
    }

    /// Element count, O(1) metadata, without charging.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Whether no elements are held, without charging.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl<T: Ord> Metered<BTreeSet<T>> {
    /// Reads the element without charging.
    pub fn get<Q>(&self, value: &Q) -> Option<&T>
    where
        T: std::borrow::Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.inner.get(value)
    }

    /// Inserts without charging.
    pub fn insert(&mut self, value: T) -> bool {
        self.inner.insert(value)
    }

    /// Removes without charging.
    pub fn remove<Q>(&mut self, value: &Q) -> bool
    where
        T: std::borrow::Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.inner.remove(value)
    }

    /// Membership without charging.
    pub fn contains<Q>(&self, value: &Q) -> bool
    where
        T: std::borrow::Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.inner.contains(value)
    }

    /// The first element in order, without charging.
    pub fn first(&self) -> Option<&T> {
        self.inner.first()
    }

    /// Removes and returns the first element in order, without charging.
    pub fn pop_first(&mut self) -> Option<T> {
        self.inner.pop_first()
    }

    /// Element count, O(1) metadata, without charging.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Whether no elements are held, without charging.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl<T> Metered<Vec<T>> {
    /// Reads the element without charging.
    pub fn get(&self, index: usize) -> Option<&T> {
        self.inner.get(index)
    }

    /// Reads the element mutably without charging.
    pub fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        self.inner.get_mut(index)
    }

    /// Pushes without charging.
    pub fn push(&mut self, value: T) {
        self.inner.push(value);
    }

    /// Pops without charging.
    pub fn pop(&mut self) -> Option<T> {
        self.inner.pop()
    }

    /// The first element, without charging.
    pub fn first(&self) -> Option<&T> {
        self.inner.first()
    }

    /// The last element, without charging.
    pub fn last(&self) -> Option<&T> {
        self.inner.last()
    }

    /// Element count, O(1) metadata, without charging.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Whether no elements are held, without charging.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl<T> Metered<VecDeque<T>> {
    /// Reads the element without charging.
    pub fn get(&self, index: usize) -> Option<&T> {
        self.inner.get(index)
    }

    /// Reads the element mutably without charging.
    pub fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        self.inner.get_mut(index)
    }

    /// Pushes at the back without charging.
    pub fn push_back(&mut self, value: T) {
        self.inner.push_back(value);
    }

    /// Pushes at the front without charging.
    pub fn push_front(&mut self, value: T) {
        self.inner.push_front(value);
    }

    /// Pops from the back without charging.
    pub fn pop_back(&mut self) -> Option<T> {
        self.inner.pop_back()
    }

    /// Pops from the front without charging.
    pub fn pop_front(&mut self) -> Option<T> {
        self.inner.pop_front()
    }

    /// The first element, without charging.
    pub fn first(&self) -> Option<&T> {
        self.inner.front()
    }

    /// The last element, without charging.
    pub fn last(&self) -> Option<&T> {
        self.inner.back()
    }

    /// Element count, O(1) metadata, without charging.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Whether no elements are held, without charging.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn btree(entries: &[(u32, u32)]) -> Metered<BTreeMap<u32, u32>> {
        Metered::new(entries.iter().copied().collect())
    }

    #[test]
    fn scan_visits_in_order_and_charges_one_per_entry() {
        let table = btree(&[(1, 10), (2, 20), (3, 30)]);
        let mut credit = Credit::units(10);
        let mut seen = Vec::new();
        let walk = table.scan(&mut credit, |(key, value)| {
            seen.push((*key, *value));
            Step::Continue
        });
        assert_eq!(walk, Walk::Completed);
        assert_eq!(seen, vec![(1, 10), (2, 20), (3, 30)]);
        assert_eq!((credit.remaining(), credit.spent()), (7, 3));
    }

    #[test]
    fn scan_yields_without_visiting_past_the_spent_unit() {
        let table = btree(&[(1, 10), (2, 20), (3, 30)]);
        let mut credit = Credit::units(2);
        let mut seen = Vec::new();
        let walk = table.scan(&mut credit, |(key, _)| {
            seen.push(*key);
            Step::Continue
        });
        assert_eq!(walk, Walk::Yielded);
        assert_eq!(seen, vec![1, 2], "the third entry is never visited");
        assert_eq!((credit.remaining(), credit.spent()), (0, 2));
        assert_eq!(
            table.scan(&mut credit, |_| Step::Continue),
            Walk::Yielded,
            "a spent credit visits nothing on retry"
        );
    }

    #[test]
    fn scan_reports_an_early_stop() {
        let table = btree(&[(1, 10), (2, 20), (3, 30)]);
        let mut credit = Credit::units(10);
        let mut seen = Vec::new();
        let walk = table.scan(&mut credit, |(key, _)| {
            seen.push(*key);
            if *key == 2 {
                Step::Stop
            } else {
                Step::Continue
            }
        });
        assert_eq!(walk, Walk::Stopped);
        assert_eq!(seen, vec![1, 2]);
        assert_eq!(credit.spent(), 2, "the stopping entry paid too");
    }

    #[test]
    fn scan_mut_changes_entries_and_keeps_container_order() {
        let mut table = Metered::new(vec![1u32, 2, 3, 4]);
        let mut credit = Credit::units(10);
        let walk = table.scan_mut(&mut credit, |element| {
            *element *= 10;
            Step::Continue
        });
        assert_eq!(walk, Walk::Completed);
        assert_eq!(credit.spent(), 4);
        let mut credit = Credit::units(10);
        let mut seen = Vec::new();
        assert_eq!(
            table.scan(&mut credit, |element| {
                seen.push(*element);
                Step::Continue
            }),
            Walk::Completed
        );
        assert_eq!(seen, vec![10, 20, 30, 40]);
    }

    #[test]
    fn scan_mut_yield_keeps_its_prefix_and_revisits_it() {
        let mut table = Metered::new(vec![0u32, 0, 0]);
        let mut credit = Credit::units(2);
        assert_eq!(
            table.scan_mut(&mut credit, |element| {
                *element += 1;
                Step::Continue
            }),
            Walk::Yielded
        );
        // Prefix mutated, tail untouched; only idempotent visits suit
        // scan_mut over a table that outgrows one credit.
        let mut credit = Credit::units(10);
        let mut seen = Vec::new();
        table.scan(&mut credit, |element| {
            seen.push(*element);
            Step::Continue
        });
        assert_eq!(seen, vec![1, 1, 0]);
    }

    #[test]
    fn walk_resumes_in_key_order_across_credits() {
        let table = btree(&[(1, 1), (2, 2), (3, 3), (4, 4), (5, 5)]);
        let mut from = Cursor::new();
        assert_eq!(from.position(), None);
        let mut seen = Vec::new();
        let mut credit = Credit::units(2);
        assert_eq!(
            table.walk(&mut from, &mut credit, |key, _| {
                seen.push(*key);
                Step::Continue
            }),
            Walk::Yielded
        );
        assert_eq!(from.position(), Some(&2));
        let mut credit = Credit::units(2);
        assert_eq!(
            table.walk(&mut from, &mut credit, |key, _| {
                seen.push(*key);
                Step::Continue
            }),
            Walk::Yielded
        );
        assert_eq!(from.position(), Some(&4));
        let mut credit = Credit::units(2);
        assert_eq!(
            table.walk(&mut from, &mut credit, |key, _| {
                seen.push(*key);
                Step::Continue
            }),
            Walk::Completed
        );
        assert_eq!(seen, vec![1, 2, 3, 4, 5], "every key exactly once");
        assert_eq!(from.position(), Some(&5));
        // A completed walk leaves the cursor past the last key.
        let mut credit = Credit::units(10);
        assert_eq!(
            table.walk(&mut from, &mut credit, |_, _| Step::Continue),
            Walk::Completed
        );
        assert_eq!(credit.spent(), 0, "nothing left to visit charges nothing");
    }

    #[test]
    fn walk_stop_resumes_after_the_stopping_entry() {
        let table = btree(&[(1, 1), (2, 2), (3, 3)]);
        let mut from = Cursor::new();
        let mut credit = Credit::units(10);
        assert_eq!(
            table.walk(&mut from, &mut credit, |key, _| {
                if *key == 2 {
                    Step::Stop
                } else {
                    Step::Continue
                }
            }),
            Walk::Stopped
        );
        assert_eq!(from.position(), Some(&2));
        let mut seen = Vec::new();
        assert_eq!(
            table.walk(&mut from, &mut credit, |key, _| {
                seen.push(*key);
                Step::Continue
            }),
            Walk::Completed
        );
        assert_eq!(seen, vec![3]);
    }

    #[test]
    fn retain_btree_twin_table_larger_than_allowance_finishes_over_passes() {
        use std::cell::RefCell;
        use std::collections::HashMap;
        // Twin: 200 entries against a 64-unit step. Every entry is
        // decided exactly once, debited exactly once, and the sweep
        // completes over bounded passes without raising any constant.
        let mut table = Metered::new(BTreeMap::new());
        for key in 0..200u32 {
            table.insert(key, key * 10);
        }
        let decisions = RefCell::new(HashMap::new());
        let mut from = Cursor::new();
        let mut passes = 0;
        let mut debited = 0u64;
        loop {
            let mut credit = Credit::units(64);
            let walk = table.retain(&mut from, &mut credit, |key, value| {
                *decisions.borrow_mut().entry(*key).or_insert(0u32) += 1;
                assert_eq!(*value, *key * 10, "values arrive intact");
                *value += 1;
                *key % 2 == 1
            });
            debited += credit.spent();
            assert!(
                credit.spent() <= 64,
                "no pass spends more than its allowance"
            );
            passes += 1;
            assert!(passes <= 5, "200 entries drain in four passes");
            if walk == Walk::Completed {
                break;
            }
            assert_eq!(walk, Walk::Yielded);
        }
        assert_eq!(passes, 4, "64 + 64 + 64 + 8 units of progress");
        assert_eq!(debited, 200, "one unit per entry, none double-charged");
        let decisions = decisions.borrow();
        assert_eq!(decisions.len(), 200, "every entry decided");
        assert!(
            decisions.values().all(|count| *count == 1),
            "every entry decided exactly once"
        );
        assert_eq!(table.len(), 100, "the evens are gone");
        // A completed sweep leaves the cursor past the last key.
        let mut credit = Credit::units(64);
        assert_eq!(
            table.retain(&mut from, &mut credit, |_, _| true),
            Walk::Completed
        );
        assert_eq!(credit.spent(), 0, "nothing left charges nothing");
        assert_eq!(table.len(), 100, "a no-op sweep drops nothing");
    }

    #[test]
    fn retain_btree_yields_without_progress_when_broke() {
        let mut table = btree(&[(1, 1), (2, 2), (3, 3)]);
        let mut from = Cursor::new();
        let mut broke = Credit::units(0);
        assert_eq!(
            table.retain(&mut from, &mut broke, |_, _| false),
            Walk::Yielded
        );
        assert_eq!(from.position(), None, "no paid work, no advance");
        assert_eq!(table.len(), 3, "nothing decided, nothing dropped");
        // The same sweep resumes once paid.
        let mut credit = Credit::units(3);
        assert_eq!(
            table.retain(&mut from, &mut credit, |_, _| false),
            Walk::Completed
        );
        assert!(table.is_empty());
    }

    #[test]
    fn retain_btree_empty_and_exact_fit() {
        let mut table = Metered::new(BTreeMap::<u32, u32>::new());
        let mut from = Cursor::new();
        let mut credit = Credit::units(0);
        assert_eq!(
            table.retain(&mut from, &mut credit, |_, _| false),
            Walk::Completed
        );
        assert_eq!(credit.spent(), 0, "an empty table charges nothing");
        let mut table = btree(&[(1, 1), (2, 2)]);
        let mut from = Cursor::new();
        let mut credit = Credit::units(2);
        assert_eq!(
            table.retain(&mut from, &mut credit, |_, _| true),
            Walk::Completed,
            "an exact-fit allowance completes"
        );
        assert_eq!(table.len(), 2);
    }

    #[test]
    fn retain_vec_twin_order_kept_over_passes() {
        // Twin: 130 elements against a 64-unit step. Kept elements hold
        // their order, every element is decided exactly once, every swap
        // is charged, and the sweep completes over bounded passes: 130
        // visits + 86 swaps x 2 units (every kept element moves past the
        // leading drop) = 302 units over exactly five passes.
        let mut table = Metered::new((0..130u32).collect::<Vec<_>>());
        let mut decisions = vec![0u32; 130];
        let mut index = IndexCursor::new();
        assert_eq!(index.position(), 0);
        let mut passes = 0;
        let mut debited = 0u64;
        loop {
            let mut credit = Credit::units(64);
            let walk = table.retain(&mut index, &mut credit, |element| {
                decisions[*element as usize] += 1;
                *element % 3 != 0
            });
            debited += credit.spent();
            passes += 1;
            assert!(passes <= 6, "bounded passes");
            if walk == Walk::Completed {
                break;
            }
            assert_eq!(walk, Walk::Yielded);
        }
        assert_eq!(passes, 5, "302 units over five 64-unit passes");
        assert_eq!(debited, 302, "130 visits + 86 swaps x 2 units");
        assert!(
            decisions.iter().all(|count| *count == 1),
            "every element decided exactly once (no re-decision after a move yield)"
        );
        let mut kept = Vec::new();
        let mut probe = Credit::units(200);
        table.scan(&mut probe, |element| {
            kept.push(*element);
            Step::Continue
        });
        let expected: Vec<u32> = (0..130).filter(|n| *n % 3 != 0).collect();
        assert_eq!(kept, expected, "kept order is exactly preserved");
    }

    #[test]
    fn retain_vec_long_tail_twin_moves_are_charged_per_stride() {
        // Twin with a long tail: dropping 3 front elements of 5000 swaps
        // 4997 kept elements into place. Every swap costs two units (both
        // entries relocate) and the sweep resumes across passes: 5000
        // visits + 4997 swaps x 2 = 14994 units. No pass hides a
        // whole-tail shift; passes stay within the principled bounds
        // (at most 64 spent per pass, at least 63 per non-final pass).
        const LEN: u32 = 5000;
        const TOTAL: u64 = 5000 + 4997 * 2;
        let mut table = Metered::new((0..LEN).collect::<Vec<_>>());
        let mut decisions = vec![0u32; LEN as usize];
        let mut index = IndexCursor::new();
        let mut passes = 0u64;
        let mut debited = 0u64;
        loop {
            let mut credit = Credit::units(64);
            let walk = table.retain(&mut index, &mut credit, |element| {
                decisions[*element as usize] += 1;
                *element >= 3
            });
            assert!(
                credit.spent() <= 64,
                "no pass spends more than its allowance"
            );
            debited += credit.spent();
            passes += 1;
            assert!(passes <= TOTAL.div_ceil(63) + 1, "bounded passes");
            if walk == Walk::Completed {
                break;
            }
        }
        assert!(passes >= TOTAL.div_ceil(64), "no pass overspends");
        assert_eq!(debited, TOTAL, "5000 visits + 4997 swaps x 2 units");
        assert!(
            decisions.iter().all(|count| *count == 1),
            "every element decided exactly once"
        );
        assert_eq!(table.len(), (LEN - 3) as usize);
        let mut kept = Vec::new();
        let mut probe = Credit::unpaced(crate::UnpacedReason::Test);
        table.scan(&mut probe, |element| {
            kept.push(*element);
            Step::Continue
        });
        assert_eq!(kept, (3..LEN).collect::<Vec<_>>());
    }

    #[test]
    fn retain_vec_append_between_passes_is_visited() {
        let mut table = Metered::new(vec![1u32, 2]);
        let mut index = IndexCursor::new();
        let mut credit = Credit::units(1);
        assert_eq!(
            table.retain(&mut index, &mut credit, |_| true),
            Walk::Yielded
        );
        table.push(3);
        let mut credit = Credit::units(10);
        assert_eq!(
            table.retain(&mut index, &mut credit, |_| true),
            Walk::Completed
        );
        assert_eq!(table.len(), 3, "the appended element was visited");
    }

    #[test]
    fn retain_set_and_deque_complete_over_passes() {
        let mut set = Metered::new((0..70u32).collect::<BTreeSet<_>>());
        let mut from = Cursor::new();
        let mut passes = 0;
        let mut debited = 0u64;
        loop {
            let mut credit = Credit::units(64);
            let walk = set.retain(&mut from, &mut credit, |element| *element % 2 == 0);
            debited += credit.spent();
            passes += 1;
            assert!(passes <= 3);
            if walk == Walk::Completed {
                break;
            }
        }
        assert_eq!(passes, 2);
        assert_eq!(debited, 70, "one unit per decided element");
        assert_eq!(set.len(), 35);
        // Deque: 70 visits + 34 swaps × 2 units (each swap relocates
        // two entries) = 138 units. A pass ends on the first refused
        // debit having spent at least 63, so three passes suffice.
        let mut deque = Metered::new((0..70u32).collect::<VecDeque<_>>());
        let mut index = IndexCursor::new();
        let mut passes = 0;
        let mut debited = 0u64;
        loop {
            let mut credit = Credit::units(64);
            let walk = deque.retain(&mut index, &mut credit, |element| *element % 2 == 0);
            debited += credit.spent();
            passes += 1;
            assert!(passes <= 3, "bounded passes");
            if walk == Walk::Completed {
                break;
            }
        }
        assert_eq!(debited, 138, "70 visits + 68 units of charged swaps");
        assert_eq!(passes, 3, "138 units over three passes");
        assert_eq!(deque.len(), 35);
        let mut seen = Vec::new();
        let mut probe = Credit::units(70);
        deque.scan(&mut probe, |element| {
            seen.push(*element);
            Step::Continue
        });
        assert_eq!(seen, (0..70).filter(|n| *n % 2 == 0).collect::<Vec<_>>());
    }

    #[test]
    fn debug_is_bounded_and_never_formats_entries() {
        struct PanicDebug;
        impl std::fmt::Debug for PanicDebug {
            fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                panic!("metered Debug must never format entries")
            }
        }
        let table = Metered::new(HashMap::from([(1u32, PanicDebug)]));
        let text = format!("{table:?}");
        assert!(
            text.contains("len: 1"),
            "bounded metadata only, got: {text}"
        );
        let empty = Metered::new(BTreeMap::<u32, u32>::new());
        assert!(format!("{empty:?}").contains("len: 0"));
    }

    #[test]
    fn clear_memory_only_drops_plain_memory_tables() {
        let mut table = Metered::new(HashMap::from([(1u32, "one".to_string())]));
        table.clear_memory_only();
        assert!(table.is_empty());
        let mut sets = Metered::new(BTreeSet::from([1u32, 2, 3]));
        sets.clear_memory_only();
        assert!(sets.is_empty());
    }

    #[test]
    fn point_operations_are_free_and_forward_unchanged() {
        let mut table = Metered::new(HashMap::new());
        assert!(table.is_empty());
        assert_eq!(table.insert(1u32, 10u32), None);
        assert_eq!(table.insert(1, 11), Some(10));
        assert!(table.contains_key(&1) && !table.contains_key(&2));
        assert_eq!(table.get(&1), Some(&11));
        *table.get_mut(&1).unwrap() += 1;
        assert_eq!(table.get(&1), Some(&12));
        table.entry(2).or_insert(20);
        assert_eq!(table.remove(&1), Some(12));
        assert_eq!(table.len(), 1);

        let mut ordered = Metered::new(BTreeMap::new());
        ordered.insert(2u32, 2u32);
        ordered.insert(1, 1);
        assert_eq!(ordered.first(), Some((&1, &1)));
        assert_eq!(ordered.pop_first(), Some((1, 1)));
        assert_eq!(ordered.first(), Some((&2, &2)));

        let mut vec = Metered::new(Vec::new());
        vec.push(1u32);
        vec.push(2);
        assert_eq!(
            (vec.first(), vec.last(), vec.len()),
            (Some(&1), Some(&2), 2)
        );
        assert_eq!(vec.pop(), Some(2));
        assert_eq!(vec.get(0), Some(&1));
        *vec.get_mut(0).unwrap() = 9;
        assert_eq!(vec.get(0), Some(&9));
    }

    #[test]
    fn deque_point_operations_cover_both_ends() {
        let mut deque = Metered::new(VecDeque::new());
        deque.push_back(2u32);
        deque.push_front(1);
        assert_eq!((deque.first(), deque.last()), (Some(&1), Some(&2)));
        assert_eq!(deque.pop_front(), Some(1));
        assert_eq!(deque.pop_back(), Some(2));
        assert!(deque.is_empty());
    }

    #[test]
    fn set_scans_visit_every_element_once() {
        let set = Metered::new(HashSet::from([1u32, 2, 3]));
        let mut credit = Credit::units(3);
        let mut seen = Vec::new();
        assert_eq!(
            set.scan(&mut credit, |element| {
                seen.push(*element);
                Step::Continue
            }),
            Walk::Completed
        );
        seen.sort_unstable();
        assert_eq!(seen, vec![1, 2, 3]);
        assert_eq!(credit.spent(), 3);
    }

    #[test]
    fn default_tables_start_empty() {
        let table = Metered::<BTreeMap<u32, u32>>::default();
        assert!(table.is_empty());
        let cursor = Cursor::<u32>::new();
        assert_eq!(cursor.position(), None);
    }

    #[cfg(feature = "test-hook")]
    fn held_hook() -> (
        crate::test_hook::VisitHookGuard,
        std::rc::Rc<std::cell::RefCell<Vec<u64>>>,
    ) {
        let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let probe = std::rc::Rc::clone(&seen);
        (
            crate::test_hook::hold(move |units| probe.borrow_mut().push(units)),
            seen,
        )
    }

    #[cfg(feature = "test-hook")]
    #[test]
    fn hook_counts_scan_visits_on_each_container() {
        // Every whole-table scan fires the visit hook once per debited
        // visit with the pass's one-based visit number, so a twin that
        // holds the hook sees every scan: a scan added without a debit
        // would show visits the credit never charged.
        let table = btree(&[(1, 10), (2, 20), (3, 30)]);
        let (_guard, seen) = held_hook();
        let mut credit = Credit::units(10);
        assert_eq!(table.scan(&mut credit, |_| Step::Continue), Walk::Completed);
        assert_eq!(*seen.borrow(), vec![1, 2, 3]);
        assert_eq!(credit.spent(), 3, "hook visits equal debited visits");
        drop(_guard);

        let table = Metered::new(HashMap::from([(1, 10), (2, 20), (3, 30)]));
        let (_guard, seen) = held_hook();
        let mut credit = Credit::units(10);
        assert_eq!(table.scan(&mut credit, |_| Step::Continue), Walk::Completed);
        assert_eq!(*seen.borrow(), vec![1, 2, 3]);
        assert_eq!(credit.spent(), 3);
        drop(_guard);

        let table = Metered::new(vec![1u32, 2, 3]);
        let (_guard, seen) = held_hook();
        let mut credit = Credit::units(10);
        assert_eq!(table.scan(&mut credit, |_| Step::Continue), Walk::Completed);
        assert_eq!(*seen.borrow(), vec![1, 2, 3]);
        assert_eq!(credit.spent(), 3);
    }

    #[cfg(feature = "test-hook")]
    #[test]
    fn hook_counts_scan_mut_visits() {
        let mut table = Metered::new(vec![1u32, 2, 3]);
        let (_guard, seen) = held_hook();
        let mut credit = Credit::units(10);
        assert_eq!(
            table.scan_mut(&mut credit, |element| {
                *element *= 2;
                Step::Continue
            }),
            Walk::Completed
        );
        assert_eq!(*seen.borrow(), vec![1, 2, 3]);
        assert_eq!(credit.spent(), 3);
    }

    #[cfg(feature = "test-hook")]
    #[test]
    fn hook_counts_walk_visits_per_pass() {
        // Each pass numbers its own visits from one, so a resumable
        // twin attributes every visit to the pass that paid for it.
        let table = btree(&[(1, 1), (2, 2), (3, 3), (4, 4), (5, 5)]);
        let mut from = Cursor::new();
        let mut credit = Credit::units(2);
        let (_guard, seen) = held_hook();
        assert_eq!(
            table.walk(&mut from, &mut credit, |_, _| Step::Continue),
            Walk::Yielded
        );
        assert_eq!(*seen.borrow(), vec![1, 2]);
        drop(_guard);

        let (_guard, seen) = held_hook();
        let mut credit = Credit::units(10);
        assert_eq!(
            table.walk(&mut from, &mut credit, |_, _| Step::Continue),
            Walk::Completed
        );
        assert_eq!(*seen.borrow(), vec![1, 2, 3]);
        assert_eq!(from.position(), Some(&5));
    }

    #[cfg(feature = "test-hook")]
    #[test]
    fn hook_counts_btree_retain_decisions() {
        let mut table = btree(&[(1, 1), (2, 2), (3, 3)]);
        let mut from = Cursor::new();
        let (_guard, seen) = held_hook();
        let mut credit = Credit::units(10);
        assert_eq!(
            table.retain(&mut from, &mut credit, |_, _| true),
            Walk::Completed
        );
        assert_eq!(*seen.borrow(), vec![1, 2, 3]);
        assert_eq!(credit.spent(), 3);
    }

    #[cfg(feature = "test-hook")]
    #[test]
    fn hook_counts_set_retain_decisions() {
        let mut table = Metered::new(BTreeSet::from([1u32, 2, 3]));
        let mut from = Cursor::new();
        let (_guard, seen) = held_hook();
        let mut credit = Credit::units(10);
        assert_eq!(
            table.retain(&mut from, &mut credit, |_| true),
            Walk::Completed
        );
        assert_eq!(*seen.borrow(), vec![1, 2, 3]);
        assert_eq!(credit.spent(), 3);
    }

    #[cfg(feature = "test-hook")]
    #[test]
    fn hook_counts_vec_retain_visits() {
        let mut table = Metered::new(vec![1u32, 2, 3]);
        let mut index = IndexCursor::new();
        let (_guard, seen) = held_hook();
        let mut credit = Credit::units(10);
        assert_eq!(
            table.retain(&mut index, &mut credit, |_| true),
            Walk::Completed
        );
        assert_eq!(*seen.borrow(), vec![1, 2, 3]);
        assert_eq!(credit.spent(), 3, "kept in place: visits only, no moves");
    }

    #[cfg(feature = "test-hook")]
    #[test]
    fn hook_counts_deque_retain_visits() {
        let mut table = Metered::new(VecDeque::from([1u32, 2, 3]));
        let mut index = IndexCursor::new();
        let (_guard, seen) = held_hook();
        let mut credit = Credit::units(10);
        assert_eq!(
            table.retain(&mut index, &mut credit, |_| true),
            Walk::Completed
        );
        assert_eq!(*seen.borrow(), vec![1, 2, 3]);
        assert_eq!(credit.spent(), 3, "kept in place: visits only, no moves");
    }

    #[cfg(feature = "test-hook")]
    #[test]
    fn hook_fires_only_for_visited_entries_when_yielded() {
        // The fire sits after the debit: entries past the spent unit
        // never fire, so the hook count always equals the debited
        // visits.
        let table = btree(&[(1, 10), (2, 20), (3, 30)]);
        let (_guard, seen) = held_hook();
        let mut credit = Credit::units(2);
        assert_eq!(table.scan(&mut credit, |_| Step::Continue), Walk::Yielded);
        assert_eq!(*seen.borrow(), vec![1, 2]);
    }

    #[cfg(feature = "test-hook")]
    #[test]
    fn hook_yielded_scan_mut_fires_only_the_paid_prefix() {
        let mut table = Metered::new(vec![1u32, 2, 3]);
        let (_guard, seen) = held_hook();
        let mut credit = Credit::units(2);
        assert_eq!(
            table.scan_mut(&mut credit, |_| Step::Continue),
            Walk::Yielded
        );
        assert_eq!(*seen.borrow(), vec![1, 2]);
        assert_eq!(credit.spent(), 2);
    }

    #[cfg(feature = "test-hook")]
    #[test]
    fn hook_yielded_btree_retain_fires_only_the_paid_prefix() {
        let mut table = btree(&[(1, 1), (2, 2), (3, 3), (4, 4), (5, 5)]);
        let mut from = Cursor::new();
        let (_guard, seen) = held_hook();
        let mut credit = Credit::units(2);
        assert_eq!(
            table.retain(&mut from, &mut credit, |_, _| true),
            Walk::Yielded
        );
        assert_eq!(*seen.borrow(), vec![1, 2]);
        assert_eq!(credit.spent(), 2);
        assert_eq!(from.position(), Some(&2));
    }

    #[cfg(feature = "test-hook")]
    #[test]
    fn hook_yielded_set_retain_fires_only_the_paid_prefix() {
        let mut table = Metered::new(BTreeSet::from([1u32, 2, 3, 4, 5]));
        let mut from = Cursor::new();
        let (_guard, seen) = held_hook();
        let mut credit = Credit::units(2);
        assert_eq!(
            table.retain(&mut from, &mut credit, |_| true),
            Walk::Yielded
        );
        assert_eq!(*seen.borrow(), vec![1, 2]);
        assert_eq!(credit.spent(), 2);
        assert_eq!(from.position(), Some(&2));
    }

    #[cfg(feature = "test-hook")]
    #[test]
    fn hook_yielded_vec_retain_fires_only_the_paid_prefix() {
        let mut table = Metered::new(vec![1u32, 2, 3, 4, 5]);
        let mut index = IndexCursor::new();
        let (_guard, seen) = held_hook();
        let mut credit = Credit::units(2);
        assert_eq!(
            table.retain(&mut index, &mut credit, |_| true),
            Walk::Yielded
        );
        assert_eq!(*seen.borrow(), vec![1, 2]);
        assert_eq!(credit.spent(), 2);
        assert_eq!(index.position(), 2);
    }

    #[cfg(feature = "test-hook")]
    #[test]
    fn hook_yielded_deque_retain_fires_only_the_paid_prefix() {
        let mut table = Metered::new(VecDeque::from([1u32, 2, 3, 4, 5]));
        let mut index = IndexCursor::new();
        let (_guard, seen) = held_hook();
        let mut credit = Credit::units(2);
        assert_eq!(
            table.retain(&mut index, &mut credit, |_| true),
            Walk::Yielded
        );
        assert_eq!(*seen.borrow(), vec![1, 2]);
        assert_eq!(credit.spent(), 2);
        assert_eq!(index.position(), 2);
    }

    #[test]
    fn vec_retain_finishes_on_one_unit_credits() {
        // The minimum-credit shape: fresh one-unit credits over many
        // passes must finish the retain, since every pass with a
        // positive credit either decides an element or pays toward the
        // owed move. Table [0, 1, 2, 3] keeping odds: 4 visits plus 2
        // moves at 2 units each is 8 units over exactly 8 passes.
        let mut table = Metered::new(vec![0u32, 1, 2, 3]);
        let mut index = IndexCursor::new();
        let mut total_spent = 0u64;
        let mut passes = 0u32;
        let mut trace = Vec::new();
        loop {
            passes += 1;
            assert!(passes <= 64, "one-unit passes must not starve: {trace:?}");
            let mut credit = Credit::units(1);
            let walk = table.retain(&mut index, &mut credit, |element| *element % 2 == 1);
            trace.push((walk, credit.spent()));
            total_spent += credit.spent();
            if walk == Walk::Completed {
                break;
            }
        }
        assert_eq!(passes, 8, "every pass spends its unit: {trace:?}");
        assert_eq!(total_spent, 8, "4 visits plus 2 moves at 2 units");
        let mut credit = Credit::units(8);
        let mut kept = Vec::new();
        assert_eq!(
            table.scan(&mut credit, |element| {
                kept.push(*element);
                Step::Continue
            }),
            Walk::Completed
        );
        assert_eq!(kept, vec![1, 3]);
    }

    #[test]
    fn deque_retain_finishes_on_one_unit_credits() {
        // The Vec twin over a deque: same shape, same exact totals.
        let mut table = Metered::new(VecDeque::from([0u32, 1, 2, 3]));
        let mut index = IndexCursor::new();
        let mut total_spent = 0u64;
        let mut passes = 0u32;
        let mut trace = Vec::new();
        loop {
            passes += 1;
            assert!(passes <= 64, "one-unit passes must not starve: {trace:?}");
            let mut credit = Credit::units(1);
            let walk = table.retain(&mut index, &mut credit, |element| *element % 2 == 1);
            trace.push((walk, credit.spent()));
            total_spent += credit.spent();
            if walk == Walk::Completed {
                break;
            }
        }
        assert_eq!(passes, 8, "every pass spends its unit: {trace:?}");
        assert_eq!(total_spent, 8, "4 visits plus 2 moves at 2 units");
        let mut credit = Credit::units(8);
        let mut kept = Vec::new();
        assert_eq!(
            table.scan(&mut credit, |element| {
                kept.push(*element);
                Step::Continue
            }),
            Walk::Completed
        );
        assert_eq!(kept, vec![1, 3]);
    }
}
