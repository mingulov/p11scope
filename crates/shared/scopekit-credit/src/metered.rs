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
//! that no scan runs unmetered. Without the feature the fires compile
//! out and scans keep their exact current cost.
//!
//! Closure is by construction, not by review: the raw container lives
//! in the private [`inner`](self::inner) submodule behind an opaque
//! wrapper, and bare container values exist only there. Code out here
//! — including any new method on [`Metered`] — can neither name the
//! wrapper's field nor obtain a bare container to iterate, so
//! unmetered table iteration does not compile. [`Table`] carries no
//! raw-iteration method for the same reason: its whole-table methods
//! are paid loops returning [`Walk`], never iterators.

mod inner;

// Privacy probes, one cfg per probe (`tests/privacy_wall.rs`
// compiles the crate with each cfg and asserts the exact expected
// compile error). Declared to `unexpected_cfgs` in `build.rs`.
#[cfg(any(
    scopekit_probe_field,
    scopekit_probe_visits,
    scopekit_probe_drive,
    scopekit_probe_table
))]
mod probe;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::Hash;

use crate::Clock;
use crate::credit::{Credit, Exhausted};
use inner::Inner;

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
///
/// The trait carries no raw-iteration method: there is deliberately no
/// `scan_iter`, and the whole-table methods below are paid loops
/// returning [`Walk`], never iterators. An external crate trying to
/// iterate raw fails to compile (illustration only: the standing proof
/// is the `privacy_wall` harness, since rustdoc ignores error-code
/// labels):
///
/// ```compile_fail
/// use scopekit_credit::Table;
///
/// fn evil<C: Table>(table: &C) {
///     // ERROR: no method named `scan_iter` found for reference `&C`.
///     let _ = table.scan_iter();
/// }
/// ```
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
    /// Entry count, O(1) metadata, without charging.
    fn len_inner(&self) -> usize;
    /// Visit every entry in container order, pre-debiting one unit per
    /// entry. [`Walk::Yielded`] at the first refusal (entries past the
    /// spent unit are not visited), [`Walk::Stopped`] when the visitor
    /// stops early.
    fn paid_scan<'t, C: Clock>(
        &'t self,
        credit: &mut Credit<C>,
        visit: impl FnMut(Self::Item<'t>) -> Step,
    ) -> Walk;
    /// Visit and change every entry in container order, pre-debiting
    /// one unit per entry. Same yield/stop contract as [`Table::paid_scan`].
    fn paid_scan_mut<'t, C: Clock>(
        &'t mut self,
        credit: &mut Credit<C>,
        visit: impl FnMut(Self::ItemMut<'t>) -> Step,
    ) -> Walk;
}

/// A paced table over the container `C`: the container the table uses
/// today, unchanged, so the visiting order never changes.
///
/// Deliberately neither `Clone` nor entry-printing `Debug`: cloning or
/// formatting a table visits every entry, which is whole-table work and
/// therefore takes a credit. Diagnostics use the bounded `Debug` below
/// (entry count only, O(1) metadata); whole-table copies go through a
/// charged walk.
///
/// The wrapper field is private and the raw-iteration submodule is
/// unreachable, so an external crate cannot iterate unmetered
/// (illustration only: the standing proof is the `privacy_wall`
/// harness):
///
/// ```compile_fail
/// use scopekit_credit::Metered;
///
/// let table = Metered::new(vec![1u32]);
/// // ERROR: field `inner` of `Metered` is private.
/// let _ = table.inner;
/// ```
///
/// ```compile_fail
/// // ERROR: `metered` (and its `inner` submodule) is private to the crate.
/// use scopekit_credit::metered::inner;
/// ```
pub struct Metered<C> {
    inner: Inner<C>,
}

impl<C: Table> std::fmt::Debug for Metered<C> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("Metered")
            .field("len", &self.inner.len_inner())
            .finish_non_exhaustive()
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
        self.inner.len_inner()
    }

    /// Whether no entries are held, without charging.
    pub fn is_empty(&self) -> bool {
        self.inner.len_inner() == 0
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
        self.inner.first()
    }

    /// Removes and returns the first entry in key order, without
    /// charging.
    pub fn pop_first(&mut self) -> Option<(K, V)> {
        self.inner.pop_first()
    }

    /// Entry count, O(1) metadata, without charging.
    pub fn len(&self) -> usize {
        self.inner.len_inner()
    }

    /// Whether no entries are held, without charging.
    pub fn is_empty(&self) -> bool {
        self.inner.len_inner() == 0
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
        self.inner.len_inner()
    }

    /// Whether no elements are held, without charging.
    pub fn is_empty(&self) -> bool {
        self.inner.len_inner() == 0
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
        self.inner.len_inner()
    }

    /// Whether no elements are held, without charging.
    pub fn is_empty(&self) -> bool {
        self.inner.len_inner() == 0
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
        self.inner.len_inner()
    }

    /// Whether no elements are held, without charging.
    pub fn is_empty(&self) -> bool {
        self.inner.len_inner() == 0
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
        self.inner.first()
    }

    /// The last element, without charging.
    pub fn last(&self) -> Option<&T> {
        self.inner.last()
    }

    /// Element count, O(1) metadata, without charging.
    pub fn len(&self) -> usize {
        self.inner.len_inner()
    }

    /// Whether no elements are held, without charging.
    pub fn is_empty(&self) -> bool {
        self.inner.len_inner() == 0
    }
}

#[cfg(test)]
mod tests;
