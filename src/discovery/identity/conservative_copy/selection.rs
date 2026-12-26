//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/identity/conservative_copy.rs

use super::*;

pub(super) const TEXT_QUANTUM: usize = 4096;

/// Value construction only: none of these outcomes establish native or
/// semantic readiness, retirement, admission, or receipt authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GraphStep {
    Yielded,
    Advanced,
    Ready,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GraphRefusal {
    Storage(SemanticResourceRefusal),
    SourceChanged,
    Identity,
    Overflow,
    Cancelled,
}

/// Immutable original selection and its actual same-pool payment. Neither
/// equal cardinalities nor a reused Vec/tree allocation can resume a cursor.
#[derive(Debug)]
pub(crate) struct ConservativePinSelection {
    pub(super) retired: BTreeSet<ProcessViewId>,
    pub(super) rejected: BTreeSet<ObjectKey>,
    pub(super) identity: PinCopyCacheId,
    pub(super) storage: ResourceLease,
}

#[derive(Debug)]
pub(crate) struct ConservativePinSelectionRefusal {
    pub(super) retired: BTreeSet<ProcessViewId>,
    pub(super) rejected: BTreeSet<ObjectKey>,
    pub(super) storage: ResourceLease,
}

impl ConservativePinSelectionRefusal {
    /// O(1) owner return; disposal of these original trees remains explicit.
    pub(crate) fn into_originals(
        self,
    ) -> (BTreeSet<ProcessViewId>, BTreeSet<ObjectKey>, ResourceLease) {
        (self.retired, self.rejected, self.storage)
    }
}

impl ConservativePinSelection {
    pub(crate) fn storage_bound(retired: usize, rejected: usize) -> Option<usize> {
        std::mem::size_of::<Self>()
            .checked_add(memory_size::<ProcessViewId, ()>(retired)?)?
            .checked_add(memory_size::<ObjectKey, ()>(rejected)?)
    }

    pub(crate) fn from_reserved_originals(
        retired: BTreeSet<ProcessViewId>,
        rejected: BTreeSet<ObjectKey>,
        storage: ResourceLease,
        reserve: &SemanticResourceReserver,
    ) -> Result<Self, ConservativePinSelectionRefusal> {
        let required = Self::storage_bound(retired.len(), rejected.len());
        let identity = required
            .filter(|bytes| reserve.covers(&storage, *bytes))
            .and_then(|_| mint_pin_copy_cache_id(&NEXT_PIN_COPY_SELECTION));
        match identity {
            Some(identity) => Ok(Self {
                retired,
                rejected,
                identity,
                storage,
            }),
            None => Err(ConservativePinSelectionRefusal {
                retired,
                rejected,
                storage,
            }),
        }
    }

    pub(super) fn retires(&self, source: &PinnedObjects, view: ProcessViewId) -> bool {
        self.retired.contains(&view) && source.ownership.contains_key(&view)
    }

    pub(crate) fn retired(&self) -> &BTreeSet<ProcessViewId> {
        &self.retired
    }

    pub(crate) fn rejected(&self) -> &BTreeSet<ObjectKey> {
        &self.rejected
    }
}

pub(super) fn bytes_for<T>(count: usize) -> Result<usize, GraphRefusal> {
    count
        .checked_mul(std::mem::size_of::<T>())
        .and_then(|bytes| bytes.checked_add(OWNED_ALLOCATION_PADDING))
        .ok_or(GraphRefusal::Overflow)
}

pub(super) fn tree<K, V>(count: usize) -> Result<usize, GraphRefusal> {
    memory_size::<K, V>(count).ok_or(GraphRefusal::Overflow)
}

pub(super) fn add(total: &mut usize, bytes: usize) -> Result<(), GraphRefusal> {
    *total = total.checked_add(bytes).ok_or(GraphRefusal::Overflow)?;
    Ok(())
}

pub(super) fn text_bytes(text: &str) -> Result<usize, GraphRefusal> {
    text.len()
        .checked_add(OWNED_ALLOCATION_PADDING)
        .ok_or(GraphRefusal::Overflow)
}

pub(super) fn copy_text(target: &mut String, original: &str) -> bool {
    let start = target.len();
    let mut end = start.saturating_add(TEXT_QUANTUM).min(original.len());
    while !original.is_char_boundary(end) {
        end -= 1;
    }
    target.push_str(&original[start..end]);
    end == original.len()
}

pub(super) fn next_map<'a, K: Ord, V>(
    map: &'a BTreeMap<K, V>,
    after: Option<&K>,
) -> Option<(&'a K, &'a V)> {
    match after {
        Some(key) => map.range((Excluded(key), Unbounded)).next(),
        None => map.first_key_value(),
    }
}

pub(super) fn next_set<'a, K: Ord>(set: &'a BTreeSet<K>, after: Option<&K>) -> Option<&'a K> {
    match after {
        Some(key) => set.range((Excluded(key), Unbounded)).next(),
        None => set.first(),
    }
}
