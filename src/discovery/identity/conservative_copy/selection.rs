//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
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
            .checked_add(conservative_pin_tree_bytes::<ProcessViewId, ()>(retired)?)?
            .checked_add(conservative_pin_tree_bytes::<ObjectKey, ()>(rejected)?)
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

/// Rust 1.101.0 alloc::collections::btree::node has B=6: eleven key/value
/// slots, twelve edges, and a 16-byte header on Linux x86-64. Every
/// non-root node keeps at least five keys after insert, remove, append
/// and clone (MIN_LEN), so n entries need at most 1+(n-1)/5 nodes; an
/// empty map allocates nothing. The node size is the full internal size,
/// applied to every node, so this dominates retained nodes. These actual
/// private key/value types have alignment <=8; other layouts refuse.
pub(in crate::discovery::identity) fn conservative_pin_tree_bytes<K, V>(
    entries: usize,
) -> Option<usize> {
    fn align8(bytes: usize) -> Option<usize> {
        bytes.checked_add(7).map(|value| value & !7)
    }
    if std::mem::align_of::<K>() > 8 || std::mem::align_of::<V>() > 8 {
        return None;
    }
    let node = 16usize
        .checked_add(align8(std::mem::size_of::<K>().checked_mul(11)?)?)?
        .checked_add(align8(std::mem::size_of::<V>().checked_mul(11)?)?)?
        .checked_add(12 * 8)?
        .checked_add(OWNED_ALLOCATION_PADDING)?;
    let nodes = if entries == 0 {
        0
    } else {
        1 + (entries - 1) / 5
    };
    nodes.checked_mul(node)
}

pub(super) fn bytes_for<T>(count: usize) -> Result<usize, GraphRefusal> {
    count
        .checked_mul(std::mem::size_of::<T>())
        .and_then(|bytes| bytes.checked_add(OWNED_ALLOCATION_PADDING))
        .ok_or(GraphRefusal::Overflow)
}

pub(super) fn tree<K, V>(count: usize) -> Result<usize, GraphRefusal> {
    conservative_pin_tree_bytes::<K, V>(count).ok_or(GraphRefusal::Overflow)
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
