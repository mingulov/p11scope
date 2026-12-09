//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/identity.rs

use super::*;
use std::ops::Bound::{Excluded, Unbounded};

const TEXT_QUANTUM: usize = 4096;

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
    retired: BTreeSet<ProcessViewId>,
    rejected: BTreeSet<ObjectKey>,
    identity: PinCopyCacheId,
    storage: ResourceLease,
}

#[derive(Debug)]
pub(crate) struct ConservativePinSelectionRefusal {
    retired: BTreeSet<ProcessViewId>,
    rejected: BTreeSet<ObjectKey>,
    storage: ResourceLease,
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

    fn retires(&self, source: &PinnedObjects, view: ProcessViewId) -> bool {
        self.retired.contains(&view) && source.ownership.contains_key(&view)
    }

    pub(crate) fn retired(&self) -> &BTreeSet<ProcessViewId> {
        &self.retired
    }

    pub(crate) fn rejected(&self) -> &BTreeSet<ObjectKey> {
        &self.rejected
    }
}

/// Rust 1.99.1 alloc::collections::btree::node has B=6: eleven key/value
/// slots, twelve edges, and a 16-byte header on Linux x86-64. Every
/// non-root node keeps at least five keys after insert, remove, append
/// and clone (MIN_LEN), so n entries need at most 1+(n-1)/5 nodes; an
/// empty map allocates nothing. The node size is the full internal size,
/// applied to every node, so this dominates retained nodes. These actual
/// private key/value types have alignment <=8; other layouts refuse.
pub(super) fn conservative_pin_tree_bytes<K, V>(entries: usize) -> Option<usize> {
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

fn bytes_for<T>(count: usize) -> Result<usize, GraphRefusal> {
    count
        .checked_mul(std::mem::size_of::<T>())
        .and_then(|bytes| bytes.checked_add(OWNED_ALLOCATION_PADDING))
        .ok_or(GraphRefusal::Overflow)
}

fn tree<K, V>(count: usize) -> Result<usize, GraphRefusal> {
    conservative_pin_tree_bytes::<K, V>(count).ok_or(GraphRefusal::Overflow)
}

fn add(total: &mut usize, bytes: usize) -> Result<(), GraphRefusal> {
    *total = total.checked_add(bytes).ok_or(GraphRefusal::Overflow)?;
    Ok(())
}

fn text_bytes(text: &str) -> Result<usize, GraphRefusal> {
    text.len()
        .checked_add(OWNED_ALLOCATION_PADDING)
        .ok_or(GraphRefusal::Overflow)
}

fn copy_text(target: &mut String, original: &str) -> bool {
    let start = target.len();
    let mut end = start.saturating_add(TEXT_QUANTUM).min(original.len());
    while !original.is_char_boundary(end) {
        end -= 1;
    }
    target.push_str(&original[start..end]);
    end == original.len()
}

fn next_map<'a, K: Ord, V>(map: &'a BTreeMap<K, V>, after: Option<&K>) -> Option<(&'a K, &'a V)> {
    match after {
        Some(key) => map.range((Excluded(key), Unbounded)).next(),
        None => map.first_key_value(),
    }
}

fn next_set<'a, K: Ord>(set: &'a BTreeSet<K>, after: Option<&K>) -> Option<&'a K> {
    match after {
        Some(key) => set.range((Excluded(key), Unbounded)).next(),
        None => set.first(),
    }
}

// At most two owned resume keys. During measurement each actual allocation
// is paid before its String is allocated. During construction the admitted
// whole-envelope lease covers these buffers. Field order refunds only after
// the owned String has been freed.
struct RawResume {
    raw: RawObjectInstance,
    storage: Option<ResourceLease>,
}

#[derive(Default)]
struct RawWalker {
    ended: bool,
    last: Option<RawResume>,
    incoming: Option<RawResume>,
}

impl RawWalker {
    fn after(&self) -> Option<&RawObjectInstance> {
        self.last.as_ref().map(|key| &key.raw)
    }

    /// One allocation or <=4096 bytes copied. `next` is borrowed directly
    /// from the fenced source at the successor of our paid original key.
    fn advance(
        &mut self,
        next: Option<&RawObjectInstance>,
        reserve: &SemanticResourceReserver,
        separately_paid: bool,
    ) -> Result<WalkStep, GraphRefusal> {
        if self.ended {
            return Ok(WalkStep::End);
        }
        let Some(next) = next else {
            self.ended = true;
            return Ok(WalkStep::End);
        };
        if self.incoming.is_none() {
            let storage = if separately_paid {
                Some(
                    reserve
                        .reserve(text_bytes(&next.path)?)
                        .map_err(GraphRefusal::Storage)?,
                )
            } else {
                None
            };
            self.incoming = Some(RawResume {
                raw: RawObjectInstance {
                    mount_namespace: next.mount_namespace,
                    key: next.key,
                    path: String::with_capacity(next.path.len()),
                    prearm: next.prearm,
                    pre_copy_up: next.pre_copy_up,
                },
                storage,
            });
            return Ok(WalkStep::Progress);
        }
        let incoming = self.incoming.as_mut().ok_or(GraphRefusal::Identity)?;
        if copy_text(&mut incoming.raw.path, &next.path) {
            // One old String leaf and its measurement lease die here.
            self.last = self.incoming.take();
            return Ok(WalkStep::Item);
        }
        Ok(WalkStep::Progress)
    }

    fn release_one(&mut self) -> bool {
        if self.incoming.take().is_some() {
            return false;
        }
        if self.last.take().is_some() {
            return false;
        }
        true
    }
}

#[derive(PartialEq, Eq)]
enum WalkStep {
    Progress,
    Item,
    End,
}

struct EntryCopy {
    id: PinnedObjectId,
    entry: Entry,
    field: u8,
}

impl EntryCopy {
    fn new(id: PinnedObjectId, old: &Entry) -> Self {
        Self {
            id,
            entry: Entry {
                raw: RawObjectInstance {
                    mount_namespace: old.raw.mount_namespace,
                    key: old.raw.key,
                    path: String::with_capacity(old.raw.path.len()),
                    prearm: old.raw.prearm,
                    pre_copy_up: old.raw.pre_copy_up,
                },
                mapping: old.mapping,
                fd_dev: old.fd_dev,
                file: old.file.clone(),
                pin: old.pin,
                mapped: old.mapped,
                path: String::new(),
                sha256: String::new(),
                build_id: old.build_id.as_ref().map(|_| String::new()),
                abi: old.abi,
                exports: old.exports.clone(),
                function_starts: old.function_starts.clone(),
                getter_present: old.getter_present,
                witness_fault: old.witness_fault,
                overlay: old.overlay,
                pre_copy_up: old.pre_copy_up,
                collapsed: old.collapsed,
                probed_maps_unproven: old.probed_maps_unproven,
                probed_maps_key: old.probed_maps_key,
                last_ok_ns: std::cell::Cell::new(old.last_ok_ns.get()),
                changed: std::cell::Cell::new(old.changed.get()),
                detected_ns: std::cell::Cell::new(old.detected_ns.get()),
            },
            field: 0,
        }
    }

    fn advance(&mut self, old: &Entry) -> bool {
        let (target, original) = match self.field {
            0 => (&mut self.entry.raw.path, old.raw.path.as_str()),
            1 => (&mut self.entry.path, old.path.as_str()),
            2 => (&mut self.entry.sha256, old.sha256.as_str()),
            3 => match (&mut self.entry.build_id, &old.build_id) {
                (Some(target), Some(original)) => (target, original.as_str()),
                _ => {
                    self.field = 4;
                    return false;
                }
            },
            _ => return true,
        };
        if target.capacity() < original.len() {
            // Exactly one known request; no repeated growth or hidden peak.
            target.reserve_exact(original.len());
            return false;
        }
        if copy_text(target, original) {
            self.field += 1;
        }
        false
    }
}

struct EntryReclaim {
    id: PinnedObjectId,
    raw: String,
    path: String,
    digest: String,
    build: Option<String>,
    file: Option<TableHandle>,
    exports: Option<Arc<[(String, u64)]>>,
    field: u8,
    drained: usize,
}

impl EntryReclaim {
    fn new(id: PinnedObjectId, entry: Entry) -> Self {
        Self {
            id,
            raw: entry.raw.path,
            path: entry.path,
            digest: entry.sha256,
            build: entry.build_id,
            file: Some(entry.file),
            exports: Some(entry.exports),
            field: 0,
            drained: 0,
        }
    }

    fn advance(&mut self, source: Option<&PinnedObjects>) -> Result<bool, GraphRefusal> {
        match self.field {
            0 => drop(std::mem::take(&mut self.raw)),
            1 => drop(std::mem::take(&mut self.path)),
            2 => drop(std::mem::take(&mut self.digest)),
            3 => drop(self.build.take()),
            4 => {
                let file = self.file.as_ref().ok_or(GraphRefusal::Identity)?;
                if !source
                    .and_then(|pins| pins.by_id.get(&self.id))
                    .is_some_and(|held| held.file.ptr_eq(file))
                {
                    // Pure reclamation cannot close the last descriptor.
                    // An inode, independently opened FD, or reference count
                    // does not prove a LIVE owner of this exact File share.
                    return Err(GraphRefusal::Identity);
                }
                drop(self.file.take());
            }
            5 => {
                let Some(exports) = self.exports.as_mut() else {
                    return Ok(true);
                };
                if source
                    .and_then(|pins| pins.by_id.get(&self.id))
                    .is_some_and(|held| Arc::ptr_eq(&held.exports, exports))
                {
                    // A borrowed LIVE actual alias proves this release
                    // cannot run the final payload/slice destructor.
                    drop(self.exports.take());
                } else {
                    let slice = Arc::get_mut(exports).ok_or(GraphRefusal::Identity)?;
                    if self.drained < slice.len() {
                        drop(std::mem::take(&mut slice[self.drained].0));
                        self.drained += 1;
                        return Ok(false);
                    }
                    // No callback, exposed Arc/element, or alias-creating
                    // operation between this exclusive recheck and transfer.
                    let slice = Arc::get_mut(exports).ok_or(GraphRefusal::Identity)?;
                    if self.drained != slice.len() {
                        return Err(GraphRefusal::Identity);
                    }
                    let exports = self.exports.take().ok_or(GraphRefusal::Identity)?;
                    // SAFETY: each String payload was mem::take+freed once;
                    // the remaining Strings have zero capacity and are valid.
                    // drained==len and get_mut just proved no other strong
                    // or Weak reference. Same allocation and slice metadata
                    // are consumed once, with no intervening observer.
                    unsafe {
                        deallocate_drained_unique_arc(exports);
                    }
                }
            }
            _ => return Ok(true),
        }
        self.field += 1;
        Ok(false)
    }

    /// Installed-mode step: every field behaves as `advance` except the
    /// file share, which moves into the handoff when no live alias holds
    /// this exact share, and the exports share, which drops our clone
    /// when a Session-held clone proves our drop cannot be last. A full
    /// handoff refuses with the pool's own storage refusal; the file share
    /// is never dropped here.
    fn advance_installed(
        &mut self,
        source: Option<&PinnedObjects>,
        handoff: &mut RetiredFileHandoff,
        reserve: &SemanticResourceReserver,
    ) -> Result<bool, GraphRefusal> {
        if self.field != 4 && self.field != 5 {
            return self.advance(source);
        }
        if self.field == 5 {
            if let Some(exports) = self.exports.as_ref() {
                let live_alias = source
                    .and_then(|pins| pins.by_id.get(&self.id))
                    .is_some_and(|held| Arc::ptr_eq(&held.exports, exports));
                if !live_alias && Arc::strong_count(exports) > 1 {
                    // A Session-held clone (Singles retains the entry
                    // through its terminal detach) proves our drop cannot
                    // be the last one. Release our share as one leaf
                    // instead of forgetting the graph. Even a race could
                    // only free one slice bounded by standard names.
                    drop(self.exports.take());
                    self.field += 1;
                    return Ok(false);
                }
            }
            return self.advance(source);
        }
        let file = self.file.as_ref().ok_or(GraphRefusal::Identity)?;
        if source
            .and_then(|pins| pins.by_id.get(&self.id))
            .is_some_and(|held| held.file.ptr_eq(file))
        {
            drop(self.file.take());
        } else {
            let file = self.file.as_ref().ok_or(GraphRefusal::Identity)?;
            handoff.push(file.arc()).map_err(|()| {
                reserve
                    .reserve(usize::MAX)
                    .err()
                    .map(GraphRefusal::Storage)
                    .unwrap_or(GraphRefusal::Identity)
            })?;
            drop(self.file.take());
        }
        self.field += 1;
        Ok(false)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    New,
    MeasureEntries,
    MeasureExports,
    MeasureClaims,
    MeasureRaws,
    MeasureOwnedRows,
    MeasureOwnedRaws,
    Admit,
    IndexClaims,
    IndexManifest,
    IndexRaws,
    Classify,
    Entries,
    RawMap,
    Ownership,
    RawOwnership,
    Refused,
    Rejected,
    ProvenCollision,
    Ambiguous,
    Published,
    Superseded,
    ApplyRejected,
    Publish,
    Ready,
    Rebinding,
    RebindAborted,
    Installed,
    Reclaim,
    Reclaimed,
}

#[derive(Clone, Copy)]
struct SourceFence {
    identity: PinCopyCacheId,
    revision: u64,
    copy_version: u64,
    changed: bool,
    selection: PinCopyCacheId,
}

impl SourceFence {
    fn new(
        source: &PinnedObjects,
        selection: &ConservativePinSelection,
    ) -> Result<Self, GraphRefusal> {
        if source.revision == u64::MAX || source.copy_version == u64::MAX {
            return Err(GraphRefusal::SourceChanged);
        }
        Ok(Self {
            identity: source.copy_source.ok_or(GraphRefusal::Identity)?,
            revision: source.revision,
            copy_version: source.copy_version,
            changed: source.changed.get(),
            selection: selection.identity,
        })
    }

    fn check(
        &self,
        source: &PinnedObjects,
        selection: &ConservativePinSelection,
    ) -> Result<(), GraphRefusal> {
        if source.copy_source != Some(self.identity) || selection.identity != self.selection {
            return Err(GraphRefusal::Identity);
        }
        if source.revision != self.revision
            || source.copy_version != self.copy_version
            || source.changed.get() != self.changed
            || source.revision == u64::MAX
            || source.copy_version == u64::MAX
        {
            return Err(GraphRefusal::SourceChanged);
        }
        Ok(())
    }
}

/// Payment for installed canonical pins: the install sink swaps the
/// cursor's output into the canonical and moves these leases here. They
/// stay charged while the canonical holds the installed output; dropping
/// them refunds only after the old canonical was reclaimed.
#[derive(Debug)]
pub(crate) struct InstalledPinsBacking {
    claim_backing: Option<ResourceLease>,
    backing: Option<ResourceLease>,
    header: Option<ResourceLease>,
}

/// Every output/scratch allocation stays with these leases through borrowed
/// Ready and bounded reclamation. There is deliberately no take/swap API.
pub(crate) struct PinnedConservativeCursor {
    phase: Phase,
    fence: Option<SourceFence>,
    required: Option<usize>,
    measured: usize,
    output: Option<PinnedObjects>,
    skipped: Vec<Skipped>,
    removed_ids: BTreeSet<PinnedObjectId>,
    retained_ids: BTreeSet<PinnedObjectId>,
    rejected_ids: BTreeSet<PinnedObjectId>,
    removed_raws: BTreeSet<RawObjectInstance>,
    retained_raws: BTreeSet<RawObjectInstance>,
    walker: RawWalker,
    raw_copy: Option<RawObjectInstance>,
    raw_action: bool,
    entry: Option<EntryCopy>,
    reclaim_entry: Option<EntryReclaim>,
    claims: Option<(ProcessViewId, ViewClaims)>,
    skipped_leaf: Option<Skipped>,
    last_id: Option<PinnedObjectId>,
    last_view: Option<ProcessViewId>,
    active_view: Option<ProcessViewId>,
    last_key: Option<ObjectKey>,
    last_refused: Option<(ProcessViewId, ObjectKey)>,
    bucket: u8,
    index: usize,
    retired_count: u64,
    reclaim_phase: u8,
    after_claim_reclaim: u8,
    rebind_owner: Option<PinCopyCacheId>,
    installed: Option<PinCopyCacheId>,
    // A growing pin prefix stays with the SAME old H1 backing payment.
    rebind_old_pins: Option<(ProcessViewId, std::vec::IntoIter<PinnedObjectId>)>,
    rebind_complete: bool,
    // Owners above are released BEFORE the actual extra payment below.
    claim_backing: Option<ResourceLease>,
    backing: Option<ResourceLease>,
    header: Option<ResourceLease>,
}

impl PinnedConservativeCursor {
    pub(crate) fn new() -> Self {
        Self {
            phase: Phase::New,
            fence: None,
            required: None,
            measured: 0,
            output: None,
            skipped: Vec::new(),
            removed_ids: BTreeSet::new(),
            retained_ids: BTreeSet::new(),
            rejected_ids: BTreeSet::new(),
            removed_raws: BTreeSet::new(),
            retained_raws: BTreeSet::new(),
            walker: RawWalker::default(),
            raw_copy: None,
            raw_action: false,
            entry: None,
            reclaim_entry: None,
            claims: None,
            skipped_leaf: None,
            last_id: None,
            last_view: None,
            active_view: None,
            last_key: None,
            last_refused: None,
            bucket: 0,
            index: 0,
            retired_count: 0,
            reclaim_phase: 0,
            after_claim_reclaim: 3,
            rebind_owner: None,
            installed: None,
            rebind_old_pins: None,
            rebind_complete: false,
            claim_backing: None,
            backing: None,
            header: None,
        }
    }

    pub(crate) fn pinned(&self) -> Option<&PinnedObjects> {
        // A completed bind keeps the Ready-style borrow while the loan is
        // outstanding; partial mid-bind claims stay hidden as before.
        (self.phase == Phase::Ready
            || (self.phase == Phase::Rebinding
                && self.rebind_complete
                && self.rebind_owner.is_some()))
        .then_some(self.output.as_ref())
        .flatten()
    }

    pub(crate) fn skipped(&self) -> Option<&[Skipped]> {
        (self.phase == Phase::Ready).then_some(self.skipped.as_slice())
    }

    /// The copy output while the rebind loan is outstanding. `Some` only
    /// in `Phase::Rebinding`: the graph's Plan/Facts read the loaned
    /// output through this, never through `pinned()`.
    pub(crate) fn loaned_output(&self) -> Option<&PinnedObjects> {
        (self.phase == Phase::Rebinding)
            .then_some(self.output.as_ref())
            .flatten()
    }

    /// Upper bound on retired files the installed reclaim must hand off:
    /// removed plus rejected entry ids. `Some` only in `Ready`/`Rebinding`.
    pub(crate) fn retired_entry_count(&self) -> Option<usize> {
        if !matches!(self.phase, Phase::Ready | Phase::Rebinding) {
            return None;
        }
        Some(
            self.removed_ids
                .len()
                .saturating_add(self.rejected_ids.len()),
        )
    }

    pub(crate) fn required_bytes(&self) -> Option<usize> {
        self.required
    }

    fn check_pool(
        &self,
        selection: &ConservativePinSelection,
        reserve: &SemanticResourceReserver,
    ) -> Result<(), GraphRefusal> {
        if !reserve.covers(&selection.storage, 0)
            || self
                .header
                .as_ref()
                .is_some_and(|lease| !reserve.covers(lease, 0))
            || self
                .backing
                .as_ref()
                .is_some_and(|lease| !reserve.covers(lease, 0))
            || self
                .claim_backing
                .as_ref()
                .is_some_and(|lease| !reserve.covers(lease, 0))
        {
            return Err(GraphRefusal::Identity);
        }
        Ok(())
    }

    fn keep_after_retirement(&self, id: PinnedObjectId) -> bool {
        !self.removed_ids.contains(&id) || self.retained_ids.contains(&id)
    }

    fn output_mut(&mut self) -> Result<&mut PinnedObjects, GraphRefusal> {
        self.output.as_mut().ok_or(GraphRefusal::Identity)
    }

    fn next_phase(&mut self, next: Phase) {
        self.phase = next;
        self.last_id = None;
        self.last_view = None;
        self.active_view = None;
        self.last_key = None;
        self.last_refused = None;
        self.index = 0;
        self.bucket = 0;
    }

    fn initial_bound(
        source: &PinnedObjects,
        selection: &ConservativePinSelection,
    ) -> Result<usize, GraphRefusal> {
        let mut total = std::mem::size_of::<Self>() + OWNED_ALLOCATION_PADDING;
        add(
            &mut total,
            tree::<PinnedObjectId, Entry>(source.by_id.len())?,
        )?;
        add(
            &mut total,
            tree::<RawObjectInstance, PinnedObjectId>(source.raw_to_id.len())?,
        )?;
        add(
            &mut total,
            tree::<ProcessViewId, ViewClaims>(source.ownership.len())?,
        )?;
        add(
            &mut total,
            tree::<ProcessViewId, ScanCustody>(source.raw_ownership.len())?,
        )?;
        let keys = source
            .ambiguous_keys
            .len()
            .checked_add(selection.rejected.len())
            .ok_or(GraphRefusal::Overflow)?;
        add(
            &mut total,
            tree::<(ProcessViewId, ObjectKey), ()>(source.refused_keys.len())?,
        )?;
        add(
            &mut total,
            tree::<ObjectKey, ()>(
                source
                    .rejected_keys
                    .len()
                    .checked_add(selection.rejected.len())
                    .ok_or(GraphRefusal::Overflow)?,
            )?,
        )?;
        add(
            &mut total,
            tree::<ObjectKey, ()>(source.proven_collision_keys.len())?,
        )?;
        add(&mut total, tree::<ObjectKey, ()>(keys)?)?;
        add(
            &mut total,
            tree::<ObjectKey, ()>(source.superseded_keys.len())?,
        )?;
        add(
            &mut total,
            tree::<ObjectKey, ()>(
                source
                    .ambiguity_published
                    .len()
                    .checked_add(keys)
                    .ok_or(GraphRefusal::Overflow)?,
            )?,
        )?;
        add(&mut total, bytes_for::<Skipped>(keys)?)?;
        add(
            &mut total,
            keys.checked_mul(
                AMBIGUOUS_SUBJECT.len() + AMBIGUOUS_REASON.len() + 2 * OWNED_ALLOCATION_PADDING,
            )
            .ok_or(GraphRefusal::Overflow)?,
        )?;
        // Removed/retained/rejected ID indexes, manifest raw aliases, and
        // paid raw resume/output scratch can coexist with the output.
        add(&mut total, tree::<PinnedObjectId, ()>(source.by_id.len())?)?;
        add(
            &mut total,
            tree::<PinnedObjectId, ()>(source.raw_to_id.len())?,
        )?;
        add(
            &mut total,
            tree::<RawObjectInstance, ()>(source.raw_to_id.len())?,
        )?;
        Ok(total)
    }

    fn advance_owned_measure(
        &mut self,
        source: &PinnedObjects,
        reserve: &SemanticResourceReserver,
    ) -> Result<(), GraphRefusal> {
        if let Some(view) = self.active_view {
            let originals = source
                .raw_ownership
                .get(&view)
                .ok_or(GraphRefusal::SourceChanged)?;
            let next = next_set(originals, self.walker.after());
            match self.walker.advance(next, reserve, true)? {
                WalkStep::Progress => {}
                WalkStep::Item => {
                    let raw = &self.walker.last.as_ref().ok_or(GraphRefusal::Identity)?.raw;
                    let bytes = text_bytes(&raw.path)?
                        .checked_mul(6)
                        .ok_or(GraphRefusal::Overflow)?;
                    add(&mut self.measured, bytes)?;
                }
                WalkStep::End => {
                    if self.walker.release_one() {
                        self.walker = RawWalker::default();
                        self.last_view = Some(view);
                        self.active_view = None;
                        self.phase = Phase::MeasureOwnedRows;
                    }
                }
            }
        } else {
            return Err(GraphRefusal::Identity);
        }
        Ok(())
    }

    fn advance_claim_index(
        &mut self,
        source: &PinnedObjects,
        selection: &ConservativePinSelection,
    ) -> Result<(), GraphRefusal> {
        if let Some(view) = self.active_view {
            let claims = source
                .ownership
                .get(&view)
                .ok_or(GraphRefusal::SourceChanged)?;
            if let Some(id) = claim_id(claims, self.bucket, self.index) {
                if selection.retires(source, view) {
                    self.removed_ids.insert(id);
                } else {
                    self.retained_ids.insert(id);
                }
                self.index += 1;
            } else if self.bucket < 2 {
                self.bucket += 1;
                self.index = 0;
            } else {
                self.last_view = Some(view);
                self.active_view = None;
                self.bucket = 0;
                self.index = 0;
            }
        } else if let Some((view, _)) = next_map(&source.ownership, self.last_view.as_ref()) {
            self.active_view = Some(*view);
            if selection.retires(source, *view) {
                self.retired_count = self
                    .retired_count
                    .checked_add(1)
                    .ok_or(GraphRefusal::Overflow)?;
            }
        } else {
            self.next_phase(Phase::IndexManifest);
        }
        Ok(())
    }

    fn advance_raw_index(
        &mut self,
        source: &PinnedObjects,
        selection: &ConservativePinSelection,
        reserve: &SemanticResourceReserver,
        manifest: bool,
    ) -> Result<(), GraphRefusal> {
        if !manifest && self.active_view.is_none() {
            if let Some((view, _)) = next_map(&source.raw_ownership, self.last_view.as_ref()) {
                self.active_view = Some(*view);
            } else {
                self.next_phase(Phase::Classify);
            }
            return Ok(());
        }
        if self.raw_action {
            let raw = self.walker.after().ok_or(GraphRefusal::Identity)?;
            if let Some(copy) = copy_raw(&mut self.raw_copy, raw) {
                if manifest
                    || !selection.retires(source, self.active_view.ok_or(GraphRefusal::Identity)?)
                {
                    self.retained_raws.insert(copy);
                } else {
                    self.removed_raws.insert(copy);
                }
                self.raw_action = false;
            }
            return Ok(());
        }
        let next = if manifest {
            next_map(&source.raw_to_id, self.walker.after()).map(|(raw, _)| raw)
        } else {
            next_set(
                source
                    .raw_ownership
                    .get(&self.active_view.ok_or(GraphRefusal::Identity)?)
                    .ok_or(GraphRefusal::SourceChanged)?,
                self.walker.after(),
            )
        };
        match self.walker.advance(next, reserve, false)? {
            WalkStep::Progress => {}
            WalkStep::Item => {
                let raw = self.walker.after().ok_or(GraphRefusal::Identity)?;
                if !manifest || raw.mount_namespace.is_none() {
                    if manifest {
                        let id = *source
                            .raw_to_id
                            .get(raw)
                            .ok_or(GraphRefusal::SourceChanged)?;
                        self.retained_ids.insert(id);
                    }
                    self.raw_action = true;
                }
            }
            WalkStep::End => {
                if self.walker.release_one() {
                    self.walker = RawWalker::default();
                    if manifest {
                        self.next_phase(Phase::IndexRaws);
                    } else {
                        self.last_view = self.active_view.take();
                    }
                }
            }
        }
        Ok(())
    }

    fn advance_raw_output(
        &mut self,
        source: &PinnedObjects,
        selection: &ConservativePinSelection,
        reserve: &SemanticResourceReserver,
        owned: bool,
    ) -> Result<(), GraphRefusal> {
        if owned && self.active_view.is_none() {
            if let Some((view, custody)) = next_map(&source.raw_ownership, self.last_view.as_ref())
            {
                // Every retired view's custody ends, claims or not (the
                // copy carries nothing: `remove_view_except` with an
                // empty keep), so a claimless retired set never rides
                // into the replay as fresh proof.
                if selection.retired().contains(view) {
                    self.last_view = Some(*view);
                } else {
                    self.active_view = Some(*view);
                    // The copy keeps the source set's generation tag:
                    // carry never becomes fresh through a copy.
                    let generation = custody.generation();
                    self.output_mut()?
                        .raw_ownership
                        .insert(*view, ScanCustody::empty(generation));
                }
            } else {
                // Refusal history replays before rejections: the
                // Refused phase copies every refused pair (retired
                // views' included — a refusal is key-level evidence
                // that later filings and pairings still consult),
                // then hands to Rejected.
                self.next_phase(Phase::Refused);
            }
            return Ok(());
        }
        if self.raw_action {
            let raw = self.walker.after().ok_or(GraphRefusal::Identity)?;
            if let Some(copy) = copy_raw(&mut self.raw_copy, raw) {
                if owned {
                    let view = self.active_view.ok_or(GraphRefusal::Identity)?;
                    self.output_mut()?
                        .raw_ownership
                        .get_mut(&view)
                        .ok_or(GraphRefusal::Identity)?
                        .copy_row(copy);
                } else {
                    let id = *source
                        .raw_to_id
                        .get(raw)
                        .ok_or(GraphRefusal::SourceChanged)?;
                    self.output_mut()?.raw_to_id.insert(copy, id);
                }
                self.raw_action = false;
            }
            return Ok(());
        }
        let next = if owned {
            next_set(
                source
                    .raw_ownership
                    .get(&self.active_view.ok_or(GraphRefusal::Identity)?)
                    .ok_or(GraphRefusal::SourceChanged)?,
                self.walker.after(),
            )
        } else {
            next_map(&source.raw_to_id, self.walker.after()).map(|(raw, _)| raw)
        };
        match self.walker.advance(next, reserve, false)? {
            WalkStep::Progress => {}
            WalkStep::Item => {
                let raw = self.walker.after().ok_or(GraphRefusal::Identity)?;
                let keep = if owned {
                    !selection.rejected.contains(&raw.key)
                } else {
                    let id = *source
                        .raw_to_id
                        .get(raw)
                        .ok_or(GraphRefusal::SourceChanged)?;
                    self.keep_after_retirement(id)
                        && !self.rejected_ids.contains(&id)
                        && !selection.rejected.contains(&raw.key)
                        && (!self.removed_raws.contains(raw) || self.retained_raws.contains(raw))
                };
                self.raw_action = keep;
            }
            WalkStep::End => {
                if self.walker.release_one() {
                    self.walker = RawWalker::default();
                    if owned {
                        self.last_view = self.active_view.take();
                    } else {
                        self.next_phase(Phase::Ownership);
                    }
                }
            }
        }
        Ok(())
    }

    fn advance_ownership(
        &mut self,
        source: &PinnedObjects,
        selection: &ConservativePinSelection,
    ) -> Result<(), GraphRefusal> {
        if let Some((view, copied)) = &mut self.claims {
            let original = source
                .ownership
                .get(view)
                .ok_or(GraphRefusal::SourceChanged)?;
            if let Some(id) = claim_id(original, self.bucket, self.index) {
                if !self.rejected_ids.contains(&id) {
                    match self.bucket {
                        0 => copied.tables.push(id),
                        1 => copied.targets.push(original.targets[self.index]),
                        _ => copied.pins.push(id),
                    }
                }
                self.index += 1;
            } else if self.bucket < 2 {
                self.bucket += 1;
                self.index = 0;
            } else {
                let (view, copied) = self.claims.take().ok_or(GraphRefusal::Identity)?;
                self.output_mut()?.ownership.insert(view, copied);
                self.last_view = Some(view);
                self.bucket = 0;
                self.index = 0;
            }
        } else if let Some((view, claims)) = next_map(&source.ownership, self.last_view.as_ref()) {
            if selection.retires(source, *view) {
                self.last_view = Some(*view);
            } else {
                self.claims = Some((
                    *view,
                    ViewClaims {
                        tables: Vec::with_capacity(claims.tables.len()),
                        targets: Vec::with_capacity(claims.targets.len()),
                        pins: Vec::with_capacity(claims.pins.len()),
                    },
                ));
            }
        } else {
            self.next_phase(Phase::RawOwnership);
        }
        Ok(())
    }

    fn advance_refused(&mut self, source: &PinnedObjects) -> Result<(), GraphRefusal> {
        if let Some(pair) = next_set(&source.refused_keys, self.last_refused.as_ref()).copied() {
            self.last_refused = Some(pair);
            self.output_mut()?.refused_keys.insert(pair);
        } else {
            self.next_phase(Phase::Rejected);
        }
        Ok(())
    }

    fn advance_sets(
        &mut self,
        source: &PinnedObjects,
        selection: &ConservativePinSelection,
    ) -> Result<(), GraphRefusal> {
        let original = match self.phase {
            Phase::Rejected => &source.rejected_keys,
            Phase::ProvenCollision => &source.proven_collision_keys,
            Phase::Ambiguous => &source.ambiguous_keys,
            Phase::Published => &source.ambiguity_published,
            Phase::Superseded => &source.superseded_keys,
            Phase::ApplyRejected => &selection.rejected,
            _ => return Err(GraphRefusal::Identity),
        };
        if let Some(key) = next_set(original, self.last_key.as_ref()).copied() {
            self.last_key = Some(key);
            match self.phase {
                Phase::Rejected | Phase::ApplyRejected => {
                    self.output_mut()?.rejected_keys.insert(key);
                }
                Phase::ProvenCollision => {
                    self.output_mut()?.proven_collision_keys.insert(key);
                }
                Phase::Ambiguous => {
                    self.output_mut()?.ambiguous_keys.insert(key);
                }
                Phase::Published => {
                    self.output_mut()?.ambiguity_published.insert(key);
                }
                Phase::Superseded => {
                    self.output_mut()?.superseded_keys.insert(key);
                }
                _ => return Err(GraphRefusal::Identity),
            }
            if self.phase == Phase::ApplyRejected && source.rejected_keys.contains(&key) {
                self.output_mut()?.ambiguous_keys.insert(key);
            }
        } else {
            self.next_phase(match self.phase {
                Phase::Rejected => Phase::ProvenCollision,
                Phase::ProvenCollision => Phase::Ambiguous,
                Phase::Ambiguous => Phase::Published,
                Phase::Published => Phase::Superseded,
                Phase::Superseded => Phase::ApplyRejected,
                _ => Phase::Publish,
            });
        }
        Ok(())
    }

    fn advance(
        &mut self,
        source: &PinnedObjects,
        selection: &ConservativePinSelection,
        reserve: &SemanticResourceReserver,
    ) -> Result<(), GraphRefusal> {
        match self.phase {
            Phase::New => {
                let fence = SourceFence::new(source, selection)?;
                let measured = Self::initial_bound(source, selection)?;
                let header = reserve
                    .reserve(std::mem::size_of::<Self>() + OWNED_ALLOCATION_PADDING)
                    .map_err(GraphRefusal::Storage)?;
                self.fence = Some(fence);
                self.header = Some(header);
                self.measured = measured;
                self.phase = Phase::MeasureEntries;
            }
            Phase::MeasureEntries => {
                if let Some((id, entry)) = next_map(&source.by_id, self.last_id.as_ref()) {
                    self.last_id = Some(*id);
                    for text in [&entry.raw.path, &entry.path, &entry.sha256] {
                        add(
                            &mut self.measured,
                            text.capacity()
                                .checked_add(OWNED_ALLOCATION_PADDING)
                                .ok_or(GraphRefusal::Overflow)?,
                        )?;
                    }
                    if let Some(text) = &entry.build_id {
                        add(
                            &mut self.measured,
                            text.capacity()
                                .checked_add(OWNED_ALLOCATION_PADDING)
                                .ok_or(GraphRefusal::Overflow)?,
                        )?;
                    }
                    // Shared backing can become uniquely owned during
                    // reclamation; keep its complete nested envelope paid.
                    add(
                        &mut self.measured,
                        bytes_for::<(String, u64)>(entry.exports.len())?,
                    )?;
                    add(
                        &mut self.measured,
                        bytes_for::<u64>(entry.function_starts.len())?,
                    )?;
                    self.index = 0;
                    self.phase = Phase::MeasureExports;
                } else {
                    self.next_phase(Phase::MeasureClaims);
                }
            }
            Phase::MeasureExports => {
                let old = source
                    .by_id
                    .get(&self.last_id.ok_or(GraphRefusal::Identity)?)
                    .ok_or(GraphRefusal::SourceChanged)?;
                if let Some((text, _)) = old.exports.get(self.index) {
                    add(
                        &mut self.measured,
                        text.capacity()
                            .checked_add(OWNED_ALLOCATION_PADDING)
                            .ok_or(GraphRefusal::Overflow)?,
                    )?;
                    self.index += 1;
                } else {
                    self.phase = Phase::MeasureEntries;
                }
            }
            Phase::MeasureClaims => {
                if let Some((view, claims)) = next_map(&source.ownership, self.last_view.as_ref()) {
                    self.last_view = Some(*view);
                    let count = claims
                        .tables
                        .len()
                        .checked_add(claims.targets.len())
                        .and_then(|sum| sum.checked_add(claims.pins.len()))
                        .ok_or(GraphRefusal::Overflow)?;
                    add(
                        &mut self.measured,
                        bytes_for::<PinnedObjectId>(claims.tables.capacity())?,
                    )?;
                    add(
                        &mut self.measured,
                        bytes_for::<(PinnedObjectId, u64)>(claims.targets.capacity())?,
                    )?;
                    add(
                        &mut self.measured,
                        bytes_for::<PinnedObjectId>(claims.pins.capacity())?,
                    )?;
                    add(
                        &mut self.measured,
                        tree::<PinnedObjectId, ()>(count)?
                            .checked_mul(2)
                            .ok_or(GraphRefusal::Overflow)?,
                    )?;
                } else {
                    self.next_phase(Phase::MeasureRaws);
                }
            }
            Phase::MeasureRaws => {
                let next = next_map(&source.raw_to_id, self.walker.after()).map(|(raw, _)| raw);
                match self.walker.advance(next, reserve, true)? {
                    WalkStep::Progress => {}
                    WalkStep::Item => {
                        let raw = &self.walker.last.as_ref().ok_or(GraphRefusal::Identity)?.raw;
                        let bytes = text_bytes(&raw.path)?
                            .checked_mul(6)
                            .ok_or(GraphRefusal::Overflow)?;
                        add(&mut self.measured, bytes)?;
                    }
                    WalkStep::End => {
                        if self.walker.release_one() {
                            self.walker = RawWalker::default();
                            self.next_phase(Phase::MeasureOwnedRows);
                        }
                    }
                }
            }
            Phase::MeasureOwnedRows => {
                if let Some((view, raws)) = next_map(&source.raw_ownership, self.last_view.as_ref())
                {
                    add(
                        &mut self.measured,
                        tree::<RawObjectInstance, ()>(raws.len())?
                            .checked_mul(3)
                            .ok_or(GraphRefusal::Overflow)?,
                    )?;
                    self.active_view = Some(*view);
                    self.phase = Phase::MeasureOwnedRaws;
                } else {
                    self.required = Some(self.measured);
                    self.next_phase(Phase::Admit);
                }
            }
            Phase::MeasureOwnedRaws => self.advance_owned_measure(source, reserve)?,
            Phase::Admit => {
                let required = self.required.ok_or(GraphRefusal::Identity)?;
                let header_bytes = std::mem::size_of::<Self>() + OWNED_ALLOCATION_PADDING;
                let backing = reserve
                    .reserve(
                        required
                            .checked_sub(header_bytes)
                            .ok_or(GraphRefusal::Overflow)?,
                    )
                    .map_err(GraphRefusal::Storage)?;
                self.backing = Some(backing);
                let mut output = PinnedObjects::empty();
                if output.copy_source.is_none() {
                    return Err(GraphRefusal::Identity);
                }
                output.next_id = source.next_id;
                output.overlay_uncertain = source.overlay_uncertain;
                output.changed.set(source.changed.get());
                output.revision = source.revision;
                output.copy_version = source.copy_version;
                self.output = Some(output);
                let skips = source
                    .ambiguous_keys
                    .len()
                    .checked_add(selection.rejected.len())
                    .ok_or(GraphRefusal::Overflow)?;
                self.skipped = Vec::with_capacity(skips);
                self.next_phase(Phase::IndexClaims);
            }
            Phase::IndexClaims => self.advance_claim_index(source, selection)?,
            Phase::IndexManifest => self.advance_raw_index(source, selection, reserve, true)?,
            Phase::IndexRaws => self.advance_raw_index(source, selection, reserve, false)?,
            Phase::Classify => {
                if let Some((id, entry)) = next_map(&source.by_id, self.last_id.as_ref()) {
                    self.last_id = Some(*id);
                    if self.keep_after_retirement(*id)
                        && selection.rejected.contains(&entry.raw.key)
                    {
                        self.rejected_ids.insert(*id);
                        self.output_mut()?.ambiguous_keys.insert(entry.raw.key);
                    }
                } else {
                    self.next_phase(Phase::Entries);
                }
            }
            Phase::Entries => {
                if let Some(copy) = &mut self.entry {
                    let original = source
                        .by_id
                        .get(&copy.id)
                        .ok_or(GraphRefusal::SourceChanged)?;
                    if copy.advance(original) {
                        let copy = self.entry.take().ok_or(GraphRefusal::Identity)?;
                        self.output_mut()?.by_id.insert(copy.id, copy.entry);
                    }
                } else if let Some((id, old)) = next_map(&source.by_id, self.last_id.as_ref()) {
                    self.last_id = Some(*id);
                    if self.keep_after_retirement(*id) && !self.rejected_ids.contains(id) {
                        self.entry = Some(EntryCopy::new(*id, old));
                    }
                } else {
                    self.next_phase(Phase::RawMap);
                }
            }
            Phase::RawMap => self.advance_raw_output(source, selection, reserve, false)?,
            Phase::Ownership => self.advance_ownership(source, selection)?,
            Phase::RawOwnership => self.advance_raw_output(source, selection, reserve, true)?,
            Phase::Refused => self.advance_refused(source)?,
            Phase::Rejected
            | Phase::ProvenCollision
            | Phase::Ambiguous
            | Phase::Published
            | Phase::Superseded
            | Phase::ApplyRejected => self.advance_sets(source, selection)?,
            Phase::Publish => {
                let next = next_set(
                    &self
                        .output
                        .as_ref()
                        .ok_or(GraphRefusal::Identity)?
                        .ambiguous_keys,
                    self.last_key.as_ref(),
                )
                .copied();
                if let Some(key) = next {
                    self.last_key = Some(key);
                    if self.output_mut()?.ambiguity_published.insert(key) {
                        self.skipped.push(ambiguous_identity_skip());
                    }
                } else {
                    let revision = source
                        .revision
                        .checked_add(self.retired_count)
                        .and_then(|rev| {
                            rev.checked_add(u64::try_from(selection.rejected.len()).ok()?)
                        })
                        .filter(|rev| *rev < u64::MAX)
                        .ok_or(GraphRefusal::SourceChanged)?;
                    self.output_mut()?.revision = revision;
                    self.phase = Phase::Ready;
                }
            }
            Phase::Ready => {}
            Phase::Rebinding
            | Phase::RebindAborted
            | Phase::Installed
            | Phase::Reclaim
            | Phase::Reclaimed => {
                return Err(GraphRefusal::Cancelled);
            }
        }
        Ok(())
    }

    /// Reclaims one leaf/node operation per credit. An unknown shared/Weak
    /// export owner refuses while retaining the paid original, then resumes
    /// with an actual live source alias or exclusive Arc::get_mut.
    pub(crate) fn reclaim(
        &mut self,
        source: Option<&PinnedObjects>,
        selection: &ConservativePinSelection,
        reserve: &SemanticResourceReserver,
        work: usize,
    ) -> Result<GraphStep, GraphRefusal> {
        if work == 0 {
            return Ok(GraphStep::Yielded);
        }
        if self.rebind_owner.is_some() || self.rebind_old_pins.is_some() {
            return Err(GraphRefusal::Identity);
        }
        self.check_pool(selection, reserve)?;
        if let Some(fence) = self.fence {
            if fence.selection != selection.identity {
                return Err(GraphRefusal::Identity);
            }
            if let Some(source) = source {
                fence.check(source, selection)?;
            }
        }
        if self.phase == Phase::Reclaimed {
            return Ok(GraphStep::Ready);
        }
        self.phase = Phase::Reclaim;
        for _ in 0..work {
            self.reclaim_one(source, None, reserve)?;
            if self.phase == Phase::Reclaimed {
                return Ok(GraphStep::Ready);
            }
        }
        Ok(GraphStep::Advanced)
    }

    /// O(1) install sink: swaps the Ready copy (or the Rebinding loaned
    /// output) into the canonical, records the installed identity, and
    /// moves the output payment into the returned backing. The cursor's
    /// output now holds the old canonical for `reclaim_installed`.
    pub(crate) fn install_ready(
        &mut self,
        canonical: &mut PinnedObjects,
    ) -> Result<InstalledPinsBacking, GraphRefusal> {
        match self.phase {
            Phase::Ready if self.rebind_owner.is_none() => {}
            Phase::Rebinding if self.rebind_owner.is_some() => {}
            Phase::RebindAborted | Phase::Reclaim | Phase::Reclaimed | Phase::Installed => {
                return Err(GraphRefusal::Cancelled);
            }
            _ => return Err(GraphRefusal::Identity),
        }
        let output = self.output.as_mut().ok_or(GraphRefusal::Identity)?;
        std::mem::swap(output, canonical);
        self.installed = Some(canonical.copy_source.ok_or(GraphRefusal::Identity)?);
        self.phase = Phase::Installed;
        Ok(InstalledPinsBacking {
            claim_backing: self.claim_backing.take(),
            backing: self.backing.take(),
            header: self.header.take(),
        })
    }

    /// Reclaims the old canonical (held in `output` since `install_ready`)
    /// against the live installed canonical: live-aliased files are
    /// released, absent files move into the handoff, never dropped.
    pub(crate) fn reclaim_installed(
        &mut self,
        live: &PinnedObjects,
        selection: &ConservativePinSelection,
        handoff: &mut RetiredFileHandoff,
        reserve: &SemanticResourceReserver,
        work: usize,
    ) -> Result<GraphStep, GraphRefusal> {
        if work == 0 {
            return Ok(GraphStep::Yielded);
        }
        if self.phase == Phase::Reclaimed {
            return Ok(GraphStep::Ready);
        }
        if self.phase != Phase::Installed
            || live.copy_source != self.installed
            || self.rebind_owner.is_some()
        {
            return Err(GraphRefusal::Identity);
        }
        self.check_pool(selection, reserve)?;
        for _ in 0..work {
            self.reclaim_one(Some(live), Some(&mut *handoff), reserve)?;
            if self.phase == Phase::Reclaimed {
                return Ok(GraphStep::Ready);
            }
        }
        Ok(GraphStep::Advanced)
    }

    fn reclaim_one(
        &mut self,
        source: Option<&PinnedObjects>,
        handoff: Option<&mut RetiredFileHandoff>,
        reserve: &SemanticResourceReserver,
    ) -> Result<(), GraphRefusal> {
        if let Some(entry) = &mut self.reclaim_entry {
            let done = match handoff {
                Some(handoff) => entry.advance_installed(source, handoff, reserve)?,
                None => entry.advance(source)?,
            };
            if done {
                self.reclaim_entry = None;
            }
            return Ok(());
        }
        if let Some(copy) = self.entry.take() {
            self.reclaim_entry = Some(EntryReclaim::new(copy.id, copy.entry));
            return Ok(());
        }
        match self.reclaim_phase {
            0 => {
                if !self.walker.release_one() {
                    return Ok(());
                }
                self.reclaim_phase += 1;
            }
            1 => {
                if self.raw_copy.take().is_some() {
                    return Ok(());
                }
                self.reclaim_phase += 1;
            }
            2 => {
                if let Some((_, claims)) = &mut self.claims {
                    if claims.tables.capacity() > 0 {
                        drop(std::mem::take(&mut claims.tables));
                    } else if claims.targets.capacity() > 0 {
                        drop(std::mem::take(&mut claims.targets));
                    } else if claims.pins.capacity() > 0 {
                        drop(std::mem::take(&mut claims.pins));
                    } else {
                        self.claims = None;
                    }
                    return Ok(());
                }
                self.reclaim_phase = self.after_claim_reclaim;
                self.after_claim_reclaim = 3;
            }
            3 => {
                if let Some((id, entry)) =
                    self.output.as_mut().and_then(|pins| pins.by_id.pop_first())
                {
                    self.reclaim_entry = Some(EntryReclaim::new(id, entry));
                } else {
                    if let Some(pins) = &mut self.output {
                        drop(std::mem::take(&mut pins.by_id));
                    }
                    self.reclaim_phase += 1;
                }
            }
            4 => {
                if let Some(pins) = &mut self.output {
                    if pins.raw_to_id.pop_first().is_some() {
                        return Ok(());
                    }
                    drop(std::mem::take(&mut pins.raw_to_id));
                }
                self.reclaim_phase += 1;
            }
            5 => {
                if self.claims.is_none()
                    && let Some(pair) = self
                        .output
                        .as_mut()
                        .and_then(|pins| pins.ownership.pop_first())
                {
                    self.claims = Some(pair);
                    self.reclaim_phase = 2;
                    // Return to ownership, rather than restart by-id/raws,
                    // after this row's three primitive Vec leaves.
                    self.after_claim_reclaim = 5;
                    return Ok(());
                }
                if let Some(pins) = &mut self.output {
                    drop(std::mem::take(&mut pins.ownership));
                }
                self.reclaim_phase += 1;
            }
            6 => {
                if let Some(pins) = &mut self.output
                    && let Some(view) = pins.raw_ownership.first_key_value().map(|(view, _)| *view)
                {
                    let raws = pins
                        .raw_ownership
                        .get_mut(&view)
                        .ok_or(GraphRefusal::Identity)?;
                    if raws.pop_first().is_none() {
                        // The inner set is now actually empty. Removing the
                        // outer node cannot hide another raw/String drop.
                        pins.raw_ownership.remove(&view);
                    }
                    return Ok(());
                }
                if let Some(pins) = &mut self.output {
                    drop(std::mem::take(&mut pins.raw_ownership));
                }
                self.reclaim_phase += 1;
            }
            7..=9 => {
                if let Some(pins) = &mut self.output {
                    let set = match self.reclaim_phase {
                        7 => &mut pins.rejected_keys,
                        8 => &mut pins.ambiguous_keys,
                        _ => &mut pins.ambiguity_published,
                    };
                    if set.pop_first().is_some() {
                        return Ok(());
                    }
                    drop(std::mem::take(set));
                }
                self.reclaim_phase += 1;
            }
            10..=12 => {
                let set = match self.reclaim_phase {
                    10 => &mut self.removed_ids,
                    11 => &mut self.retained_ids,
                    _ => &mut self.rejected_ids,
                };
                if set.pop_first().is_none() {
                    // len==0 can still retain a real root allocation.
                    drop(std::mem::take(set));
                    self.reclaim_phase += 1;
                }
            }
            13..=14 => {
                let set = if self.reclaim_phase == 13 {
                    &mut self.removed_raws
                } else {
                    &mut self.retained_raws
                };
                if set.pop_first().is_none() {
                    // len==0 can still retain a real root allocation.
                    drop(std::mem::take(set));
                    self.reclaim_phase += 1;
                }
            }
            15 => {
                if let Some(skip) = &mut self.skipped_leaf {
                    if skip.subject.capacity() > 0 {
                        drop(std::mem::take(&mut skip.subject));
                    } else if skip.reason.capacity() > 0 {
                        drop(std::mem::take(&mut skip.reason));
                    } else {
                        self.skipped_leaf = None;
                    }
                } else if let Some(skip) = self.skipped.pop() {
                    self.skipped_leaf = Some(skip);
                } else {
                    self.reclaim_phase += 1;
                }
            }
            16 => {
                drop(std::mem::take(&mut self.skipped));
                self.reclaim_phase += 1;
            }
            17 => {
                self.output = None;
                self.reclaim_phase += 1;
            }
            18 => {
                self.claim_backing = None;
                self.reclaim_phase += 1;
            }
            19 => {
                self.backing = None;
                self.reclaim_phase += 1;
            }
            _ => {
                self.header = None;
                self.phase = Phase::Reclaimed;
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn retained_reclaim_file_for_test(
        &self,
        id: PinnedObjectId,
    ) -> Option<(u8, Option<RawFd>)> {
        let entry = self.reclaim_entry.as_ref().filter(|entry| entry.id == id)?;
        Some((
            entry.field,
            entry.file.as_ref().map(|file| file.as_raw_fd()),
        ))
    }

    #[cfg(test)]
    pub(super) fn retained_exports_for_test(&self, id: PinnedObjectId) -> Option<&[(String, u64)]> {
        if let Some(entry) = &self.reclaim_entry
            && entry.id == id
        {
            return entry.exports.as_deref();
        }
        self.output
            .as_ref()?
            .by_id
            .get(&id)
            .map(|entry| entry.exports.as_ref())
    }

    #[cfg(test)]
    pub(super) fn installed_state_for_test(&self) -> (bool, bool) {
        (self.phase == Phase::Installed, self.rebind_owner.is_none())
    }

    #[cfg(test)]
    pub(super) fn installed_output_for_test(&self) -> Option<&PinnedObjects> {
        (self.phase == Phase::Installed)
            .then_some(self.output.as_ref())
            .flatten()
    }
}

/// Files-only retirement handoff: old-canonical files with no live alias
/// move here during installed reclaim instead of being dropped. The lane
/// closes them after the same Session's joined terminal detach via
/// `close_some`; chained graphs link through `prev`.
#[derive(Debug)]
pub(crate) struct RetiredFileHandoff {
    files: Vec<Arc<std::fs::File>>,
    pub(crate) prev: Option<Box<RetiredFileHandoff>>,
    lease: Option<ResourceLease>,
    reserved: usize,
}

impl RetiredFileHandoff {
    /// One boxed handoff plus an exact `files`-slot Vec, with padding.
    pub(crate) fn bytes(files: usize) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(OWNED_ALLOCATION_PADDING)
            .saturating_add(files.saturating_mul(std::mem::size_of::<Arc<std::fs::File>>()))
            .saturating_add(OWNED_ALLOCATION_PADDING)
    }

    /// One reservation covering the box and the exact-capacity Vec.
    pub(crate) fn reserve(
        files: usize,
        reserve: &SemanticResourceReserver,
    ) -> Result<Box<Self>, GraphRefusal> {
        let lease = reserve
            .reserve(Self::bytes(files))
            .map_err(GraphRefusal::Storage)?;
        Ok(Box::new(Self {
            files: Vec::with_capacity(files),
            prev: None,
            lease: Some(lease),
            reserved: files,
        }))
    }

    /// Drops at most `max` file shares, head first then the `prev` chain.
    /// Returns true only when every link is empty.
    pub(crate) fn close_some(&mut self, max: usize) -> bool {
        let head = self.files.len().min(max);
        self.files.drain(..head);
        let budget = max - head;
        if budget > 0
            && let Some(prev) = self.prev.as_mut()
        {
            prev.close_some(budget);
        }
        self.is_empty()
    }

    fn is_empty(&self) -> bool {
        self.files.is_empty() && self.prev.as_ref().is_none_or(|prev| prev.is_empty())
    }

    fn push(&mut self, file: &Arc<std::fs::File>) -> Result<(), ()> {
        if self.files.len() >= self.reserved {
            return Err(());
        }
        self.files.push(Arc::clone(file));
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn len_for_test(&self) -> usize {
        self.files.len()
    }
}

fn claim_id(claims: &ViewClaims, bucket: u8, index: usize) -> Option<PinnedObjectId> {
    match bucket {
        0 => claims.tables.get(index).copied(),
        1 => claims.targets.get(index).map(|(id, _)| *id),
        _ => claims.pins.get(index).copied(),
    }
}

fn copy_raw(
    copy: &mut Option<RawObjectInstance>,
    original: &RawObjectInstance,
) -> Option<RawObjectInstance> {
    if copy.is_none() {
        *copy = Some(RawObjectInstance {
            mount_namespace: original.mount_namespace,
            key: original.key,
            path: String::with_capacity(original.path.len()),
            prearm: original.prearm,
            pre_copy_up: original.pre_copy_up,
        });
        return None;
    }
    if copy_text(&mut copy.as_mut()?.path, &original.path) {
        copy.take()
    } else {
        None
    }
}

impl PinnedObjects {
    pub(crate) fn poll_conservative_copy(
        &self,
        cursor: &mut PinnedConservativeCursor,
        selection: &ConservativePinSelection,
        reserve: &SemanticResourceReserver,
        work: usize,
    ) -> Result<GraphStep, GraphRefusal> {
        if work == 0 {
            return Ok(GraphStep::Yielded);
        }
        cursor.check_pool(selection, reserve)?;
        if let Some(fence) = cursor.fence {
            fence.check(self, selection)?;
        } else {
            SourceFence::new(self, selection)?;
        }
        if matches!(
            cursor.phase,
            Phase::Rebinding | Phase::RebindAborted | Phase::Reclaim | Phase::Reclaimed
        ) {
            return Err(GraphRefusal::Cancelled);
        }
        for _ in 0..work {
            cursor.advance(self, selection, reserve)?;
            if cursor.phase == Phase::Ready {
                return Ok(GraphStep::Ready);
            }
        }
        Ok(GraphStep::Advanced)
    }
}

/// Deallocates the SAME unique slice allocation without an O(N) typed Drop
/// loop. Only the drained `(String,u64)` path above and resource-free test
/// probes may call this. No ManuallyDrop value is stored or exposed.
///
/// # Safety
/// Caller must immediately establish actual exclusive Arc::get_mut/noWeak,
/// drain ALL owned element resources (leaving valid bits), and transfer the
/// original Arc without callback/observer/alias exposure. This function
/// reconstructs exactly once with identical allocation, len, and Global.
pub(super) unsafe fn deallocate_drained_unique_arc<T>(original: Arc<[T]>) {
    use std::mem::ManuallyDrop;
    // ManuallyDrop<T> has identical layout AND bit validity to T:
    // https://doc.rust-lang.org/std/mem/struct.ManuallyDrop.html
    // Arc::from_raw permits equal-size/alignment retyping of the original
    // Global allocation; slice pointer cast retains the exact length:
    // https://doc.rust-lang.org/std/sync/struct.Arc.html#method.from_raw
    let raw = Arc::into_raw(original);
    let raw = raw as *const [ManuallyDrop<T>];
    // SAFETY: caller's unique original, same size/alignment/metadata/Global,
    // valid elements, resources already individually disposed, one recovery.
    drop(unsafe { Arc::from_raw(raw) });
}

const _: () = {
    use std::mem::{ManuallyDrop, align_of, needs_drop, size_of};
    assert!(needs_drop::<(String, u64)>());
    assert!(!needs_drop::<ManuallyDrop<(String, u64)>>());
    assert!(size_of::<(String, u64)>() == size_of::<ManuallyDrop<(String, u64)>>());
    assert!(align_of::<(String, u64)>() == align_of::<ManuallyDrop<(String, u64)>>());
};

pub(crate) use scanned_rebind::{
    InstalledModulesBacking, RetainedScannedInputs, ScannedInputMeasure, ScannedRebindCursor,
};

mod scanned_rebind {
    use super::*;
    use crate::discovery::scan::{ScannedEntry, ScannedInterface, ScannedTable};

    static NEXT_SCANNED_INPUT: AtomicU64 = AtomicU64::new(0);
    const MODULE_MISSING: &str = "module has no comparable pinned identity; it was not attached";
    const MODULE_ABI: &str = "module decoder ABI disagrees with its retained pinned identity; its tables were not attached";
    const ENTRY_MISSING: &str =
        " could not be reconciled to a comparable pinned object; entry was not attached";
    const ENTRY_ABI: &str = " has a different target ABI from its provider; entry was not attached";

    /// Original owned rows plus actual payment, not proof of valid backing,
    /// admission or pin identity. Only positive-work preflight may take it.
    pub(crate) struct RetainedScannedInputs {
        rows: Vec<ScannedModule>,
        identity: PinCopyCacheId,
        storage: ResourceLease,
    }

    pub(crate) struct ScannedInputRefusal {
        rows: Vec<ScannedModule>,
        storage: ResourceLease,
    }

    impl std::fmt::Debug for ScannedInputRefusal {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("ScannedInputRefusal")
                .field("rows", &self.rows.len())
                .finish_non_exhaustive()
        }
    }

    impl ScannedInputRefusal {
        pub(crate) fn into_originals(self) -> (Vec<ScannedModule>, ResourceLease) {
            (self.rows, self.storage)
        }
    }

    impl RetainedScannedInputs {
        pub(crate) fn from_reserved_originals(
            rows: Vec<ScannedModule>,
            storage: ResourceLease,
        ) -> Result<Self, ScannedInputRefusal> {
            match mint_pin_copy_cache_id(&NEXT_SCANNED_INPUT) {
                Some(identity) => Ok(Self {
                    rows,
                    identity,
                    storage,
                }),
                None => Err(ScannedInputRefusal { rows, storage }),
            }
        }

        pub(crate) fn into_originals(self) -> (Vec<ScannedModule>, ResourceLease) {
            (self.rows, self.storage)
        }

        #[cfg(test)]
        pub(crate) fn originals_for_test(&self) -> &[ScannedModule] {
            &self.rows
        }
        #[cfg(test)]
        pub(crate) fn original_capacity_for_test(&self) -> usize {
            self.rows.capacity()
        }
    }

    #[derive(Clone, Copy, Default)]
    struct Growth {
        tables: usize,
        targets: usize,
        pins: usize,
    }

    fn charge_text(text: &String) -> Result<usize, GraphRefusal> {
        text.capacity()
            .checked_add(OWNED_ALLOCATION_PADDING)
            .ok_or(GraphRefusal::Overflow)
    }

    fn charge_hint(hint: &std::path::Path) -> Result<usize, GraphRefusal> {
        use std::os::unix::ffi::OsStrExt as _;
        hint.as_os_str()
            .as_bytes()
            .len()
            .checked_add(OWNED_ALLOCATION_PADDING)
            .ok_or(GraphRefusal::Overflow)
    }

    fn normalization_bound(path: &str) -> Result<usize, GraphRefusal> {
        text_bytes(path)?
            .checked_add(bytes_for::<usize>(path.len() / 2 + 1)?)
            .ok_or(GraphRefusal::Overflow)
    }

    /// A Linux path-component cursor. Neither lookup nor measurement calls
    /// the allocating, whole-path ordinary normalization helper.
    struct Normalize {
        path: String,
        parents: Vec<usize>,
        start: usize,
        scan: usize,
        copying: Option<(usize, usize)>,
    }

    impl Normalize {
        fn new(original: &str) -> Option<Self> {
            if !original.starts_with('/') {
                return None;
            }
            let mut path = String::with_capacity(original.len());
            path.push('/');
            Some(Self {
                path,
                parents: Vec::with_capacity(original.len() / 2 + 1),
                start: 1,
                scan: 1,
                copying: None,
            })
        }

        fn advance(&mut self, original: &str) -> bool {
            if let Some((start, end)) = self.copying {
                let mut next = start.saturating_add(TEXT_QUANTUM).min(end);
                while !original.is_char_boundary(next) {
                    next -= 1;
                }
                self.path.push_str(&original[start..next]);
                if next == end {
                    self.copying = None;
                    self.start = end + 1;
                    self.scan = end + 1;
                } else {
                    self.copying = Some((next, end));
                }
                return false;
            }
            if self.start > original.len() {
                return true;
            }
            let stop = self.scan.saturating_add(TEXT_QUANTUM).min(original.len());
            let slash = original.as_bytes()[self.scan..stop]
                .iter()
                .position(|byte| *byte == b'/');
            let end = match slash {
                Some(offset) => self.scan + offset,
                None if stop < original.len() => {
                    self.scan = stop;
                    return false;
                }
                None => original.len(),
            };
            let component = &original[self.start..end];
            match component {
                "" | "." => {
                    self.start = end + 1;
                    self.scan = end + 1;
                }
                ".." => {
                    if let Some(parent) = self.parents.pop() {
                        self.path.truncate(parent);
                    }
                    self.start = end + 1;
                    self.scan = end + 1;
                }
                _ => {
                    self.parents.push(self.path.len());
                    if self.path.len() > 1 {
                        self.path.push('/');
                    }
                    self.copying = Some((self.start, end));
                }
            }
            false
        }

        fn reclaim_one(&mut self) -> bool {
            if self.path.capacity() != 0 {
                drop(std::mem::take(&mut self.path));
                return false;
            }
            if self.parents.capacity() != 0 {
                drop(std::mem::take(&mut self.parents));
                return false;
            }
            true
        }
    }

    struct SkipCopy {
        skip: Skipped,
        stage: u8,
        prefix_done: usize,
        suffix_done: usize,
    }
    impl SkipCopy {
        fn new() -> Self {
            Self {
                skip: Skipped {
                    subject: String::new(),
                    reason: String::new(),
                },
                stage: 0,
                prefix_done: 0,
                suffix_done: 0,
            }
        }
        fn advance(&mut self, subject: &str, prefix: &str, suffix: &str) -> bool {
            match self.stage {
                0 => {
                    self.skip.subject = String::with_capacity(subject.len());
                    self.stage = 1;
                }
                1 => {
                    if copy_text(&mut self.skip.subject, subject) {
                        self.stage = 2;
                    }
                }
                2 => {
                    self.skip.reason = String::with_capacity(prefix.len() + suffix.len());
                    self.stage = 3;
                }
                3 => {
                    let mut end = self
                        .prefix_done
                        .saturating_add(TEXT_QUANTUM)
                        .min(prefix.len());
                    while !prefix.is_char_boundary(end) {
                        end -= 1;
                    }
                    self.skip.reason.push_str(&prefix[self.prefix_done..end]);
                    self.prefix_done = end;
                    if end == prefix.len() {
                        self.stage = 4;
                    }
                }
                4 => {
                    let mut end = self
                        .suffix_done
                        .saturating_add(TEXT_QUANTUM)
                        .min(suffix.len());
                    while !suffix.is_char_boundary(end) {
                        end -= 1;
                    }
                    self.skip.reason.push_str(&suffix[self.suffix_done..end]);
                    self.suffix_done = end;
                    if end == suffix.len() {
                        self.stage = 5;
                    }
                }
                _ => return true,
            }
            false
        }
    }

    fn reclaim_skip(skip: &mut Skipped) -> bool {
        if skip.subject.capacity() != 0 {
            drop(std::mem::take(&mut skip.subject));
            false
        } else if skip.reason.capacity() != 0 {
            drop(std::mem::take(&mut skip.reason));
            false
        } else {
            true
        }
    }

    struct TableDrain {
        table: ScannedTable,
        stage: u8,
        skip: Option<Skipped>,
    }
    impl TableDrain {
        fn new(table: ScannedTable) -> Self {
            Self {
                table,
                stage: 0,
                skip: None,
            }
        }
        fn advance(&mut self) -> bool {
            match self.stage {
                0 => {
                    if let Some(entry) = self.table.entries.pop() {
                        drop(entry.object_path);
                    } else {
                        drop(std::mem::take(&mut self.table.entries));
                        self.stage = 1;
                    }
                }
                1 => {
                    drop(std::mem::take(&mut self.table.null_entries));
                    self.stage = 2;
                }
                2 => {
                    if let Some(skip) = &mut self.skip {
                        if reclaim_skip(skip) {
                            self.skip = None;
                        }
                    } else if let Some(skip) = self.table.unpinned.pop() {
                        self.skip = Some(skip);
                    } else {
                        drop(std::mem::take(&mut self.table.unpinned));
                        self.stage = 3;
                    }
                }
                _ => return true,
            }
            false
        }
    }

    struct ModuleDrain {
        module: ScannedModule,
        stage: u8,
        table: Option<TableDrain>,
        interface: Option<ScannedInterface>,
    }
    impl ModuleDrain {
        fn new(module: ScannedModule) -> Self {
            Self {
                module,
                stage: 0,
                table: None,
                interface: None,
            }
        }
        fn advance(&mut self) -> bool {
            match self.stage {
                0 => {
                    drop(std::mem::take(&mut self.module.path));
                    self.stage = 1;
                }
                1 => {
                    if self.module.exports.pop().is_none() {
                        drop(std::mem::take(&mut self.module.exports));
                        self.stage = 2;
                    }
                }
                2 => {
                    if let Some(table) = &mut self.table {
                        if table.advance() {
                            self.table = None;
                        }
                    } else if let Some(table) = self.module.tables.pop() {
                        self.table = Some(TableDrain::new(table));
                    } else {
                        drop(std::mem::take(&mut self.module.tables));
                        self.stage = 3;
                    }
                }
                3 => {
                    if let Some(interface) = &mut self.interface {
                        if interface.name_lossy.take().is_some() {
                            return false;
                        }
                        if interface.name_private.take().is_some() {
                            return false;
                        }
                        self.interface = None;
                    } else if let Some(interface) = self.module.interfaces.pop() {
                        self.interface = Some(interface);
                    } else {
                        drop(std::mem::take(&mut self.module.interfaces));
                        self.stage = 4;
                    }
                }
                _ => return true,
            }
            false
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum BindPhase {
        New,
        MeasureInput,
        MeasureViews,
        MeasurePin,
        MeasurePinExports,
        Admit,
        Reset,
        Grow,
        NextModule,
        ProviderStart,
        ProviderNormalize,
        ProviderResolve,
        ModuleSkip,
        DiscardModule,
        TableStart,
        MoveSkips,
        NextEntry,
        EntryNormalize,
        EntryResolve,
        EntrySkip,
        EntrySkipCopy,
        DropEntry,
        FinishTable,
        ClaimTables,
        ClaimModule,
        ClaimEntries,
        FinishModule,
        Ready,
        Installed,
        Reclaim,
        Reclaimed,
    }

    #[derive(Clone, Copy)]
    struct BindFence {
        candidate: PinCopyCacheId,
        input: PinCopyCacheId,
        revision: u64,
        version: u64,
        changed: bool,
    }

    /// Stateful input measurer over scanned rows: one field group or
    /// element per `step` credit. The rebind cursor drives it during
    /// measurement; the Engine's RawCopy phase drives it directly. Call
    /// `step` repeatedly for one module until it returns true, then move
    /// to the next module.
    pub(crate) struct ScannedInputMeasure {
        bytes: usize,
        extra: usize,
        max_skips: usize,
        growth: BTreeMap<ProcessViewId, Growth>,
        table: usize,
        item: usize,
        stage: u8,
    }

    impl ScannedInputMeasure {
        /// Seeds the retained-input envelope for a row Vec of `rows`
        /// capacity: the wrapper plus the exact backing array charge.
        pub(crate) fn new(rows: usize) -> Result<Self, GraphRefusal> {
            Ok(Self {
                bytes: std::mem::size_of::<RetainedScannedInputs>()
                    .checked_add(bytes_for::<ScannedModule>(rows)?)
                    .ok_or(GraphRefusal::Overflow)?,
                extra: 0,
                max_skips: 0,
                growth: BTreeMap::new(),
                table: 0,
                item: 0,
                stage: 0,
            })
        }

        fn empty() -> Self {
            Self {
                bytes: 0,
                extra: 0,
                max_skips: 0,
                growth: BTreeMap::new(),
                table: 0,
                item: 0,
                stage: 0,
            }
        }

        /// Measures one field group or element of `source`; true when
        /// this module is fully measured.
        pub(crate) fn step(&mut self, source: &ScannedModule) -> Result<bool, GraphRefusal> {
            match self.stage {
                0 => {
                    add(&mut self.bytes, charge_text(&source.path)?)?;
                    if let Some(hint) = source.module_hint.as_ref() {
                        add(&mut self.bytes, charge_hint(hint)?)?;
                    }
                    add(
                        &mut self.bytes,
                        bytes_for::<String>(source.exports.capacity())?,
                    )?;
                    add(
                        &mut self.bytes,
                        bytes_for::<ScannedTable>(source.tables.capacity())?,
                    )?;
                    add(
                        &mut self.bytes,
                        bytes_for::<ScannedInterface>(source.interfaces.capacity())?,
                    )?;
                    add(&mut self.extra, normalization_bound(&source.path)?)?;
                    add(
                        &mut self.extra,
                        bytes_for::<Vec<PinnedObjectId>>(source.tables.len())?,
                    )?;
                    // A learned module's skip names the finite
                    // learned-tables row instead of its path; cover
                    // the longer subject either way.
                    add(
                        &mut self.extra,
                        text_bytes(&source.path)?
                            .max(text_bytes(crate::render::LEARNED_SKIP_SUBJECT)?),
                    )?;
                    add(
                        &mut self.extra,
                        text_bytes(MODULE_ABI)?
                            .max(text_bytes(crate::render::LEARNED_TABLE_UNBOUND_REASON)?),
                    )?;
                    self.max_skips = self
                        .max_skips
                        .checked_add(1)
                        .ok_or(GraphRefusal::Overflow)?;
                    let growth = self.growth.entry(source.view).or_default();
                    growth.tables = growth
                        .tables
                        .checked_add(source.tables.len())
                        .ok_or(GraphRefusal::Overflow)?;
                    growth.pins = growth.pins.checked_add(1).ok_or(GraphRefusal::Overflow)?;
                    self.item = 0;
                    self.stage = 1;
                    Ok(false)
                }
                1 => {
                    if let Some(text) = source.exports.get(self.item) {
                        add(&mut self.bytes, charge_text(text)?)?;
                        self.item += 1;
                        Ok(false)
                    } else {
                        self.item = 0;
                        self.stage = 2;
                        Ok(false)
                    }
                }
                2 => {
                    if let Some(interface) = source.interfaces.get(self.item) {
                        if let Some(text) = &interface.name_lossy {
                            add(&mut self.bytes, charge_text(text)?)?;
                        }
                        if let Some(bytes) = &interface.name_private {
                            add(&mut self.bytes, bytes_for::<u8>(bytes.capacity())?)?;
                        }
                        self.item += 1;
                        Ok(false)
                    } else {
                        self.table = 0;
                        self.stage = 3;
                        Ok(false)
                    }
                }
                3 => {
                    if let Some(table) = source.tables.get(self.table) {
                        add(
                            &mut self.bytes,
                            bytes_for::<ScannedEntry>(table.entries.capacity())?,
                        )?;
                        add(
                            &mut self.bytes,
                            bytes_for::<&'static str>(table.null_entries.capacity())?,
                        )?;
                        add(
                            &mut self.bytes,
                            bytes_for::<Skipped>(table.unpinned.capacity())?,
                        )?;
                        add(
                            &mut self.extra,
                            bytes_for::<ScannedEntry>(table.entries.len())?,
                        )?;
                        add(
                            &mut self.extra,
                            bytes_for::<PinnedObjectId>(table.entries.len())?,
                        )?;
                        let skips = table
                            .unpinned
                            .len()
                            .checked_add(table.entries.len())
                            .ok_or(GraphRefusal::Overflow)?;
                        add(&mut self.extra, bytes_for::<Skipped>(skips)?)?;
                        self.max_skips = self
                            .max_skips
                            .checked_add(table.entries.len())
                            .ok_or(GraphRefusal::Overflow)?;
                        let growth = self
                            .growth
                            .get_mut(&source.view)
                            .ok_or(GraphRefusal::Identity)?;
                        growth.targets = growth
                            .targets
                            .checked_add(table.entries.len())
                            .ok_or(GraphRefusal::Overflow)?;
                        growth.pins = growth
                            .pins
                            .checked_add(table.entries.len())
                            .ok_or(GraphRefusal::Overflow)?;
                        self.item = 0;
                        self.stage = 4;
                        Ok(false)
                    } else {
                        self.table = 0;
                        self.item = 0;
                        self.stage = 0;
                        Ok(true)
                    }
                }
                4 => {
                    let table = source
                        .tables
                        .get(self.table)
                        .ok_or(GraphRefusal::Identity)?;
                    if let Some(entry) = table.entries.get(self.item) {
                        add(&mut self.bytes, charge_text(&entry.object_path)?)?;
                        add(&mut self.extra, normalization_bound(&entry.object_path)?)?;
                        // A learned entry's lost copy names the finite
                        // learned-tables row instead of the per-entry
                        // detail; cover the longer text either way.
                        let subject = text_bytes(entry.name)?
                            .max(text_bytes(crate::render::LEARNED_SKIP_SUBJECT)?);
                        let reason = text_bytes(&entry.object_path)?
                            .checked_add(
                                ENTRY_MISSING
                                    .len()
                                    .max(ENTRY_ABI.len())
                                    .max(UNVERIFIED_FORWARD_REFUSAL.len())
                                    .max(UNVERIFIED_INTERFACE_FORWARD_REFUSAL.len())
                                    .max(UNVERIFIED_INTERFACE_LIST_FORWARD_REFUSAL.len()),
                            )
                            .ok_or(GraphRefusal::Overflow)?
                            .max(text_bytes(crate::render::LEARNED_TABLE_UNBOUND_REASON)?);
                        let strings = subject.checked_add(reason).ok_or(GraphRefusal::Overflow)?;
                        add(
                            &mut self.extra,
                            strings.checked_mul(2).ok_or(GraphRefusal::Overflow)?,
                        )?;
                        self.item += 1;
                        Ok(false)
                    } else {
                        self.item = 0;
                        self.stage = 5;
                        Ok(false)
                    }
                }
                _ => {
                    let table = source
                        .tables
                        .get(self.table)
                        .ok_or(GraphRefusal::Identity)?;
                    if let Some(skip) = table.unpinned.get(self.item) {
                        add(&mut self.bytes, charge_text(&skip.subject)?)?;
                        add(&mut self.bytes, charge_text(&skip.reason)?)?;
                        self.item += 1;
                        Ok(false)
                    } else {
                        self.table += 1;
                        self.stage = 3;
                        Ok(false)
                    }
                }
            }
        }

        pub(crate) fn bytes(&self) -> usize {
            self.bytes
        }

        fn extra(&self) -> usize {
            self.extra
        }

        fn max_skips(&self) -> usize {
            self.max_skips
        }

        fn take_growth(&mut self) -> BTreeMap<ProcessViewId, Growth> {
            std::mem::take(&mut self.growth)
        }
    }

    /// Payment for installed canonical modules: moved out of the rebind
    /// cursor by the install sink, held while the canonical owns them.
    #[derive(Debug)]
    pub(crate) struct InstalledModulesBacking {
        input_storage: Option<ResourceLease>,
        output_storage: Option<ResourceLease>,
        header_storage: Option<ResourceLease>,
    }

    /// Owns the original iterator/suffix and every output/temporary request.
    /// No read-only view exists until all original binding and claims finish.
    pub(crate) struct ScannedRebindCursor {
        phase: BindPhase,
        fence: Option<BindFence>,
        cancelled: bool,
        taken: bool,
        completed: bool,
        input_required: Option<usize>,
        extra_required: Option<usize>,
        claim_required: Option<usize>,
        header_bytes: usize,
        input_bytes: usize,
        extra_bytes: usize,
        claim_bytes: usize,
        max_skips: usize,
        growth: BTreeMap<ProcessViewId, Growth>,
        input_measure: ScannedInputMeasure,
        module_pos: usize,
        table_pos: usize,
        item_pos: usize,
        last_view: Option<ProcessViewId>,
        last_pin: Option<PinnedObjectId>,
        bucket: u8,
        originals: Option<std::vec::IntoIter<ScannedModule>>,
        module: Option<ScannedModule>,
        object: Option<PinnedObjectId>,
        entries: Option<std::vec::IntoIter<ScannedEntry>>,
        old_skips: Option<std::vec::IntoIter<Skipped>>,
        old_skip_leaf: Option<Skipped>,
        entry: Option<ScannedEntry>,
        ids: Vec<PinnedObjectId>,
        verified: Vec<bool>,
        entry_objects: Vec<Vec<PinnedObjectId>>,
        forward_verified: Vec<Vec<bool>>,
        normalize: Option<Normalize>,
        normalized: Option<String>,
        skip_copy: Option<SkipCopy>,
        skip_primary: Option<Skipped>,
        skip_reason: &'static str,
        modules: Vec<ReconciledModule>,
        skipped: Vec<Skipped>,
        module_drain: Option<ModuleDrain>,
        reconciled_drain: Option<ReconciledDrain>,
        reclaim_stage: u8,
        // Original nested buffers can move into output rows; this payment
        // stays until ALL those owners, not merely the input Vec, die.
        input_storage: Option<ResourceLease>,
        output_storage: Option<ResourceLease>,
        header_storage: Option<ResourceLease>,
    }

    impl ScannedRebindCursor {
        pub(crate) fn new() -> Self {
            Self {
                phase: BindPhase::New,
                fence: None,
                cancelled: false,
                taken: false,
                completed: false,
                input_required: None,
                extra_required: None,
                claim_required: None,
                header_bytes: 0,
                input_bytes: 0,
                extra_bytes: 0,
                claim_bytes: 0,
                max_skips: 0,
                growth: BTreeMap::new(),
                input_measure: ScannedInputMeasure::empty(),
                module_pos: 0,
                table_pos: 0,
                item_pos: 0,
                last_view: None,
                last_pin: None,
                bucket: 0,
                originals: None,
                module: None,
                object: None,
                entries: None,
                old_skips: None,
                old_skip_leaf: None,
                entry: None,
                ids: Vec::new(),
                verified: Vec::new(),
                entry_objects: Vec::new(),
                forward_verified: Vec::new(),
                normalize: None,
                normalized: None,
                skip_copy: None,
                skip_primary: None,
                skip_reason: "",
                modules: Vec::new(),
                skipped: Vec::new(),
                module_drain: None,
                reconciled_drain: None,
                reclaim_stage: 0,
                input_storage: None,
                output_storage: None,
                header_storage: None,
            }
        }
        pub(crate) fn modules(&self) -> Option<&[ReconciledModule]> {
            (self.phase == BindPhase::Ready).then_some(self.modules.as_slice())
        }
        pub(crate) fn skipped(&self) -> Option<&[Skipped]> {
            (self.phase == BindPhase::Ready).then_some(self.skipped.as_slice())
        }
        pub(crate) fn required_bytes(&self) -> Option<usize> {
            self.extra_required
        }
        pub(crate) fn required_input_bytes(&self) -> Option<usize> {
            self.input_required
        }
        pub(crate) fn required_claim_bytes(&self) -> Option<usize> {
            self.claim_required
        }
        pub(crate) fn cancel(&mut self) {
            self.cancelled = true;
        }

        fn check_pool(&self, reserve: &SemanticResourceReserver) -> Result<(), GraphRefusal> {
            for lease in [
                &self.header_storage,
                &self.input_storage,
                &self.output_storage,
            ] {
                if lease
                    .as_ref()
                    .is_some_and(|lease| !reserve.covers(lease, 0))
                {
                    return Err(GraphRefusal::Identity);
                }
            }
            Ok(())
        }

        fn check_candidate(&self, pins: &PinnedConservativeCursor) -> Result<(), GraphRefusal> {
            let fence = self.fence.ok_or(GraphRefusal::Identity)?;
            let output = pins.output.as_ref().ok_or(GraphRefusal::Identity)?;
            if output.copy_source != Some(fence.candidate) {
                return Err(GraphRefusal::Identity);
            }
            if output.revision != fence.revision
                || output.copy_version != fence.version
                || output.changed.get() != fence.changed
            {
                return Err(GraphRefusal::SourceChanged);
            }
            if self.taken {
                if pins.rebind_owner != Some(fence.input) {
                    return Err(GraphRefusal::Identity);
                }
            } else if pins.phase != Phase::Ready || pins.rebind_owner.is_some() {
                return Err(GraphRefusal::Identity);
            }
            Ok(())
        }

        fn begin_measure(
            &mut self,
            pins: &PinnedConservativeCursor,
            input: &RetainedScannedInputs,
            reserve: &SemanticResourceReserver,
        ) -> Result<(), GraphRefusal> {
            if pins.phase != Phase::Ready
                || pins.rebind_owner.is_some()
                || pins.claim_backing.is_some()
                || !reserve.covers(&input.storage, 0)
                || pins
                    .header
                    .as_ref()
                    .is_none_or(|lease| !reserve.covers(lease, 0))
            {
                return Err(GraphRefusal::Identity);
            }
            let output = pins.output.as_ref().ok_or(GraphRefusal::Identity)?;
            if output.revision == u64::MAX
                || output
                    .copy_version
                    .checked_add(2)
                    .is_none_or(|version| version == u64::MAX)
            {
                return Err(GraphRefusal::SourceChanged);
            }
            let header_bytes = std::mem::size_of::<Self>()
                .checked_add(OWNED_ALLOCATION_PADDING)
                .and_then(|bytes| {
                    bytes.checked_add(tree::<ProcessViewId, Growth>(input.rows.len()).ok()?)
                })
                .ok_or(GraphRefusal::Overflow)?;
            let storage = reserve
                .reserve(header_bytes)
                .map_err(GraphRefusal::Storage)?;
            self.fence = Some(BindFence {
                candidate: output.copy_source.ok_or(GraphRefusal::Identity)?,
                input: input.identity,
                revision: output.revision,
                version: output.copy_version,
                changed: output.changed.get(),
            });
            self.header_storage = Some(storage);
            self.header_bytes = header_bytes;
            self.input_measure = ScannedInputMeasure::new(input.rows.capacity())?;
            self.extra_bytes = header_bytes
                .checked_add(bytes_for::<ReconciledModule>(input.rows.len())?)
                .ok_or(GraphRefusal::Overflow)?;
            self.claim_bytes = tree::<ProcessViewId, ViewClaims>(input.rows.len())?;
            self.phase = BindPhase::MeasureInput;
            Ok(())
        }

        fn measure(
            &mut self,
            pins: &PinnedObjects,
            input: &RetainedScannedInputs,
        ) -> Result<(), GraphRefusal> {
            match self.phase {
                BindPhase::MeasureInput => {
                    if let Some(module) = input.rows.get(self.module_pos) {
                        if self.input_measure.step(module)? {
                            self.module_pos += 1;
                        }
                    } else {
                        self.input_bytes = self.input_measure.bytes();
                        add(&mut self.extra_bytes, self.input_measure.extra())?;
                        self.max_skips = self.input_measure.max_skips();
                        self.growth = self.input_measure.take_growth();
                        add(&mut self.extra_bytes, bytes_for::<Skipped>(self.max_skips)?)?;
                        self.last_view = None;
                        self.phase = BindPhase::MeasureViews;
                    }
                }
                BindPhase::MeasureViews => {
                    if let Some((view, growth)) = next_map(&self.growth, self.last_view.as_ref()) {
                        self.last_view = Some(*view);
                        let old = pins.ownership.get(view);
                        let tables = old
                            .map_or(0, |old| old.tables.capacity())
                            .max(growth.tables);
                        let targets = old
                            .map_or(0, |old| old.targets.capacity())
                            .max(growth.targets);
                        let pin_count = old
                            .map_or(0, |old| old.pins.len())
                            .checked_add(growth.pins)
                            .ok_or(GraphRefusal::Overflow)?;
                        let pin_count = old.map_or(0, |old| old.pins.capacity()).max(pin_count);
                        add(&mut self.claim_bytes, bytes_for::<PinnedObjectId>(tables)?)?;
                        add(
                            &mut self.claim_bytes,
                            bytes_for::<(PinnedObjectId, u64)>(targets)?,
                        )?;
                        add(
                            &mut self.claim_bytes,
                            bytes_for::<PinnedObjectId>(pin_count)?,
                        )?;
                    } else {
                        self.last_pin = None;
                        self.phase = BindPhase::MeasurePin;
                    }
                }
                BindPhase::MeasurePin => {
                    if let Some((id, entry)) = next_map(&pins.by_id, self.last_pin.as_ref()) {
                        self.last_pin = Some(*id);
                        add(
                            &mut self.extra_bytes,
                            bytes_for::<(String, u64)>(entry.exports.len())?,
                        )?;
                        add(&mut self.extra_bytes, 2 * std::mem::size_of::<usize>())?;
                        self.item_pos = 0;
                        self.phase = BindPhase::MeasurePinExports;
                    } else {
                        self.input_required = Some(self.input_bytes);
                        self.claim_required = Some(self.claim_bytes);
                        self.extra_required = Some(
                            self.extra_bytes
                                .checked_add(self.claim_bytes)
                                .ok_or(GraphRefusal::Overflow)?,
                        );
                        self.phase = BindPhase::Admit;
                    }
                }
                BindPhase::MeasurePinExports => {
                    let entry = pins
                        .by_id
                        .get(&self.last_pin.ok_or(GraphRefusal::Identity)?)
                        .ok_or(GraphRefusal::Identity)?;
                    if let Some((text, _)) = entry.exports.get(self.item_pos) {
                        add(&mut self.extra_bytes, charge_text(text)?)?;
                        self.item_pos += 1;
                    } else {
                        self.phase = BindPhase::MeasurePin;
                    }
                }
                _ => return Err(GraphRefusal::Identity),
            }
            Ok(())
        }
    }

    impl ScannedRebindCursor {
        fn admit(
            &mut self,
            pins: &mut PinnedConservativeCursor,
            input: &mut Option<RetainedScannedInputs>,
            reserve: &SemanticResourceReserver,
        ) -> Result<(), GraphRefusal> {
            let original = input.as_ref().ok_or(GraphRefusal::Identity)?;
            if !reserve.covers(
                &original.storage,
                self.input_required.ok_or(GraphRefusal::Identity)?,
            ) {
                return Err(GraphRefusal::Identity);
            }
            let output_bytes = self
                .extra_bytes
                .checked_sub(self.header_bytes)
                .ok_or(GraphRefusal::Overflow)?;
            // Both reservations are local until ALL precharges succeed.
            // A second refusal refunds no live input/claim allocation.
            let output = reserve
                .reserve(output_bytes)
                .map_err(GraphRefusal::Storage)?;
            let claims = reserve
                .reserve(self.claim_required.ok_or(GraphRefusal::Identity)?)
                .map_err(GraphRefusal::Storage)?;
            let updated = self
                .fence
                .ok_or(GraphRefusal::Identity)?
                .version
                .checked_add(2)
                .filter(|version| *version < u64::MAX)
                .ok_or(GraphRefusal::SourceChanged)?;
            let original = input.take().ok_or(GraphRefusal::Identity)?;
            let capacity = original.rows.len();
            let identity = original.identity;
            self.originals = Some(original.rows.into_iter());
            self.input_storage = Some(original.storage);
            self.output_storage = Some(output);
            // The candidate, not this module cursor, owns payment for ALL
            // appended/reset-derived claim backing before the first write.
            pins.claim_backing = Some(claims);
            pins.rebind_owner = Some(identity);
            pins.rebind_complete = false;
            pins.phase = Phase::Rebinding;
            pins.output
                .as_mut()
                .ok_or(GraphRefusal::Identity)?
                .copy_version = updated;
            self.fence.as_mut().ok_or(GraphRefusal::Identity)?.version = updated;
            self.taken = true;
            self.modules = Vec::with_capacity(capacity);
            self.skipped = Vec::with_capacity(self.max_skips);
            self.last_view = None;
            self.phase = BindPhase::Reset;
            Ok(())
        }

        fn reset_one(&mut self, pins: &mut PinnedObjects) {
            if let Some((view, _)) = next_map(&pins.ownership, self.last_view.as_ref()) {
                let view = *view;
                if let Some(claims) = pins.ownership.get_mut(&view) {
                    // Both element types are Copy/no-drop. Capacity stays
                    // owned/paid; one original ownership row per credit.
                    claims.tables.clear();
                    claims.targets.clear();
                }
                self.last_view = Some(view);
            } else {
                self.last_view = None;
                self.bucket = 0;
                self.phase = BindPhase::Grow;
            }
        }

        fn grow_one(
            &mut self,
            pins: &mut PinnedObjects,
            old_prefix: &mut Option<(ProcessViewId, std::vec::IntoIter<PinnedObjectId>)>,
        ) -> Result<(), GraphRefusal> {
            if let Some((view, original)) = old_prefix.as_mut() {
                let view = *view;
                if let Some(id) = original.next() {
                    pins.ownership
                        .get_mut(&view)
                        .ok_or(GraphRefusal::Identity)?
                        .pins
                        .push(id);
                } else {
                    // Empty iterator: only its original scalar backing dies.
                    // It stayed H1-owned and base-paid throughout transfer.
                    drop(old_prefix.take());
                    self.last_view = Some(view);
                    self.bucket = 0;
                }
                return Ok(());
            }
            let Some((view, growth)) = next_map(&self.growth, self.last_view.as_ref()) else {
                self.phase = BindPhase::NextModule;
                return Ok(());
            };
            let view = *view;
            if let Some(old) = pins.ownership.get_mut(&view) {
                match self.bucket {
                    // These vectors were cleared one row at a time first;
                    // they carry no populated prefix into reserve_exact.
                    0 if old.tables.capacity() < growth.tables => {
                        old.tables.reserve_exact(growth.tables)
                    }
                    1 if old.targets.capacity() < growth.targets => {
                        old.targets.reserve_exact(growth.targets)
                    }
                    2 => {
                        let wanted = old
                            .pins
                            .len()
                            .checked_add(growth.pins)
                            .ok_or(GraphRefusal::Overflow)?;
                        if old.pins.capacity() < wanted {
                            let fresh = Vec::with_capacity(wanted);
                            let original = std::mem::replace(&mut old.pins, fresh);
                            *old_prefix = Some((view, original.into_iter()));
                            return Ok(());
                        }
                    }
                    _ => {}
                }
            }
            if self.bucket == 2 {
                self.last_view = Some(view);
                self.bucket = 0;
            } else {
                self.bucket += 1;
            }
            Ok(())
        }

        fn resolve_normalized(
            &mut self,
            pins: &PinnedObjects,
            key: ObjectKey,
        ) -> Result<Option<PinnedObjectId>, GraphRefusal> {
            let Some(path) = self.normalized.take() else {
                return Ok(None);
            };
            let module = self.module.as_ref().ok_or(GraphRefusal::Identity)?;
            let raw = RawObjectInstance {
                mount_namespace: Some(module.mount_namespace),
                key,
                path,
                prearm: false,
                // The proof marker exactly like
                // `RawObjectInstance::scanned`: the provider row
                // of a pre-copy-up module files pre, dependency
                // entries file plain.
                pre_copy_up: module.pre_copy_up.is_some() && key == module.key,
            };
            Ok(pins.raw_to_id.get(&raw).copied())
        }

        fn bind_one(
            &mut self,
            pins: &mut PinnedObjects,
            old_pin_prefix: &mut Option<(ProcessViewId, std::vec::IntoIter<PinnedObjectId>)>,
            authority: &ClaimAuthority,
        ) -> Result<(), GraphRefusal> {
            match self.phase {
                BindPhase::Reset => self.reset_one(pins),
                BindPhase::Grow => self.grow_one(pins, old_pin_prefix)?,
                BindPhase::NextModule => {
                    if let Some(module) = self
                        .originals
                        .as_mut()
                        .ok_or(GraphRefusal::Identity)?
                        .next()
                    {
                        self.module = Some(module);
                        self.object = None;
                        self.table_pos = 0;
                        self.item_pos = 0;
                        self.phase = BindPhase::ProviderStart;
                    } else {
                        self.completed = true;
                        self.phase = BindPhase::Ready;
                    }
                }
                BindPhase::ProviderStart => {
                    let original = &self.module.as_ref().ok_or(GraphRefusal::Identity)?.path;
                    self.normalize = Normalize::new(original);
                    if self.normalize.is_some() {
                        self.phase = BindPhase::ProviderNormalize;
                    } else {
                        self.skip_reason = MODULE_MISSING;
                        self.phase = BindPhase::ModuleSkip;
                    }
                }
                BindPhase::ProviderNormalize | BindPhase::EntryNormalize => {
                    let provider = self.phase == BindPhase::ProviderNormalize;
                    let original = if provider {
                        self.module.as_ref().map(|module| module.path.as_str())
                    } else {
                        self.entry.as_ref().map(|entry| entry.object_path.as_str())
                    }
                    .ok_or(GraphRefusal::Identity)?;
                    if self
                        .normalize
                        .as_mut()
                        .ok_or(GraphRefusal::Identity)?
                        .advance(original)
                    {
                        let mut normalized = self.normalize.take().ok_or(GraphRefusal::Identity)?;
                        self.normalized = Some(std::mem::take(&mut normalized.path));
                        // Only its primitive stack backing remains here.
                        drop(normalized);
                        self.phase = if provider {
                            BindPhase::ProviderResolve
                        } else {
                            BindPhase::EntryResolve
                        };
                    }
                }
                BindPhase::ProviderResolve => {
                    let key = self.module.as_ref().ok_or(GraphRefusal::Identity)?.key;
                    // A rejected module key never binds, even when its
                    // plain raw still resolves to the witness-kept
                    // pre-copy-up file: the key failed closed, so no
                    // identity under it is comparable. The
                    // collected-graph seal carries no engine pre-filter,
                    // so the choke refuses here for every sealed input,
                    // exactly like `bind_scanned_modules`.
                    if pins.rejects(key) {
                        drop(self.normalized.take());
                        self.skip_reason = MODULE_MISSING;
                        self.phase = BindPhase::ModuleSkip;
                        return Ok(());
                    }
                    match self.resolve_normalized(pins, key)? {
                        None => {
                            self.skip_reason = MODULE_MISSING;
                            self.phase = BindPhase::ModuleSkip;
                        }
                        Some(object) => {
                            let old = pins.by_id.get(&object).ok_or(GraphRefusal::SourceChanged)?;
                            let module = self.module.as_ref().ok_or(GraphRefusal::Identity)?;
                            if module.decoder_abi.is_some_and(|decoded| decoded != old.abi) {
                                self.skip_reason = MODULE_ABI;
                                self.phase = BindPhase::ModuleSkip;
                            } else {
                                self.object = Some(object);
                                self.entry_objects = Vec::with_capacity(module.tables.len());
                                self.forward_verified = Vec::with_capacity(module.tables.len());
                                self.table_pos = 0;
                                self.phase = BindPhase::TableStart;
                            }
                        }
                    }
                }
                BindPhase::ModuleSkip => {
                    if self.skip_copy.is_none() {
                        self.skip_copy = Some(SkipCopy::new());
                    } else {
                        // A run-persistent learned module that cannot
                        // bind names the finite learned-tables row: its
                        // path-carrying skip would collapse to the
                        // generic discovery row and hide which capture
                        // input lost its tables. Same row as
                        // `learned_table_unbound_skip`, copied bounded.
                        let learned = self.module.as_ref().is_some_and(|module| {
                            module.view == crate::discovery::engine::Engine::RUN_LEARNED_VIEW_ID
                        });
                        let done = if learned {
                            self.skip_copy
                                .as_mut()
                                .ok_or(GraphRefusal::Identity)?
                                .advance(
                                    crate::render::LEARNED_SKIP_SUBJECT,
                                    crate::render::LEARNED_TABLE_UNBOUND_REASON,
                                    "",
                                )
                        } else {
                            let subject = &self.module.as_ref().ok_or(GraphRefusal::Identity)?.path;
                            self.skip_copy
                                .as_mut()
                                .ok_or(GraphRefusal::Identity)?
                                .advance(subject, "", self.skip_reason)
                        };
                        if done {
                            let skip = self.skip_copy.take().ok_or(GraphRefusal::Identity)?.skip;
                            self.skipped.push(skip);
                            let module = self.module.take().ok_or(GraphRefusal::Identity)?;
                            self.module_drain = Some(ModuleDrain::new(module));
                            self.phase = BindPhase::DiscardModule;
                        }
                    }
                }
                BindPhase::DiscardModule => {
                    if self
                        .module_drain
                        .as_mut()
                        .ok_or(GraphRefusal::Identity)?
                        .advance()
                    {
                        self.module_drain = None;
                        self.phase = BindPhase::NextModule;
                    }
                }
                BindPhase::TableStart => {
                    let module = self.module.as_mut().ok_or(GraphRefusal::Identity)?;
                    if let Some(table) = module.tables.get_mut(self.table_pos) {
                        let count = table.entries.len();
                        self.entries = Some(std::mem::take(&mut table.entries).into_iter());
                        table.entries = Vec::with_capacity(count);
                        self.ids = Vec::with_capacity(count);
                        self.verified = Vec::with_capacity(count);
                        let wanted = table
                            .unpinned
                            .len()
                            .checked_add(count)
                            .ok_or(GraphRefusal::Overflow)?;
                        if table.unpinned.capacity() < wanted {
                            let fresh = Vec::with_capacity(wanted);
                            let original = std::mem::replace(&mut table.unpinned, fresh);
                            self.old_skips = Some(original.into_iter());
                            self.phase = BindPhase::MoveSkips;
                        } else {
                            self.phase = BindPhase::NextEntry;
                        }
                    } else {
                        self.table_pos = 0;
                        self.phase = BindPhase::ClaimTables;
                    }
                }
                BindPhase::MoveSkips => {
                    let original = self.old_skips.as_mut().ok_or(GraphRefusal::Identity)?;
                    if let Some(skip) = original.next() {
                        self.module
                            .as_mut()
                            .and_then(|module| module.tables.get_mut(self.table_pos))
                            .ok_or(GraphRefusal::Identity)?
                            .unpinned
                            .push(skip);
                    } else {
                        // Every original record has moved; dropping this
                        // empty iterator frees only the old Vec allocation.
                        drop(self.old_skips.take());
                        self.phase = BindPhase::NextEntry;
                    }
                }
                BindPhase::NextEntry => {
                    if let Some(entry) = self.entries.as_mut().ok_or(GraphRefusal::Identity)?.next()
                    {
                        self.normalize = Normalize::new(&entry.object_path);
                        self.entry = Some(entry);
                        self.phase = if self.normalize.is_some() {
                            BindPhase::EntryNormalize
                        } else {
                            BindPhase::EntryResolve
                        };
                    } else {
                        self.phase = BindPhase::FinishTable;
                    }
                }
                BindPhase::EntryResolve => {
                    let key = self.entry.as_ref().ok_or(GraphRefusal::Identity)?.object;
                    let module_key = self.module.as_ref().ok_or(GraphRefusal::Identity)?.key;
                    // A rejected dependency key never binds, even when
                    // its plain raw still resolves to the witness-kept
                    // pre-copy-up file: binding it would credit calls at
                    // the unproven file's offsets under the kept file's
                    // name. Same-file entries are exempt: a rejected
                    // module key drops the whole module above.
                    if key != module_key && pins.rejects(key) {
                        drop(self.normalized.take());
                        self.skip_reason = ENTRY_MISSING;
                        self.phase = BindPhase::EntrySkip;
                        return Ok(());
                    }
                    let candidate = self.resolve_normalized(pins, key)?;
                    let provider = self.object.ok_or(GraphRefusal::Identity)?;
                    let compatible = candidate.is_some_and(|target| {
                        matches!((pins.abi_for(target), pins.abi_for(provider)),
                            (Some(target), Some(provider)) if target == provider)
                    });
                    if compatible {
                        let id = candidate.ok_or(GraphRefusal::Identity)?;
                        // Same forward check as `bind_scanned_modules`:
                        // a cross-object getter forward must resolve
                        // by name in the pinned target's own exports.
                        let entry = self.entry.as_ref().ok_or(GraphRefusal::Identity)?;
                        if entry.object != module_key
                            && forwardable_getter(entry.name)
                            && !forwarded_bootstrap_verified(entry, &pins.exports_for(id))
                        {
                            self.skip_reason = unverified_forward_refusal(entry.name);
                            self.phase = BindPhase::EntrySkip;
                            return Ok(());
                        }
                        // The same per-entry forward proof as
                        // `bind_scanned_modules`: the
                        // standard-layout core exempts only
                        // forwards this check proved.
                        let verified = entry.object != module_key
                            && forwarded_bootstrap_verified(entry, &pins.exports_for(id));
                        self.ids.push(id);
                        self.verified.push(verified);
                        let entry = self.entry.take().ok_or(GraphRefusal::Identity)?;
                        self.module
                            .as_mut()
                            .and_then(|module| module.tables.get_mut(self.table_pos))
                            .ok_or(GraphRefusal::Identity)?
                            .entries
                            .push(entry);
                        self.phase = BindPhase::NextEntry;
                    } else {
                        self.skip_reason = if candidate.is_some() {
                            ENTRY_ABI
                        } else {
                            ENTRY_MISSING
                        };
                        self.phase = BindPhase::EntrySkip;
                    }
                }
                BindPhase::EntrySkip => {
                    if self.skip_copy.is_none() {
                        self.skip_copy = Some(SkipCopy::new());
                    } else {
                        let entry = self.entry.as_ref().ok_or(GraphRefusal::Identity)?;
                        if self
                            .skip_copy
                            .as_mut()
                            .ok_or(GraphRefusal::Identity)?
                            .advance(entry.name, &entry.object_path, self.skip_reason)
                        {
                            self.skip_primary =
                                Some(self.skip_copy.take().ok_or(GraphRefusal::Identity)?.skip);
                            self.phase = BindPhase::EntrySkipCopy;
                        }
                    }
                }
                BindPhase::EntrySkipCopy => {
                    if self.skip_copy.is_none() {
                        self.skip_copy = Some(SkipCopy::new());
                    } else {
                        // The table keeps the per-entry detail for its
                        // local consumers; the lost stream names the
                        // learned capture input for a run-persistent
                        // learned module, exactly like
                        // `bind_scanned_modules`.
                        let learned = self.module.as_ref().is_some_and(|module| {
                            module.view == crate::discovery::engine::Engine::RUN_LEARNED_VIEW_ID
                        });
                        let done = if learned {
                            self.skip_copy
                                .as_mut()
                                .ok_or(GraphRefusal::Identity)?
                                .advance(
                                    crate::render::LEARNED_SKIP_SUBJECT,
                                    crate::render::LEARNED_TABLE_UNBOUND_REASON,
                                    "",
                                )
                        } else {
                            let skip = self.skip_primary.as_ref().ok_or(GraphRefusal::Identity)?;
                            self.skip_copy
                                .as_mut()
                                .ok_or(GraphRefusal::Identity)?
                                .advance(&skip.subject, &skip.reason, "")
                        };
                        if done {
                            let copy = self.skip_copy.take().ok_or(GraphRefusal::Identity)?.skip;
                            let primary = self.skip_primary.take().ok_or(GraphRefusal::Identity)?;
                            self.module
                                .as_mut()
                                .and_then(|module| module.tables.get_mut(self.table_pos))
                                .ok_or(GraphRefusal::Identity)?
                                .unpinned
                                .push(primary);
                            self.skipped.push(copy);
                            self.phase = BindPhase::DropEntry;
                        }
                    }
                }
                BindPhase::DropEntry => {
                    drop(self.entry.take());
                    self.phase = BindPhase::NextEntry;
                }
                BindPhase::FinishTable => {
                    if self
                        .entries
                        .as_ref()
                        .is_some_and(|entries| !entries.as_slice().is_empty())
                    {
                        return Err(GraphRefusal::Identity);
                    }
                    drop(self.entries.take());
                    self.entry_objects.push(std::mem::take(&mut self.ids));
                    self.forward_verified
                        .push(std::mem::take(&mut self.verified));
                    self.table_pos += 1;
                    self.phase = BindPhase::TableStart;
                }
                BindPhase::ClaimTables => {
                    let module = self.module.as_ref().ok_or(GraphRefusal::Identity)?;
                    if !authority.authorizes(module.view) {
                        // A denied (carried) row reconciles without
                        // filing: walk the tables exactly as the filing
                        // arms would, one per credit, so the bounded
                        // per-credit work is unchanged.
                        if self.table_pos < module.tables.len() {
                            self.table_pos += 1;
                        } else {
                            self.phase = BindPhase::ClaimModule;
                        }
                        return Ok(());
                    }
                    let growth = self
                        .growth
                        .get(&module.view)
                        .ok_or(GraphRefusal::Identity)?;
                    match pins.ownership.entry(module.view) {
                        std::collections::btree_map::Entry::Vacant(slot) => {
                            slot.insert(ViewClaims {
                                tables: Vec::with_capacity(growth.tables),
                                targets: Vec::with_capacity(growth.targets),
                                pins: Vec::with_capacity(growth.pins),
                            });
                        }
                        std::collections::btree_map::Entry::Occupied(mut slot)
                            if self.table_pos < module.tables.len() =>
                        {
                            slot.get_mut()
                                .tables
                                .push(self.object.ok_or(GraphRefusal::Identity)?);
                            self.table_pos += 1;
                        }
                        std::collections::btree_map::Entry::Occupied(_) => {
                            self.phase = BindPhase::ClaimModule;
                        }
                    }
                }
                BindPhase::ClaimModule => {
                    let view = self.module.as_ref().ok_or(GraphRefusal::Identity)?.view;
                    // A denied row files nothing (its ownership entry was
                    // never created); traversal still advances below.
                    if authority.authorizes(view) {
                        pins.ownership
                            .get_mut(&view)
                            .ok_or(GraphRefusal::Identity)?
                            .pins
                            .push(self.object.ok_or(GraphRefusal::Identity)?);
                    }
                    self.table_pos = 0;
                    self.item_pos = 0;
                    self.phase = BindPhase::ClaimEntries;
                }
                BindPhase::ClaimEntries => {
                    let module = self.module.as_ref().ok_or(GraphRefusal::Identity)?;
                    if let Some(table) = module.tables.get(self.table_pos) {
                        if let Some(entry) = table.entries.get(self.item_pos) {
                            let id = *self
                                .entry_objects
                                .get(self.table_pos)
                                .and_then(|ids| ids.get(self.item_pos))
                                .ok_or(GraphRefusal::Identity)?;
                            // A denied row files nothing; traversal still
                            // advances below.
                            if authority.authorizes(module.view) {
                                let claims = pins
                                    .ownership
                                    .get_mut(&module.view)
                                    .ok_or(GraphRefusal::Identity)?;
                                claims.targets.push((id, entry.file_offset));
                                claims.pins.push(id);
                            }
                            self.item_pos += 1;
                        } else {
                            self.table_pos += 1;
                            self.item_pos = 0;
                        }
                    } else {
                        self.phase = BindPhase::FinishModule;
                    }
                }
                BindPhase::FinishModule => {
                    let object = self.object.take().ok_or(GraphRefusal::Identity)?;
                    let pinned_entry =
                        pins.by_id.get(&object).ok_or(GraphRefusal::SourceChanged)?;
                    let exports = pinned_entry.exports.clone();
                    let getter_present = pinned_entry.getter_present;
                    let witness_fault = pinned_entry.witness_fault;
                    self.modules.push(ReconciledModule {
                        scanned: self.module.take().ok_or(GraphRefusal::Identity)?,
                        object,
                        entry_objects: std::mem::take(&mut self.entry_objects),
                        forward_verified: std::mem::take(&mut self.forward_verified),
                        exports,
                        getter_present,
                        witness_fault,
                    });
                    self.phase = BindPhase::NextModule;
                }
                _ => return Err(GraphRefusal::Identity),
            }
            Ok(())
        }
    }

    impl PinnedConservativeCursor {
        /// Terminal rebind with claim authority (merge-ownership spec §7
        /// E13): rows whose view the authority denies still reconcile —
        /// their exact attached targets ride into the terminal plan —
        /// but file no claims, exactly like the live gated binder.
        pub(crate) fn poll_scanned_rebind(
            &mut self,
            input: &mut Option<RetainedScannedInputs>,
            cursor: &mut ScannedRebindCursor,
            reserve: &SemanticResourceReserver,
            work: usize,
            authority: &ClaimAuthority,
        ) -> Result<GraphStep, GraphRefusal> {
            if work == 0 {
                return Ok(GraphStep::Yielded);
            }
            if cursor.cancelled {
                return Err(GraphRefusal::Cancelled);
            }
            cursor.check_pool(reserve)?;
            let mut credits = work;
            if cursor.phase == BindPhase::New {
                cursor.begin_measure(
                    self,
                    input.as_ref().ok_or(GraphRefusal::Identity)?,
                    reserve,
                )?;
                // Construction/binding of the first measurement itself
                // consumes one credit and takes no original allocation.
                credits -= 1;
            }
            cursor.check_candidate(self)?;
            if cursor.taken {
                if input.is_some() {
                    return Err(GraphRefusal::Identity);
                }
            } else {
                let original = input.as_ref().ok_or(GraphRefusal::Identity)?;
                if Some(original.identity) != cursor.fence.map(|fence| fence.input)
                    || !reserve.covers(&original.storage, 0)
                {
                    return Err(GraphRefusal::Identity);
                }
            }
            if matches!(cursor.phase, BindPhase::Reclaim | BindPhase::Reclaimed) {
                return Err(GraphRefusal::Cancelled);
            }
            for _ in 0..credits {
                match cursor.phase {
                    BindPhase::MeasureInput
                    | BindPhase::MeasureViews
                    | BindPhase::MeasurePin
                    | BindPhase::MeasurePinExports => {
                        let original = input.as_ref().ok_or(GraphRefusal::Identity)?;
                        cursor.measure(
                            self.output.as_ref().ok_or(GraphRefusal::Identity)?,
                            original,
                        )?;
                    }
                    BindPhase::Admit => cursor.admit(self, input, reserve)?,
                    BindPhase::Ready => return Ok(GraphStep::Ready),
                    _ => {
                        cursor.bind_one(
                            self.output.as_mut().ok_or(GraphRefusal::Identity)?,
                            &mut self.rebind_old_pins,
                            authority,
                        )?;
                        if cursor.phase == BindPhase::Ready {
                            self.rebind_complete = true;
                            return Ok(GraphStep::Ready);
                        }
                    }
                }
            }
            Ok(GraphStep::Advanced)
        }

        #[cfg(test)]
        pub(crate) fn reference_rebind_claims_for_test(
            &self,
            view: ProcessViewId,
        ) -> Option<&ViewClaims> {
            self.output.as_ref()?.ownership.get(&view)
        }
    }

    impl ScannedRebindCursor {
        /// Reclamation, not graph/semantic completion. With no borrowed pin
        /// owner, unknown shared or Weak export backing remains paid/refused.
        pub(crate) fn reclaim(
            &mut self,
            mut pins: Option<&mut PinnedConservativeCursor>,
            reserve: &SemanticResourceReserver,
            work: usize,
        ) -> Result<GraphStep, GraphRefusal> {
            if work == 0 {
                return Ok(GraphStep::Yielded);
            }
            self.check_pool(reserve)?;
            if self.taken && !self.completed && pins.is_none() {
                return Err(GraphRefusal::Identity);
            }
            if let Some(owner) = pins.as_deref()
                && self.fence.is_some()
            {
                if self.phase == BindPhase::Reclaimed {
                    let fence = self.fence.ok_or(GraphRefusal::Identity)?;
                    if owner.output.as_ref().and_then(|output| output.copy_source)
                        != Some(fence.candidate)
                        || owner.rebind_owner.is_some_and(|held| held != fence.input)
                    {
                        return Err(GraphRefusal::Identity);
                    }
                } else {
                    self.check_candidate(owner)?;
                }
            }
            if self.phase == BindPhase::Reclaimed {
                self.release_loan(pins)?;
                return Ok(GraphStep::Ready);
            }
            self.phase = BindPhase::Reclaim;
            for _ in 0..work {
                if let Some(owner) = pins.as_deref_mut()
                    && let Some((_, original)) = owner.rebind_old_pins.as_mut()
                {
                    if original.next().is_none() {
                        drop(owner.rebind_old_pins.take());
                    }
                    // Abort disposes at most one original scalar claim;
                    // both old/new buffers remain with their paid H1 owner.
                    continue;
                }
                let actual = pins.as_deref().and_then(|owner| owner.output.as_ref());
                self.reclaim_one(actual, None, false)?;
                if self.phase == BindPhase::Reclaimed {
                    self.release_loan(pins)?;
                    return Ok(GraphStep::Ready);
                }
            }
            Ok(GraphStep::Advanced)
        }

        /// O(1) install sink: swaps the bound modules into the canonical;
        /// the cursor now holds the old canonical modules for
        /// `reclaim_installed`. The module payment moves into the backing.
        pub(crate) fn install_ready(
            &mut self,
            canonical: &mut Vec<ReconciledModule>,
        ) -> Result<InstalledModulesBacking, GraphRefusal> {
            if self.cancelled {
                return Err(GraphRefusal::Cancelled);
            }
            match self.phase {
                BindPhase::Ready => {}
                BindPhase::Installed | BindPhase::Reclaim | BindPhase::Reclaimed => {
                    return Err(GraphRefusal::Cancelled);
                }
                _ => return Err(GraphRefusal::Identity),
            }
            std::mem::swap(&mut self.modules, canonical);
            self.phase = BindPhase::Installed;
            Ok(InstalledModulesBacking {
                input_storage: self.input_storage.take(),
                output_storage: self.output_storage.take(),
                header_storage: self.header_storage.take(),
            })
        }

        /// Reclaims the old canonical modules against the live installed
        /// pins: aliased exports are released, Session-shared exports drop
        /// our clone, exclusive slices drain element-wise, and the pins
        /// loan is released last.
        pub(crate) fn reclaim_installed(
            &mut self,
            pins: &mut PinnedConservativeCursor,
            live_pins: &PinnedObjects,
            handoff: &mut RetiredFileHandoff,
            reserve: &SemanticResourceReserver,
            work: usize,
        ) -> Result<GraphStep, GraphRefusal> {
            // Module exports drain exclusively and modules hold no files,
            // so installed rebind reclaim takes but never fills the
            // handoff; the shared reservation stays untouched. These
            // parameters keep the graph's per-credit reclaim loop uniform.
            let _ = (handoff, reserve);
            if work == 0 {
                return Ok(GraphStep::Yielded);
            }
            if self.phase == BindPhase::Reclaimed {
                return Ok(GraphStep::Ready);
            }
            if self.phase != BindPhase::Installed {
                return Err(GraphRefusal::Identity);
            }
            let fence = self.fence.ok_or(GraphRefusal::Identity)?;
            if live_pins.copy_source != Some(fence.candidate)
                || pins.installed != Some(fence.candidate)
                || pins.rebind_owner.is_some_and(|held| held != fence.input)
                || pins.rebind_old_pins.is_some()
            {
                return Err(GraphRefusal::Identity);
            }
            for _ in 0..work {
                let old = pins.output.as_ref();
                self.reclaim_one(Some(live_pins), old, true)?;
                if self.phase == BindPhase::Reclaimed {
                    pins.rebind_owner = None;
                    return Ok(GraphStep::Ready);
                }
            }
            Ok(GraphStep::Advanced)
        }

        fn release_loan(
            &self,
            pins: Option<&mut PinnedConservativeCursor>,
        ) -> Result<(), GraphRefusal> {
            if self.taken
                && let Some(pins) = pins
            {
                let fence = self.fence.ok_or(GraphRefusal::Identity)?;
                if pins.rebind_old_pins.is_some() {
                    return Err(GraphRefusal::Identity);
                }
                if let Some(owner) = pins.rebind_owner {
                    if owner != fence.input {
                        return Err(GraphRefusal::Identity);
                    }
                    pins.rebind_owner = None;
                    pins.rebind_complete = false;
                    pins.phase = if self.completed && !self.cancelled {
                        Phase::Ready
                    } else {
                        Phase::RebindAborted
                    };
                }
            }
            Ok(())
        }

        fn reclaim_one(
            &mut self,
            pins: Option<&PinnedObjects>,
            old: Option<&PinnedObjects>,
            installed: bool,
        ) -> Result<(), GraphRefusal> {
            if let Some(skip) = &mut self.old_skip_leaf {
                if reclaim_skip(skip) {
                    self.old_skip_leaf = None;
                }
                return Ok(());
            }
            if let Some(original) = &mut self.old_skips {
                if let Some(skip) = original.next() {
                    self.old_skip_leaf = Some(skip);
                } else {
                    drop(self.old_skips.take());
                }
                return Ok(());
            }
            if let Some(module) = &mut self.reconciled_drain {
                if module.advance(pins, old, installed)? {
                    self.reconciled_drain = None;
                }
                return Ok(());
            }
            if let Some(module) = &mut self.module_drain {
                if module.advance() {
                    self.module_drain = None;
                }
                return Ok(());
            }
            match self.reclaim_stage {
                0 => {
                    if let Some(normalize) = &mut self.normalize {
                        if normalize.reclaim_one() {
                            self.normalize = None;
                        }
                    } else {
                        self.reclaim_stage = 1;
                    }
                }
                1 => {
                    drop(self.normalized.take());
                    self.reclaim_stage = 2;
                }
                2 => {
                    if let Some(copy) = &mut self.skip_copy {
                        if reclaim_skip(&mut copy.skip) {
                            self.skip_copy = None;
                        }
                    } else {
                        self.reclaim_stage = 3;
                    }
                }
                3 => {
                    if let Some(skip) = &mut self.skip_primary {
                        if reclaim_skip(skip) {
                            self.skip_primary = None;
                        }
                    } else {
                        self.reclaim_stage = 4;
                    }
                }
                4 => {
                    drop(self.entry.take());
                    self.reclaim_stage = 5;
                }
                5 => {
                    if let Some(entries) = &mut self.entries {
                        if let Some(entry) = entries.next() {
                            drop(entry.object_path);
                        } else {
                            drop(self.entries.take());
                        }
                    } else {
                        self.reclaim_stage = 6;
                    }
                }
                6 => {
                    drop(std::mem::take(&mut self.ids));
                    self.reclaim_stage = 7;
                }
                // One live block per step: the per-entry forward
                // proof reclaims in its own stages beside the
                // identity rows it parallels.
                7 => {
                    drop(std::mem::take(&mut self.verified));
                    self.reclaim_stage = 8;
                }
                8 => {
                    if self.entry_objects.pop().is_none() {
                        drop(std::mem::take(&mut self.entry_objects));
                        self.reclaim_stage = 9;
                    }
                }
                9 => {
                    if self.forward_verified.pop().is_none() {
                        drop(std::mem::take(&mut self.forward_verified));
                        self.reclaim_stage = 10;
                    }
                }
                10 => {
                    if let Some(module) = self.module.take() {
                        self.module_drain = Some(ModuleDrain::new(module));
                    } else {
                        self.reclaim_stage = 11;
                    }
                }
                11 => {
                    if let Some(originals) = &mut self.originals {
                        if let Some(module) = originals.next() {
                            self.module_drain = Some(ModuleDrain::new(module));
                        } else {
                            drop(self.originals.take());
                        }
                    } else {
                        self.reclaim_stage = 12;
                    }
                }
                12 => {
                    if let Some(module) = self.modules.pop() {
                        self.reconciled_drain = Some(ReconciledDrain::new(module));
                    } else {
                        drop(std::mem::take(&mut self.modules));
                        self.reclaim_stage = 13;
                    }
                }
                13 => {
                    if let Some(skip) = &mut self.skip_primary {
                        if reclaim_skip(skip) {
                            self.skip_primary = None;
                        }
                    } else if let Some(skip) = self.skipped.pop() {
                        self.skip_primary = Some(skip);
                    } else {
                        drop(std::mem::take(&mut self.skipped));
                        self.reclaim_stage = 14;
                    }
                }
                14 => {
                    if self.growth.pop_first().is_none() {
                        drop(std::mem::take(&mut self.growth));
                        self.reclaim_stage = 15;
                    }
                }
                // Refunds follow actual nested/suffix/empty-root teardown.
                15 => {
                    self.input_storage = None;
                    self.reclaim_stage = 16;
                }
                16 => {
                    self.output_storage = None;
                    self.reclaim_stage = 17;
                }
                17 => {
                    self.header_storage = None;
                    self.reclaim_stage = 18;
                }
                _ => {
                    self.phase = BindPhase::Reclaimed;
                }
            }
            Ok(())
        }

        #[cfg(test)]
        pub(crate) fn reference_current_unpinned_for_test(&self) -> Option<(usize, &[Skipped])> {
            let table = self.module.as_ref()?.tables.get(self.table_pos)?;
            Some((table.unpinned.capacity(), table.unpinned.as_slice()))
        }

        #[cfg(test)]
        pub(crate) fn reference_pending_exports_for_test(
            &self,
            object: PinnedObjectId,
        ) -> Option<&[(String, u64)]> {
            if let Some(module) = &self.reconciled_drain
                && module.object == object
            {
                return module.exports.as_deref();
            }
            self.modules
                .iter()
                .find(|module| module.object == object)
                .map(|module| module.exports.as_ref())
        }
    }

    struct ReconciledDrain {
        object: PinnedObjectId,
        module: Option<ModuleDrain>,
        ids: Vec<Vec<PinnedObjectId>>,
        verified: Vec<Vec<bool>>,
        exports: Option<Arc<[(String, u64)]>>,
        drained: usize,
    }
    impl ReconciledDrain {
        fn new(module: ReconciledModule) -> Self {
            Self {
                object: module.object,
                module: Some(ModuleDrain::new(module.scanned)),
                ids: module.entry_objects,
                verified: module.forward_verified,
                exports: Some(module.exports),
                drained: 0,
            }
        }
        fn advance(
            &mut self,
            pins: Option<&PinnedObjects>,
            old: Option<&PinnedObjects>,
            installed: bool,
        ) -> Result<bool, GraphRefusal> {
            if let Some(module) = &mut self.module {
                if module.advance() {
                    self.module = None;
                }
                return Ok(false);
            }
            if self.ids.pop().is_some() {
                return Ok(false);
            }
            if self.verified.pop().is_some() {
                return Ok(false);
            }
            if self.ids.capacity() != 0 {
                drop(std::mem::take(&mut self.ids));
                return Ok(false);
            }
            if self.verified.capacity() != 0 {
                drop(std::mem::take(&mut self.verified));
                return Ok(false);
            }
            if let Some(exports) = self.exports.as_mut() {
                let live_alias = pins
                    .and_then(|pins| pins.by_id.get(&self.object))
                    .is_some_and(|entry| Arc::ptr_eq(&entry.exports, exports));
                let old_alias = old
                    .and_then(|pins| pins.by_id.get(&self.object))
                    .is_some_and(|entry| Arc::ptr_eq(&entry.exports, exports));
                if live_alias || old_alias {
                    drop(self.exports.take());
                    return Ok(false);
                }
                if installed && Arc::strong_count(exports) > 1 {
                    // Installed mode only: a Session-held clone proves our
                    // drop cannot be the last one. Release our share as
                    // one leaf instead of forgetting the graph.
                    drop(self.exports.take());
                    return Ok(false);
                }
                let slice = Arc::get_mut(exports).ok_or(GraphRefusal::Identity)?;
                if self.drained < slice.len() {
                    drop(std::mem::take(&mut slice[self.drained].0));
                    self.drained += 1;
                    return Ok(false);
                }
                // The same approved final-layout transition as H1. No
                // mutable/public Arc exposure exists in reclamation.
                let slice = Arc::get_mut(exports).ok_or(GraphRefusal::Identity)?;
                if slice.len() != self.drained {
                    return Err(GraphRefusal::Identity);
                }
                let exports = self.exports.take().ok_or(GraphRefusal::Identity)?;
                // SAFETY: each owned String was taken/freed individually;
                // get_mut just re-proved exclusivity/noWeak, drained==len,
                // and the original allocation/metadata is transferred once.
                unsafe {
                    deallocate_drained_unique_arc(exports);
                }
                return Ok(false);
            }
            Ok(true)
        }
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;

    #[test]
    fn file_share_release_requires_actual_live_alias() {
        let (_dir, source, _) = super::super::tests::conservative_cursor_fixture();
        let (id, original) = source.by_id.first_key_value().unwrap();
        let id = *id;
        let actual_fd = original.file.as_raw_fd();
        let mut independent = source.clone();
        let reopened = std::fs::File::open(&original.path).unwrap();
        assert_ne!(reopened.as_raw_fd(), actual_fd);
        assert_eq!(pin_of(&reopened).unwrap(), original.pin);
        independent.by_id.get_mut(&id).unwrap().file = TableHandle::for_test(Arc::new(reopened));
        let mut wrong = source.clone();
        let different = source
            .by_id
            .range((Excluded(id), Unbounded))
            .next()
            .unwrap()
            .1;
        wrong.by_id.get_mut(&id).unwrap().file = different.file.clone();
        let mut entry = EntryReclaim::new(id, original.clone());
        for _ in 0..4 {
            assert!(!entry.advance(None).unwrap());
        }
        assert_eq!(
            entry.field, 4,
            "actual leaf progress reached the file share"
        );
        for borrowed in [None, Some(&independent), Some(&wrong)] {
            assert!(matches!(
                entry.advance(borrowed),
                Err(GraphRefusal::Identity)
            ));
            assert_eq!(entry.field, 4);
            assert!(
                entry
                    .file
                    .as_ref()
                    .is_some_and(|file| file.as_raw_fd() == actual_fd)
            );
            // SAFETY: F_GETFD observes this actual owned descriptor only.
            assert!(unsafe { libc::fcntl(actual_fd, libc::F_GETFD) } >= 0);
        }
        assert!(!entry.advance(Some(&source)).unwrap());
        assert_eq!(entry.field, 5);
        assert!(entry.file.is_none());
        // The borrowed SAME Arc remains live after releasing our share.
        assert!(unsafe { libc::fcntl(actual_fd, libc::F_GETFD) } >= 0);
    }
}
