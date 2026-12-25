//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/counter_banks/collect.rs

use super::*;

/// The broad Session facts one window opens against: its collection
/// generation and whether it already stopped. The [`Session`] wrapper
/// reads both from the live Session; scripted callers pass them in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BroadToggleFacts {
    pub(crate) generation: NonZeroU64,
    pub(crate) stopped: bool,
}

/// Sized start charge for one Detailed child (R6 selected-detail child
/// row): the child's own maps in bytes plus its link/pin/map FDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DetailChildEnvelope {
    pub(crate) bytes: usize,
    pub(crate) file_descriptors: usize,
}

/// Fixed control block inside the child start envelope: SELECTED_DETAIL /
/// SELECTED_BCTL / SELECTED_STATE cells, SLOT_FILE, META/COMMIT/FAULT/HEALTH
/// heads, control maps and the generation/lease overhead. An admission
/// envelope like [`BankReservation`]'s metadata bytes, not a kernel census.
pub(in crate::attach::counter_banks) const DETAIL_CHILD_CONTROL_BYTES: usize = 64 * 1024;

/// Worst-case link FDs per child endpoint: entry+return. Singles attaches
/// exactly this; Multi attaches fewer (shared multi links), so the
/// envelope covers both backends.
pub(in crate::attach::counter_banks) const DETAIL_CHILD_LINK_FDS_PER_ENDPOINT: usize = 2;

/// Map/pin/pidfd FD slack inside the child envelope: the Detailed map set,
/// provider pins, pidfds and headroom. An admission envelope.
pub(in crate::attach::counter_banks) const DETAIL_CHILD_FD_SLACK: usize = 64;

/// Provider-copy overlap multiplier, mirroring growth staging's per-slot
/// retained-copy charge (old+new overlap in native validation).
pub(in crate::attach::counter_banks) const DETAIL_CHILD_COPY_OVERLAP: usize = 4;

/// Size one Detailed child's start charge: the full child maps (the child
/// loads the full Detailed shape regardless of its endpoint count) plus
/// per-endpoint provider copies and worst-case link FDs.
pub(crate) fn detail_child_envelope(
    child_slots: &[Slot],
    objects: &PinnedObjects,
    cpus: usize,
    ring_bytes: u32,
) -> Result<DetailChildEnvelope, DetailToggleRefusal> {
    let endpoints = child_slots.len();
    if endpoints == 0 || endpoints > MAX_SLOTS as usize {
        return Err(DetailToggleRefusal::ChildShape);
    }
    if cpus == 0 {
        return Err(DetailToggleRefusal::Budget);
    }
    let stats = (MAX_SLOTS as usize)
        .checked_mul(size_of::<SlotStats>())
        .and_then(|row| row.checked_mul(cpus))
        .ok_or(DetailToggleRefusal::Budget)?;
    let start = (START_ENTRIES as usize)
        .checked_mul(16 + size_of::<CallStart>())
        .ok_or(DetailToggleRefusal::Budget)?;
    let rv = (RV_ENTRIES as usize)
        .checked_mul(
            16usize
                .checked_add(
                    8usize
                        .checked_mul(cpus)
                        .ok_or(DetailToggleRefusal::Budget)?,
                )
                .ok_or(DetailToggleRefusal::Budget)?,
        )
        .ok_or(DetailToggleRefusal::Budget)?;
    let mut bytes = stats
        .checked_add(start)
        .and_then(|sum| sum.checked_add(rv))
        .and_then(|sum| sum.checked_add(ring_bytes as usize))
        .and_then(|sum| sum.checked_add(DETAIL_CHILD_CONTROL_BYTES))
        .ok_or(DetailToggleRefusal::Budget)?;
    for slot in child_slots {
        let copy = objects
            .retained_target_copy_allocation_charge(slot.object)
            .ok_or(DetailToggleRefusal::Budget)?;
        bytes = bytes
            .checked_add(
                copy.checked_mul(DETAIL_CHILD_COPY_OVERLAP)
                    .ok_or(DetailToggleRefusal::Budget)?,
            )
            .ok_or(DetailToggleRefusal::Budget)?;
    }
    let file_descriptors = endpoints
        .checked_mul(DETAIL_CHILD_LINK_FDS_PER_ENDPOINT)
        .and_then(|links| links.checked_add(DETAIL_CHILD_FD_SLACK))
        .ok_or(DetailToggleRefusal::Budget)?;
    Ok(DetailChildEnvelope {
        bytes,
        file_descriptors,
    })
}

/// One broad read bracketing a detail window: the window's ordinal plus
/// the broad identity bound to that read (generation, published original
/// indices, allocated bank inner ids, directory waterline).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BroadReadMark {
    pub(crate) seq: u64,
    pub(crate) generation: NonZeroU64,
    pub(crate) indices: Vec<u32>,
    pub(crate) bank_ids: Vec<(u32, u32)>,
    pub(crate) transaction: Option<NonZeroU64>,
}

/// Lineage joining one detail window's rows to its broad rows (parent
/// contracts §2): broad identity, the detail generation and the two
/// bracketing broad reads. Carries no sums: broad totals render only
/// from broad reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CounterDetailLineage {
    pub(crate) broad_generation: NonZeroU64,
    pub(crate) broad_original_index: u32,
    pub(crate) broad_physical: AttachKey,
    pub(crate) detail_generation: u64,
    pub(crate) broad_read_seq_before: u64,
    pub(crate) broad_read_seq_after: u64,
    pub(crate) broad_mark_before: BroadReadMark,
    pub(crate) broad_mark_after: BroadReadMark,
}

/// One outstanding detail-window admission (M3 product rule): the
/// custody attaches one when it places a reservation, and it travels
/// with the reservation/window through take, bind and park until the
/// terminal close/abandon — so a taken window still occupies
/// admission. Move-only (no `Clone`): exactly one holder per
/// admission. Dropping releases admission (fail-safe against a
/// permanent `WindowActive`) but emits no ledger event: the driver
/// still owes exactly one explicit terminal (close, abandon, or a
/// recorded close-refused entry) for the window ledger.
pub(crate) struct AdmissionGuard {
    pub(in crate::attach::counter_banks) live: Arc<AtomicUsize>,
}

impl AdmissionGuard {
    /// Mint one admission against the custody's shared counter.
    pub(crate) fn mint(shared: &Arc<AtomicUsize>) -> Self {
        shared.fetch_add(1, Ordering::SeqCst);
        Self {
            live: Arc::clone(shared),
        }
    }
}

impl Drop for AdmissionGuard {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
}

impl std::fmt::Debug for AdmissionGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdmissionGuard(<held>)")
    }
}

/// A reserved (not yet bound) selected-detail window (6.15 split): the
/// before-mark, the selection and the start-charge lease, plus the
/// retained identity needed to re-validate at bind time WITHOUT banks
/// access (the bind seam holds no broad handle): the child slot keys,
/// one retained live target per distinct child object (shared live
/// file handles, so unchanged checks stay live), and a share of the
/// broad retained target the selection was proved against. Binding
/// assigns the sealed detail generation; abandoning releases the
/// charge with no lineage (a never-bound reservation joins nothing).
/// The admission guard (attached at custody placement) travels into
/// the bound window.
pub(crate) struct DetailWindowReservation {
    pub(in crate::attach::counter_banks) before: BroadReadMark,
    pub(in crate::attach::counter_banks) selected: u32,
    pub(in crate::attach::counter_banks) physical: AttachKey,
    pub(in crate::attach::counter_banks) child_keys: Vec<AttachKey>,
    pub(in crate::attach::counter_banks) child_targets:
        Vec<(PinnedObjectId, RetainedInventoryTarget)>,
    pub(in crate::attach::counter_banks) broad: RetainedInventoryTarget,
    pub(in crate::attach::counter_banks) admission: Option<AdmissionGuard>,
    pub(in crate::attach::counter_banks) _charge: ResourceLease,
}

impl std::fmt::Debug for DetailWindowReservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DetailWindowReservation")
            .field("before", &self.before)
            .field("selected", &self.selected)
            .field("physical", &self.physical)
            .field("retained", &"<held>")
            .field("admitted", &self.admission.is_some())
            .field("_charge", &"<held>")
            .finish()
    }
}

/// What abandoning a never-bound reservation returns: the selection it
/// held, for the window ledger. The charge releases on drop; there is
/// no lineage (no detail generation was ever bound, no detail ran).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReservationAbandonment {
    pub(crate) before: BroadReadMark,
    pub(crate) selected: u32,
    pub(crate) physical: AttachKey,
}

impl DetailWindowReservation {
    pub(crate) fn selected(&self) -> u32 {
        self.selected
    }

    pub(crate) fn physical(&self) -> AttachKey {
        self.physical
    }

    pub(crate) fn mark_before(&self) -> &BroadReadMark {
        &self.before
    }

    /// Attach the custody's admission guard at placement (the gate
    /// mints none: admission starts when the reservation is placed,
    /// never while it is still a local value).
    pub(crate) fn admit(&mut self, guard: AdmissionGuard) {
        assert!(
            self.admission.is_none(),
            "a reservation admits exactly once, at placement"
        );
        self.admission = Some(guard);
    }

    /// Bind the sealed detail generation (R2-D2-B order: generation
    /// first, then validate). Pure assignment: moves the marks, the
    /// selection, the retained identity, the admission guard and the
    /// charge into the window. Every check runs after, in
    /// [`CounterDetailWindow::validate_live_match`] plus the
    /// adapter's own binding checks, so a refused bind still parks a
    /// closeable `Unactivated` window instead of dropping the lease.
    pub(crate) fn bind_generation(mut self, generation: u64) -> CounterDetailWindow {
        CounterDetailWindow {
            before: self.before,
            selected: self.selected,
            physical: self.physical,
            detail_generation: generation,
            child_keys: self.child_keys,
            child_targets: self.child_targets,
            broad: self.broad,
            admission: self.admission.take(),
            _charge: self._charge,
        }
    }

    /// Abandon a never-bound reservation (cancel / preparation
    /// failure / refused reselect): return the held selection for the
    /// ledger and release the charge and the admission. No lineage:
    /// nothing ran.
    pub(crate) fn abandon(self) -> ReservationAbandonment {
        ReservationAbandonment {
            before: self.before,
            selected: self.selected,
            physical: self.physical,
        }
    }
}

/// Whether two retained targets name the same kernel file (an fstat
/// pair on the two fds), whatever their pins or digests say. An
/// in-place rewrite keeps the kernel file; anything else does not.
/// Unreadable state refuses fail-closed.
pub(in crate::attach::counter_banks) fn retained_same_kernel_file(
    left: &RetainedInventoryTarget,
    right: &RetainedInventoryTarget,
) -> bool {
    if left.names().are_of_one_file(right.names()) {
        return true;
    }
    let (left_file, _) = left.borrowed_file_and_digest();
    let (right_file, _) = right.borrowed_file_and_digest();
    match (left_file.metadata(), right_file.metadata()) {
        (Ok(left), Ok(right)) => left.dev() == right.dev() && left.ino() == right.ino(),
        _ => false,
    }
}

/// An open selected-detail window against one broad counter Session: the
/// before-mark, the selection, the bound detail generation, the
/// retained bind-time identity and the start-charge lease, held until
/// close. The admission guard travels with the window until close.
pub(crate) struct CounterDetailWindow {
    pub(in crate::attach::counter_banks) before: BroadReadMark,
    pub(in crate::attach::counter_banks) selected: u32,
    pub(in crate::attach::counter_banks) physical: AttachKey,
    pub(in crate::attach::counter_banks) detail_generation: u64,
    pub(in crate::attach::counter_banks) child_keys: Vec<AttachKey>,
    pub(in crate::attach::counter_banks) child_targets:
        Vec<(PinnedObjectId, RetainedInventoryTarget)>,
    pub(in crate::attach::counter_banks) broad: RetainedInventoryTarget,
    pub(in crate::attach::counter_banks) admission: Option<AdmissionGuard>,
    pub(in crate::attach::counter_banks) _charge: ResourceLease,
}

impl std::fmt::Debug for CounterDetailWindow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CounterDetailWindow")
            .field("before", &self.before)
            .field("selected", &self.selected)
            .field("physical", &self.physical)
            .field("detail_generation", &self.detail_generation)
            .field("retained", &"<held>")
            .field("admitted", &self.admission.is_some())
            .field("_charge", &"<held>")
            .finish()
    }
}

impl CounterDetailWindow {
    pub(crate) fn selected(&self) -> u32 {
        self.selected
    }

    pub(crate) fn physical(&self) -> AttachKey {
        self.physical
    }

    pub(crate) fn detail_generation(&self) -> u64 {
        self.detail_generation
    }

    pub(crate) fn mark_before(&self) -> &BroadReadMark {
        &self.before
    }

    /// Attach the custody's admission guard when parking a window that
    /// arrived without one (bound windows normally inherit it from
    /// their reservation; this covers only defensively built ones).
    pub(crate) fn admit_unadmitted(&mut self, guard: AdmissionGuard) {
        if self.admission.is_none() {
            self.admission = Some(guard);
        }
    }

    /// Re-validate the reservation against live files at bind time
    /// (R2-D2-B, owned-data half): the broad retained target is
    /// unchanged, every retained child target is unchanged and still
    /// names the same retained object, some child slot still covers
    /// the reserved physical key, and FD headroom still admits the
    /// child. What this cannot see (no banks access at the bind seam
    /// — no live directory, no stopped flag) the close discloses as
    /// drift, or the lifecycle's cancel check owns; see the adapter.
    pub(crate) fn validate_live_match(&self) -> Result<(), DetailToggleRefusal> {
        // Broad side first: the retained share live-checks its shared
        // file handle, exactly as the reserve-time held target did.
        if self.broad.check_unchanged() != Ok(true) {
            return Err(DetailToggleRefusal::Changed);
        }
        // Per retained child slot: unchanged, then same retained
        // object (a changed same-file digest reports Changed;
        // another file is Foreign) — the reserve checks, re-run
        // against the retained per-object targets.
        let mut covered = false;
        for key in &self.child_keys {
            let (_, target) = self
                .child_targets
                .iter()
                .find(|(id, _)| *id == key.object)
                .expect("retained targets cover every distinct child id");
            if target.check_unchanged() != Ok(true) {
                return Err(DetailToggleRefusal::Changed);
            }
            if !retained_same_object(target, &self.broad) {
                if retained_same_kernel_file(target, &self.broad) {
                    return Err(DetailToggleRefusal::Changed);
                }
                return Err(DetailToggleRefusal::Foreign);
            }
            covered |= key.file_offset == self.physical.file_offset;
        }
        if !covered {
            return Err(DetailToggleRefusal::Foreign);
        }
        // FD headroom re-check (admission only; the byte charge is
        // already held from reserve).
        let links = self
            .child_keys
            .len()
            .checked_mul(DETAIL_CHILD_LINK_FDS_PER_ENDPOINT)
            .ok_or(DetailToggleRefusal::Budget)?;
        let fds = links
            .checked_add(DETAIL_CHILD_FD_SLACK)
            .ok_or(DetailToggleRefusal::Budget)?;
        admit_detail_child_fds(fds, read_fd_snapshot)?;
        Ok(())
    }

    /// Close the window against live broad banks: record the after-mark
    /// and report the first identity drift, if any. The lineage always
    /// delivers (rows still join through it); poisoned locks refuse with
    /// Quarantined rather than fabricating the after-mark.
    /// `read_seq_after` is the driver's final successful-observe seq
    /// (R2-D2-C seq injection): the mark carries it, the gate mints
    /// nothing.
    pub(crate) fn close(
        self,
        banks: &CounterBanks,
        generation: NonZeroU64,
        read_seq_after: u64,
    ) -> Result<(CounterDetailLineage, Option<DetailToggleDrift>), DetailToggleRefusal> {
        let directory = banks
            .directory
            .lock()
            .map_err(|_| DetailToggleRefusal::Quarantined)?;
        let custody = banks
            .keepalive
            .custody
            .lock()
            .map_err(|_| DetailToggleRefusal::Quarantined)?;
        let after = BroadReadMark {
            seq: read_seq_after,
            generation,
            indices: directory.published_indices().collect(),
            bank_ids: custody
                .banks
                .iter()
                .enumerate()
                .filter_map(|(bank, handle)| handle.as_ref().map(|held| (bank as u32, held.id)))
                .collect(),
            transaction: directory.next_transaction,
        };
        drop(directory);
        drop(custody);
        let drift = verify_broad_mark(&self.before, &after);
        Ok((
            CounterDetailLineage {
                broad_generation: self.before.generation,
                broad_original_index: self.selected,
                broad_physical: self.physical,
                detail_generation: self.detail_generation,
                broad_read_seq_before: self.before.seq,
                broad_read_seq_after: after.seq,
                broad_mark_before: self.before,
                broad_mark_after: after,
            },
            drift,
        ))
    }

    /// Close against a live broad Session (reads its banks and
    /// generation) with the driver's final successful-observe seq.
    pub(crate) fn close_on(
        self,
        session: &Session,
        read_seq_after: u64,
    ) -> Result<(CounterDetailLineage, Option<DetailToggleDrift>), DetailToggleRefusal> {
        let Some(banks) = session.counter_banks.as_ref() else {
            return Err(DetailToggleRefusal::BroadNotCounter);
        };
        self.close(
            banks,
            session.counter_collection_generation(),
            read_seq_after,
        )
    }
}

impl CounterBanks {
    /// Poison the directory mutex so the next reserve or close refuses
    /// `Quarantined`: the unit seam for accepted-then-refused close
    /// twins in the selected-detail adapter (which cannot name the
    /// private lock). Mirrors the gate's own poison helper.
    #[cfg(test)]
    pub(crate) fn poison_directory_for_test(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = self.directory.lock().unwrap();
            panic!("intentional close-test poison");
        }));
        assert!(
            self.directory.is_poisoned(),
            "the mutex stays poisoned for the refused close"
        );
    }

    /// Reserve a selected-detail window (6.15 split, phase 1): validate
    /// the published selection and the child slots, charge the child's
    /// maps/FDs/links at start plus the retained bind-time identity,
    /// and snapshot broad identity for the close gate. No generation:
    /// binding assigns it at the CAS seam. `broad` carries the broad
    /// Session's own facts (the [`Session`] wrapper reads them);
    /// `objects` is the store the child slot ids resolve in; the
    /// before-mark carries the driver's `read_seq_before` (R2-D2-C seq
    /// injection): the gate mints no seqs.
    #[allow(clippy::too_many_arguments)] // One atomic reserve boundary over all facts, like the adapter orchestration.
    pub(crate) fn reserve_detail_window(
        &self,
        broad: BroadToggleFacts,
        plan: &AttachPlan,
        objects: &PinnedObjects,
        selected: u32,
        child_slots: &[Slot],
        read_seq_before: u64,
        reserve: &SemanticResourceReserver,
    ) -> Result<DetailWindowReservation, DetailToggleRefusal> {
        let directory = self
            .directory
            .lock()
            .map_err(|_| DetailToggleRefusal::Quarantined)?;
        if directory.quarantined {
            return Err(DetailToggleRefusal::Quarantined);
        }
        if broad.stopped {
            return Err(DetailToggleRefusal::BroadStopping);
        }
        if child_slots.is_empty() || child_slots.len() > MAX_SLOTS as usize {
            return Err(DetailToggleRefusal::ChildShape);
        }
        let Some(slot) = plan.slots.get(selected as usize) else {
            return Err(DetailToggleRefusal::NotPublished);
        };
        let physical = physical(slot);
        let Some(position) = directory.positions.get(selected as usize) else {
            return Err(DetailToggleRefusal::NotPublished);
        };
        if !matches!(position.state, PositionState::Published(_)) || position.key != physical {
            return Err(DetailToggleRefusal::NotPublished);
        }
        let custody = self
            .keepalive
            .custody
            .lock()
            .map_err(|_| DetailToggleRefusal::Quarantined)?;
        let Some(held) = custody
            .providers
            .get(selected as usize)
            .and_then(Option::as_ref)
        else {
            return Err(DetailToggleRefusal::NotPublished);
        };
        // The child must cover the selected endpoint: its offset on the
        // broad retained kernel file.
        let covered = child_slots.iter().any(|candidate| {
            candidate.file_offset == physical.file_offset
                && held.same_kernel_file_as(objects, candidate.object)
        });
        if !covered {
            return Err(DetailToggleRefusal::Foreign);
        }
        if held.check_unchanged() != Ok(true) {
            return Err(DetailToggleRefusal::Changed);
        }
        // Identity per child slot: unchanged, then same-object (a changed
        // same-file digest reports Changed; another file is Foreign).
        for candidate in child_slots {
            if objects.object_unchanged(candidate.object) != Ok(true) {
                return Err(DetailToggleRefusal::Changed);
            }
            if !held.same_object_as(objects, candidate.object) {
                if held.same_kernel_file_as(objects, candidate.object) {
                    return Err(DetailToggleRefusal::Changed);
                }
                return Err(DetailToggleRefusal::Foreign);
            }
        }
        let cpus = aya::util::nr_cpus().map_err(|_| DetailToggleRefusal::Budget)?;
        let envelope =
            detail_child_envelope(child_slots, objects, cpus, self.detail_child_ring_bytes)?;
        // Retention for the bind-time re-validation: the child slot
        // keys, one retained live target per distinct child object
        // (never the whole pin store: retention stays bounded to the
        // selected subset however large the convert store is), one
        // broad share, plus slop. Sized here (from the live inputs),
        // charged with the envelope in one lease; the targets retain
        // after the charge lands.
        let mut distinct = std::collections::BTreeSet::new();
        for candidate in child_slots {
            distinct.insert(candidate.object);
        }
        let mut retention = child_slots
            .len()
            .checked_mul(size_of::<AttachKey>())
            .ok_or(DetailToggleRefusal::Budget)?;
        retention = retention
            .checked_add(
                distinct
                    .len()
                    .checked_mul(size_of::<(PinnedObjectId, RetainedInventoryTarget)>())
                    .ok_or(DetailToggleRefusal::Budget)?,
            )
            .ok_or(DetailToggleRefusal::Budget)?;
        for id in &distinct {
            let copy = objects
                .retained_target_copy_allocation_charge(*id)
                .ok_or(DetailToggleRefusal::Budget)?;
            retention = retention
                .checked_add(copy)
                .ok_or(DetailToggleRefusal::Budget)?;
        }
        retention = retention
            .checked_add(
                held.retained_copy_allocation_charge()
                    .ok_or(DetailToggleRefusal::Budget)?,
            )
            .ok_or(DetailToggleRefusal::Budget)?;
        retention = retention
            .checked_add(3 * OWNED_ALLOCATION_PADDING)
            .ok_or(DetailToggleRefusal::Budget)?;
        let charge = reserve
            .reserve(
                envelope
                    .bytes
                    .checked_add(retention)
                    .ok_or(DetailToggleRefusal::Budget)?,
            )
            .map_err(|_| DetailToggleRefusal::Budget)?;
        admit_detail_child_fds(envelope.file_descriptors, read_fd_snapshot)?;
        let before = BroadReadMark {
            seq: read_seq_before,
            generation: broad.generation,
            indices: directory.published_indices().collect(),
            bank_ids: custody
                .banks
                .iter()
                .enumerate()
                .filter_map(|(bank, handle)| handle.as_ref().map(|held| (bank as u32, held.id)))
                .collect(),
            transaction: directory.next_transaction,
        };
        let mut child_keys = Vec::with_capacity(child_slots.len());
        child_keys.extend(child_slots.iter().map(|candidate| AttachKey {
            object: candidate.object,
            file_offset: candidate.file_offset,
        }));
        // Retain after the charge lands (the lease drops on refusal):
        // one live target per distinct child object. A target that
        // changed between the checks above and this retention refuses
        // Changed — fail-closed, never a stale retention.
        let mut child_targets = Vec::with_capacity(distinct.len());
        for id in distinct {
            let target = objects
                .retain_inventory_target(id)
                .map_err(|_| DetailToggleRefusal::Changed)?;
            child_targets.push((id, target));
        }
        Ok(DetailWindowReservation {
            before,
            selected,
            physical,
            child_keys,
            child_targets,
            broad: held.share(),
            admission: None,
            _charge: charge,
        })
    }
}
