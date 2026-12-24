//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs

use super::*;
use crate::bpf_maps::keys::Key;
use crate::bpf_maps::{ReadMap, map_key};

pub(crate) use self::publish::*;
pub(crate) use self::staged_discovery::*;

mod publish;
mod staged_discovery;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct CounterSnapshot {
    pub(crate) ring_loss: u64,
    pub(crate) export_state_failures: u64,
    pub(crate) export_bounded_read_failures: u64,
    pub(crate) loader_hits: u64,
    pub(crate) loader_state_read_failures: u64,
    pub(crate) abi_refusals: u64,
}

impl CounterSnapshot {
    pub(crate) fn replace_with(&mut self, next: Self) -> bool {
        let nondecreasing = next.ring_loss >= self.ring_loss
            && next.export_state_failures >= self.export_state_failures
            && next.export_bounded_read_failures >= self.export_bounded_read_failures
            && next.loader_hits >= self.loader_hits
            && next.loader_state_read_failures >= self.loader_state_read_failures
            && next.abi_refusals >= self.abi_refusals;
        if nondecreasing {
            *self = next;
        }
        nondecreasing
    }
}

pub(super) fn counter_snapshot_with(
    mut read: impl FnMut(u32) -> Result<u64>,
    abi_refusals: u64,
) -> Result<CounterSnapshot> {
    Ok(CounterSnapshot {
        ring_loss: read(DISCOVERY_COUNTER_RING_LOSS)?,
        export_state_failures: read(DISCOVERY_COUNTER_EXPORT_STATE_FAILURES)?,
        export_bounded_read_failures: read(DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES)?,
        loader_hits: read(DISCOVERY_COUNTER_LOADER_HITS)?,
        loader_state_read_failures: read(DISCOVERY_COUNTER_LOADER_STATE_READ_FAILURES)?,
        abi_refusals,
    })
}

/// Per-ring submitted totals from the `PRODUCED` map: the kernel half of
/// the ring cross-check. A separate snapshot from [`CounterSnapshot`],
/// whose failure-evidence cells keep their all-zero-healthy checks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ProducedSnapshot {
    pub(crate) discovery: u64,
    pub(crate) events: u64,
}

impl ProducedSnapshot {
    pub(crate) fn replace_with(&mut self, next: Self) -> bool {
        let nondecreasing = next.discovery >= self.discovery && next.events >= self.events;
        if nondecreasing {
            *self = next;
        }
        nondecreasing
    }
}

pub(super) fn produced_snapshot_with(
    mut read: impl FnMut(u32) -> Result<u64>,
) -> Result<ProducedSnapshot> {
    Ok(ProducedSnapshot {
        discovery: read(PRODUCED_DISCOVERY)?,
        events: read(PRODUCED_EVENTS)?,
    })
}

/// One receipt readback range `start..start + len`: the table must be
/// the canonical size, the policy allowlisted, and every entry read
/// must equal the canonical descriptor. One `read` per entry, each
/// started only while `open` holds: the entries compared, fewer than
/// `len` when `open` closed first (a partial prefix, not a refusal).
pub(super) fn semantic_receipt_readback_range(
    policy: CapturePolicy,
    table_len: usize,
    start: u32,
    len: u32,
    mut open: impl FnMut() -> bool,
    mut read: impl FnMut(
        u32,
    ) -> std::result::Result<
        SlotSemantics,
        crate::semantic_capture::CurrentReceiptRefusal,
    >,
) -> std::result::Result<u32, crate::semantic_capture::CurrentReceiptRefusal> {
    use crate::semantic_capture::CurrentReceiptRefusal as Refusal;
    let canonical = &*crate::kinds::DESCRIPTORS;
    if policy != CapturePolicy::Allowlisted || table_len != canonical.len() {
        return Err(Refusal::Attachment);
    }
    let end = start.checked_add(len).ok_or(Refusal::Attachment)?;
    if end as usize > canonical.len() {
        return Err(Refusal::Attachment);
    }
    for index in start..end {
        if !open() {
            return Ok(index - start);
        }
        if read(index)? != canonical[index as usize] {
            return Err(Refusal::Attachment);
        }
    }
    Ok(len)
}

pub(super) fn semantic_receipt_query_refusal(
    error: image_query::ImageQueryRefusal,
) -> crate::semantic_capture::CurrentReceiptRefusal {
    use crate::semantic_capture::CurrentReceiptRefusal as Refusal;
    match error {
        image_query::ImageQueryRefusal::Unknown | image_query::ImageQueryRefusal::Unstable => {
            Refusal::Epoch
        }
        image_query::ImageQueryRefusal::Deadline => Refusal::Deadline,
        image_query::ImageQueryRefusal::Custody => Refusal::Custody,
        _ => Refusal::Audit,
    }
}

const TAIL_CALLS: Key = map_key!("TAIL_CALLS");
const PAIR_CALLS: Key = map_key!("PAIR_CALLS");

/// STACK_GUARD only exists to be referenced: its one slot must stay empty so
/// the endpoint programs' opt-out tail call can never jump.
pub(crate) fn require_empty_stack_guard(ebpf: &Ebpf) -> Result<()> {
    let map = ebpf
        .map(map_key!("STACK_GUARD"))
        .with_context(|| format!("{STACK_GUARD_MAP} map"))?;
    match program_array_id(STACK_GUARD_MAP, map, 0)? {
        None => Ok(()),
        Some(id) => bail!("{STACK_GUARD_MAP} must stay empty but slot 0 holds program {id}"),
    }
}

/// PAIR_CALLS under a safe policy is never populated: its one slot must read
/// back empty before the freeze, so the never-attached pair continuation
/// cannot be armed later.
pub(super) fn require_empty_pair_calls(map: &Map) -> Result<()> {
    match program_array_id(PAIR_POLICY_MAP, map, PAIR_CALLS_SECOND_SLOT)? {
        None => Ok(()),
        Some(id) => {
            bail!(
                "{PAIR_POLICY_MAP} must stay empty under a safe policy but slot holds program {id}"
            )
        }
    }
}

pub(super) fn publish_tail_calls_with<S>(
    state: &mut S,
    worker_id: u32,
    mut write: impl FnMut(&mut S, u32) -> Result<()>,
    mut read: impl FnMut(&mut S, u32) -> Result<Option<u32>>,
    freeze: impl FnOnce(&mut S) -> Result<()>,
) -> Result<()> {
    write(state, TAIL_CALLS_INTERFACE_WORKER_SLOT)?;
    let actual_worker = read(state, TAIL_CALLS_INTERFACE_WORKER_SLOT)?;
    if actual_worker != Some(worker_id) {
        bail!(
            "TAIL_CALLS worker exact readback id {actual_worker:?} differs from loaded program {worker_id}"
        );
    }
    let actual_retired = read(state, TAIL_CALLS_TEMPLATE_SECOND_SLOT)?;
    if actual_retired.is_some() {
        bail!(
            "TAIL_CALLS retired template-second slot reads back {actual_retired:?}, must stay empty"
        );
    }
    freeze(state)
}

pub(super) fn publish_pair_calls_with<S>(
    state: &mut S,
    second_id: u32,
    mut write: impl FnMut(&mut S, u32) -> Result<()>,
    mut read: impl FnMut(&mut S, u32) -> Result<Option<u32>>,
    freeze: impl FnOnce(&mut S) -> Result<()>,
) -> Result<()> {
    write(state, PAIR_CALLS_SECOND_SLOT)?;
    let actual_second = read(state, PAIR_CALLS_SECOND_SLOT)?;
    if actual_second != Some(second_id) {
        bail!(
            "PAIR_CALLS template-second exact readback id {actual_second:?} differs from loaded program {second_id}"
        );
    }
    freeze(state)
}

/// For a session that loads no discovery hook: the tail-call arrays are proven
/// empty and frozen, so nothing can be put into them later.
pub(super) fn freeze_empty_tail_calls(ebpf: &mut Ebpf) -> Result<()> {
    let map = ebpf.map(TAIL_CALLS).context("TAIL_CALLS map")?;
    for slot in [
        TAIL_CALLS_INTERFACE_WORKER_SLOT,
        TAIL_CALLS_TEMPLATE_SECOND_SLOT,
    ] {
        if let Some(id) = program_array_id(TAIL_POLICY_MAP, map, slot)? {
            bail!("TAIL_CALLS slot {slot} already holds program {id}");
        }
    }
    freeze_map(TAIL_POLICY_MAP, map)?;
    if let Some(map) = ebpf.map(PAIR_CALLS) {
        require_empty_pair_calls(map)?;
        freeze_map(PAIR_POLICY_MAP, map)?;
    }
    Ok(())
}

pub(super) fn publish_and_freeze_tail_calls(ebpf: &mut Ebpf, enabled: bool) -> Result<()> {
    let (worker_fd, worker_id) = {
        let worker: &UProbe = ebpf
            .program("interface_list_worker")
            .context("program interface_list_worker missing from object")?
            .try_into()?;
        (worker.fd()?.try_clone()?, worker.info()?.id())
    };
    publish_tail_calls_with(
        ebpf,
        worker_id,
        |ebpf, slot| {
            let mut tails: ProgramArray<_> =
                ProgramArray::try_from(ebpf.map_mut(TAIL_CALLS).context("TAIL_CALLS map")?)?;
            tails.set(slot, &worker_fd, 0)?;
            Ok(())
        },
        |ebpf, slot| {
            let map = ebpf.map(TAIL_CALLS).context("TAIL_CALLS map")?;
            program_array_id(TAIL_POLICY_MAP, map, slot)
        },
        |ebpf| {
            let map = ebpf.map(TAIL_CALLS).context("TAIL_CALLS map")?;
            freeze_map(TAIL_POLICY_MAP, map)
        },
    )?;
    if !enabled {
        // The unsafe object under a safe policy still carries PAIR_CALLS:
        // prove it empty and freeze it so the never-attached pair
        // continuation cannot be armed later. Default and Inventory objects
        // have no such map (validate_policy_maps proved it absent).
        if let Some(map) = ebpf.map(PAIR_CALLS) {
            require_empty_pair_calls(map)?;
            freeze_map(PAIR_POLICY_MAP, map)?;
        }
        return Ok(());
    }
    let (second_fd, second_id) = {
        let second: &UProbe = ebpf
            .program("p11_entry_template_second")
            .context("program p11_entry_template_second missing from object")?
            .try_into()?;
        (second.fd()?.try_clone()?, second.info()?.id())
    };
    publish_pair_calls_with(
        ebpf,
        second_id,
        |ebpf, slot| {
            let mut pairs: ProgramArray<_> =
                ProgramArray::try_from(ebpf.map_mut(PAIR_CALLS).context("PAIR_CALLS map")?)?;
            pairs.set(slot, &second_fd, 0)?;
            Ok(())
        },
        |ebpf, slot| {
            let map = ebpf.map(PAIR_CALLS).context("PAIR_CALLS map")?;
            program_array_id(PAIR_POLICY_MAP, map, slot)
        },
        |ebpf| {
            let map = ebpf.map(PAIR_CALLS).context("PAIR_CALLS map")?;
            freeze_map(PAIR_POLICY_MAP, map)
        },
    )
}

impl Session {
    #[allow(dead_code)] // Staged for the Session-bound complete counter reader.
    pub(crate) const fn counter_collection_generation(&self) -> NonZeroU64 {
        self.setup.counter_collection_generation()
    }

    pub(super) fn semantic_descriptors(&self) -> Result<Vec<SlotSemantics>> {
        crate::bpf_maps::descriptors::slots::all(&self.ebpf)
    }

    /// Cumulative EVENTS ring reserve failures (EVIDENCE_RING_LOSS,
    /// all CPUs): records the kernel dropped because the ring was
    /// full. The inventory lane polls this every commit; rises are
    /// disclosed, never silent.
    pub(crate) fn events_ring_loss(&self) -> Result<u64> {
        let evidence: PerCpuArray<_, u64> = PerCpuArray::try_from(
            crate::bpf_maps::counters::evidence::map(&self.ebpf).context("EVIDENCE map")?,
        )?;
        Ok(evidence
            .get(&EVIDENCE_RING_LOSS, 0)?
            .iter()
            .copied()
            .fold(0u64, u64::saturating_add))
    }

    /// One length-stash counter (all CPUs): a single native map
    /// lookup. The machine charges and deadline-checks each lookup
    /// separately; the plain path reads both back to back.
    pub(super) fn length_stash_counter(&self, index: &u32) -> Result<u64> {
        let evidence: PerCpuArray<_, u64> = PerCpuArray::try_from(
            crate::bpf_maps::counters::evidence::map(&self.ebpf).context("EVIDENCE map")?,
        )?;
        Ok(evidence
            .get(index, 0)?
            .iter()
            .copied()
            .fold(0u64, u64::saturating_add))
    }

    /// Cumulative `EVIDENCE_START` insert failures (all CPUs): the
    /// stash map was full, so the call runs without retention.
    pub(crate) fn length_stash_insert_failures(&self) -> Result<u64> {
        self.length_stash_counter(&EVIDENCE_LENGTH_INSERT_FAILURES)
    }

    /// Cumulative stash mismatches (all CPUs): the return's START
    /// stamp disagreed with the retained row; deleted and counted,
    /// never a guessed length.
    pub(crate) fn length_stash_mismatches(&self) -> Result<u64> {
        self.length_stash_counter(&EVIDENCE_LENGTH_STASH_MISMATCHES)
    }

    /// Cumulative length-stash losses (all CPUs): `EVIDENCE_START`
    /// insert failures (the stash map was full, so the call runs
    /// without retention) and stash mismatches (the return's START
    /// stamp disagreed with the retained row; deleted and counted,
    /// never a guessed length). The inventory lane polls these
    /// beside the ring loss; rises are disclosed, never silent.
    pub(crate) fn length_stash_loss(&self) -> Result<(u64, u64)> {
        Ok((
            self.length_stash_insert_failures()?,
            self.length_stash_mismatches()?,
        ))
    }

    /// The live fault/sticky generation cells (INSTANCE_GEN fault,
    /// sticky), for the stuck-transaction diagnostic only: sticky
    /// names a host-wide fork-marking failure, fault counts BPF plus
    /// userspace raises. Test-visible; production behavior never
    /// reads it.
    #[cfg(test)]
    pub(crate) fn instance_fault_cells_for_test(&self) -> Result<(u64, u64)> {
        let maps = self.instance_maps();
        Ok((maps.fault()?, maps.sticky()?))
    }

    pub(crate) fn counter_snapshot(&self) -> Result<CounterSnapshot> {
        let counters: PerCpuArray<_, u64> = PerCpuArray::try_from(
            crate::bpf_maps::counters::discovery::map(&self.ebpf).context("COUNTERS map")?,
        )?;
        let read = |index| -> Result<u64> {
            Ok(counters
                .get(&index, 0)?
                .iter()
                .copied()
                .fold(0u64, u64::saturating_add))
        };
        let evidence: PerCpuArray<_, u64> = PerCpuArray::try_from(
            crate::bpf_maps::counters::evidence::map(&self.ebpf).context("EVIDENCE map")?,
        )?;
        let abi_refusals = evidence
            .get(&EVIDENCE_ABI_REFUSALS, 0)?
            .iter()
            .copied()
            .fold(0u64, u64::saturating_add);
        counter_snapshot_with(read, abi_refusals)
    }

    /// Per-ring submitted totals from the `PRODUCED` map: the kernel
    /// half of the ring cross-check. Read beside [`Self::counter_snapshot`];
    /// a missing or malformed map errors like every other control read.
    pub(crate) fn produced_snapshot(&self) -> Result<ProducedSnapshot> {
        let produced: PerCpuArray<_, u64> = PerCpuArray::try_from(
            crate::bpf_maps::counters::produced::map(&self.ebpf).context("PRODUCED map")?,
        )?;
        produced_snapshot_with(|index| {
            Ok(produced
                .get(&index, 0)?
                .iter()
                .copied()
                .fold(0u64, u64::saturating_add))
        })
    }

    /// One gate-1 `Array` cell, when this build carries the gate and the
    /// loaded object carries the map. A gate-0 session binds nothing; a
    /// malformed map errors like every other control read.
    pub(super) fn gate_cell<T: aya::Pod>(
        &self,
        name: &str,
        map: Option<ReadMap<'_>>,
    ) -> Result<Option<T>> {
        if !LOADER_GATE_BUILD {
            return Ok(None);
        }
        let Some(map) = map else {
            return Ok(None);
        };
        let cell: Array<_, T> = Array::try_from(map).with_context(|| format!("{name} gate map"))?;
        Ok(Some(
            cell.get(&0, 0)
                .with_context(|| format!("{name} gate cell"))?,
        ))
    }

    /// The loader-gate control cell for the snapshot read path. Unpublished
    /// (zero) cells read back as real zero bytes; the snapshot mapping
    /// refuses them honestly.
    pub(crate) fn loader_gate_control(&self) -> Result<Option<LoaderGateControl>> {
        {
            use crate::bpf_maps::identity_controls::loader_gate;
            self.gate_cell(loader_gate::LABEL, loader_gate::map(&self.ebpf))
        }
    }

    /// The published bank-select word for the snapshot read path.
    pub(crate) fn image_bank_select(&self) -> Result<Option<ImageBankSelect>> {
        {
            use crate::bpf_maps::identity_controls::bank_select;
            self.gate_cell(bank_select::LABEL, bank_select::map(&self.ebpf))
        }
    }

    /// The bank-B control cell for the snapshot read path. Unpublished
    /// until bank-B preparation lands.
    pub(crate) fn bank_b_control(&self) -> Result<Option<ImageIdentityControl>> {
        {
            let map = self.ebpf.map(map_key!("COOKIE_CTL_B"));
            self.gate_cell("COOKIE_CTL_B", map.map(ReadMap::from))
        }
    }

    /// The loader gate's owner, which takes the gate's maps out of this
    /// session. `None` when the gate is not built in.
    #[allow(dead_code)] // staged: the acknowledgement wiring is the first caller
    pub(crate) fn open_loader_gate(
        &mut self,
        descriptor_ceiling: u64,
    ) -> Result<Option<crate::discovery::loader_gate::LoaderAckDriver>> {
        crate::discovery::loader_gate::LoaderAckDriver::open(&mut self.ebpf, descriptor_ceiling)
    }

    pub(crate) fn physical_gap_summary(&self) -> PhysicalGapSummary {
        self.book.gap_summary()
    }

    /// Snapshot the PID-scope exec witness for K0 selected detail:
    /// the broad tap's lifecycle facts, `None` when this session
    /// watches no single original, `Err` when the witness failed.
    /// Read-only; the DISCOVERY drains keep feeding the tap.
    pub(crate) fn pid_lifecycle_facts(
        &self,
    ) -> Result<Option<LifecycleFacts>, PidContinuityRefusal> {
        self.pid_lifecycle
            .as_ref()
            .map(|tap| tap.facts())
            .transpose()
    }

    /// Attach points that failed — reported as an evidence gap, never
    /// silently treated as zero calls.
    pub fn attach_failures(&self) -> &[(u32, String)] {
        self.attach.list()
    }

    /// Slots that should have left but keep their hooks, with the reason:
    /// their counts may go on for too long.
    pub(crate) fn kept_hooks(&self) -> &BTreeMap<u32, String> {
        self.detach.kept_hooks()
    }

    /// Slots the latest `attach_targets` call left unfinished by fd
    /// exhaustion: the engine withholds these for a next-tick retry.
    pub(crate) fn attach_exhausted_slots(&self) -> BTreeSet<u32> {
        self.attach.exhausted_slots()
    }

    /// Detach failures remain available after the terminal best-effort drain.
    pub fn detach_failures(&self) -> &[String] {
        self.detach.failures()
    }

    /// Exact metadata retained by the current owned static attachment, never
    /// reconstructed from a pathname or caller-supplied offset.
    pub(crate) fn instance_endpoint(&self, slot: u32) -> Option<crate::semantic_capture::Endpoint> {
        let target = self.book.retained().get(&slot)?;
        let watched = self.proofs.instance().watched(target.slot.object)?;
        Some(crate::semantic_capture::Endpoint {
            object: target.slot.object,
            file_slot: watched.file_slot,
            offset: target.slot.file_offset,
        })
    }

    /// Retained current attachment and exact descriptor readback, obtained
    /// by the Session itself. No caller-supplied positive attachment facts.
    pub(crate) fn semantic_receipt_target(
        &self,
        slot: u32,
    ) -> std::result::Result<
        crate::discovery::identity::RetainedInventoryTarget,
        crate::semantic_capture::CurrentReceiptRefusal,
    > {
        use crate::semantic_capture::CurrentReceiptRefusal as Refusal;
        let len = self.semantic_receipt_readback_len();
        if self.semantic_receipt_readback_stride(0, len, None)? != len {
            return Err(Refusal::Attachment);
        }
        let mut walk = crate::semantic_capture::SidesWalk::default();
        if self.semantic_receipt_sides_stride(slot, &mut walk, usize::MAX)
            != crate::semantic_capture::SidesStep::Found
        {
            return Err(Refusal::Attachment);
        }
        self.semantic_receipt_target_tail(slot)
    }

    /// Descriptor entries one complete receipt readback compares.
    pub(crate) fn semantic_receipt_readback_len(&self) -> u32 {
        p11scope_ebpf_common::MAX_DESCRIPTORS
    }

    /// One stride of the receipt's DESCRIPTORS readback: one map lookup
    /// per entry in `start..start + len`, each compared with the
    /// canonical table and none started at or after `deadline`. The
    /// entries compared; a complete readback is the strides over
    /// `0..semantic_receipt_readback_len()`.
    pub(crate) fn semantic_receipt_readback_stride(
        &self,
        start: u32,
        len: u32,
        deadline: Option<std::time::Instant>,
    ) -> std::result::Result<u32, crate::semantic_capture::CurrentReceiptRefusal> {
        use crate::semantic_capture::CurrentReceiptRefusal as Refusal;
        let descriptors =
            crate::bpf_maps::descriptors::slots::view(&self.ebpf).ok_or(Refusal::Attachment)?;
        semantic_receipt_readback_range(
            self.setup.policy(),
            descriptors.len() as usize,
            start,
            len,
            || deadline.is_none_or(|d| image_query::deadline_open_at(crate::clock::now(), d)),
            |index| descriptors.get(&index, 0).map_err(|_| Refusal::Attachment),
        )
    }

    /// One stride of the receipt's static-side walk for `slot`: visits
    /// at most `units` links and member slots from `walk`, noting the
    /// entry and return sides found. `Found` once both are seen,
    /// `Missing` when the registry ends first, `More` when the stride
    /// ran out. The position means something only under the
    /// [`Self::attachment_revision`] it was taken under.
    pub(crate) fn semantic_receipt_sides_stride(
        &self,
        slot: u32,
        walk: &mut crate::semantic_capture::SidesWalk,
        units: usize,
    ) -> crate::semantic_capture::SidesStep {
        static_sides_stride_from(self.book.links(), slot, walk, units)
    }

    /// The receipt's final retained-target check after a complete
    /// readback and side walk: the retained static entry, its watched
    /// object and one file-identity check.
    pub(crate) fn semantic_receipt_target_tail(
        &self,
        slot: u32,
    ) -> std::result::Result<
        crate::discovery::identity::RetainedInventoryTarget,
        crate::semantic_capture::CurrentReceiptRefusal,
    > {
        use crate::semantic_capture::CurrentReceiptRefusal as Refusal;
        let retained = self.book.retained().get(&slot).ok_or(Refusal::Attachment)?;
        if retained.slot.index != slot {
            return Err(Refusal::Attachment);
        }
        let watched = self
            .proofs
            .instance()
            .watched(retained.slot.object)
            .ok_or(Refusal::Attachment)?;
        let target = watched.retained_target();
        if target.check_unchanged() != Ok(true) {
            return Err(Refusal::Attachment);
        }
        Ok(target)
    }

    /// Read current identity and complete epochs under the original custody;
    /// these are I/O results, not a constructor for registration authority.
    pub(crate) fn semantic_receipt_state(
        &mut self,
        pin: &crate::process::PidPin,
        image: p11scope_ebpf_common::ImageIdentity,
        endpoint: crate::semantic_capture::Endpoint,
        slot: u32,
        deadline: std::time::Instant,
    ) -> std::result::Result<
        (
            p11scope_ebpf_common::ImageIdentity,
            image_query::CompleteEpochs,
            crate::discovery::identity::RetainedInventoryTarget,
        ),
        crate::semantic_capture::CurrentReceiptRefusal,
    > {
        use crate::semantic_capture::CurrentReceiptRefusal as Refusal;
        let budget = || {
            if image_query::deadline_open_at(crate::clock::now(), deadline) {
                Ok(())
            } else {
                Err(Refusal::Deadline)
            }
        };
        budget()?;
        if self.instance_endpoint(slot) != Some(endpoint) {
            return Err(Refusal::Attachment);
        }
        let target = self.semantic_receipt_target(slot)?;
        let window = image_query::receipt_window(capture::ReadWindow::new(16_384, deadline))?;
        // before-query raised discarded: it predates both epoch reads
        // below, and is reflected in the fault cell they seal.
        let before = self
            .query_images(&[pin], window)
            .map_err(semantic_receipt_query_refusal)?;
        let before_image = image_query::receipt_before_image(&before, image.task_cookie)?;
        budget()?;
        let pidfd = image_query::receipt_pidfd(pin.pidfd())?;
        let first = image_query::receipt_epoch_read(
            self.instance_maps()
                .complete_epochs(pidfd, endpoint.file_slot),
        )?;
        budget()?;
        let second = image_query::receipt_epoch_read(
            self.instance_maps()
                .complete_epochs(pidfd, endpoint.file_slot),
        )?;
        let (after_image, after_raised) = image_query::receipt_after_image(
            self.query_images_raised(&[pin], window)
                .map_err(semantic_receipt_query_refusal)?,
            image.task_cookie,
        )
        .map_err(|_| Refusal::Epoch)?;
        budget()?;
        let current_target = self.semantic_receipt_target(slot)?;
        if self.instance_endpoint(slot) != Some(endpoint)
            || !Arc::ptr_eq(
                &target.retirement_lease(),
                &current_target.retirement_lease(),
            )
            || target.check_unchanged() != Ok(true)
        {
            return Err(Refusal::Attachment);
        }
        if image_query::receipt_is_stale(&first, &second, before_image, after_image, after_raised) {
            return Err(Refusal::Epoch);
        }
        Ok((after_image, second, current_target))
    }

    /// Approved mechanism ids the `MECH_SHAPE` publication could not fit;
    /// the official-first subset published instead (ruling JK-22a). Zero
    /// unless the approval union exceeded the map.
    pub(crate) fn unpublished_mechanisms(&self) -> u64 {
        self.setup.unpublished_mechanisms()
    }
}
