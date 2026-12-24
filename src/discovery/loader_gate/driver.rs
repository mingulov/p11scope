//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! STAGED: no production caller; activation obligations in the internal staged-registry plan.
//! Staged T-L3 Engine acknowledgement for loader lifetimes (packet 6.09b).
//!
//! Engine-facing endpoints over the L1 [`LifetimeRegistry`]: every Engine
//! queue, scan, descriptor and link-cleanup site charges here, and the slot
//! acknowledges only after each reaches disposition. Staged: production
//! allocation stays on [`LoaderRegistry`]'s 256-context refusal path until
//! activation; no production caller exists yet.
//!
//! QueueKind to Engine mapping (OPEN-2; activation connects these sites).
//! Charge/dispose below means queue entry/exit per loader incarnation: a
//! record already charged that leaves its queue structure temporarily
//! (take/drain) and returns without dispatch keeps its single charge —
//! only fresh entries charge, only true exits dispose. Re-park and
//! put-back sites are marked so activation never double-charges them.
//! - `Collected`: `Engine::pending_discovery_records` (`engine.rs:395`);
//!   charge once per fresh record at its ingress boundary, before
//!   retention/dispatch: Finish pull (`:26719`), diverted-fresh rejoins
//!   (`:20400`, `:20476`), backlog fresh pull (`:27131-27146`), ordinary
//!   fresh suffix (`:27352-27356`). Dispose at per-record dispatch drain
//!   (Finish `:26921-26926`). Shared first parks hold mixed provenance:
//!   counter-failure put-back (`:27169`), ordinary counter/barrier parks
//!   (`:27361`, `:27374`) and later carries (`:27421`) may hold fresh
//!   records (charge stays from ingress) or replays (never recharged).
//!   The no-recharge rule below is conditioned on that ingress charge
//!   having occurred. Internal moves, never a new charge: re-parks
//!   (`:20249`, parked extends `:20399`, `:20409`, `:20419`, `:20434`),
//!   take/put-backs (`:26936`, pending-prefix take `:27147-27152` with
//!   `:27169`/`:27218`/`:27224`/`:27242`, pending take `:27351` with
//!   `:27421`) and the deferred re-queue (`:22657`).
//! - `Pending`: `Engine::pending_loader_arm_scans` (`engine.rs:628`, a
//!   `BTreeSet`); charge only on new-key insert (`:17469-17472`),
//!   dispose at serve (`:15144`, `:15159`, `:15162`, `:15763`),
//!   retirement prune (`:18476`) or bulk dispose (capture-end clear
//!   `:10650`, `release_view_id` retain `:11195`, shutdown clear `:18003`).
//! - `Deferred`: `TerminalDispatch::deferred_mismatches` (`engine.rs:4729`);
//!   charge at deferral (`:15716`), dispose at the ordinary settle
//!   (`:20477` into `:19722`) or the terminal-path settle (`:18363-18364`).
//! - `TerminalBatch`: `Engine::terminal_batch` (`engine.rs:393`); charge
//!   at `retain_terminal_batch` (`:18063`, extends at `:18074`),
//!   `TerminalBatch::extend` (`:4746`) and
//!   `handoff_precharged_terminal_records` (`:18033`, extends at `:18048`);
//!   dispose per record at `dispatch_terminal_batch` (`:18272`, removed
//!   per credit `:18325-18328`, restored if incomplete `:18370-18372`).
//!   Deferred transfer (`take_terminal_batch_for_deferred`, `:18186`,
//!   via `:18410`/`:18563`) is not a dispose: the charge stays on the
//!   token while the deferred item holds the batch, and disposition
//!   happens only at terminal dispatch after
//!   `reconcile_terminal_authority` (`:18192`) returns it.
//! - `SelectionHandoff`: `TerminalSelectionHandoffs` (`engine.rs:2624`),
//!   created empty per pass (`:20259`) and per graph-consume step
//!   (`:26229`, always empty there — "no record dispatch fills them",
//!   `:26214-26218`); charge per record at the dispatch push
//!   (`:20075-20078`), dispose at the move into the batch (`:18543`,
//!   after remove plus owner check `:18524-18533`), per-pass rejects
//!   (`:18540`, `:18595`) or the reject-all dispose (`:20721-20725`).
//! - scans: `Engine::pending_loader_scans` (`engine.rs:625`); charge only
//!   on new-key insert (`:12116`; a dedup hit lowers the timestamp at
//!   `:12106-12108` and a capacity drop at `:12110-12115` charges
//!   nothing — the `:12110` bound check shares `MAX_LOADER_CONTEXTS`
//!   with the L1/L2 256-context gate), settle at `:12134`, `:12151`,
//!   `:12168`, `:15558` and `:15798` (`defer_loader_memory_scan`
//!   `:12105`, RT_ADD call `:15765`).
//! - descriptors: per-context dynamic export cookies (`attach_dynamic_export`,
//!   `:17059`, success arm `:17076`); charge at attach success, release at
//!   `detach_dynamic_context` (`:17796`, `:18491`), settle at terminal
//!   dispatch completion (`loader_registry.remove(owner)`, `:18374`).
//! - link cleanup: the `EngineSession::detach_dynamic_context` verdict
//!   (`:17796`, `:18491`): `record_link_cleanup(!detach_failed)`.
//! - native retirement: T-L2 `insert_state`/`remove_state`; a failed removal
//!   keeps quarantine plus replacement refusal, never an automatic reclaim.
//!
//! Finish/stop repairs (the `391a9e36` port): [`LoaderAckDriver::finish_ack`]
//! surfaces the actual refusal while keeping custody, quarantine and the
//! replacement block; a spent fence for reclaimed storage settles
//! idempotently and never names a successor.

use super::super::loader::{LoaderContextId, LoaderRegistry};
use super::cells::{GateCells, GateRow};
use super::lifetime::{
    ConsumerDrain, ExportBinding, LifetimeDomain, LifetimeError, LifetimeRegistry,
    LoaderRetirement, LoaderRetirementFence, LoaderToken, PrefixOutcome, QueueKind, ReclaimedSlot,
    SlotPhase, SlotView,
};

/// Staged T-L3 acknowledgement driver: one Session domain over one staged
/// generation registry. Activation owns exactly one of these per Engine.
pub(crate) struct LoaderAckDriver {
    registry: LifetimeRegistry,
    domain: LifetimeDomain,
    cells: GateCells,
}

/// Whether a loaded program retires gate rows. Only
/// `p11_owner_start_remove_loader` (`crates/ebpf/native/task_owner.c`) does,
/// and no program calls it yet. A test compares this with the BPF sources.
const ROWS_ARE_RETIRED: bool = false;

impl LoaderAckDriver {
    /// The driver of a loaded object's gate; `None` when the gate is not
    /// built in. It takes the gate's maps, so an object has one driver.
    ///
    /// Precondition for activation: a BPF program that calls
    /// `p11_owner_start_remove_loader` when a loader hit ends. A row no
    /// program retires stays live, `finish_ack` then refuses to acknowledge
    /// it, and every slot a hook has used once is withheld for good. Until
    /// there is such a program this refuses with `NoRetiringProgram`.
    pub(crate) fn open(
        ebpf: &mut crate::bpf_maps::Ebpf,
        descriptor_ceiling: u64,
    ) -> anyhow::Result<Option<Self>> {
        GateCells::take(ebpf)?
            .map(|cells| Ok(Self::opened(cells, descriptor_ceiling)?))
            .transpose()
    }

    fn opened(cells: GateCells, descriptor_ceiling: u64) -> Result<Self, LifetimeError> {
        if !ROWS_ARE_RETIRED {
            return Err(LifetimeError::NoRetiringProgram);
        }
        Self::with_cells(cells, descriptor_ceiling)
    }

    /// The driver of a real gate whose rows no program retires.
    #[cfg(test)]
    pub(crate) fn open_unretired(
        ebpf: &mut crate::bpf_maps::Ebpf,
        descriptor_ceiling: u64,
    ) -> anyhow::Result<Option<Self>> {
        GateCells::take(ebpf)?
            .map(|cells| Ok(Self::with_cells(cells, descriptor_ceiling)?))
            .transpose()
    }

    fn with_cells(cells: GateCells, descriptor_ceiling: u64) -> Result<Self, LifetimeError> {
        let domain = LifetimeDomain::mint();
        Ok(Self {
            registry: LifetimeRegistry::new(domain, descriptor_ceiling)?,
            domain,
            cells,
        })
    }

    /// What the kernel's row for `slot` says now.
    pub(crate) fn gate_row(&self, slot: u8) -> Result<GateRow, String> {
        self.cells.row(slot)
    }

    /// Reserve storage and burn one generation for a new loader incarnation.
    pub(crate) fn prepare_new(&mut self) -> Result<LoaderToken, LifetimeError> {
        self.registry.prepare_new(self.domain)
    }

    pub(crate) fn activate(&mut self, token: LoaderToken) -> Result<(), LifetimeError> {
        self.registry.activate(self.domain, token)
    }

    pub(crate) fn slot_state(&self, slot: u8) -> SlotView {
        self.registry.slot_state(slot)
    }

    pub(crate) fn phase_of(&self, token: LoaderToken) -> Option<SlotPhase> {
        self.registry.phase_of(token)
    }

    pub(crate) fn charged_contexts(&self) -> usize {
        self.registry.charged_contexts()
    }

    /// Whether a successor incarnation is refused for this slot. True while
    /// the slot is live, including permanent quarantine, and for good once its
    /// acknowledgement was refused. Never auto-clears.
    pub(crate) fn replacement_blocked(&self, slot: u8) -> bool {
        matches!(
            self.registry.slot_state(slot),
            SlotView::Live { .. } | SlotView::Withheld { .. }
        )
    }

    /// Activation bridge: resolve one allocated Engine context to its staged
    /// adapter token (generation 1). Consumes the (a) gate; unallocated ids
    /// refuse.
    pub(crate) fn token_for_context(
        registry: &LoaderRegistry,
        id: LoaderContextId,
    ) -> Option<LoaderToken> {
        registry.token_for(id)
    }

    /// Activation bridge: resolve one staged adapter token to its allocated
    /// Engine context. Consumes the (a) gate; stale and foreign tokens refuse.
    pub(crate) fn context_for_token(
        registry: &LoaderRegistry,
        token: LoaderToken,
    ) -> Option<LoaderContextId> {
        registry.id_for_token(token)
    }

    /// Collected: one loader record entered `pending_discovery_records`
    /// fresh (Finish pull, diverted-fresh rejoin, backlog fresh pull,
    /// ordinary fresh suffix). Call once per fresh record at its ingress
    /// boundary, before retention/dispatch. Re-parks and take/put-backs
    /// keep the existing charge and never call this again; shared first
    /// parks (`:26916`, `:27108`, `:27121`, `:27168`) hold mixed
    /// provenance, so the no-recharge rule holds only where the ingress
    /// charge above occurred.
    pub(crate) fn note_collected_record(
        &mut self,
        token: LoaderToken,
    ) -> Result<(), LifetimeError> {
        self.registry
            .collect_record(self.domain, token, QueueKind::Collected)
    }

    /// Collected: one queued loader record dispatched.
    pub(crate) fn note_record_dispatched(
        &mut self,
        token: LoaderToken,
    ) -> Result<(), LifetimeError> {
        self.registry
            .dispose_record(self.domain, token, QueueKind::Collected)
    }

    /// Pending: one catch-up scan owed. Charge only on new-key insert:
    /// activation calls this only when the `BTreeSet` insert reports a
    /// new key, never for a duplicate.
    pub(crate) fn note_arm_scan_owed(&mut self, token: LoaderToken) -> Result<(), LifetimeError> {
        self.registry
            .collect_record(self.domain, token, QueueKind::Pending)
    }

    /// Pending: one owed catch-up scan served, pruned or bulk-disposed.
    pub(crate) fn note_arm_scan_served(&mut self, token: LoaderToken) -> Result<(), LifetimeError> {
        self.registry
            .dispose_record(self.domain, token, QueueKind::Pending)
    }

    /// Deferred: one loader mismatch deferred for EXEC explanation.
    pub(crate) fn note_mismatch_deferred(
        &mut self,
        token: LoaderToken,
    ) -> Result<(), LifetimeError> {
        self.registry
            .collect_record(self.domain, token, QueueKind::Deferred)
    }

    /// Deferred: one deferred mismatch settled, on the ordinary or the
    /// terminal path.
    pub(crate) fn note_mismatch_settled(
        &mut self,
        token: LoaderToken,
    ) -> Result<(), LifetimeError> {
        self.registry
            .dispose_record(self.domain, token, QueueKind::Deferred)
    }

    /// TerminalBatch: one record retained in `terminal_batch`.
    pub(crate) fn note_terminal_record_retained(
        &mut self,
        token: LoaderToken,
    ) -> Result<(), LifetimeError> {
        self.registry
            .collect_record(self.domain, token, QueueKind::TerminalBatch)
    }

    /// TerminalBatch: one terminal record dispatched. Deferred transfer
    /// into a `DeferredDiscoveryItem` is not a dispose: the charge stays
    /// on the token while the deferred item holds the batch.
    pub(crate) fn note_terminal_record_dispatched(
        &mut self,
        token: LoaderToken,
    ) -> Result<(), LifetimeError> {
        self.registry
            .dispose_record(self.domain, token, QueueKind::TerminalBatch)
    }

    /// SelectionHandoff: one selection record pushed onto the per-pass
    /// handoff map at dispatch.
    pub(crate) fn note_handoff_staged(&mut self, token: LoaderToken) -> Result<(), LifetimeError> {
        self.registry
            .collect_record(self.domain, token, QueueKind::SelectionHandoff)
    }

    /// SelectionHandoff: one staged record moved into the terminal batch.
    pub(crate) fn note_handoff_moved(&mut self, token: LoaderToken) -> Result<(), LifetimeError> {
        self.registry
            .dispose_record(self.domain, token, QueueKind::SelectionHandoff)
    }

    /// SelectionHandoff: one staged record rejected (wrong owner, failed
    /// authority, or the end-of-pass reject-all). A disposed rejection,
    /// like the move.
    pub(crate) fn note_handoff_rejected(
        &mut self,
        token: LoaderToken,
    ) -> Result<(), LifetimeError> {
        self.registry
            .dispose_record(self.domain, token, QueueKind::SelectionHandoff)
    }

    /// Scans: one loader memory scan deferred. Charge only on new-key
    /// insert: activation calls this only on the `:11893` insert path,
    /// never for a dedup hit or a capacity drop.
    pub(crate) fn note_scan_deferred(&mut self, token: LoaderToken) -> Result<(), LifetimeError> {
        self.registry.register_scan(self.domain, token)
    }

    /// Scans: one deferred scan serviced or settled.
    pub(crate) fn note_scan_settled(&mut self, token: LoaderToken) -> Result<(), LifetimeError> {
        self.registry.settle_scan(self.domain, token)
    }

    /// Descriptors: one dynamic export bound; returns its cookie.
    pub(crate) fn note_export_bound(
        &mut self,
        token: LoaderToken,
        binding: ExportBinding,
    ) -> Result<u64, LifetimeError> {
        self.registry.bind_export(self.domain, token, binding)
    }

    /// Descriptors: one export's links closed at detach. The charge stays
    /// until deferred dispatch settles.
    pub(crate) fn note_export_released(
        &mut self,
        token: LoaderToken,
        cookie: u64,
    ) -> Result<(), LifetimeError> {
        self.registry.release_export(self.domain, token, cookie)
    }

    /// Descriptors: one export settled at terminal dispatch completion.
    pub(crate) fn note_export_settled(
        &mut self,
        token: LoaderToken,
        cookie: u64,
    ) -> Result<(), LifetimeError> {
        self.registry.settle_export(self.domain, token, cookie)
    }

    /// Native: one short callback guard acquired (T-L2 seam).
    pub(crate) fn note_short_acquired(&mut self, token: LoaderToken) -> Result<(), LifetimeError> {
        self.registry.acquire_short(self.domain, token)
    }

    /// Native: one short callback guard released (T-L2 seam).
    pub(crate) fn note_short_released(&mut self, token: LoaderToken) -> Result<(), LifetimeError> {
        self.registry.release_short(self.domain, token)
    }

    /// Native: one discovery-state long lease inserted (T-L2 seam).
    pub(crate) fn note_state_inserted(&mut self, token: LoaderToken) -> Result<(), LifetimeError> {
        self.registry.insert_state(self.domain, token)
    }

    /// Native: one guarded removal settled (T-L2 seam). A failed removal
    /// quarantines permanently and refuses replacement; nothing reclaims.
    pub(crate) fn note_state_removed(
        &mut self,
        token: LoaderToken,
        deleted: bool,
    ) -> Result<(), LifetimeError> {
        self.registry.remove_state(self.domain, token, deleted)
    }

    /// Link cleanup: the `detach_dynamic_context` verdict for one retiring
    /// context. Failure retains custody; a later success may still complete.
    pub(crate) fn note_link_cleanup(
        &mut self,
        token: LoaderToken,
        detached_cleanly: bool,
    ) -> Result<(), LifetimeError> {
        self.registry
            .record_link_cleanup(self.domain, token, detached_cleanly)
    }

    /// Close new entry admission for the exact token.
    pub(crate) fn begin_retirement(
        &mut self,
        token: LoaderToken,
    ) -> Result<LoaderRetirement, LifetimeError> {
        self.registry.begin_retirement(self.domain, token)
    }

    /// Observe closed-and-zero: every accepted body and discovery-state lease
    /// has finished.
    pub(crate) fn observe_closed_zero(
        &mut self,
        retirement: &LoaderRetirement,
    ) -> Result<(), LifetimeError> {
        self.registry.observe_closed_zero(retirement)
    }

    /// Sample the retained ring's exact producer position. Fixed once.
    pub(crate) fn sample_q(
        &mut self,
        retirement: &LoaderRetirement,
        fence_q: u64,
    ) -> Result<(), LifetimeError> {
        self.registry.sample_q(retirement, fence_q)
    }

    /// Drain the fixed prefix with the single consumer.
    pub(crate) fn drain_prefix(
        &mut self,
        retirement: &LoaderRetirement,
        drain: ConsumerDrain,
    ) -> Result<PrefixOutcome, LifetimeError> {
        self.registry.drain_prefix(retirement, drain)
    }

    /// Mint the typed fence after close, closed-zero and Q sampling. Queue
    /// and scan disposition are the acknowledgement's business, not the
    /// mint's.
    pub(crate) fn mint_fence(
        &mut self,
        retirement: &LoaderRetirement,
    ) -> Result<LoaderRetirementFence, LifetimeError> {
        self.registry.mint_fence(retirement)
    }

    /// Finish-path acknowledgement for one loader retirement fence (the
    /// `391a9e36` port). Every refusal keeps custody: the context, its queued
    /// references, scans, descriptors and ownership stay held, and replacement
    /// stays blocked until a settled acknowledgement frees storage. Nothing
    /// auto-reclaims; a spent fence never names a successor.
    pub(crate) fn finish_ack(
        &mut self,
        fence: &LoaderRetirementFence,
        drain: ConsumerDrain,
    ) -> LoaderFinishOutcome {
        // Idempotent Finish: a spent fence for already-reclaimed storage
        // settles without touching any successor. The pre-check validates
        // the fence domain first, like the acknowledgement itself, so a
        // foreign fence abandons instead of settling idempotently on
        // another registry's settlement. Anything else goes through the
        // acknowledgement, which keeps custody on every refusal.
        match self.registry.fence_settled(fence) {
            Err(error) => return LoaderFinishOutcome::Abandoned(error),
            Ok(Some(token)) => {
                return LoaderFinishOutcome::AlreadySettled {
                    slot: token.slot(),
                    retired_generation: token.generation(),
                };
            }
            Ok(None) => {}
        }
        match self.registry.ack_fence(fence, drain) {
            // The slot admits a successor only after the kernel's side was
            // acknowledged; both happen here, before anyone can ask for one.
            Ok(receipt) => match self.cells.acknowledge(&receipt) {
                Ok(()) => LoaderFinishOutcome::Settled(receipt),
                Err(error) => {
                    self.registry.withhold(&receipt);
                    LoaderFinishOutcome::Abandoned(error)
                }
            },
            Err(error) if is_waiting_for_custody(&error) => LoaderFinishOutcome::Waiting(error),
            Err(error) => LoaderFinishOutcome::Abandoned(error),
        }
    }
}

/// Acknowledgement refusals that name outstanding custody a later Finish
/// pass may still dispose. Every other refusal is terminal for the fence:
/// quarantine-class failure or a spent fence.
fn is_waiting_for_custody(error: &LifetimeError) -> bool {
    matches!(
        error,
        LifetimeError::DrainIncomplete { .. }
            | LifetimeError::ForeignBusyBeforeQ
            | LifetimeError::RecordsPending { .. }
            | LifetimeError::ScansPending(_)
            | LifetimeError::DescriptorsPending(_)
            | LifetimeError::CleanupIncomplete
    )
}

/// Finish-path acknowledgement outcome for one loader retirement fence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LoaderFinishOutcome {
    /// The fence acknowledged; storage is reclaimable for a successor.
    Settled(ReclaimedSlot),
    /// The fence is spent but its retirement already settled: the slot is
    /// reclaimable for the fence's own generation. Idempotent Finish.
    AlreadySettled { slot: u8, retired_generation: u32 },
    /// Outstanding custody the Finish pass must wait for. Nothing dropped.
    Waiting(LifetimeError),
    /// Terminal refusal: quarantine-class failure. Finish ends incompletely
    /// with the actual refusal; quarantine and replacement refusal stay held.
    Abandoned(LifetimeError),
}

impl LoaderFinishOutcome {
    /// Finish/first-stop surfacing text. Settled outcomes have none. Waiting
    /// names the outstanding custody; Abandoned names the actual refusal and
    /// the held replacement block. Messages carry counts, never token bits.
    pub(crate) fn refusal_text(&self) -> Option<String> {
        match self {
            Self::Settled(_) | Self::AlreadySettled { .. } => None,
            Self::Waiting(error) => Some(format!("loader retirement waits: {error}")),
            Self::Abandoned(LifetimeError::StaleToken) => Some(
                "loader retirement fence is spent; the successor (if any) is untouched".to_string(),
            ),
            Self::Abandoned(error) => Some(format!(
                "loader native retirement failed to prove completion: {error}; replacement admission is blocked"
            )),
        }
    }
}

#[cfg(test)]
mod tests;
