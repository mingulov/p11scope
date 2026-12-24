//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Session-owned live retirement and bounded collected-Finish ownership.

use super::cleanup_worker::{BatchStatus, BatchTicket};
use super::global_retirement::Retirements;
use super::pid_continuity::PairBook;
use super::{
    CleanupWorker, DetachOrder, OwnedLink, RegisteredLink, RetainedStaticTarget,
    current_static_sides_from, extract_selected_links, plan_group_rebuild, prune_linkless_retained,
};
use crate::plan::Slot;
use anyhow::{Result, bail};
use aya::programs::uprobe::UProbeScope;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[derive(Clone)]
pub(crate) struct RetirementTicket {
    identity: Arc<TicketIdentity>,
}

struct TicketIdentity {
    allocation: Arc<()>,
    batch: Option<BatchTicket>,
    retired_slots: BTreeSet<u32>,
}

impl std::fmt::Debug for RetirementTicket {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RetirementTicket(<Session-owned batch>)")
    }
}

impl PartialEq for RetirementTicket {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.identity, &other.identity)
    }
}
impl Eq for RetirementTicket {}

impl RetirementTicket {
    /// A retirement of no slot that no Session drives.
    #[cfg(test)]
    pub(crate) fn detached_for_test() -> Self {
        Self {
            identity: Arc::new(TicketIdentity {
                allocation: Arc::new(()),
                batch: None,
                retired_slots: BTreeSet::new(),
            }),
        }
    }

    pub(crate) fn retired_slots(&self) -> &BTreeSet<u32> {
        &self.identity.retired_slots
    }

    /// Side-effect-free batch status for tests (unlike `poll`, never
    /// consumes `Released`): `None` when the ticket carries no batch.
    #[cfg(test)]
    pub(crate) fn batch_status_for_test(&self) -> Option<BatchStatus> {
        self.identity.batch.as_ref().map(BatchTicket::status)
    }

    /// Total links in this ticket's batch, if it carries one (test seam
    /// for the freed-slot wall bound).
    #[cfg(test)]
    pub(crate) fn link_total_for_test(&self) -> Option<usize> {
        self.identity
            .batch
            .as_ref()
            .map(BatchTicket::link_total_for_test)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetirementPoll {
    Pending,
    Settled,
    Refused,
}

#[derive(Default)]
pub(super) struct NativeRetirement {
    allocation: Arc<()>,
    pending: Option<Pending>,
    preflight: Option<CollectedPreflight>,
    collected: Option<Box<CollectedCursor>>,
    defer_scan: Option<CollectedDeferScan>,
}

struct Pending {
    ticket: RetirementTicket,
    // The actual original opened file, offset and ABI remain held while any
    // old native ownership is pending or uncertain. Paths are never reopened.
    _points: BTreeMap<u32, RetainedStaticTarget>,
    refused: bool,
}

#[cfg(test)]
impl NativeRetirement {
    /// A global retirement no worker has finished yet.
    pub(super) fn pending_for_test() -> Self {
        let pending = Pending {
            ticket: RetirementTicket::detached_for_test(),
            _points: BTreeMap::new(),
            refused: false,
        };
        let mut native = Self::default();
        native.pending = Some(pending);
        native
    }

    /// A collected retirement in the middle of its preparation.
    pub(super) fn collecting_for_test(worker: &CleanupWorker) -> Self {
        let preflight = CollectedPreflight {
            input: NonZeroU64::MIN,
            q: 0,
            scope: UProbeScope::AllProcesses,
            fence: RegistryFence::new(&[], &BTreeMap::new(), &PairBook::default()),
            worker: worker.identity(),
            phase: PreflightPhase::InputBase,
            sizing: SlotSizing::default(),
            bytes: 0,
            backing: 0,
            high: 0,
            ranks: [0; 10],
        };
        let mut native = Self::default();
        native.preflight = Some(preflight);
        native
    }
}

impl NativeRetirement {
    pub(super) fn blocking(&self) -> bool {
        self.pending.is_some() || self.preflight.is_some() || self.collected.is_some()
    }

    /// Whether hooks of `slots` may still be on their way out.
    pub(super) fn takes_off(&self, slots: &BTreeSet<u32>) -> bool {
        self.collected_blocking()
            || self
                .pending
                .as_ref()
                .is_some_and(|pending| !pending.ticket.retired_slots().is_disjoint(slots))
    }

    pub(super) fn collected_blocking(&self) -> bool {
        self.preflight.is_some() || self.collected.is_some()
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn begin_with(
        &mut self,
        scope: UProbeScope,
        stopped: bool,
        failed_cleanup: bool,
        ended: bool,
        requested: &[Slot],
        links: &mut Vec<RegisteredLink>,
        retained: &mut BTreeMap<u32, RetainedStaticTarget>,
        pairs: &mut PairBook,
        gaps: &mut Retirements,
        worker: &CleanupWorker,
        mut transfer: impl FnMut(RegisteredLink) -> Result<Vec<OwnedLink>>,
        clock: impl FnOnce() -> Option<u64>,
    ) -> Result<Option<RetirementTicket>> {
        if self.blocking() {
            bail!("an earlier global native retirement is pending or uncertain");
        }
        if !matches!(scope, UProbeScope::AllProcesses) || stopped || failed_cleanup || ended {
            return Ok(None);
        }
        let requested_indices: BTreeSet<_> = requested.iter().map(|slot| slot.index).collect();
        if requested_indices.is_empty()
            || requested_indices.len() != requested.len()
            || requested_indices.len() > p11scope_ebpf_common::MAX_SLOTS as usize
            || plan_group_rebuild(links, &requested_indices).is_some()
        {
            return Ok(None);
        }
        if links.iter().any(|link| {
            link.slots()
                .iter()
                .any(|slot| requested_indices.contains(slot))
                && !matches!(link.producer(), super::ProducerProgram::UProbe(program)
                if super::static_probe_side(program).is_some())
        }) {
            return Ok(None);
        }
        let choices: Vec<_> = links
            .iter()
            .map(|link| {
                matches!(
                    link,
                    RegisteredLink::UProbe { .. } | RegisteredLink::MultiUProbe { .. }
                ) && !link.slots().is_empty()
                    && link
                        .slots()
                        .iter()
                        .all(|slot| requested_indices.contains(slot))
            })
            .collect();
        let retired_slots: BTreeSet<_> = links
            .iter()
            .zip(&choices)
            .filter(|(_, chosen)| **chosen)
            .flat_map(|(link, _)| link.slots().iter().copied())
            .collect();
        if retired_slots.is_empty() {
            return Ok(None);
        }
        let sides = current_static_sides_from(links);
        let mut points = BTreeMap::new();
        for index in &retired_slots {
            let Some(target) = retained.get(index) else {
                return Ok(None);
            };
            // Requested indices select within this Session only. Replacement
            // descriptors already carry updated metadata; old physical
            // authority comes solely from the original held target and pair.
            if target.slot.index != *index
                || super::pid_continuity::current_pair(*index, links, &sides).is_none()
                || target.held.as_ref().is_none_or(|held| {
                    held.abi() != target.abi
                        || held.attach_path() != target.path
                        || held.check_unchanged() != Ok(true)
                })
            {
                return Ok(None);
            }
            points.insert(*index, target.clone());
        }
        // Before any ownership transfer, an unavailable prestarted worker is
        // an untouched fallback. The caller can synchronously detach its still
        // owned original links; no physical gap or quarantine is opened here.
        if worker.live_admission().is_err() {
            return Ok(None);
        }
        gaps.retire_selected(
            scope,
            false,
            links,
            &choices,
            &BTreeSet::new(),
            retained,
            clock,
        );
        let mut choices = choices.into_iter();
        let selected = extract_selected_links(links, pairs, |_| choices.next().unwrap());
        prune_linkless_retained(retained, links);
        let mut owned = Vec::new();
        let mut refused = false;
        for link in selected {
            let producer = link.producer();
            match transfer(link) {
                Ok(transferred) if !transferred.is_empty() => {
                    owned.extend(transferred.into_iter().map(|link| (link, producer)));
                }
                result => {
                    refused = true;
                    worker.note_transfer_failed(1);
                    worker.note_failure(match result {
                        Err(error) => format!("global native ownership transfer: {error:#}"),
                        Ok(_) => "global native ownership transfer produced no owned handle".into(),
                    });
                }
            }
        }
        let batch = if owned.is_empty() {
            None
        } else {
            let leases = Arc::new(
                points
                    .values()
                    .filter_map(RetainedStaticTarget::retirement_lease)
                    .collect(),
            );
            match worker.submit_live(owned, leases, DetachOrder) {
                Ok(batch) => Some(batch),
                Err(failure) => {
                    refused = true;
                    worker.retain_unsubmitted(failure);
                    None
                }
            }
        };
        let ticket = RetirementTicket {
            identity: Arc::new(TicketIdentity {
                allocation: Arc::clone(&self.allocation),
                batch,
                retired_slots,
            }),
        };
        self.pending = Some(Pending {
            ticket: ticket.clone(),
            _points: points,
            refused,
        });
        // Once ownership was extracted this can never return untouched None,
        // including a transfer/channel failure with no successful worker batch.
        Ok(Some(ticket))
    }

    pub(super) fn poll(
        &mut self,
        ticket: &RetirementTicket,
        worker: &CleanupWorker,
    ) -> RetirementPoll {
        let Some(pending) = &mut self.pending else {
            return RetirementPoll::Refused;
        };
        if !Arc::ptr_eq(&ticket.identity.allocation, &self.allocation)
            || ticket != &pending.ticket
            || pending.refused
        {
            return RetirementPoll::Refused;
        }
        let Some(batch) = &ticket.identity.batch else {
            return RetirementPoll::Refused;
        };
        if !batch.belongs_to(worker) {
            return RetirementPoll::Refused;
        }
        match batch.status() {
            BatchStatus::Pending if worker.running() => RetirementPoll::Pending,
            BatchStatus::Pending => {
                pending.refused = true;
                RetirementPoll::Refused
            }
            BatchStatus::Failed => {
                pending.refused = true;
                RetirementPoll::Refused
            }
            BatchStatus::Released => {
                self.pending = None;
                RetirementPoll::Settled
            }
        }
    }
}

use super::cleanup_worker::{
    CleanupWorkerIdentity, CollectedCleanupRetention, collected_allocation_charge,
};
use super::pid_continuity::{PairStamp, RegistrationId};
use super::{CollectedFinishQ, CollectedFinishQOwner, ProbeSide};
use crate::semantics_edge::resources::{
    OWNED_ALLOCATION_PADDING, ResourceLease, SemanticResourceReserver,
};
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) use self::collected_state::*;
use self::cursor::*;
pub(crate) use self::preflight::*;
pub(crate) use self::retained_input::*;

mod collected_drive;
mod collected_state;
mod cursor;
mod preflight;
mod retained_input;

impl NativeRetirement {
    /// Session destruction cannot leave extracted Aya IDs for Ebpf's
    /// foreground destructor. Transfer the original unsent registrations to
    /// the SAME worker, then explicitly abandon all uncertain cursor custody.
    pub(super) fn abandon_collected_with(
        &mut self,
        remaining: &[RegisteredLink],
        worker: Option<&CleanupWorker>,
        mut transfer: impl FnMut(RegisteredLink) -> Result<Vec<OwnedLink>>,
    ) {
        let Some(cursor) = &mut self.collected else {
            return;
        };
        let Some(worker) = worker else {
            return;
        };
        if !cursor.worker.belongs_to(worker) {
            return;
        }
        let Some(retention) = cursor.retention.as_ref() else {
            worker.note_failure("collected cursor abandoned during retained-owner release".into());
            return;
        };
        if !remaining.is_empty() {
            // A return may have been extracted before its entry. The separate
            // remaining-registry submit cannot prove one merged rank order:
            // retain these ACTUAL unsent handles rather than queue return first.
            for bucket in &mut cursor.buckets {
                while let Some(original) = bucket.pop() {
                    let producer = original.producer();
                    match transfer(original) {
                        Ok(owned) => worker.retain_collected_abandoned(
                            owned.into_iter().map(|owned| (owned, producer)).collect(),
                            Arc::clone(&cursor.files),
                            Arc::clone(retention),
                        ),
                        Err(_) => worker.note_transfer_failed(1),
                    }
                }
            }
            for chunk in &mut cursor.chunks {
                if !chunk.is_empty() {
                    worker.retain_collected_abandoned(
                        std::mem::take(chunk),
                        Arc::clone(&cursor.files),
                        Arc::clone(retention),
                    );
                }
            }
            worker.note_failure("collected destructor retained an unproved joint handoff".into());
            return;
        }
        // Only destruction uses this loop. Normal work/cancellation never
        // calls it or treats it as a bounded/healthy disposition. Reuse the
        // prepaid four-payload buffers in the same global detach rank order.
        let mut next = cursor
            .chunks
            .iter()
            .position(|chunk| chunk.capacity() != 0)
            .unwrap_or(cursor.chunks.len());
        for rank in 0..10 {
            while let Some(original) = cursor.buckets[rank].pop() {
                let producer = original.producer();
                match transfer(original) {
                    Ok(mut owned) if owned.len() == 1 && next < cursor.chunks.len() => {
                        cursor.chunks[next]
                            .push((owned.pop().expect("one original payload"), producer));
                        if cursor.chunks[next].len() == 4 {
                            let payloads = std::mem::take(&mut cursor.chunks[next]);
                            if let Err(failure) = worker.submit_collected(
                                payloads,
                                Arc::clone(&cursor.files),
                                Arc::clone(retention),
                            ) {
                                worker.retain_unsubmitted(failure);
                            }
                            next += 1;
                        }
                    }
                    Ok(owned) => {
                        worker.note_transfer_failed(1);
                        std::mem::forget((owned, Arc::clone(retention)));
                    }
                    Err(_) => worker.note_transfer_failed(1),
                }
            }
            if cursor
                .chunks
                .get(next)
                .and_then(|chunk| chunk.first())
                .is_some_and(|(_, producer)| DetachOrder.rank(producer) as usize == rank)
            {
                let payloads = std::mem::take(&mut cursor.chunks[next]);
                if let Err(failure) = worker.submit_collected(
                    payloads,
                    Arc::clone(&cursor.files),
                    Arc::clone(retention),
                ) {
                    worker.retain_unsubmitted(failure);
                }
                next += 1;
            }
        }
    }
}

impl Drop for NativeRetirement {
    fn drop(&mut self) {
        if let Some(cursor) = self.collected.take() {
            // Explicit abandonment is not a close or refund. Unsent original
            // registrations, payloads, providers and their real charge stay
            // together until process exit; no foreground native destructor.
            std::mem::forget(cursor);
        }
    }
}

impl NativeRetirement {
    /// Partition one removal into whole groups (which proceed natively)
    /// and partial shared-Multi members (whose physical close waits for
    /// the terminal detach). One credit classifies at most one member;
    /// the scan borrows the caller input and takes it only on a checked
    /// terminal. `deferred_out` grows only on a successful split.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn defer_collected_with(
        &mut self,
        q: usize,
        input: &mut Option<RetainedRetirementInput>,
        links: &[RegisteredLink],
        retained: &BTreeMap<u32, RetainedStaticTarget>,
        pairs: &PairBook,
        deferred_out: &mut BTreeSet<u32>,
        reserve: &SemanticResourceReserver,
        work: usize,
    ) -> Result<DeferralProgress> {
        if work == 0 {
            return Ok(DeferralProgress::Yielded);
        }
        let caller = input
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("collected caller input is missing"))?;
        if self.defer_scan.is_none() {
            if caller.removed.is_empty() {
                let input = input.take().expect("deferral input is present");
                return Ok(DeferralProgress::NoPartial(input));
            }
            let removed = caller.removed.iter().map(|slot| slot.index).collect();
            self.defer_scan = Some(CollectedDeferScan {
                input: caller.identity,
                q,
                fence: RegistryFence::new(links, retained, pairs),
                removed,
                marks: Vec::new(),
                index: 0,
                len: caller.removed.len(),
            });
        }
        let scan = self
            .defer_scan
            .as_mut()
            .expect("deferral scan starts above");
        if scan.input != caller.identity
            || scan.q != q
            || scan.len != caller.removed.len()
            || !scan.fence.matches(links, retained, pairs)
        {
            self.defer_scan = None;
            anyhow::bail!("collected deferral input/owner/registry changed");
        }
        if scan.index < caller.removed.len() {
            let member = caller.removed[scan.index].index;
            let partial = defer_member_is_partial(links, &scan.removed, member);
            scan.marks.push(partial);
            scan.index += 1;
            return Ok(DeferralProgress::Scanning);
        }
        let scan = self.defer_scan.take().expect("deferral scan starts above");
        debug_assert_eq!(caller.removed.len(), scan.marks.len());
        if scan.marks.iter().all(|mark| !mark) {
            let input = input.take().expect("deferral input is present");
            return Ok(DeferralProgress::NoPartial(input));
        }
        let deferred_members: BTreeSet<u32> = caller
            .removed
            .iter()
            .zip(scan.marks.iter())
            .filter(|(_, mark)| **mark)
            .map(|(slot, _)| slot.index)
            .collect();
        let mut registrations = Vec::new();
        for link in links {
            if !link
                .slots()
                .iter()
                .any(|slot| deferred_members.contains(slot))
            {
                continue;
            }
            let registration = match link {
                RegisteredLink::MultiUProbe { registration, .. } => registration,
                RegisteredLink::UProbe { registration, .. } => registration,
                _ => continue,
            };
            registrations.push(registration.ok_or_else(|| {
                anyhow::anyhow!("collected deferral original registration is missing")
            })?);
        }
        if registrations.len() > caller.removed.len().saturating_mul(2) {
            anyhow::bail!("collected deferral registration bound exceeded");
        }
        let record_bytes = std::mem::size_of::<CollectedGroupDeferral>()
            + array_bytes::<RegistrationId>(registrations.len())?;
        if !reserve.covers(&caller.storage, record_bytes) {
            anyhow::bail!(
                "collected group deferral refuses a foreign or undercharged retained payment"
            );
        }
        let RetainedRetirementInput {
            removed,
            storage,
            identity,
        } = input.take().expect("deferral input is present");
        let mut whole_slots = Vec::new();
        for (slot, deferred) in removed.into_iter().zip(scan.marks.iter()) {
            if *deferred {
                deferred_out.insert(slot.index);
            } else {
                whole_slots.push(slot);
            }
        }
        let whole = RetainedRetirementInput {
            removed: whole_slots,
            storage,
            identity,
        };
        let deferred = CollectedGroupDeferral {
            owner: Arc::clone(&self.allocation),
            q: scan.q,
            registrations,
        };
        Ok(DeferralProgress::Split { whole, deferred })
    }

    #[cfg(test)]
    pub(super) fn allocation_for_test(&self) -> &Arc<()> {
        &self.allocation
    }
}

#[cfg(test)]
#[path = "native_retirement_fixture.rs"]
pub(crate) mod fixture;

#[cfg(test)]
#[path = "native_retirement_tests.rs"]
mod tests;
