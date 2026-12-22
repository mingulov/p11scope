//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/loader_gate/lifetime.rs
//!
//! Lifetime registry: records, exports and retirement fences.

use super::*;

impl LifetimeRegistry {
    /// Charge one queued reference on collection. Consumer-side: allowed in
    /// every live phase so retiring contexts keep exact custody.
    pub(crate) fn collect_record(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
        queue: QueueKind,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        match context.queued[queue.index()].checked_add(1) {
            Some(next) => context.queued[queue.index()] = next,
            None => {
                context.phase = SlotPhase::Quarantined;
                return Err(LifetimeError::BookkeepingOverflow);
            }
        }
        Ok(())
    }

    pub(crate) fn dispose_record(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
        queue: QueueKind,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        let cell = &mut context.queued[queue.index()];
        *cell = cell
            .checked_sub(1)
            .ok_or(LifetimeError::UnbalancedRelease)?;
        Ok(())
    }

    pub(crate) fn register_scan(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        context.pending_scans = context.pending_scans.checked_add(1).ok_or_else(|| {
            context.phase = SlotPhase::Quarantined;
            LifetimeError::BookkeepingOverflow
        })?;
        Ok(())
    }

    pub(crate) fn settle_scan(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        context.pending_scans = context
            .pending_scans
            .checked_sub(1)
            .ok_or(LifetimeError::UnbalancedRelease)?;
        Ok(())
    }

    /// One publication-surface arm (FunctionList, InterfaceList or
    /// Interface selection). Recorded while the context can still publish.
    pub(crate) fn record_publication(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        match context.phase {
            SlotPhase::Prepared | SlotPhase::Active => {}
            SlotPhase::Quarantined => return Err(LifetimeError::Quarantined),
            _ => {
                return Err(LifetimeError::UnexpectedPhase {
                    expected: "Prepared or Active",
                    actual: context.phase,
                });
            }
        }
        context.publication_arms = context.publication_arms.saturating_add(1);
        Ok(())
    }

    /// One useful controlled call. Calls execute only while attached.
    pub(crate) fn record_call(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        if context.phase != SlotPhase::Active {
            return Err(LifetimeError::UnexpectedPhase {
                expected: "Active",
                actual: context.phase,
            });
        }
        context.useful_calls = context.useful_calls.saturating_add(1);
        Ok(())
    }

    /// Bind one export site. The same context/binding retry reuses the
    /// exact descriptor; a distinct binding mints the next checked ordinal
    /// and charges one descriptor. New binds stop when admission closes.
    pub(crate) fn bind_export(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
        binding: ExportBinding,
    ) -> Result<u64, LifetimeError> {
        self.check_domain(domain)?;
        let retry = {
            let context = self.live(token)?;
            match context.phase {
                SlotPhase::Prepared | SlotPhase::Active => {}
                SlotPhase::Quarantined => return Err(LifetimeError::Quarantined),
                _ => return Err(LifetimeError::AdmissionClosed),
            }
            context
                .descriptors
                .iter()
                .find(|known| known.binding == binding)
                .map(|known| known.cookie)
        };
        if let Some(cookie) = retry {
            return Ok(cookie);
        }
        if self.charged_descriptors() >= self.max_descriptors() {
            return Err(LifetimeError::DescriptorExhausted);
        }
        let context = self.live_mut(token)?;
        let ordinal = context
            .site_high_water
            .checked_add(1)
            .filter(|next| *next <= MAX_SITE_ORDINAL)
            .ok_or(LifetimeError::SiteExhausted)?;
        let cookie = export_cookie(token, ordinal).expect("checked ordinal fits the cookie");
        context.site_high_water = ordinal;
        context.descriptors.push(LiveDescriptor {
            cookie,
            binding,
            links_closed: false,
        });
        Ok(cookie)
    }

    /// Close an export's links. The charge stays until deferred dispatch
    /// settles through [`Self::settle_export`].
    pub(crate) fn release_export(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
        cookie: u64,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        let descriptor = context
            .descriptors
            .iter_mut()
            .find(|known| known.cookie == cookie)
            .ok_or(LifetimeError::UnknownDescriptor)?;
        if descriptor.links_closed {
            return Err(LifetimeError::ExportAlreadyClosed);
        }
        descriptor.links_closed = true;
        Ok(())
    }

    /// Settle one export after its deferred dispatch completes. Links close
    /// first; settlement frees the charge.
    pub(crate) fn settle_export(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
        cookie: u64,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        let position = context
            .descriptors
            .iter()
            .position(|known| known.cookie == cookie)
            .ok_or(LifetimeError::UnknownDescriptor)?;
        if !context.descriptors[position].links_closed {
            return Err(LifetimeError::LinksStillOpen);
        }
        context.descriptors.remove(position);
        Ok(())
    }

    /// Close new entry admission for the exact token and return the owned
    /// retirement cursor. Return consumers stay attached; accepted work
    /// settles through the normal path.
    pub(crate) fn begin_retirement(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
    ) -> Result<LoaderRetirement, LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        match context.phase {
            SlotPhase::Active => {}
            SlotPhase::Quarantined => return Err(LifetimeError::PermanentQuarantine),
            _ => {
                return Err(LifetimeError::UnexpectedPhase {
                    expected: "Active",
                    actual: context.phase,
                });
            }
        }
        context.phase = SlotPhase::Closing;
        Ok(LoaderRetirement { domain, token })
    }

    /// Observe closed-and-zero: every accepted body and discovery-state
    /// lease has finished. Anything still held is honest Pending-equivalent
    /// evidence, never authority to proceed.
    pub(crate) fn observe_closed_zero(
        &mut self,
        retirement: &LoaderRetirement,
    ) -> Result<(), LifetimeError> {
        self.check_domain(retirement.domain)?;
        let context = self.live_mut(retirement.token)?;
        if context.phase != SlotPhase::Closing {
            return Err(LifetimeError::UnexpectedPhase {
                expected: "Closing",
                actual: context.phase,
            });
        }
        if context.short_refs != 0 || context.long_refs != 0 {
            return Err(LifetimeError::ProducersActive {
                short: context.short_refs,
                long: context.long_refs,
            });
        }
        context.phase = SlotPhase::ProducersQuiet;
        Ok(())
    }

    /// Sample the retained ring's exact producer position after the local
    /// proof. The fence is fixed once; a later snapshot never replaces it.
    pub(crate) fn sample_q(
        &mut self,
        retirement: &LoaderRetirement,
        fence_q: u64,
    ) -> Result<(), LifetimeError> {
        self.check_domain(retirement.domain)?;
        let context = self.live_mut(retirement.token)?;
        if context.fence_q.is_some() {
            return Err(LifetimeError::QAlreadyFixed);
        }
        if context.phase != SlotPhase::ProducersQuiet {
            return Err(LifetimeError::UnexpectedPhase {
                expected: "ProducersQuiet",
                actual: context.phase,
            });
        }
        context.fence_q = Some(fence_q);
        context.phase = SlotPhase::Draining;
        Ok(())
    }

    /// Drain the fixed prefix with the single consumer. Records beyond Q
    /// are ordinary continuing traffic; an already-advanced shared consumer
    /// completes the prefix and waits only for queued disposition.
    pub(crate) fn drain_prefix(
        &mut self,
        retirement: &LoaderRetirement,
        drain: ConsumerDrain,
    ) -> Result<PrefixOutcome, LifetimeError> {
        self.check_domain(retirement.domain)?;
        let context = self.live_mut(retirement.token)?;
        if context.phase != SlotPhase::Draining {
            return Err(LifetimeError::UnexpectedPhase {
                expected: "Draining",
                actual: context.phase,
            });
        }
        let fence_q = context.fence_q.expect("draining implies a fixed fence");
        if drain.consumer < fence_q {
            if drain.busy_before_q {
                return Ok(PrefixOutcome::Pending(PendingReason::ForeignBusy));
            }
            return Ok(PrefixOutcome::Pending(PendingReason::Draining));
        }
        context.prefix_complete = true;
        Ok(PrefixOutcome::PrefixComplete)
    }

    /// Mint the typed fence after close, closed-zero and Q sampling. Queue
    /// and scan disposition are the acknowledgement's business, not the
    /// mint's.
    pub(crate) fn mint_fence(
        &mut self,
        retirement: &LoaderRetirement,
    ) -> Result<LoaderRetirementFence, LifetimeError> {
        self.check_domain(retirement.domain)?;
        let context = self.live(retirement.token)?;
        if context.phase != SlotPhase::Draining {
            return Err(LifetimeError::UnexpectedPhase {
                expected: "Draining",
                actual: context.phase,
            });
        }
        Ok(LoaderRetirementFence {
            domain: retirement.domain,
            token: retirement.token,
            fence_q: context.fence_q.expect("draining implies a fixed fence"),
        })
    }

    /// Record return-link/config cleanup. Failure retains custody; a later
    /// success may still complete the retirement.
    pub(crate) fn record_link_cleanup(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
        success: bool,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        if context.phase != SlotPhase::Draining {
            return Err(LifetimeError::UnexpectedPhase {
                expected: "Draining",
                actual: context.phase,
            });
        }
        context.cleanup = Some(success);
        Ok(())
    }

    /// Settled pre-check for the Finish path: validate the fence domain
    /// first (like every registry entry point), then report the fence's
    /// own token when its slot already sits reclaimable for that
    /// generation. Anything else returns `None` and the caller runs the
    /// full acknowledgement, which keeps custody on every refusal. The
    /// fence position needs no comparison here: it is fixed once per
    /// retirement, and post-reclaim currency comes from the slot state.
    pub(crate) fn fence_settled(
        &self,
        fence: &LoaderRetirementFence,
    ) -> Result<Option<LoaderToken>, LifetimeError> {
        self.check_domain(fence.domain)?;
        match &self.slots[usize::from(fence.token.slot())] {
            Slot::Reclaimable { generation } if *generation == fence.token.generation() => {
                Ok(Some(fence.token))
            }
            _ => Ok(None),
        }
    }

    /// Acknowledge a same-domain fence after the fixed prefix drained, every
    /// queued reference and scan reached disposition, every descriptor
    /// settled and link cleanup succeeded. Success preserves the immutable
    /// historical fact and frees storage; anything else refuses with the
    /// exact outstanding custody. The fence is a borrowable receipt: retry
    /// is safe, and a second acknowledgement after reclamation finds a
    /// stale token, never the successor.
    pub(in crate::discovery::loader_gate) fn ack_fence(
        &mut self,
        fence: &LoaderRetirementFence,
        drain: ConsumerDrain,
    ) -> Result<ReclaimedSlot, LifetimeError> {
        self.check_domain(fence.domain)?;
        let slot = fence.token.slot();
        let context = self.live(fence.token)?;
        if context.token != fence.token || context.fence_q != Some(fence.fence_q) {
            return Err(LifetimeError::StaleToken);
        }
        if context.phase != SlotPhase::Draining {
            return Err(LifetimeError::UnexpectedPhase {
                expected: "Draining",
                actual: context.phase,
            });
        }
        match context.cleanup {
            Some(true) => {}
            Some(false) => return Err(LifetimeError::CleanupFailed),
            None => return Err(LifetimeError::CleanupIncomplete),
        }
        if drain.consumer < fence.fence_q {
            if drain.busy_before_q {
                return Err(LifetimeError::ForeignBusyBeforeQ);
            }
            return Err(LifetimeError::DrainIncomplete {
                consumer: drain.consumer,
                fence_q: fence.fence_q,
            });
        }
        for queue in QueueKind::ALL {
            let count = context.queued[queue.index()];
            if count != 0 {
                return Err(LifetimeError::RecordsPending { queue, count });
            }
        }
        if context.pending_scans != 0 {
            return Err(LifetimeError::ScansPending(context.pending_scans));
        }
        if !context.descriptors.is_empty() {
            return Err(LifetimeError::DescriptorsPending(context.descriptors.len()));
        }
        let fact = HistoricalFact {
            token: context.token,
            publication_arms: context.publication_arms,
            useful_calls: context.useful_calls,
        };
        let generation = context.token.generation();
        self.history.push(fact);
        self.slots[usize::from(slot)] = Slot::Reclaimable { generation };
        Ok(ReclaimedSlot {
            slot,
            retired_generation: generation,
        })
    }

    /// Keep a reclaimed slot out of use for good: its acknowledgement was
    /// refused, so the kernel may still answer for the old generation.
    pub(in crate::discovery::loader_gate) fn withhold(&mut self, receipt: &ReclaimedSlot) {
        self.slots[usize::from(receipt.slot)] = Slot::Withheld {
            generation: receipt.retired_generation,
        };
    }

    /// L1 model-test seams. Each obeys the same domain/currency/phase rules
    /// it helps test; production drivers never call them. They stand in for
    /// states reachable only after billions of incarnations (exhaustion) or
    /// under native fault injection (counter overflow).
    pub(crate) fn inject_slot_generation(
        &mut self,
        domain: LifetimeDomain,
        slot: u8,
        generation: u32,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        match &mut self.slots[usize::from(slot)] {
            Slot::Free {
                generation: current,
            }
            | Slot::Reclaimable {
                generation: current,
            } => {
                if generation < *current {
                    return Err(LifetimeError::GenerationRollback);
                }
                *current = generation;
                Ok(())
            }
            Slot::Live(_) | Slot::Withheld { .. } => Err(LifetimeError::StaleToken),
        }
    }

    pub(crate) fn inject_site_high_water(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
        high_water: u32,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        if high_water < context.site_high_water {
            return Err(LifetimeError::GenerationRollback);
        }
        context.site_high_water = high_water;
        Ok(())
    }

    pub(crate) fn inject_refs(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
        short: u64,
        long: u64,
        queued: u64,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        context.short_refs = short;
        context.long_refs = long;
        context.queued = [queued; 5];
        Ok(())
    }
}
