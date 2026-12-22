//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/instances.rs

use super::*;

owned_state! {
    /// Calls waiting for a route.
    pub(crate) struct RoutingState {
        pending: VecDeque<PendingCall>,
        unknown: BTreeMap<UnknownReason, u64>,
        /// Test-only join work meter: pending rows visited plus the ranges
        /// and partitions each routing decision compared.
        #[cfg(test)]
        join_units: std::sync::atomic::AtomicUsize,
    }
}

impl RoutingState {
    pub(crate) fn new() -> Self {
        Self {
            pending: VecDeque::new(),
            unknown: BTreeMap::new(),
            #[cfg(test)]
            join_units: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Calls waiting for their observation.
    pub(super) fn waiting(&self) -> usize {
        self.pending.len()
    }

    /// Calls that ended without a route, by reason.
    pub(super) fn unknown(&self) -> &BTreeMap<UnknownReason, u64> {
        &self.unknown
    }
}

fn route_ip(observed: &Observed, facts: &CallFacts) -> Route {
    use UnknownReason as U;
    let ip = facts.ip.0;
    let Some(range) = observed.ranges.iter().find(|range| range.contains(ip)) else {
        return Route::Unknown(U::IpOutside);
    };
    if !range.executable {
        return Route::Unknown(U::NotExecutable);
    }
    // An unknown attached offset cannot be matched: fail closed. The
    // addition is checked: a wrapped offset must refuse, never join (N4).
    let mapped = ip
        .checked_sub(range.start)
        .and_then(|delta| delta.checked_add(range.file_offset));
    let Some(mapped) = mapped else {
        return Route::Unknown(U::OffsetMismatch);
    };
    if facts.attached_offset != Some(mapped) {
        return Route::Unknown(U::OffsetMismatch);
    }
    match observed
        .partitions
        .iter()
        .rev()
        .find(|(base, _)| base.0 <= range.start)
    {
        None => Route::Unknown(U::Unpartitionable),
        Some((_, None)) => Route::Unknown(U::InstanceCapacity),
        Some((_, Some(id))) => Route::Joined(*id),
    }
}

impl InstanceRouter {
    pub(crate) fn pending_len(&self) -> usize {
        self.routing.pending.len()
    }

    /// Borrow the real deferred route facts for Capture's original matching.
    /// Neither a copied pending queue nor an instance observation is minted.
    pub(crate) fn pending_facts(&self) -> impl Iterator<Item = &CallFacts> {
        // Lazy: bumps the full length at construction (an upper
        // bound when the caller stops early).
        #[cfg(test)]
        self.meter_router_visits(self.routing.pending.len());
        self.routing.pending.iter().map(|call| &call.facts)
    }

    /// Expiry retains the pending deque in place. The only router allocation
    /// is growth of the finite unknown-reason counter tree. Pinned Rust 1.99.1
    /// B-tree nodes hold 11 pairs and 12 edges; a whole internal node per
    /// existing/new entry plus a spare root dominates both retained and newly
    /// requested nodes. Tuple size conservatively includes key/value padding.
    /// These remain existing bounded H0 counter metadata; including their
    /// growth peak here does not transfer their lifetime to an S1 report lease.
    pub(crate) fn pending_expiry_storage_bytes(&self) -> Option<usize> {
        let node = 16usize
            .checked_add(11usize.checked_mul(std::mem::size_of::<(UnknownReason, u64)>())?)?
            .checked_add(12usize.checked_mul(std::mem::size_of::<usize>())?)?
            .checked_add(crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING)?;
        node.checked_mul(self.routing.unknown.len().checked_add(2)?)
    }

    pub(crate) fn unknown_counts(&self) -> &BTreeMap<UnknownReason, u64> {
        &self.routing.unknown
    }

    /// Routes one completed call: joined, pending (a scan is needed), or a
    /// finite unknown reason.
    pub(crate) fn route(&mut self, facts: CallFacts) -> Route {
        let (route, tainted) = self.decide(&facts, true);
        match route {
            Route::Pending => {
                if self.routing.pending.len() >= self.limits.pending {
                    return self.unknown(UnknownReason::PendingCapacity);
                }
                self.routing.pending.push_back(PendingCall { facts });
                Route::Pending
            }
            Route::Joined(_) => {
                self.counters.joined += 1;
                if tainted {
                    self.counters.joined_across_global =
                        self.counters.joined_across_global.saturating_add(1);
                }
                route
            }
            Route::Unknown(reason) => self.unknown(reason),
        }
    }

    /// Domain/identity and permanent authority failure precede call flags;
    /// clean equal stamps then require the current fault, a live full image,
    /// retained matching epochs and an executable range at the exact offset.
    /// The flag reports whether the route joined through a B17-tainted
    /// entry: true only for a `Joined` route whose stamp matched a
    /// continued-across-global entry (a tainted match that fails the range
    /// checks is an ordinary unknown, not a tainted join).
    fn decide(&self, facts: &CallFacts, may_wait: bool) -> (Route, bool) {
        use UnknownReason as U;
        let entry = facts.entry;
        if facts.domain != self.domain {
            return (Route::Unknown(U::ForeignDomain), false);
        }
        if RetirementLedger::index(facts.image.task_cookie).is_none() {
            return (Route::Unknown(U::InvalidImage), false);
        }
        if self.authority_failed {
            return (Route::Unknown(U::AuthorityExhausted), false);
        }
        if self.image_failed {
            return (Route::Unknown(U::CoverageFault), false);
        }
        if self.sticky != 0 {
            return (Route::Unknown(U::Sticky), false);
        }
        if entry.flags & instance::STAMP_VALID == 0 || entry.flags & instance::STAMP_NO_TASK != 0 {
            return (Route::Unknown(U::Unstamped), false);
        }
        if entry.flags & instance::STAMP_NO_FILE != 0
            || entry.file_slot_plus1 == 0
            || u32::from(entry.file_slot_plus1) > instance::FILE_SLOTS
        {
            return (Route::Unknown(U::NoFile), false);
        }
        if entry.flags & instance::STAMP_SHARED_MM != 0 {
            return (Route::Unknown(U::SharedMm), false);
        }
        if entry.flags & instance::STAMP_OVERFLOW != 0 {
            return (Route::Unknown(U::Overflow), false);
        }
        if entry.flags & instance::STAMP_LOCAL_FAULT != 0 {
            return (Route::Unknown(U::LocalFault), false);
        }
        if !instance::stamp_joinable(entry, facts.ret) {
            return (Route::Unknown(U::Straddle), false);
        }
        // The miss latch is consulted here, not plumbed per call: stamps
        // carry no miss count, so a miss increase between the call's entry
        // and its routing can only surface as a latched era at audit time.
        if entry.fault != self.fault as u32 || self.miss_latched {
            return (Route::Unknown(U::FaultEra), false);
        }
        let image = ImageKey::from(facts.image);
        if self.image_retired(image) {
            return (Route::Unknown(U::Retired), false);
        }
        let file = u32::from(entry.file_slot_plus1) - 1;
        let key = (image, file);
        if self.faulted.contains(&key) {
            return (Route::Unknown(U::CoverageFault), false);
        }
        if self.faulted_overflowed && !self.observed.contains_key(&key) {
            // P2-1: the overflow latch refuses unknown keys at route time
            // too, so an evicted tombstone can never re-join.
            return (Route::Unknown(U::CoverageFault), false);
        }
        let Some(list) = self.observed.get(&key) else {
            return if may_wait {
                (Route::Pending, false)
            } else {
                (Route::Unknown(U::Unobserved), false)
            };
        };
        if let Some(observed) = list.iter().find(|o| o.epochs.matches(&entry)) {
            #[cfg(test)]
            self.meter_join(observed.ranges.len() + observed.partitions.len());
            let route = route_ip(observed, facts);
            let tainted = observed.continued_across_global && matches!(route, Route::Joined(_));
            return (route, tainted);
        }
        let newest = list.back().expect("retained lists are never empty");
        let oldest = list.front().expect("retained lists are never empty");
        if newest.epochs.supersedes(&entry) {
            // Older than the newest observation and not retained: either it
            // was evicted, or it was never stable while current.
            if oldest.epochs.supersedes(&entry) && list.len() == KEYS_PER_PROCESS_FILE {
                return (Route::Unknown(U::Evicted), false);
            }
            return (Route::Unknown(U::Unobserved), false);
        }
        if may_wait {
            (Route::Pending, false)
        } else {
            (Route::Unknown(U::Unobserved), false)
        }
    }

    pub(super) fn resolve_pending(&mut self, image: ImageKey, file: u32) -> Vec<(u64, Route)> {
        let mut resolved = Vec::new();
        let mut kept = VecDeque::with_capacity(self.routing.pending.len());
        let pending = std::mem::take(&mut self.routing.pending);
        #[cfg(test)]
        self.meter_router_visits(pending.len());
        for call in pending {
            #[cfg(test)]
            self.meter_join(1);
            if ImageKey::from(call.facts.image) != image || stamp_file(&call.facts) != Some(file) {
                kept.push_back(call);
                continue;
            }
            match self.decide(&call.facts, true) {
                (Route::Pending, _) => kept.push_back(call),
                (Route::Joined(id), tainted) => {
                    self.counters.joined += 1;
                    if tainted {
                        self.counters.joined_across_global =
                            self.counters.joined_across_global.saturating_add(1);
                    }
                    resolved.push((call.facts.token, Route::Joined(id)));
                }
                (Route::Unknown(reason), _) => {
                    self.note_unknown_n(reason, 1);
                    resolved.push((call.facts.token, Route::Unknown(reason)));
                }
            }
        }
        self.routing.pending = kept;
        resolved
    }

    /// Ends every pending call that a scan could not decide (for example the
    /// process exited before any stable scan): returns them as unknown.
    pub(crate) fn expire_image(&mut self, image: ImageIdentity) -> Vec<(u64, Route)> {
        self.fail_pending(|call| call.facts.image == image, UnknownReason::Unobserved)
    }

    /// The same scoped expiry, streaming into Capture's already-paid output.
    /// Sorted image keys are a temporary index over the validated originals;
    /// they grant no observation, join or clean-prefix authority.
    pub(crate) fn expire_images_into(
        &mut self,
        images: &[(u64, u64)],
        resolved: &mut dyn FnMut(u64, Route),
    ) {
        self.fail_pending_into(
            &mut |call| {
                images
                    .binary_search(&(call.facts.image.task_cookie, call.facts.image.exec_id))
                    .is_ok()
            },
            UnknownReason::Unobserved,
            resolved,
        );
    }

    #[cfg(test)]
    pub(crate) fn expire_pending(&mut self, cookie: u64) -> Vec<(u64, Route)> {
        self.expire_cookie(cookie)
    }

    /// Test-only pending-call pose for the guard-expiry seam: queues
    /// one pending call, so a posed waiter resolves through the
    /// production expiry path. Never production: real pendings route
    /// through takes.
    #[cfg(test)]
    pub(crate) fn pose_pending_for_test(&mut self, facts: CallFacts) {
        self.routing.pending.push_back(PendingCall { facts });
    }

    fn expire_cookie(&mut self, cookie: u64) -> Vec<(u64, Route)> {
        self.fail_pending(
            |call| call.facts.image.task_cookie == cookie,
            UnknownReason::Unobserved,
        )
    }

    pub(super) fn fail_pending(
        &mut self,
        matches: impl Fn(&PendingCall) -> bool,
        reason: UnknownReason,
    ) -> Vec<(u64, Route)> {
        let mut resolved = Vec::new();
        self.fail_pending_into(&mut |call| matches(call), reason, &mut |token, route| {
            resolved.push((token, route));
        });
        resolved
    }

    fn fail_pending_into(
        &mut self,
        matches: &mut dyn FnMut(&PendingCall) -> bool,
        reason: UnknownReason,
        resolved: &mut dyn FnMut(u64, Route),
    ) {
        let mut count = 0u64;
        #[cfg(test)]
        self.meter_router_visits(self.routing.pending.len());
        self.routing.pending.retain(|call| {
            if !matches(call) {
                return true;
            }
            resolved(call.facts.token, Route::Unknown(reason));
            count += 1;
            false
        });
        self.note_unknown_n(reason, count);
    }

    pub(super) fn unknown(&mut self, reason: UnknownReason) -> Route {
        self.note_unknown_n(reason, 1);
        Route::Unknown(reason)
    }

    fn note_unknown_n(&mut self, reason: UnknownReason, count: u64) {
        // A zero count must not mint an entry (N4): the map holds observed
        // reasons only.
        if count == 0 {
            return;
        }
        let cell = self.routing.unknown.entry(reason).or_default();
        *cell = cell.saturating_add(count);
    }
}
