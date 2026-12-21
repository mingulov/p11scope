//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/native_binding.rs
//!
//! Binder: current binding sightings.

use super::*;

impl NativeBinder {
    pub(crate) fn domain_active(&self, domain: NativeDomainId) -> bool {
        self.domain_indices
            .get(&domain)
            .is_some_and(|index| !self.domains[*index].finished)
    }

    /// The expected image for one settled caller binding: which
    /// `(domain, ticket, exec)` to check, never proof it is current. Reads
    /// the explicitly selected domain only (never the first), requires the
    /// live PID lookup to still name `caller`, and refuses finished,
    /// ended, absent, conflicting, or known-invalidated bindings. A
    /// surviving value stays just an expected image after its source
    /// domain ends; the active-domain check is a separate veto at use
    /// time. This is not a proof factory for `Exact`: cached bindings
    /// deliberately keep attributing historical rows after retirement.
    #[cfg_attr(not(test), allow(dead_code))] // Packet 2 preparation consumes this.
    pub(crate) fn expected_owner_image<Pin>(
        &self,
        domain: NativeDomainId,
        caller: CallerId,
        pid: u32,
        lookup: &dyn CallerLookup<Pin>,
    ) -> Option<BoundImage> {
        let state = self
            .domain_indices
            .get(&domain)
            .map(|index| &self.domains[*index])?;
        if state.finished || state.ended.contains(&caller) {
            return None;
        }
        let &(ticket, exec) = state.callers.get(&caller)?;
        // The live PID lookup must still name the requested caller.
        let live = lookup.live_caller(pid).filter(|live| live.id == caller)?;
        // A known-invalidated binding: an exec or lost lifecycle evidence
        // at or after the caller's admission. Those orderings are
        // cross-clock; without a comparable clock no current image is
        // exportable at all. Production stages, syncing this flag,
        // before any proof read.
        if !self.exit_clocks_comparable {
            return None;
        }
        if state
            .exec_ns
            .get(&pid)
            .is_some_and(|at| *at >= live.first_seen_ns)
            || state.loss_ns.is_some_and(|at| at >= live.first_seen_ns)
        {
            return None;
        }
        // Conflicting: a newer exec of the ticket is known, so the
        // settled association is no longer the current image.
        if state
            .cookies
            .get(&ticket)
            .is_some_and(|epochs| epochs.keys().next_back().is_some_and(|&later| later > exec))
        {
            return None;
        }
        Some(BoundImage::from_settled(ticket, exec))
    }

    pub(crate) fn sight_current_binding<Pin>(
        &self,
        request: CurrentBindingRequest,
        lookup: &dyn CallerLookup<Pin>,
        identity: &mut dyn NativeIdentity<Pin>,
    ) -> Result<CurrentBindingSighting, UnboundReason> {
        #[cfg(test)]
        let clock = self
            .current_binding_clock
            .unwrap_or(crate::attach::monotonic_ns);
        #[cfg(not(test))]
        let clock = crate::attach::monotonic_ns;
        self.sight_current_binding_at(request, lookup, identity, || clock().and_then(stamp))
    }

    pub(super) fn sight_current_binding_at<Pin>(
        &self,
        request: CurrentBindingRequest,
        lookup: &dyn CallerLookup<Pin>,
        identity: &mut dyn NativeIdentity<Pin>,
        clock: impl FnOnce() -> Option<u64>,
    ) -> Result<CurrentBindingSighting, UnboundReason> {
        let state = self
            .domain_indices
            .get(&request.image.domain())
            .map(|index| &self.domains[*index])
            .ok_or(UnboundReason::EvidenceIncomplete)?;
        if state.finished {
            return Err(UnboundReason::EvidenceIncomplete);
        }
        if state.ended.contains(&request.caller) {
            return Err(UnboundReason::ExecTransition);
        }
        if state.callers.get(&request.caller) != Some(&(request.image, request.exec_id)) {
            return Err(UnboundReason::ExecAmbiguous);
        }
        let caller = lookup
            .live_caller(request.pid)
            .filter(|caller| caller.id == request.caller)
            .ok_or(UnboundReason::NoLiveCaller)?;
        // The completion clock is known before the query: under
        // incomparable clocks the sighting below could only refuse,
        // so refuse here without spending a charged query.
        if !self.exit_clocks_comparable {
            return Err(UnboundReason::ClocksIncomparable);
        }
        let query = identity.query_cookie(request.image.domain(), caller.pin);
        // Query completion, never the caller's pass-start or an old witness stamp.
        let sighted_ns = clock()
            .filter(|ns| *ns > 0)
            .ok_or(UnboundReason::EvidenceIncomplete)?;
        match query {
            CookieQuery::Cookie(answered) if answered == request.image => {}
            CookieQuery::Cookie(_) | CookieQuery::NoCookie => {
                return Err(UnboundReason::CookieMismatch);
            }
            CookieQuery::Exited => return Err(UnboundReason::CallerExited),
            CookieQuery::Unavailable(_) => return Err(UnboundReason::CookieUnavailable),
        }
        if sighted_ns < caller.first_seen_ns {
            return Err(UnboundReason::BeforeAdmission);
        }
        let sighting = CurrentBindingSighting {
            request,
            first_seen_ns: caller.first_seen_ns,
            sighted_ns,
        };
        if let CurrentBindingCheck::Rejected(reason) = self.check_current_binding(&sighting) {
            return Err(reason);
        }
        Ok(sighting)
    }

    pub(crate) fn check_current_binding(
        &self,
        sighting: &CurrentBindingSighting,
    ) -> CurrentBindingCheck {
        let request = sighting.request;
        let Some(state) = self
            .domain_indices
            .get(&request.image.domain())
            .map(|index| &self.domains[*index])
        else {
            return CurrentBindingCheck::Rejected(UnboundReason::EvidenceIncomplete);
        };
        let rejected = if state.finished {
            Some(UnboundReason::EvidenceIncomplete)
        } else if state.ended.contains(&request.caller) {
            Some(UnboundReason::ExecTransition)
        } else if state.callers.get(&request.caller) != Some(&(request.image, request.exec_id)) {
            Some(UnboundReason::ExecAmbiguous)
        } else if !self.exit_clocks_comparable {
            // Production stages, syncing this flag, before any proof read.
            Some(UnboundReason::ClocksIncomparable)
        } else if state
            .exec_ns
            .get(&request.pid)
            .is_some_and(|ns| *ns >= sighting.first_seen_ns)
        {
            Some(UnboundReason::ExecAfterAdmission)
        } else if state.loss_ns.is_some_and(|ns| ns >= sighting.first_seen_ns) {
            Some(UnboundReason::LifecycleLoss)
        } else if state.predates_coverage(sighting.first_seen_ns)
            && state
                .revalidated
                .as_ref()
                .is_none_or(|ids| !ids.contains(&request.caller))
        {
            Some(UnboundReason::ExecCoverageGap)
        } else if state.cookies.get(&request.image).is_none_or(|execs| {
            execs
                .keys()
                .next_back()
                .is_none_or(|exec| *exec != request.exec_id)
        }) {
            Some(UnboundReason::ExecAmbiguous)
        } else {
            None
        };
        if let Some(reason) = rejected {
            return CurrentBindingCheck::Rejected(reason);
        }
        if state
            .lifecycle_ns
            .is_some_and(|ns| ns > sighting.sighted_ns)
            && state.health_ns.is_some_and(|ns| ns > sighting.sighted_ns)
        {
            CurrentBindingCheck::Proven
        } else {
            CurrentBindingCheck::Pending
        }
    }

    /// No later evidence will arrive for `domain` (its capture retired):
    /// every row of that domain still waiting is unbound. Other domains
    /// are untouched.
    /// Whether `domain` still owes re-sight attempts: rows sit in its
    /// owed queue that no pass attempted yet. The stop machine reads
    /// on while this holds instead of finishing at the first exact
    /// refresh.
    pub(crate) fn resight_owed(&self, domain: NativeDomainId) -> bool {
        self.domain_indices
            .get(&domain)
            .is_some_and(|index| !self.domains[*index].owed.is_empty())
    }
}
