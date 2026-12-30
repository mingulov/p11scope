//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/native_binding.rs
//!
//! Binder: decisions on ready rows.

use super::*;

impl NativeBinder {
    /// Whether `domain` still owes a covered exit decision: a front
    /// row's validation deferred past the holder pool this staging and
    /// holds for its budgeted retry. The stop machine reads on while
    /// this holds instead of finishing at the first exact refresh.
    pub(crate) fn decision_owed(&self, domain: NativeDomainId) -> bool {
        self.domain_indices
            .get(&domain)
            .is_some_and(|index| self.domains[*index].decision_owed)
    }

    /// The front row's tgid when it is a covered exit snapshot waiting
    /// for its decide-time revalidation: the coordinator reserves its
    /// scan before the staging's other phases spend the pool, so the
    /// held front progresses even while they stay busy.
    pub(crate) fn covered_exit_retry_pid(&self, domain: NativeDomainId) -> Option<u32> {
        let state = self
            .domain_indices
            .get(&domain)
            .map(|index| &self.domains[*index])?;
        let front = state.pending.front()?;
        (front.retained_is_exit
            && front.retained.is_some()
            && state.horizons_cover(front)
            && !state.awaits_revalidation(front))
        .then_some(front.row.host_tgid)
    }

    pub(crate) fn finish(&mut self, domain: NativeDomainId) {
        let index = self.domain_index(domain);
        self.domains[index].finished = true;
        self.domains[index].owed.clear();
        self.domains[index].decision_owed = false;
        while let Some(pending) = self.domains[index].pending.pop_front() {
            self.domains[index].popped += 1;
            self.census.pending -= 1;
            let reason = if self.domains[index].awaits_revalidation(&pending) {
                UnboundReason::ExecCoverageGap
            } else {
                UnboundReason::EvidenceIncomplete
            };
            self.tell(pending.row, Binding::Unbound(reason), pending.told);
        }
        self.domains[index].unanswered = UnansweredRows::default();
    }

    pub(super) fn record(&mut self, row: WitnessRow, binding: Binding) {
        match binding {
            Binding::Bound(_) => self.census.bound += 1,
            Binding::Unbound(reason) => *self.census.unbound.entry(reason).or_default() += 1,
        }
        self.decided.push(Decision {
            row,
            binding,
            instead_of: None,
        });
    }

    pub(super) fn decide_ready(
        &mut self,
        index: usize,
        exit_validator: Option<&dyn ExitWitnessValidator>,
    ) {
        loop {
            // The front row's gate: uncovered or revalidation-waiting
            // rows hold, as do rows with an exit retry still owed; an
            // unsighted row without a retained fallback holds while
            // owed; only a miss from the row's own batch decides
            // sightingless.
            let current = self.domains[index].batch_seq;
            let gate = {
                let state = &self.domains[index];
                let Some(pending) = state.pending.front() else {
                    return;
                };
                if !state.horizons_cover(pending) || state.awaits_revalidation(pending) {
                    false
                } else if pending.exit_retry_owed {
                    // A deferred exit scan is still owed for this row:
                    // the decision waits for the retry instead of
                    // settling on the sighting alone.
                    false
                } else if pending.sighting.is_some() || pending.retained.is_some() {
                    true
                } else {
                    !pending.resight_due && pending.last_attempt == Some(current)
                }
            };
            if !gate {
                // Covered, unowed, but stale: the front row's miss (if
                // any) predates later evidence, so instead of deciding
                // on it this batch re-queues the stale rows for a
                // fresh attempt — a bounded forward walk from the
                // front, never a whole-queue scan. Uncovered and owed
                // rows simply hold.
                let state = &mut self.domains[index];
                let stale_front = state.pending.front().is_some_and(|pending| {
                    state.horizons_cover(pending)
                        && !state.awaits_revalidation(pending)
                        && pending.sighting.is_none()
                        && pending.retained.is_none()
                        && !pending.resight_due
                        && pending.last_attempt != Some(current)
                });
                if stale_front {
                    let mut steps = 0usize;
                    let mut at = 0usize;
                    while steps < RESIGHT_VISITS_PER_PASS {
                        let Some(pending) = state.pending.get(at) else {
                            break;
                        };
                        steps += 1;
                        if pending.sighting.is_none()
                            && pending.retained.is_none()
                            && !pending.resight_due
                            && pending.last_attempt != Some(current)
                            && state.horizons_cover(pending)
                            && !state.awaits_revalidation(pending)
                        {
                            let pos = state.popped + at as u64;
                            state.owed.push_back(pos);
                            if let Some(row) = state.pending.get_mut(at) {
                                row.resight_due = true;
                            }
                        }
                        at += 1;
                    }
                }
                return;
            }
            let state = &mut self.domains[index];
            let pending = state.pending.pop_front().expect("checked front");
            state.popped += 1;
            self.census.pending -= 1;
            let outcome = decide(
                state,
                &pending,
                &self.reuse_ns,
                self.exit_clocks_comparable,
                exit_validator,
                &mut self.transitions,
            );
            match outcome {
                DecideOutcome::Decided(binding) => {
                    let told = pending.told;
                    self.tell(pending.row.clone(), binding, told);
                    if let Binding::Unbound(reason) = binding {
                        let limit = self.limits.pending;
                        let unanswered = &mut self.domains[index].unanswered;
                        unanswered.keep(pending, told.unwrap_or(reason), limit);
                    }
                }
                DecideOutcome::Hold => {
                    // The front row's exit validation deferred past the
                    // holder pool: the row keeps the front for the next
                    // staging, and no later row decides past it. The
                    // owed decision is reported beside the owed queue
                    // so the stop machine retries it before finishing.
                    let state = &mut self.domains[index];
                    state.popped -= 1;
                    state.pending.push_front(pending);
                    state.decision_owed = true;
                    self.census.pending += 1;
                    return;
                }
            }
        }
    }
}

/// The §3.3 rules for one sighted row whose horizons arrived (module doc).
pub(super) fn decide(
    state: &mut DomainState,
    pending: &Pending,
    reuse_ns: &HashMap<u32, u64>,
    clocks_comparable: bool,
    exit_validator: Option<&dyn ExitWitnessValidator>,
    transitions: &mut Vec<ExecTransition>,
) -> DecideOutcome {
    let row = &pending.row;
    let cookie = row.cookie();
    let exec = row.exec_id();
    // An image bound while this row waited is exact for it too.
    if let Some(caller) = state
        .cookies
        .get(&cookie)
        .and_then(|execs| execs.get(&exec))
        .and_then(|seen| seen.bound)
    {
        return DecideOutcome::Decided(Binding::Bound(caller));
    }
    // Rule 1: a live incarnation answered through its held pidfd. A row
    // with no live answer falls back to the one unambiguous retained
    // incarnation; anything else keeps its live-miss gap.
    let Some(sighting) = &pending.sighting else {
        return pending.retained.as_ref().map_or(
            DecideOutcome::Decided(Binding::Unbound(UnboundReason::NoLiveCaller)),
            |retained| {
                decide_retained(
                    state,
                    pending,
                    retained,
                    UnboundReason::NoLiveCaller,
                    reuse_ns,
                    clocks_comparable,
                    exit_validator,
                )
            },
        );
    };
    let answered = match &sighting.query {
        CookieQuery::Cookie(answered) => *answered,
        CookieQuery::NoCookie => {
            return DecideOutcome::Decided(Binding::Unbound(UnboundReason::CookieMismatch));
        }
        CookieQuery::Exited => {
            return pending.retained.as_ref().map_or(
                DecideOutcome::Decided(Binding::Unbound(UnboundReason::CallerExited)),
                |retained| {
                    decide_retained(
                        state,
                        pending,
                        retained,
                        UnboundReason::CallerExited,
                        reuse_ns,
                        clocks_comparable,
                        exit_validator,
                    )
                },
            );
        }
        CookieQuery::Unavailable(_) => {
            return DecideOutcome::Decided(Binding::Unbound(UnboundReason::CookieUnavailable));
        }
    };
    // Rule 2: the same ticket of the same domain (equality includes the
    // domain: equal values from two domains are different tickets).
    if answered != cookie {
        return DecideOutcome::Decided(Binding::Unbound(UnboundReason::CookieMismatch));
    }
    let caller = sighting.caller;
    // The incarnation already holds an image here: this row is not it. Under
    // the held pidfd a later sequence of the same ticket, or another ticket,
    // proves that image ended.
    if let Some(&(held, held_exec)) = state.callers.get(&caller) {
        let ended = held != cookie || exec > held_exec;
        if ended && state.ended.insert(caller) {
            transitions.push(ExecTransition::row_proven(
                caller,
                row.host_tgid,
                (held, held_exec),
                (cookie, exec),
            ));
        }
        return DecideOutcome::Decided(Binding::Unbound(if ended {
            UnboundReason::ExecTransition
        } else {
            UnboundReason::ExecAmbiguous
        }));
    }
    // Rules 3-5 order BPF hook stamps against the admission stamp. When
    // those clocks may be incomparable every one of those orderings is
    // meaningless, so a first live binding fails closed before Rule 3.
    // (The exact-cache and held-image branches above need no clock order:
    // one is prior proof, the other a live ticket/exec-sequence fact.)
    if !clocks_comparable {
        return DecideOutcome::Decided(Binding::Unbound(UnboundReason::ClocksIncomparable));
    }
    // Rule 3: never a row recorded before the admission, unless its
    // pre-admission window is provably clean (late binding).
    if row.recorded_at_ns < sighting.first_seen_ns
        && !state.late_window_clean(row, sighting.unchanged_ns)
    {
        return DecideOutcome::Decided(Binding::Unbound(UnboundReason::BeforeAdmission));
    }
    // Rule 4, coverage: an incarnation admitted before exec coverage began
    // may have exec'd unrecorded; only the revalidation pass makes it
    // eligible (the row waited for that pass in `decide_ready`).
    if state.predates_coverage(sighting.first_seen_ns)
        && !state
            .revalidated
            .as_ref()
            .is_some_and(|revalidated| revalidated.contains(&caller))
    {
        return DecideOutcome::Decided(Binding::Unbound(UnboundReason::ExecCoverageGap));
    }
    // Rule 4: no exec of the tgid between the admission and the first call, or
    // before a later look found the program unchanged, and no lost lifecycle
    // evidence at or after the admission (both horizons cover the row's
    // insertion).
    if state.exec_after_admission(row, sighting) {
        return DecideOutcome::Decided(Binding::Unbound(UnboundReason::ExecAfterAdmission));
    }
    if state
        .loss_ns
        .is_some_and(|loss_ns| loss_ns >= sighting.first_seen_ns)
    {
        return DecideOutcome::Decided(Binding::Unbound(UnboundReason::LifecycleLoss));
    }
    // Rule 5: no competing image of the ticket. A later sequence competes
    // unless records show that the process started it after this call; an
    // earlier one competes unless another incarnation holds it (this one holds
    // none: the branch above returned) or all its rows predate this admission.
    let started_later = state.execs_after(row, sighting);
    let competing = state.cookies.get(&cookie).is_some_and(|execs| {
        execs.iter().any(|(&other, seen)| {
            if other > exec {
                other - exec > started_later
            } else {
                other < exec && seen.bound.is_none() && seen.last_t0_ns >= sighting.first_seen_ns
            }
        })
    });
    if competing {
        return DecideOutcome::Decided(Binding::Unbound(UnboundReason::ExecAmbiguous));
    }
    state
        .cookies
        .entry(cookie)
        .or_default()
        .entry(exec)
        .or_default()
        .bound = Some(caller);
    state.callers.insert(caller, (cookie, exec));
    DecideOutcome::Decided(Binding::Bound(caller))
}

/// What one decide step did with the front row: it decided
/// (`Decided`), or its exit validation deferred past the holder pool
/// (`Hold`, keeping the front for the next staging without advancing
/// any deciding horizon past it).
pub(super) enum DecideOutcome {
    Decided(Binding),
    Hold,
}

/// The retained-identity fallback for one row with no live answer whose
/// horizons arrived: `retained` is already the exactly-one incarnation
/// holding the row's tgid with proven scan-time identity and the row
/// inside its lifetime (checked at read time). `miss` is the row's
/// live-miss gap, kept when a fallback precondition fails. The
/// remaining checks mirror rules 4 and 5 against the retained
/// admission: comparable exit clocks, no recorded PID reuse at or
/// after it, exec coverage, no exec or lost lifecycle evidence at or
/// after it, and no competing image of the ticket. A held conflicting
/// image is ambiguous (no cookie answer exists to prove a transition,
/// so none is emitted). Anything else binds and caches exactly like a
/// live binding. Exit snapshots (system scope) additionally revalidate
/// against the current witness below: the read-time interval may have
/// shrunk or overlapped since, so the row binds only when the current
/// witness still resolves to the same holder.
pub(super) fn decide_retained(
    state: &mut DomainState,
    pending: &Pending,
    retained: &RetainedCaller,
    miss: UnboundReason,
    reuse_ns: &HashMap<u32, u64>,
    clocks_comparable: bool,
    exit_validator: Option<&dyn ExitWitnessValidator>,
) -> DecideOutcome {
    // Without comparable clocks the exec/loss orderings below are
    // meaningless: hook stamps and admission stamps may not share a
    // clock. Fail closed with the live-miss gap.
    if !clocks_comparable {
        return DecideOutcome::Decided(Binding::Unbound(miss));
    }
    let row = &pending.row;
    // An exit snapshot's read-time interval is stale once a later drain
    // shrinks its exit or overlaps it with another holder: revalidate
    // at decide time against the current witness, and refuse with the
    // live-miss gap unless it still resolves to this same holder. A
    // row read while unhealthy never binds through the exit path,
    // even on a later healthy batch. The PID fallback skips both. A
    // validation that defers past the holder pool holds the row for
    // the next staging instead of deciding on a partial scan.
    if pending.retained_is_exit {
        if !pending.read_healthy {
            return DecideOutcome::Decided(Binding::Unbound(miss));
        }
        let Some(validator) = exit_validator else {
            return DecideOutcome::Decided(Binding::Unbound(miss));
        };
        match validator.try_current_holder(row.host_tgid, row.recorded_at_ns) {
            HolderScan::Found(holder) if holder == retained.id => {}
            HolderScan::Found(_) | HolderScan::Absent => {
                return DecideOutcome::Decided(Binding::Unbound(miss));
            }
            HolderScan::Deferred => return DecideOutcome::Hold,
        }
    }
    DecideOutcome::Decided(decide_retained_inner(
        state, pending, retained, miss, reuse_ns,
    ))
}

/// [`decide_retained`] past the exit revalidation: the reuse veto and
/// the rules 4/5 checks against the retained admission.
pub(super) fn decide_retained_inner(
    state: &mut DomainState,
    pending: &Pending,
    retained: &RetainedCaller,
    miss: UnboundReason,
    reuse_ns: &HashMap<u32, u64>,
) -> Binding {
    let row = &pending.row;
    // A recorded PID reuse at or after the retained admission voids the
    // retained identity even with no admitted successor: the turnover
    // window is ambiguous (which generation fired the row is unknown),
    // so the row keeps its live-miss gap. A reuse before the admission
    // is another generation's turnover. (PID scope only: the
    // coordinator forwards turnovers there; the system-scope exit path
    // relies on containment instead.)
    if reuse_ns
        .get(&row.host_tgid)
        .is_some_and(|&at_ns| at_ns >= retained.first_seen_ns)
    {
        return Binding::Unbound(miss);
    }
    let cookie = row.cookie();
    let exec = row.exec_id();
    let caller = retained.id;
    // Any image the incarnation holds here differs from the row's: an
    // exact held image never reaches this fallback, since the
    // decide-time cache binds it first (a cached binding and its held
    // image are always set and cleared together, and pruning keeps a
    // held cookie's sequences).
    if state.callers.contains_key(&caller) {
        return Binding::Unbound(UnboundReason::ExecAmbiguous);
    }
    if state.predates_coverage(retained.first_seen_ns)
        && !state
            .revalidated
            .as_ref()
            .is_some_and(|revalidated| revalidated.contains(&caller))
    {
        return Binding::Unbound(UnboundReason::ExecCoverageGap);
    }
    if state
        .exec_ns
        .get(&row.host_tgid)
        .is_some_and(|execs| execs.latest >= retained.first_seen_ns)
    {
        return Binding::Unbound(UnboundReason::ExecAfterAdmission);
    }
    if state
        .loss_ns
        .is_some_and(|loss_ns| loss_ns >= retained.first_seen_ns)
    {
        return Binding::Unbound(UnboundReason::LifecycleLoss);
    }
    let competing = state.cookies.get(&cookie).is_some_and(|execs| {
        execs.iter().any(|(&other, seen)| {
            other != exec
                && (other > exec
                    || seen.bound.is_none() && seen.last_t0_ns >= retained.first_seen_ns)
        })
    });
    if competing {
        return Binding::Unbound(UnboundReason::ExecAmbiguous);
    }
    state
        .cookies
        .entry(cookie)
        .or_default()
        .entry(exec)
        .or_default()
        .bound = Some(caller);
    state.callers.insert(caller, (cookie, exec));
    Binding::Bound(caller)
}
