//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator/admission.rs
//!
//! Admission on first call: admit and edge
//! callers the pass has not seen yet, at Binding, from the quantum's
//! pending call records. Short-lived callers (a fork+exec'd driver
//! that calls and exits inside one pass period) never survive until
//! the next pass boundary; the first call is the earliest proof they
//! use the provider, so Binding admits them from it.
//!
//! This file holds only the trigger filter, the first-seen queue,
//! the per-Binding budget, and the typed outcome records. It owns no
//! proof: pinning stays with the caller adapter
//! ([`crate::discovery::caller_registry::CallerAdapter::reconcile_one`]),
//! maps identity with
//! [`crate::discovery::sweep_attribution::attribute_pinned_member`],
//! binding with the binder, births with the instance router. Every
//! `/proc` read here is one the pass makes today (allowlist
//! "filesystem mapping names/metadata"); no new captured field, no
//! BPF change.
//!
//! One call site: `run_demand_binding_step`
//! (`inventory::semantics::joint`), reached only from the collected,
//! non-terminal arm of `bind_semantic_callers_with_q` — after the
//! refresh preflight and before the ordinary rotation. The terminal
//! (Finish-at-Q) arm never intakes: whatever is still queued there
//! is counted skipped. The same arm settles the queue after the
//! ordinary rotation ([`InventoryCoordinator::settle_demand_after_binding`]).
//!
//! Queue accounting. One entry per (pid, image, provider object):
//! every call slot of one caller and one provider shares it, so one
//! caller costs one attempt and one outcome, never one per PKCS#11
//! function. A collected quantum's binding set is fixed at its
//! Binding: calls of an image still unbound when that Binding ends
//! expire, and calls of a bound image route. So an entry whose image
//! is bound leaves the queue with no loss (its earlier expired calls,
//! if any, named once), and an entry still unbound at the end of a
//! Binding counts its calls expired. Every demand loss row then names
//! exactly the calls that really expired, once.

use super::demand_attempt::DemandAttempt;
use super::*;
use crate::discovery::sweep_attribution::OsMemberProbe;
use crate::semantics_objects::journal::joint_driver::RawJointQuantum;

/// Admissions attempted per Binding: the binder's own pick count.
pub(crate) const DEMAND_ADMISSIONS_PER_BINDING: u32 = 4;
/// Completed attempts per source before it falls back to the pass
/// path: the first try plus transient retries across quanta.
pub(crate) const DEMAND_ATTEMPTS_PER_SOURCE: u8 = 3;
/// Wall bound per Binding. Mirrors the running-hook deadline
/// (`inventory::setup::RUNNING_HOOK_DEADLINE`, unreachable from this
/// module): Binding must return to the hook on time.
const DEMAND_DEADLINE: Duration = Duration::from_millis(120);

/// One Binding's demand allowance: attempt count plus a wall
/// deadline. Production poses [`DemandAllowance::production`];
/// tests pose exact values, including exhausted ones.
pub(crate) struct DemandAllowance {
    pub attempts_left: u32,
    pub deadline: Instant,
}

impl DemandAllowance {
    pub(crate) fn production() -> Self {
        Self {
            attempts_left: DEMAND_ADMISSIONS_PER_BINDING,
            deadline: crate::clock::now() + DEMAND_DEADLINE,
        }
    }
}

/// One demand outcome: every queued source ends each Binding in
/// exactly one of these (strict schema, compared by equality in
/// tests). Losses also file a named gap; handoffs to the pass file
/// one aggregated note per Binding; `Deferred` resumes silently.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DemandOutcome {
    /// Bound by the restricted rotation in its first-seen quantum.
    BoundFirstQuantum {
        caller: CallerId,
        pid: u32,
        slot: u32,
        calls: u64,
    },
    /// Bound after waiting `quanta_waited` Bindings.
    BoundLater {
        caller: CallerId,
        pid: u32,
        slot: u32,
        calls: u64,
        quanta_waited: u64,
    },
    /// No live process to pin: the calls are unattributed.
    Exited {
        pid: u32,
        image: (u64, u64),
        slot: u32,
        calls: u64,
        exe: Option<DepartedExe>,
    },
    /// The pid now proves another image (reuse or exec): the staged
    /// calls are not routed to it.
    ImageMoved {
        pid: u32,
        image: (u64, u64),
        slot: u32,
        calls: u64,
    },
    /// The mapping is not provable: the attribution loss vocabulary.
    MapLoss {
        pid: u32,
        slot: u32,
        loss: AttributionLoss,
        calls: u64,
    },
    /// The binder refused custody (its own gap already filed).
    CustodyRefused {
        caller: CallerId,
        pid: u32,
        slot: u32,
        calls: u64,
    },
    /// Allowance out or transiently refused: stays queued, resumes
    /// next Binding. Not a loss.
    Deferred { pid: u32, slot: u32, calls: u64 },
    /// Dropped at the queue bound; the pass binds it instead.
    QueueFull { pid: u32, slot: u32, calls: u64 },
    /// Handed to the pass path (edge unprovable here, retries
    /// spent, or the binder never reached it).
    FallbackToPass { pid: u32, slot: u32, calls: u64 },
    /// Still queued at Finish: no intake there, the calls shed.
    SkippedAtFinish { pid: u32, slot: u32, calls: u64 },
    /// The image was bound by another path (the ordinary rotation or
    /// a pass) while queued: no attempt, no loss for its staged
    /// calls. `shed` counts the calls of earlier quanta that expired
    /// before the bind (named in one loss gap when nonzero).
    ResolvedBound {
        caller: CallerId,
        pid: u32,
        slot: u32,
        calls: u64,
        shed: u64,
    },
}

/// What the restricted rotation did with one demand caller.
/// Reported by the binder loop; mapped to outcomes by
/// [`InventoryCoordinator::note_demand_binder_verdicts`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DemandBindVerdict {
    Bound,
    NoModule,
    CustodyRefused,
    PrepareFailed {
        deferral: bool,
    },
    /// The step's picks were used up by the other callers (one with several
    /// libraries takes several): its turn is the next step.
    NotReached,
}

/// A popped entry with its admitted caller, awaiting the restricted
/// rotation's verdict.
#[derive(Debug, Clone)]
pub(crate) struct AttemptedDemand {
    pub(super) entry: DemandEntry,
    pub(super) caller: CallerId,
}

impl AttemptedDemand {
    pub(crate) fn caller(&self) -> CallerId {
        self.caller
    }

    /// The image whose recorded calls wait.
    pub(crate) fn image(&self) -> ImageIdentity {
        self.entry.image
    }
}

/// What one Binding's demand step decided before the binder runs:
/// the admitted callers for the restricted rotation plus the
/// early (pre-bind) outcomes. The rotation's verdicts come back
/// through [`InventoryCoordinator::note_demand_binder_verdicts`].
pub(crate) struct DemandAdmission {
    pub attempted: Vec<AttemptedDemand>,
    /// Pre-bind outcomes. Production files every loss as a gap at
    /// the decision site and drops the vec; tests assert it.
    #[cfg_attr(not(test), allow(dead_code))]
    pub outcomes: Vec<DemandOutcome>,
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Test seam: script the collected demand step's clock so
    /// demand mints land in the scene's scripted domain instead of
    /// the real monotonic domain. Production has no seam: demand
    /// always mints at the real clock.
    #[cfg(test)]
    pub(crate) fn set_demand_test_clock(&mut self, clock: fn() -> Option<u64>) {
        self.admission.demand_test_clock = Some(clock);
    }

    /// The demand step's mint instant: the scripted clock when a
    /// scene installed one, else the real monotonic clock (a
    /// failed clock skips the step).
    pub(crate) fn demand_step_now(&self) -> Option<u64> {
        #[cfg(test)]
        if let Some(clock) = self.admission.demand_test_clock {
            return clock();
        }
        crate::attach::monotonic_ns()
    }

    /// Demand intake plus admission for one Binding: queue the
    /// quantum's unbound sources, then attempt up to the allowance.
    /// Returns the admitted callers for the restricted rotation and
    /// the pre-bind outcomes. Runs after the refresh preflight, so a
    /// refused quantum never reaches it (T10).
    pub(crate) fn admit_demand_sources(
        &mut self,
        lane: &AttestedSemanticLane,
        raw: &RawJointQuantum,
        now_ns: u64,
        detected: &mut dyn FnMut() -> Option<u64>,
        allowance: &mut DemandAllowance,
    ) -> DemandAdmission {
        crate::discovery::unbound_exe::begin_probe_pass();
        // A pass may have bound a queued image since the last step:
        // it needs no attempt and its calls are not lost.
        let mut outcomes = self.resolve_bound_demand_entries(lane.domain());
        let identity = raw.h0_identity();
        if self.admission.binding != Some(identity) {
            // Calls of a collection that ended without its settling are gone.
            self.admission.expire_waiting_calls();
            self.admission.binding = Some(identity);
            self.admission.bindings = self.admission.bindings.saturating_add(1);
            self.queue_demand_sources(lane, raw, &mut outcomes);
        }
        let mut attempted = Vec::new();
        let mut budget = CaptureWorkBudget::default();
        let mut probe = OsMemberProbe::default();
        while self.admission.caller_waits()
            && allowance.attempts_left > 0
            && crate::clock::now() < allowance.deadline
        {
            let Some(entry) = self.admission.queue.pop_front() else {
                break;
            };
            allowance.attempts_left -= 1;
            let (provider, pid, image, shed) = (entry.provider, entry.pid, entry.image, entry.shed);
            match self.attempt_demand_source(
                lane,
                entry,
                now_ns,
                detected,
                &mut budget,
                &mut probe,
                allowance.deadline,
            ) {
                DemandAttempt::Admitted(admitted) => attempted.push(admitted),
                DemandAttempt::Outcome(outcome) => {
                    // A handoff keeps no demand record: its already
                    // expired calls are named here, once. Loss
                    // outcomes name every call in their own gap.
                    if let DemandOutcome::FallbackToPass { calls, .. } = outcome {
                        self.admission
                            .leave(image, calls - shed, LeftUnbound::HandedToPass);
                        self.note_demand_shed_residue(
                            provider,
                            pid,
                            shed,
                            "handed to the pass path",
                        );
                    }
                    outcomes.push(outcome);
                }
                DemandAttempt::Requeue(entry) => {
                    // The maps budget died: nothing further can probe
                    // this Binding. The entry keeps its place at the
                    // front; the trailing loop below reports it (and
                    // the unreached rest) deferred exactly once.
                    self.admission.queue.push_front(entry);
                    break;
                }
            }
        }
        for entry in &self.admission.queue {
            outcomes.push(DemandOutcome::Deferred {
                pid: entry.pid,
                slot: entry.slot,
                calls: entry.calls,
            });
        }
        let fallback = outcomes
            .iter()
            .filter(|outcome| matches!(outcome, DemandOutcome::FallbackToPass { .. }))
            .count() as u64;
        if fallback > 0 {
            self.note_demand_fallback(fallback);
        }
        DemandAdmission {
            attempted,
            outcomes,
        }
    }

    /// Queue the unbound sources of one collection, once.
    fn queue_demand_sources(
        &mut self,
        lane: &AttestedSemanticLane,
        raw: &RawJointQuantum,
        outcomes: &mut Vec<DemandOutcome>,
    ) {
        let mut queue_full = 0u64;
        for source in raw.pending_call_sources() {
            let Some(object) = Self::required_object(lane, source.slot) else {
                // Not a lane-required slot (a count-only record among
                // them): the binder would skip it too. Not a demand
                // source, silently.
                continue;
            };
            if let Some(known) = self
                .admission
                .queue
                .iter_mut()
                .find(|entry| Self::same_source(entry, &source, object))
            {
                known.first_call_ns = known.first_call_ns.min(source.first_call_ns);
                known.calls = known.calls.saturating_add(source.calls);
                continue;
            }
            if self
                .semantic_bindings
                .find_by_image(lane.domain(), source.image)
                .is_some()
            {
                continue;
            }
            if self
                .joint_capture()
                .adapter()
                .image_refused((source.image.task_cookie, source.image.exec_id))
            {
                continue;
            }
            if self.admission.queue.len() >= MAX_PENDING {
                queue_full = queue_full.saturating_add(1);
                self.admission
                    .leave(source.image, source.calls, LeftUnbound::QueueFull);
                outcomes.push(DemandOutcome::QueueFull {
                    pid: source.pid,
                    slot: source.slot,
                    calls: source.calls,
                });
                continue;
            }
            let provider = self.provider_module(lane, object);
            self.admission.queue.push_back(DemandEntry {
                provider,
                pid: source.pid,
                image: source.image,
                slot: source.slot,
                first_call_ns: source.first_call_ns,
                calls: source.calls,
                shed: 0,
                object,
                attempts: 0,
                first_seen_binding: self.admission.bindings,
                refused_binding: 0,
            });
        }
        if queue_full > 0 {
            self.note_demand_overflow(queue_full);
        }
    }

    /// Whether callers of this quantum still wait for their turn.
    pub(crate) fn demand_callers_wait(&self) -> bool {
        self.admission.caller_waits()
    }

    /// Map the restricted rotation's verdicts to outcomes. Attempted
    /// callers the binder bound report first/later by their queued
    /// wait; custody refusals stand (the binder filed); prepare
    /// failures retry transiently, then fall back; an unattempted
    /// caller falls back (defensive: the rotation covers the whole
    /// eligible set).
    pub(crate) fn note_demand_binder_verdicts(
        &mut self,
        domain: NativeDomainId,
        attempted: Vec<AttemptedDemand>,
        verdicts: &[(CallerId, DemandBindVerdict)],
    ) -> Vec<DemandOutcome> {
        let mut outcomes = Vec::new();
        let mut fallback = 0u64;
        for AttemptedDemand { mut entry, caller } in attempted {
            let mut verdict = verdicts
                .iter()
                .find_map(|(id, verdict)| (*id == caller).then_some(*verdict));
            let unbound = verdict == Some(DemandBindVerdict::Bound)
                && self
                    .semantic_bindings
                    .find_by_image(domain, entry.image)
                    .is_none();
            if unbound && self.semantic_bindings.get(caller).is_none() {
                // Its binding is gone again: the process ended. That is not
                // another program, and the pass still settles these calls.
                verdict = None;
            } else if unbound {
                // The process was bound, but it runs another program by now:
                // these calls belong to the one it ran before.
                self.note_demand_moved(&entry, crate::clock::now() + DEMAND_DEADLINE);
                outcomes.push(DemandOutcome::ImageMoved {
                    pid: entry.pid,
                    image: (entry.image.task_cookie, entry.image.exec_id),
                    slot: entry.slot,
                    calls: entry.calls,
                });
                continue;
            }
            if verdict == Some(DemandBindVerdict::NotReached) {
                outcomes.push(DemandOutcome::Deferred {
                    pid: entry.pid,
                    slot: entry.slot,
                    calls: entry.calls,
                });
                self.admission.queue.push_front(entry);
                continue;
            }
            let requeued = matches!(verdict, Some(DemandBindVerdict::PrepareFailed { .. }))
                && entry.attempts + 1 < DEMAND_ATTEMPTS_PER_SOURCE;
            if !requeued {
                // The entry leaves the queue: its already expired
                // calls are named once (a requeued entry keeps them).
                let ending = match verdict {
                    Some(DemandBindVerdict::Bound) => "bound later",
                    Some(DemandBindVerdict::CustodyRefused) => "custody refused",
                    _ => "handed to the pass path",
                };
                self.note_demand_shed_residue(entry.provider, entry.pid, entry.shed, ending);
                let why = match verdict {
                    Some(DemandBindVerdict::Bound) => None,
                    Some(DemandBindVerdict::CustodyRefused) => Some(LeftUnbound::Refused),
                    _ => Some(LeftUnbound::HandedToPass),
                };
                if let Some(why) = why {
                    self.admission
                        .leave(entry.image, entry.calls - entry.shed, why);
                }
            }
            match verdict {
                Some(DemandBindVerdict::Bound) => {
                    let waited = self
                        .admission
                        .bindings
                        .saturating_sub(entry.first_seen_binding);
                    if waited == 0 {
                        outcomes.push(DemandOutcome::BoundFirstQuantum {
                            caller,
                            pid: entry.pid,
                            slot: entry.slot,
                            calls: entry.calls,
                        });
                    } else {
                        outcomes.push(DemandOutcome::BoundLater {
                            caller,
                            pid: entry.pid,
                            slot: entry.slot,
                            calls: entry.calls,
                            quanta_waited: waited,
                        });
                    }
                }
                Some(DemandBindVerdict::CustodyRefused) => {
                    outcomes.push(DemandOutcome::CustodyRefused {
                        caller,
                        pid: entry.pid,
                        slot: entry.slot,
                        calls: entry.calls,
                    });
                }
                Some(DemandBindVerdict::NoModule | DemandBindVerdict::NotReached) | None => {
                    fallback = fallback.saturating_add(1);
                    outcomes.push(DemandOutcome::FallbackToPass {
                        pid: entry.pid,
                        slot: entry.slot,
                        calls: entry.calls,
                    });
                }
                Some(DemandBindVerdict::PrepareFailed { .. }) => {
                    if entry.attempts + 1 >= DEMAND_ATTEMPTS_PER_SOURCE {
                        fallback = fallback.saturating_add(1);
                        outcomes.push(DemandOutcome::FallbackToPass {
                            pid: entry.pid,
                            slot: entry.slot,
                            calls: entry.calls,
                        });
                    } else {
                        entry.attempts += 1;
                        entry.refused_binding = self.admission.bindings;
                        let outcome = DemandOutcome::Deferred {
                            pid: entry.pid,
                            slot: entry.slot,
                            calls: entry.calls,
                        };
                        self.admission.queue.push_back(entry);
                        outcomes.push(outcome);
                    }
                }
            }
        }
        if fallback > 0 {
            self.note_demand_fallback(fallback);
        }
        outcomes
    }

    /// Terminal intake refusal: no demand intake at Finish. The calls of
    /// every source still queued expired in earlier quanta; they are
    /// counted and named with the rest. Returns the per-source outcomes.
    pub(crate) fn skip_demand_at_finish(&mut self) -> Vec<DemandOutcome> {
        let mut outcomes = Vec::new();
        while let Some(entry) = self.admission.queue.pop_front() {
            let waiting = &mut self.admission.unattributed.waiting;
            *waiting = waiting.saturating_add(entry.calls);
            outcomes.push(DemandOutcome::SkippedAtFinish {
                pid: entry.pid,
                slot: entry.slot,
                calls: entry.calls,
            });
        }
        self.name_unattributed_calls();
        outcomes
    }

    /// End of one collected Binding (after the ordinary rotation):
    /// the quantum's binding set is now fixed. Entries whose image is
    /// bound leave the queue (their staged calls route); every entry
    /// still unbound counts all its calls expired, because the router
    /// expires a collected quantum's unbound calls. Returns the
    /// resolution outcomes.
    pub(crate) fn settle_demand_after_binding(
        &mut self,
        domain: NativeDomainId,
    ) -> Vec<DemandOutcome> {
        let outcomes = self.resolve_bound_demand_entries(domain);
        self.admission.expire_waiting_calls();
        self.admission.binding = None;
        for left in std::mem::take(&mut self.admission.leaving) {
            if self
                .semantic_bindings
                .find_by_image(domain, left.image)
                .is_none()
            {
                self.admission.unattributed.add(left);
            }
        }
        outcomes
    }

    /// Drop every queued entry whose image is bound now: no attempt,
    /// no loss for its routed calls; calls that expired before the
    /// bind are named once.
    fn resolve_bound_demand_entries(&mut self, domain: NativeDomainId) -> Vec<DemandOutcome> {
        let mut outcomes = Vec::new();
        let mut kept = VecDeque::with_capacity(self.admission.queue.len());
        while let Some(entry) = self.admission.queue.pop_front() {
            let Some(caller) = self
                .semantic_bindings
                .find_by_image(domain, entry.image)
                .map(|binding| binding.caller())
            else {
                kept.push_back(entry);
                continue;
            };
            self.note_demand_shed_residue(entry.provider, entry.pid, entry.shed, "bound later");
            outcomes.push(DemandOutcome::ResolvedBound {
                caller,
                pid: entry.pid,
                slot: entry.slot,
                calls: entry.calls,
                shed: entry.shed,
            });
        }
        self.admission.queue = kept;
        outcomes
    }
}
