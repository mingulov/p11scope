//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Demand admission on first call (Fable stage 2b): admit and edge
//! callers the pass has not seen yet, at Binding, from the quantum's
//! pending call records. Short-lived callers (a fork+exec'd driver
//! that calls and exits inside one pass period) never survive until
//! the next pass boundary; the first call is the earliest proof they
//! use the provider, so Binding admits them from it.
//!
//! This module owns only the trigger filter, the first-seen queue,
//! the per-Binding budget, and the typed outcome records. It owns no
//! proof: admission stays with the caller adapter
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
//! is counted skipped.

use super::*;
use crate::discovery::caller_registry::NoteKind;
use crate::discovery::caller_registry::SuccessorAdmission;
use crate::discovery::engine::sweep_process_maps;
use crate::discovery::identity::PinnedObjectId;
use crate::discovery::instances::MAX_PENDING;
use crate::discovery::sweep_attribution::{
    MemberProbe, OsMemberProbe, PinnedMemberOutcome, SweepAttribution, attribute_pinned_member,
};
use crate::discovery::unbound_exe::real_maps_identity;
use crate::semantics_objects::journal::joint_driver::{PendingCallSource, RawJointQuantum};
use p11scope_ebpf_common::ImageIdentity;
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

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
            deadline: Instant::now() + DEMAND_DEADLINE,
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
}

/// What the restricted rotation did with one demand caller.
/// Reported by the binder loop; mapped to outcomes by
/// [`InventoryCoordinator::note_demand_binder_verdicts`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DemandBindVerdict {
    Bound,
    NoModule,
    CustodyRefused,
    PrepareFailed { deferral: bool },
}

/// One queued unbound source: trigger facts plus demand bookkeeping.
/// Carried opaquely through the restricted rotation once attempted
/// (see [`AttemptedDemand`]).
#[derive(Debug, Clone)]
pub(crate) struct DemandEntry {
    pid: u32,
    image: ImageIdentity,
    slot: u32,
    first_call_ns: u64,
    calls: u64,
    object: PinnedObjectId,
    attempts: u8,
    first_seen_binding: u64,
}

/// A popped entry with its admitted caller, awaiting the restricted
/// rotation's verdict.
#[derive(Debug, Clone)]
pub(crate) struct AttemptedDemand {
    entry: DemandEntry,
    caller: CallerId,
}

impl AttemptedDemand {
    pub(crate) fn caller(&self) -> CallerId {
        self.caller
    }
}

/// Stage 3: a departed caller's executable, best effort. The
/// stashed EXEC identity names the file; the learned path names it
/// readably when any tracked caller maps the same file. Neither is
/// guessed: unknown stays unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DepartedExe {
    pub dev: u64,
    pub ino: u64,
    pub path: Option<String>,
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

/// Demand state, owned by the coordinator so the queue survives
/// across quanta. The pass never reads it.
#[derive(Default)]
pub(crate) struct DemandState {
    queue: VecDeque<DemandEntry>,
    bindings: u64,
    skipped_at_finish: u64,
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Test seam: script the collected demand step's clock so
    /// demand mints land in the scene's scripted domain instead of
    /// the real monotonic domain. Production has no seam: demand
    /// always mints at the real clock.
    #[cfg(test)]
    pub(crate) fn set_demand_test_clock(&mut self, clock: fn() -> Option<u64>) {
        self.demand_test_clock = Some(clock);
    }

    /// The demand step's mint instant: the scripted clock when a
    /// scene installed one, else the real monotonic clock (a
    /// failed clock skips the step).
    pub(crate) fn demand_step_now(&self) -> Option<u64> {
        #[cfg(test)]
        if let Some(clock) = self.demand_test_clock {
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
        self.demand.bindings = self.demand.bindings.saturating_add(1);
        let mut outcomes = Vec::new();
        let mut queue_full = 0u64;
        for source in raw.pending_call_sources() {
            if let Some(known) = self
                .demand
                .queue
                .iter_mut()
                .find(|entry| Self::same_source(entry, &source))
            {
                known.first_call_ns = known.first_call_ns.min(source.first_call_ns);
                known.calls = known.calls.saturating_add(source.calls);
                continue;
            }
            let Some(object) = Self::required_object(lane, source.slot) else {
                // Not a lane-required slot (a count-only record among
                // them): the binder would skip it too. Not a demand
                // source, silently.
                continue;
            };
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
            if self.demand.queue.len() >= MAX_PENDING {
                queue_full = queue_full.saturating_add(1);
                outcomes.push(DemandOutcome::QueueFull {
                    pid: source.pid,
                    slot: source.slot,
                    calls: source.calls,
                });
                continue;
            }
            self.demand.queue.push_back(DemandEntry {
                pid: source.pid,
                image: source.image,
                slot: source.slot,
                first_call_ns: source.first_call_ns,
                calls: source.calls,
                object,
                attempts: 0,
                first_seen_binding: self.demand.bindings,
            });
        }
        if queue_full > 0 {
            self.note_demand_overflow(queue_full);
        }
        let mut attempted = Vec::new();
        let mut budget = CaptureWorkBudget::default();
        let mut probe = OsMemberProbe::default();
        while allowance.attempts_left > 0 && Instant::now() < allowance.deadline {
            let Some(entry) = self.demand.queue.pop_front() else {
                break;
            };
            allowance.attempts_left -= 1;
            match self.attempt_demand_source(lane, entry, now_ns, detected, &mut budget, &mut probe)
            {
                DemandAttempt::Admitted(admitted) => attempted.push(admitted),
                DemandAttempt::Outcome(outcome) => outcomes.push(outcome),
                DemandAttempt::Requeue(entry) => {
                    // The maps budget died: nothing further can probe
                    // this Binding. The entry keeps its place at the
                    // front; the trailing loop below reports it (and
                    // the unreached rest) deferred exactly once.
                    self.demand.queue.push_front(entry);
                    break;
                }
            }
        }
        for entry in &self.demand.queue {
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

    /// Map the restricted rotation's verdicts to outcomes. Attempted
    /// callers the binder bound report first/later by their queued
    /// wait; custody refusals stand (the binder filed); prepare
    /// failures retry transiently, then fall back; an unattempted
    /// caller falls back (defensive: the rotation covers the whole
    /// eligible set).
    pub(crate) fn note_demand_binder_verdicts(
        &mut self,
        attempted: Vec<AttemptedDemand>,
        verdicts: &[(CallerId, DemandBindVerdict)],
    ) -> Vec<DemandOutcome> {
        let mut outcomes = Vec::new();
        let mut fallback = 0u64;
        for AttemptedDemand { mut entry, caller } in attempted {
            let verdict = verdicts
                .iter()
                .find_map(|(id, verdict)| (*id == caller).then_some(*verdict));
            match verdict {
                Some(DemandBindVerdict::Bound) => {
                    let waited = self
                        .demand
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
                Some(DemandBindVerdict::NoModule) | None => {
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
                        let outcome = DemandOutcome::Deferred {
                            pid: entry.pid,
                            slot: entry.slot,
                            calls: entry.calls,
                        };
                        self.demand.queue.push_back(entry);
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

    /// Terminal intake refusal: no demand intake at Finish. Whatever
    /// is still queued is counted skipped in one loss gap; the calls
    /// shed. Returns the per-source outcomes.
    pub(crate) fn skip_demand_at_finish(&mut self) -> Vec<DemandOutcome> {
        let mut outcomes = Vec::new();
        while let Some(entry) = self.demand.queue.pop_front() {
            self.demand.skipped_at_finish = self.demand.skipped_at_finish.saturating_add(1);
            outcomes.push(DemandOutcome::SkippedAtFinish {
                pid: entry.pid,
                slot: entry.slot,
                calls: entry.calls,
            });
        }
        if !outcomes.is_empty() {
            let count = outcomes.len() as u64;
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "demand skipped at finish".into(),
                reason: format!(
                    "{count} queued demand sources were never attempted; their calls shed"
                ),
                budget: None,
                units: None,
            });
        }
        outcomes
    }
}

/// What one attempt decided: admitted for the binder, a terminal
/// pre-bind outcome, or back to the front (the maps budget died, so
/// nothing further can probe this Binding).
enum DemandAttempt {
    Admitted(AttemptedDemand),
    Outcome(DemandOutcome),
    Requeue(DemandEntry),
}

/// What the maps probe decided: edged, a terminal outcome, or retry
/// (the budget died mid-probe).
enum EdgeOutcome {
    Edged,
    Outcome(DemandOutcome),
    Requeue,
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Attempt one queued source: reconcile (shared admit code),
    /// prove the staged calls still belong to the pinned incarnation,
    /// confirm the required object in fresh maps, edge, shield.
    fn attempt_demand_source(
        &mut self,
        lane: &AttestedSemanticLane,
        mut entry: DemandEntry,
        now_ns: u64,
        detected: &mut dyn FnMut() -> Option<u64>,
        budget: &mut CaptureWorkBudget,
        probe: &mut dyn MemberProbe,
    ) -> DemandAttempt {
        let live = self.adapter.live_id(entry.pid);
        let events = self.adapter.reconcile_one(
            entry.pid,
            live,
            &mut |_| ImageAuthority::ScanPinned,
            now_ns,
            &mut *detected,
            SuccessorAdmission::Unrestricted,
        );
        if self.adapter.take_detection_clock_failed() {
            Self::note_exit_clocks_incomparable(&mut self.exit_clocks_comparable, &mut self.binder);
        }
        // Partition: admission failures are classified here, where
        // the call counts live; the pass's generic failure gap would
        // double-report them. Everything else runs the pass ceremony.
        let (failed, live_events): (Vec<_>, Vec<_>) = events
            .into_iter()
            .partition(|event| matches!(event, CallerEvent::AdmitFailed { .. }));
        self.apply_reconcile_events(&live_events, now_ns);
        let mut current = live;
        let mut dead = false;
        for event in &live_events {
            match event {
                CallerEvent::Admitted { id }
                | CallerEvent::ExecRetired { new: id, .. }
                | CallerEvent::Reused { new: id, .. } => current = Some(*id),
                CallerEvent::Exited { .. } | CallerEvent::Retired { .. } => {
                    current = None;
                    dead = true;
                }
                CallerEvent::AdmitFailed { .. } => {}
            }
        }
        if !failed.is_empty() {
            current = None;
        }
        let Some(caller) = current else {
            if dead || self.adapter.source().gone(entry.pid) {
                let exe = self.note_demand_exited(lane.domain(), &entry);
                return DemandAttempt::Outcome(DemandOutcome::Exited {
                    pid: entry.pid,
                    image: (entry.image.task_cookie, entry.image.exec_id),
                    slot: entry.slot,
                    calls: entry.calls,
                    exe,
                });
            }
            return DemandAttempt::Outcome(DemandOutcome::FallbackToPass {
                pid: entry.pid,
                slot: entry.slot,
                calls: entry.calls,
            });
        };
        if self.exec_moved_after_call(lane.domain(), &entry) {
            self.note_demand_moved(&entry);
            return DemandAttempt::Outcome(DemandOutcome::ImageMoved {
                pid: entry.pid,
                image: (entry.image.task_cookie, entry.image.exec_id),
                slot: entry.slot,
                calls: entry.calls,
            });
        }
        if Self::incarnation_moved_after_call(
            self.adapter
                .record(caller)
                .and_then(|record| record.start_time),
            entry.first_call_ns,
        ) {
            self.note_demand_moved(&entry);
            return DemandAttempt::Outcome(DemandOutcome::ImageMoved {
                pid: entry.pid,
                image: (entry.image.task_cookie, entry.image.exec_id),
                slot: entry.slot,
                calls: entry.calls,
            });
        }
        if !Self::edge_proves_object(&self.registry, lane.subset(), caller, entry.object) {
            match self.probe_and_edge(lane, caller, &entry, now_ns, budget, probe) {
                EdgeOutcome::Edged => {}
                EdgeOutcome::Outcome(outcome) => return DemandAttempt::Outcome(outcome),
                EdgeOutcome::Requeue => {
                    if entry.attempts + 1 >= DEMAND_ATTEMPTS_PER_SOURCE {
                        return DemandAttempt::Outcome(DemandOutcome::FallbackToPass {
                            pid: entry.pid,
                            slot: entry.slot,
                            calls: entry.calls,
                        });
                    }
                    entry.attempts += 1;
                    return DemandAttempt::Requeue(entry);
                }
            }
        }
        self.registry.shield_caller(caller, entry.first_call_ns);
        DemandAttempt::Admitted(AttemptedDemand { entry, caller })
    }

    /// Confirm the required object in the pid's fresh maps and edge
    /// it: the pass's C1b proof, one member, one object, through the
    /// shared [`attribute_pinned_member`]. Reads only the maps the
    /// pass reads; pins nothing anew (the lane's retained subset pin
    /// anchors the per-range proof). The exe read around the
    /// confirmation voids it on a mid-confirm incarnation change.
    fn probe_and_edge(
        &mut self,
        lane: &AttestedSemanticLane,
        caller: CallerId,
        entry: &DemandEntry,
        now_ns: u64,
        budget: &mut CaptureWorkBudget,
        probe: &mut dyn MemberProbe,
    ) -> EdgeOutcome {
        let pins = lane.subset().pins();
        let Some(summary) = pins.summary(entry.object) else {
            return EdgeOutcome::Outcome(DemandOutcome::FallbackToPass {
                pid: entry.pid,
                slot: entry.slot,
                calls: entry.calls,
            });
        };
        // Rotation guard: on identity filesystems the proof trusts
        // the key, so a file changed since attach must not confirm
        // here; the pass re-pins and retries.
        if !pins.object_unchanged(entry.object).unwrap_or(false) {
            return EdgeOutcome::Outcome(DemandOutcome::FallbackToPass {
                pid: entry.pid,
                slot: entry.slot,
                calls: entry.calls,
            });
        }
        let exe_before = self.adapter.source().exe_identity(entry.pid);
        let (swept, unavailable, _) =
            sweep_process_maps(&[entry.pid], budget).into_selection_with_unavailable();
        let phase_one = swept
            .iter()
            .find_map(|(pid, entries)| (*pid == entry.pid).then_some(entries));
        let Some(phase_one) = phase_one else {
            if unavailable.contains(&entry.pid) && self.adapter.source().gone(entry.pid) {
                let exe = self.note_demand_exited(lane.domain(), entry);
                return EdgeOutcome::Outcome(DemandOutcome::Exited {
                    pid: entry.pid,
                    image: (entry.image.task_cookie, entry.image.exec_id),
                    slot: entry.slot,
                    calls: entry.calls,
                    exe,
                });
            }
            return EdgeOutcome::Outcome(DemandOutcome::FallbackToPass {
                pid: entry.pid,
                slot: entry.slot,
                calls: entry.calls,
            });
        };
        let mut attribution = SweepAttribution::default();
        if attribute_pinned_member(
            &mut attribution,
            entry.pid,
            phase_one,
            entry.object,
            summary.path,
            summary.key,
            pins,
            probe,
            budget,
        ) == PinnedMemberOutcome::PathAbsent
        {
            // Examined clean: the provider names no executable range
            // in the fresh snapshot. The call proves past use; it
            // unloaded between the call and this confirmation.
            self.note_demand_map_loss(
                entry,
                AttributionLoss::MappingChanged,
                "the provider names no executable range in the pid's fresh maps",
            );
            return EdgeOutcome::Outcome(DemandOutcome::MapLoss {
                pid: entry.pid,
                slot: entry.slot,
                loss: AttributionLoss::MappingChanged,
                calls: entry.calls,
            });
        }
        // A changed exe voids the confirmation above: the pid now
        // names a new incarnation (reuse plus exec), not the caller
        // that called. Only a pid the confirmation itself found gone
        // (and still gone) reads as an exit instead.
        let exe_after = self.adapter.source().exe_identity(entry.pid);
        if exe_after != exe_before
            && !(attribution.exited.contains(&entry.pid) && exe_after.is_none())
        {
            self.note_demand_moved(entry);
            return EdgeOutcome::Outcome(DemandOutcome::ImageMoved {
                pid: entry.pid,
                image: (entry.image.task_cookie, entry.image.exec_id),
                slot: entry.slot,
                calls: entry.calls,
            });
        }
        if attribution.exited.contains(&entry.pid) {
            let exe = self.note_demand_exited(lane.domain(), entry);
            return EdgeOutcome::Outcome(DemandOutcome::Exited {
                pid: entry.pid,
                image: (entry.image.task_cookie, entry.image.exec_id),
                slot: entry.slot,
                calls: entry.calls,
                exe,
            });
        }
        let mut matches = attribution
            .members
            .iter()
            .filter(|member| member.pid == entry.pid)
            .flat_map(|member| &member.objects)
            .filter(|matched| matched.object == entry.object);
        let Some(first) = matches.next() else {
            if let Some((loss, detail)) = attribution.member_losses.get(&entry.pid) {
                match loss {
                    AttributionLoss::Budget => return EdgeOutcome::Requeue,
                    // The capture owns the identity session mid-pass:
                    // fall back, never block (Fable 9.2).
                    AttributionLoss::OverlayKernelUnavailable => {
                        return EdgeOutcome::Outcome(DemandOutcome::FallbackToPass {
                            pid: entry.pid,
                            slot: entry.slot,
                            calls: entry.calls,
                        });
                    }
                    loss => {
                        self.note_demand_map_loss(entry, *loss, detail);
                        return EdgeOutcome::Outcome(DemandOutcome::MapLoss {
                            pid: entry.pid,
                            slot: entry.slot,
                            loss: *loss,
                            calls: entry.calls,
                        });
                    }
                }
            }
            // Examined clean: reached, no match, no loss. The call
            // proves the mapping existed; it unloaded between the
            // call and this confirmation.
            self.note_demand_map_loss(
                entry,
                AttributionLoss::MappingChanged,
                "the provider object is not mapped now; it unloaded between the call and the confirmation",
            );
            return EdgeOutcome::Outcome(DemandOutcome::MapLoss {
                pid: entry.pid,
                slot: entry.slot,
                loss: AttributionLoss::MappingChanged,
                calls: entry.calls,
            });
        };
        let double_loaded = first.double_loaded || matches.any(|matched| matched.double_loaded);
        let key = ModuleKey::physical(
            first.key.device.major,
            first.key.device.minor,
            first.key.inode,
            (!summary.sha256.is_empty()).then(|| summary.sha256.to_string()),
            &first.path,
        );
        let info = match self
            .registry
            .module_id_for(&key)
            .and_then(|id| self.registry.module(id))
        {
            // The module is already judged: reuse its verdict
            // verbatim (overwriting a refusal here would corrupt
            // the endpoint census); only this observation's
            // path and double-load evidence are fresh.
            Some(record) => ModuleInfo {
                path: first.path.clone(),
                key: key.clone(),
                double_loaded,
                build_id: record.build_id.clone(),
                identity_source: record.identity_source.clone(),
                admission: record.admission,
                admission_class: record.admission_class.clone(),
                admission_endpoints: record.admission_endpoints,
                admission_reasons: record.admission_reasons.clone(),
            },
            None => ModuleInfo {
                path: first.path.clone(),
                key: key.clone(),
                double_loaded,
                build_id: summary.build_id.map(str::to_string),
                identity_source: Some(summary.identity_source.to_string()),
                // Required and attached (the call arrived through
                // the lane), but demand holds no attach verdict:
                // admitted with no endpoint count. The next pass
                // absorb re-reports the census from its verdict.
                admission: AdmissionState::Admitted,
                admission_class: None,
                admission_endpoints: None,
                admission_reasons: Vec::new(),
            },
        };
        self.registry
            .apply_demand_mapping(caller, entry.pid, info, now_ns);
        let edged = self
            .registry
            .module_id_for(&key)
            .and_then(|id| self.registry.edge(caller, id))
            .is_some_and(|edge| edge.mapping == MappingState::Mapped);
        if !edged {
            // The apply refused (caller/module/endpoint cap) and
            // filed its own precise gap; the pass retries within
            // its budgets.
            return EdgeOutcome::Outcome(DemandOutcome::FallbackToPass {
                pid: entry.pid,
                slot: entry.slot,
                calls: entry.calls,
            });
        }
        EdgeOutcome::Edged
    }

    /// Whether the queue already holds this source: pid, image and
    /// slot identify it; instants and counts fold.
    fn same_source(entry: &DemandEntry, source: &PendingCallSource) -> bool {
        entry.pid == source.pid
            && entry.image.task_cookie == source.image.task_cookie
            && entry.image.exec_id == source.image.exec_id
            && entry.slot == source.slot
    }

    /// The lane-required object behind a call slot, if the slot is
    /// one the lane binds (count-only plan slots are not).
    fn required_object(lane: &AttestedSemanticLane, slot: u32) -> Option<PinnedObjectId> {
        lane.subset()
            .required()
            .iter()
            .find(|(_, slots)| slots.contains(&slot))
            .map(|(object, _)| *object)
    }

    /// Whether the caller already maps the object: the binder's own
    /// predicate, so demand and the rotation agree on what still
    /// needs an edge.
    fn edge_proves_object(
        registry: &CallerRegistry,
        subset: &AttestedSubset,
        caller: CallerId,
        object: PinnedObjectId,
    ) -> bool {
        registry.edges_of(caller).any(|edge| {
            edge.mapping == MappingState::Mapped
                && registry
                    .module(edge.module)
                    .is_some_and(|module| subset.proves_provider_module(object, &module.key))
        })
    }

    /// Whether an exec landed after the staged call: the stash keeps
    /// the latest hook instant per (domain, ticket), on the same BPF
    /// clock as the call. Any post-call exec orphans the staged
    /// image (even a same-binary re-exec mints a new exec id).
    fn exec_moved_after_call(&self, domain: NativeDomainId, entry: &DemandEntry) -> bool {
        let cookie = DomainCookie::new(domain, entry.image.task_cookie);
        self.exec_exe
            .get(&cookie)
            .is_some_and(|exec| exec.hook_ts_ns > entry.first_call_ns)
    }

    /// Whether the staged call provably predates the pinned
    /// incarnation: the floored birth (boot domain) shifted into the
    /// monotonic domain by the measured suspend offset still floors
    /// the birth, so a floor strictly after the call proves it (the
    /// `birth_covered` argument in `discovery::pause`). Overlap —
    /// a call within tick granularity of the birth, the
    /// short-lived-driver norm — binds. Missing clocks cannot prove.
    fn incarnation_moved_after_call(start_time: Option<u64>, first_call_ns: u64) -> bool {
        let Some(ticks) = start_time else {
            return false;
        };
        let (Some(boot_now), Some(mono_now)) = (
            crate::discovery::pause::boot_ns(),
            crate::attach::monotonic_ns(),
        ) else {
            return false;
        };
        let suspend = boot_now.saturating_sub(mono_now);
        let floor_mono = ticks
            .saturating_mul(crate::discovery::pause::clock_tick_ns())
            .saturating_sub(suspend);
        floor_mono > first_call_ns
    }

    /// Stage 3: name a departed caller from the stashed EXEC
    /// identity plus the learned path for that file. Neither the
    /// stash nor the learners may invent: no stash key, or no live
    /// maps proof for the path, leaves the name unknown.
    fn departed_exe_for(&mut self, domain: NativeDomainId, cookie: u64) -> Option<DepartedExe> {
        let key = DomainCookie::new(domain, cookie);
        let stashed = self.exec_exe.get(&key)?;
        let (dev, ino) = (stashed.dev, stashed.ino);
        // The path resolves from a fresh walk over what tracked
        // callers still prove: no cache hit may name a file the
        // filesystem has since replaced under the path.
        let mut scan_cache = HashMap::new();
        let (learned, _) =
            Self::scan_exe_candidates_cached(&self.adapter, &mut scan_cache, real_maps_identity);
        let path = learned.get(&(dev, ino)).cloned();
        Some(DepartedExe { dev, ino, path })
    }

    fn note_demand_exited(
        &mut self,
        domain: NativeDomainId,
        entry: &DemandEntry,
    ) -> Option<DepartedExe> {
        let exe = self.departed_exe_for(domain, entry.image.task_cookie);
        let mut reason = format!(
            "pid {} exited before demand admission; {} calls unattributed",
            entry.pid, entry.calls,
        );
        if let Some(exe) = &exe {
            use std::fmt::Write as _;
            let _ = write!(reason, "; exe {}:{}", exe.dev, exe.ino);
            if let Some(path) = &exe.path {
                let _ = write!(reason, " ({path})");
            }
        }
        self.registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: Some(entry.pid),
            subject: "caller exited before it could be identified".into(),
            reason,
            budget: None,
            units: None,
        });
        exe
    }

    fn note_demand_moved(&mut self, entry: &DemandEntry) {
        self.registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: Some(entry.pid),
            subject: "caller image moved before demand admission".into(),
            reason: format!(
                "pid {} now proves another image (staged {}/{}); {} calls unattributed",
                entry.pid, entry.image.task_cookie, entry.image.exec_id, entry.calls,
            ),
            budget: None,
            units: None,
        });
    }

    fn note_demand_map_loss(&mut self, entry: &DemandEntry, loss: AttributionLoss, detail: &str) {
        self.registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: Some(entry.pid),
            subject: "demand maps attribution failed".into(),
            reason: format!(
                "pid {}: {}: {} ({} calls)",
                entry.pid,
                loss.label(),
                detail,
                entry.calls,
            ),
            budget: None,
            units: None,
        });
    }

    /// One aggregated note per Binding for queue overflows: a delay,
    /// nothing missed (the pass binds them through the ordinary
    /// rotation), so a note, never a loss row.
    fn note_demand_overflow(&mut self, count: u64) {
        self.registry.record_note(
            RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "demand queue overflow".into(),
                reason: format!(
                    "{count} sources dropped at the {MAX_PENDING} bound; the pass binds them instead"
                ),
                budget: None,
                units: None,
            },
            NoteKind::DemandFallback,
        );
    }

    /// One aggregated note per Binding for pass fallbacks, same
    /// channel as overflows.
    fn note_demand_fallback(&mut self, count: u64) {
        self.registry.record_note(
            RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "demand fallback to pass".into(),
                reason: format!("{count} sources handed to the pass path"),
                budget: None,
                units: None,
            },
            NoteKind::DemandFallback,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attach::BackendSelection;
    use crate::attach::Scope;
    use crate::discovery::caller_registry::GapClass;
    use crate::discovery::caller_registry::OsProcessSource;
    use crate::discovery::hooks::HookRegistry;
    use crate::fixture_guard::DieWithParent as _;
    use crate::inventory_semantics::AttestedSemanticLane;
    use crate::semantics_objects::journal::joint_driver::decoded_record_for_test;
    use std::collections::BTreeSet;

    // The plan holds one slot, so the required slot index is 0
    // (attach plans demand dense indices).
    const SLOT: u32 = 0;
    const OBJECT: PinnedObjectId = PinnedObjectId(7);
    const NOW: u64 = 1_000_000;

    fn coordinator_for_demand() -> InventoryCoordinator<OsProcessSource> {
        InventoryCoordinator::new(
            Scope::System,
            HookRegistry::builtin(),
            Vec::new(),
            vec![],
            OsProcessSource,
            RegistryLimits::default_limits(),
        )
        .expect("a test coordinator builds")
    }

    fn lane_for_demand() -> AttestedSemanticLane {
        let slot = crate::plan::Slot {
            index: SLOT,
            descriptor_index: 0,
            object: OBJECT,
            object_path: "demand-test".into(),
            file_offset: 0x1000,
            names: vec!["C_Sign".into()],
            aliased: false,
            semantics: p11scope_ebpf_common::SlotSemantics::COUNT_ONLY,
            semantic_authorized: false,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: Vec::new(),
        };
        let plan = crate::plan::AttachPlan::from_slots(vec![slot]);
        let subset = AttestedSubset::scripted(
            plan,
            crate::discovery::identity::PinnedObjects::empty(),
            BTreeMap::from([(OBJECT, BTreeSet::from([SLOT]))]),
        );
        AttestedSemanticLane::start(subset, &Scope::System, BackendSelection::Auto)
            .expect("a scripted subset forms a shell lane")
    }

    fn allowance(left: u32) -> DemandAllowance {
        DemandAllowance {
            attempts_left: left,
            deadline: Instant::now() + Duration::from_secs(60),
        }
    }

    fn detected_now() -> impl FnMut() -> Option<u64> {
        || Some(NOW)
    }

    fn entry_for(pid: u32, cookie: u64, attempts: u8, seen: u64) -> DemandEntry {
        DemandEntry {
            pid,
            image: ImageIdentity {
                task_cookie: cookie,
                exec_id: 1,
            },
            slot: SLOT,
            first_call_ns: 100,
            calls: 2,
            object: OBJECT,
            attempts,
            first_seen_binding: seen,
        }
    }

    /// An exhausted allowance intakes but attempts nothing: every
    /// source defers, the queue holds all of them, no gap, no note.
    #[test]
    fn demand_exhausted_allowance_defers_everything_untouched() {
        for posed in [
            DemandAllowance {
                attempts_left: 0,
                deadline: Instant::now() + Duration::from_secs(60),
            },
            DemandAllowance {
                attempts_left: 4,
                deadline: Instant::now() - Duration::from_secs(1),
            },
        ] {
            let mut coordinator = coordinator_for_demand();
            let lane = lane_for_demand();
            let raw = RawJointQuantum::scripted_for_test(vec![
                decoded_record_for_test(50, 11, 1, SLOT, 100),
                decoded_record_for_test(51, 12, 1, SLOT, 100),
            ]);
            let mut allowance = posed;
            let admission = coordinator.admit_demand_sources(
                &lane,
                &raw,
                NOW,
                &mut detected_now(),
                &mut allowance,
            );
            assert!(admission.attempted.is_empty());
            assert_eq!(
                admission.outcomes,
                vec![
                    DemandOutcome::Deferred {
                        pid: 50,
                        slot: SLOT,
                        calls: 1,
                    },
                    DemandOutcome::Deferred {
                        pid: 51,
                        slot: SLOT,
                        calls: 1,
                    },
                ]
            );
            assert_eq!(coordinator.demand.queue.len(), 2);
            assert_eq!(coordinator.demand.bindings, 1);
            coordinator.registry_mut().publish();
            assert!(coordinator.registry().gaps().is_empty());
        }
    }

    /// Re-seen sources fold into their queued entry: first instant
    /// wins, call counts add up, one entry per source.
    #[test]
    fn demand_intake_dedupes_folds_min_and_sums() {
        let mut coordinator = coordinator_for_demand();
        let lane = lane_for_demand();
        let one = RawJointQuantum::scripted_for_test(vec![
            decoded_record_for_test(50, 11, 1, SLOT, 200),
            decoded_record_for_test(50, 11, 1, SLOT, 100),
        ]);
        let admission = coordinator.admit_demand_sources(
            &lane,
            &one,
            NOW,
            &mut detected_now(),
            &mut allowance(0),
        );
        assert_eq!(
            admission.outcomes,
            vec![DemandOutcome::Deferred {
                pid: 50,
                slot: SLOT,
                calls: 2,
            }]
        );
        let two = RawJointQuantum::scripted_for_test(vec![
            decoded_record_for_test(50, 11, 1, SLOT, 300),
            decoded_record_for_test(50, 11, 1, SLOT, 50),
        ]);
        let admission = coordinator.admit_demand_sources(
            &lane,
            &two,
            NOW,
            &mut detected_now(),
            &mut allowance(0),
        );
        assert_eq!(
            admission.outcomes,
            vec![DemandOutcome::Deferred {
                pid: 50,
                slot: SLOT,
                calls: 4,
            }]
        );
        assert_eq!(coordinator.demand.queue.len(), 1);
        let kept = &coordinator.demand.queue[0];
        assert_eq!(kept.first_call_ns, 50);
        assert_eq!(kept.calls, 4);
        assert_eq!(kept.attempts, 0);
    }

    /// A call on a slot the lane never binds (count-only records
    /// among them) is not a demand source: no entry, no outcome.
    #[test]
    fn demand_intake_skips_non_required_slot() {
        let mut coordinator = coordinator_for_demand();
        let lane = lane_for_demand();
        let raw =
            RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(50, 11, 1, 99, 100)]);
        let admission = coordinator.admit_demand_sources(
            &lane,
            &raw,
            NOW,
            &mut detected_now(),
            &mut allowance(4),
        );
        assert!(admission.attempted.is_empty());
        assert!(admission.outcomes.is_empty());
        assert!(coordinator.demand.queue.is_empty());
    }

    /// An already contradiction-refused image never enters the queue.
    #[test]
    fn demand_intake_skips_refused_image() {
        let mut coordinator = coordinator_for_demand();
        let lane = lane_for_demand();
        assert!(
            coordinator
                .joint_capture_mut()
                .adapter_mut()
                .refuse_other_caller_image((11, 1))
        );
        let raw =
            RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(50, 11, 1, SLOT, 100)]);
        let admission = coordinator.admit_demand_sources(
            &lane,
            &raw,
            NOW,
            &mut detected_now(),
            &mut allowance(4),
        );
        assert!(admission.attempted.is_empty());
        assert!(admission.outcomes.is_empty());
        assert!(coordinator.demand.queue.is_empty());
    }

    /// Past the queue bound, intake drops with an exact per-source
    /// outcome and files exactly one aggregated note.
    #[test]
    fn demand_queue_full_counts_and_notes_once() {
        let mut coordinator = coordinator_for_demand();
        let lane = lane_for_demand();
        let records: Vec<_> = (0..MAX_PENDING as u32 + 1)
            .map(|i| decoded_record_for_test(1_000 + i, 100 + i as u64, 1, SLOT, 100))
            .collect();
        let raw = RawJointQuantum::scripted_for_test(records);
        let admission = coordinator.admit_demand_sources(
            &lane,
            &raw,
            NOW,
            &mut detected_now(),
            &mut allowance(0),
        );
        assert_eq!(coordinator.demand.queue.len(), MAX_PENDING);
        let full: Vec<_> = admission
            .outcomes
            .iter()
            .filter(|outcome| matches!(outcome, DemandOutcome::QueueFull { .. }))
            .collect();
        assert_eq!(
            full,
            vec![&DemandOutcome::QueueFull {
                pid: 1_000 + MAX_PENDING as u32,
                slot: SLOT,
                calls: 1,
            }]
        );
        assert_eq!(admission.outcomes.len(), MAX_PENDING + 1);
        coordinator.registry_mut().publish();
        let gaps = coordinator.registry().gaps();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].subject, "demand queue overflow");
        assert_eq!(
            coordinator.registry().gap_classes(),
            &[GapClass::Note(NoteKind::DemandFallback)]
        );
    }

    /// The binder-verdict mapping, every arm: bound reports
    /// first/later by the queued wait, custody stands, an unmapped
    /// or never-attempted caller falls back with one aggregated note.
    #[test]
    fn demand_note_binder_verdicts_maps_every_arm() {
        let mut coordinator = coordinator_for_demand();
        coordinator.demand.bindings = 5;
        let attempted = vec![
            AttemptedDemand {
                entry: entry_for(50, 11, 0, 5),
                caller: CallerId(0),
            },
            AttemptedDemand {
                entry: entry_for(51, 12, 0, 3),
                caller: CallerId(1),
            },
            AttemptedDemand {
                entry: entry_for(52, 13, 0, 5),
                caller: CallerId(2),
            },
            AttemptedDemand {
                entry: entry_for(53, 14, 0, 5),
                caller: CallerId(3),
            },
            AttemptedDemand {
                entry: entry_for(54, 15, 0, 5),
                caller: CallerId(4),
            },
        ];
        let outcomes = coordinator.note_demand_binder_verdicts(
            attempted,
            &[
                (CallerId(0), DemandBindVerdict::Bound),
                (CallerId(1), DemandBindVerdict::Bound),
                (CallerId(2), DemandBindVerdict::CustodyRefused),
                (CallerId(3), DemandBindVerdict::NoModule),
            ],
        );
        assert_eq!(
            outcomes,
            vec![
                DemandOutcome::BoundFirstQuantum {
                    caller: CallerId(0),
                    pid: 50,
                    slot: SLOT,
                    calls: 2,
                },
                DemandOutcome::BoundLater {
                    caller: CallerId(1),
                    pid: 51,
                    slot: SLOT,
                    calls: 2,
                    quanta_waited: 2,
                },
                DemandOutcome::CustodyRefused {
                    caller: CallerId(2),
                    pid: 52,
                    slot: SLOT,
                    calls: 2,
                },
                DemandOutcome::FallbackToPass {
                    pid: 53,
                    slot: SLOT,
                    calls: 2,
                },
                DemandOutcome::FallbackToPass {
                    pid: 54,
                    slot: SLOT,
                    calls: 2,
                },
            ]
        );
        coordinator.registry_mut().publish();
        let gaps = coordinator.registry().gaps();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].subject, "demand fallback to pass");
        assert!(gaps[0].reason.contains('2'));
    }

    /// A prepare failure retries transiently at the back, then falls
    /// back once the per-source attempts run out: two retries, third
    /// strike hands over.
    #[test]
    fn demand_note_prepare_transient_retries_then_falls_back() {
        let mut coordinator = coordinator_for_demand();
        coordinator.demand.bindings = 1;
        let verdict = [(
            CallerId(0),
            DemandBindVerdict::PrepareFailed { deferral: true },
        )];
        let mut attempted = AttemptedDemand {
            entry: entry_for(50, 11, 0, 1),
            caller: CallerId(0),
        };
        for attempts in [1u8, 2] {
            let outcomes = coordinator.note_demand_binder_verdicts(vec![attempted], &verdict);
            assert_eq!(
                outcomes,
                vec![DemandOutcome::Deferred {
                    pid: 50,
                    slot: SLOT,
                    calls: 2,
                }]
            );
            assert_eq!(coordinator.demand.queue.len(), 1);
            let back = coordinator.demand.queue.pop_front().unwrap();
            assert_eq!(back.attempts, attempts);
            attempted = AttemptedDemand {
                entry: back,
                caller: CallerId(0),
            };
        }
        let outcomes = coordinator.note_demand_binder_verdicts(vec![attempted], &verdict);
        assert_eq!(
            outcomes,
            vec![DemandOutcome::FallbackToPass {
                pid: 50,
                slot: SLOT,
                calls: 2,
            }]
        );
        assert!(coordinator.demand.queue.is_empty());
        coordinator.registry_mut().publish();
        assert_eq!(coordinator.registry().gaps().len(), 1);
    }

    /// T3: a pid with no live process to pin exits demand with the
    /// exact call count and one named gap; nothing is attempted.
    #[test]
    fn demand_t3_exited_before_admission() {
        let mut coordinator = coordinator_for_demand();
        let lane = lane_for_demand();
        let dead = u32::MAX;
        let raw = RawJointQuantum::scripted_for_test(vec![
            decoded_record_for_test(dead, 11, 1, SLOT, 100),
            decoded_record_for_test(dead, 11, 1, SLOT, 150),
            decoded_record_for_test(dead, 11, 1, SLOT, 200),
        ]);
        let admission = coordinator.admit_demand_sources(
            &lane,
            &raw,
            NOW,
            &mut detected_now(),
            &mut allowance(4),
        );
        assert!(admission.attempted.is_empty());
        assert_eq!(
            admission.outcomes,
            vec![DemandOutcome::Exited {
                pid: dead,
                image: (11, 1),
                slot: SLOT,
                calls: 3,
                exe: None,
            }]
        );
        assert!(coordinator.demand.queue.is_empty());
        coordinator.registry_mut().publish();
        let gaps = coordinator.registry().gaps();
        assert_eq!(gaps.len(), 1);
        assert_eq!(
            gaps[0].subject,
            "caller exited before it could be identified"
        );
        assert!(gaps[0].reason.contains(&dead.to_string()));
        assert!(gaps[0].reason.contains('3'));
    }

    /// Track the harness pid so the adapter proves the test
    /// binary's exe path (the learned-path teacher for S3a/S3b).
    fn track_self_for_departed_exe(coordinator: &mut InventoryCoordinator<OsProcessSource>) {
        let pid = std::process::id();
        let now = crate::attach::monotonic_ns().expect("a test clock reads");
        let live = coordinator.adapter().live_id(pid);
        let events = coordinator.adapter_mut().reconcile_one(
            pid,
            live,
            &mut |_| ImageAuthority::ScanPinned,
            now,
            &mut || Some(now),
            SuccessorAdmission::Unrestricted,
        );
        coordinator.apply_reconcile_events(&events, now);
    }

    /// S3a: a departed caller whose stashed EXEC pair still maps in
    /// a tracked caller is named by dev:ino plus the learned path,
    /// and the path re-probes to the stashed pair.
    #[test]
    fn demand_s3a_departed_exe_named() {
        let mut coordinator = coordinator_for_demand();
        let lane = lane_for_demand();
        track_self_for_departed_exe(&mut coordinator);
        let exe_path = std::env::current_exe().expect("a test binary path");
        let path = exe_path.to_str().expect("a utf-8 test path");
        let (dev, ino) = real_maps_identity(path).expect("the test binary probes");
        let cookie = 11u64;
        let dead = u32::MAX;
        coordinator.exec_exe.insert(
            DomainCookie::new(lane.domain(), cookie),
            StashedExec {
                dev,
                ino,
                hook_ts_ns: 50,
                pid_host: dead,
                gone_since: None,
            },
        );
        let entry = entry_for(dead, cookie, 1, NOW);
        let exe = coordinator.note_demand_exited(lane.domain(), &entry);
        let named = exe.expect("the stashed pair still maps in a tracked caller");
        assert_eq!((named.dev, named.ino), (dev, ino));
        let shown = named.path.expect("the learned path names the file");
        assert_eq!(real_maps_identity(&shown), Some((dev, ino)));
        coordinator.registry_mut().publish();
        let gaps = coordinator.registry().gaps();
        assert_eq!(gaps.len(), 1);
        assert_eq!(
            gaps[0].reason,
            format!(
                "pid {dead} exited before demand admission; 2 calls unattributed; exe {dev}:{ino} ({shown})"
            )
        );
    }

    /// S3b: a stashed pair no tracked caller maps still names the
    /// file by dev:ino, with no path suffix. The pair comes from a
    /// plain file, which no exe path ever probes to.
    #[test]
    fn demand_s3b_departed_exe_devino_only() {
        use std::os::unix::fs::MetadataExt as _;
        let mut coordinator = coordinator_for_demand();
        let lane = lane_for_demand();
        track_self_for_departed_exe(&mut coordinator);
        let tmp = std::env::temp_dir().join(format!("p11-s3b-{}", std::process::id()));
        std::fs::write(&tmp, b"stage 3 devino-only").expect("a temp file writes");
        let meta = std::fs::metadata(&tmp).expect("a temp file stats");
        let (dev, ino) = (meta.dev(), meta.ino());
        let cookie = 13u64;
        let dead = u32::MAX - 1;
        coordinator.exec_exe.insert(
            DomainCookie::new(lane.domain(), cookie),
            StashedExec {
                dev,
                ino,
                hook_ts_ns: 50,
                pid_host: dead,
                gone_since: None,
            },
        );
        let entry = entry_for(dead, cookie, 1, NOW);
        let exe = coordinator.note_demand_exited(lane.domain(), &entry);
        assert_eq!(
            exe,
            Some(DepartedExe {
                dev,
                ino,
                path: None
            })
        );
        coordinator.registry_mut().publish();
        let gaps = coordinator.registry().gaps();
        assert_eq!(gaps.len(), 1);
        assert_eq!(
            gaps[0].reason,
            format!(
                "pid {dead} exited before demand admission; 2 calls unattributed; exe {dev}:{ino}"
            )
        );
        std::fs::remove_file(&tmp).expect("the temp file removes");
    }

    /// S3c: no stash key leaves the name unknown and the reason
    /// byte-identical to the pre-stage-3 text.
    #[test]
    fn demand_s3c_departed_exe_unknown_stays_bare() {
        let mut coordinator = coordinator_for_demand();
        let lane = lane_for_demand();
        let dead = u32::MAX - 2;
        let entry = entry_for(dead, 17, 1, NOW);
        let exe = coordinator.note_demand_exited(lane.domain(), &entry);
        assert_eq!(exe, None);
        coordinator.registry_mut().publish();
        let gaps = coordinator.registry().gaps();
        assert_eq!(gaps.len(), 1);
        assert_eq!(
            gaps[0].reason,
            format!("pid {dead} exited before demand admission; 2 calls unattributed")
        );
    }

    /// T11: Finish never intakes. Whatever is still queued is
    /// counted skipped in one loss gap, per source, in order.
    #[test]
    fn demand_t11_finish_skips_queued() {
        let mut coordinator = coordinator_for_demand();
        let lane = lane_for_demand();
        let raw = RawJointQuantum::scripted_for_test(vec![
            decoded_record_for_test(50, 11, 1, SLOT, 100),
            decoded_record_for_test(51, 12, 1, SLOT, 100),
        ]);
        let admission = coordinator.admit_demand_sources(
            &lane,
            &raw,
            NOW,
            &mut detected_now(),
            &mut allowance(0),
        );
        assert_eq!(admission.outcomes.len(), 2);
        let outcomes = coordinator.skip_demand_at_finish();
        assert_eq!(
            outcomes,
            vec![
                DemandOutcome::SkippedAtFinish {
                    pid: 50,
                    slot: SLOT,
                    calls: 1,
                },
                DemandOutcome::SkippedAtFinish {
                    pid: 51,
                    slot: SLOT,
                    calls: 1,
                },
            ]
        );
        assert_eq!(coordinator.demand.skipped_at_finish, 2);
        assert!(coordinator.demand.queue.is_empty());
        coordinator.registry_mut().publish();
        let gaps = coordinator.registry().gaps();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].subject, "demand skipped at finish");
        // An empty queue finishes silently: no outcomes, no gap.
        let outcomes = coordinator.skip_demand_at_finish();
        assert!(outcomes.is_empty());
        coordinator.registry_mut().publish();
        assert_eq!(coordinator.registry().gaps().len(), 1);
    }

    /// T2: a staged call that provably predates the pinned
    /// incarnation (pid reuse shape) is never routed to it: the
    /// record stays (a true observation of the current process) but
    /// no edge is made and the calls report moved with one gap.
    #[test]
    fn demand_t2_reused_pid_reports_image_moved() {
        let mut coordinator = coordinator_for_demand();
        let lane = lane_for_demand();
        let pid = std::process::id();
        let raw = RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(
            pid, 11, 1, SLOT, 1_000,
        )]);
        let admission = coordinator.admit_demand_sources(
            &lane,
            &raw,
            NOW,
            &mut detected_now(),
            &mut allowance(4),
        );
        assert!(admission.attempted.is_empty());
        assert_eq!(
            admission.outcomes,
            vec![DemandOutcome::ImageMoved {
                pid,
                image: (11, 1),
                slot: SLOT,
                calls: 1,
            }]
        );
        let caller = coordinator
            .adapter()
            .live_id(pid)
            .expect("the current process stays admitted");
        assert_eq!(coordinator.registry().edges_of(caller).count(), 0);
        coordinator.registry_mut().publish();
        let gaps = coordinator.registry().gaps();
        assert_eq!(gaps.len(), 1);
        assert_eq!(
            gaps[0].subject,
            "caller image moved before demand admission"
        );
    }

    /// A lane over real pins for one unmapped file: a tempdir copy
    /// no process maps, manifested and pinned exactly like the
    /// engine pins providers. Returns the tempdir (kept alive),
    /// the lane, and the required object id.
    fn lane_over_unmapped_file(
        file_name: &str,
    ) -> (tempfile::TempDir, AttestedSemanticLane, PinnedObjectId) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(file_name);
        std::fs::copy("/bin/true", &path).unwrap();
        let (lane, object) = lane_over_file(&path, "demand-unmapped-test");
        (dir, lane, object)
    }

    /// A lane over real pins for one existing file, manifested and
    /// pinned exactly like the engine pins providers. `label` names
    /// the slot's object path. Returns the lane and the required
    /// object id.
    fn lane_over_file(
        path: &std::path::Path,
        label: &str,
    ) -> (AttestedSemanticLane, PinnedObjectId) {
        use p11scope_manifest::identity::{inspect_file, mapping_file_key, open_object};
        use p11scope_manifest::manifest::*;
        let file = open_object(path).unwrap();
        let inspected = inspect_file(&file).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let start = inspected
            .executable_ranges
            .iter()
            .find(|(a, b)| b - a > 2)
            .unwrap()
            .0;
        let offsets = [start, start + 1];
        let functions =
            match pkcs11_module::tables_for(pkcs11_module::Surface::LegacyFunctionList {
                version: cryptoki_sys::CK_VERSION {
                    major: 2,
                    minor: 40,
                },
            }) {
                pkcs11_module::TableSet::Walk(spans) => spans
                    .iter()
                    .flat_map(|span| span.fields())
                    .map(|field| {
                        let resolution = match field.name {
                            "C_SignInit" => Resolution::Resolved {
                                object: 0,
                                file_offset: offsets[0],
                            },
                            "C_Sign" => Resolution::Resolved {
                                object: 0,
                                file_offset: offsets[1],
                            },
                            _ => Resolution::NullPointer,
                        };
                        FunctionRecord {
                            name: field.name.into(),
                            resolution,
                        }
                    })
                    .collect(),
                _ => panic!("2.40 is a full standard table"),
            };
        let spelling = path.to_str().unwrap().to_string();
        let manifest = Manifest {
            schema: SCHEMA.into(),
            module_path: spelling.clone(),
            objects: vec![ObjectRecord {
                id: 0,
                path: spelling.clone(),
                identity: inspected.identity.clone(),
            }],
            provenance_objects: vec![ProvenanceObject {
                path: spelling,
                device_major: mapping.device_major,
                device_minor: mapping.device_minor,
                inode: mapping.inode,
                identity: inspected.identity,
            }],
            interface_list: Acquisition::Absent,
            surfaces: vec![SurfaceRecord {
                source: SurfaceSource::LegacyFunctionList,
                acquisition: Acquisition::Ok,
                version: Some(Version {
                    major: 2,
                    minor: 40,
                }),
                walk: WalkOutcome::Full,
                functions,
            }],
            vendor_interfaces: Vec::new(),
            alias_groups: Vec::new(),
            selection_evidence: Default::default(),
            getters: Vec::new(),
        };
        assert!(crate::manifest_input::validate_structure(&manifest).is_empty());
        let pinning = crate::discovery::identity::pin_manifest_objects_deferred(&manifest).unwrap();
        assert!(pinning.stale.is_empty());
        assert_eq!(pinning.pins.pinned().count(), 1);
        let object = pinning.pins.pinned().next().unwrap().id;
        let slot = crate::plan::Slot {
            index: SLOT,
            descriptor_index: 0,
            object,
            object_path: label.into(),
            file_offset: 0x1000,
            names: vec!["C_Sign".into()],
            aliased: false,
            semantics: p11scope_ebpf_common::SlotSemantics::COUNT_ONLY,
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: Vec::new(),
        };
        let plan = crate::plan::AttachPlan::from_slots(vec![slot]);
        let subset = AttestedSubset::scripted(
            plan,
            pinning.pins,
            BTreeMap::from([(object, BTreeSet::from([SLOT]))]),
        );
        let lane = AttestedSemanticLane::start(subset, &Scope::System, BackendSelection::Auto)
            .expect("a real subset forms a shell lane");
        (lane, object)
    }

    /// First executable shared-object mapping in this process's
    /// own maps: the T1a provider. Every dynamic test binary maps
    /// one (libc, libgcc, the loader); a static binary cannot run
    /// that test and fails loudly here instead of vacuously.
    fn self_mapped_shared_object() -> std::path::PathBuf {
        use p11scope_manifest::maps::{MappedPath, mapped_path, parse_maps};
        let bytes = std::fs::read("/proc/self/maps").expect("own maps read");
        let entries = parse_maps(&bytes).expect("own maps parse");
        entries
            .iter()
            .filter(|entry| crate::discovery::sweep_attribution::is_caller_range(entry))
            .filter_map(|entry| match entry.raw_path.as_deref().map(mapped_path) {
                Some(MappedPath::Usable(path)) => Some(path),
                _ => None,
            })
            .next()
            .expect("the test binary maps a shared object (dynamic libc)")
    }

    /// T1a (privileged): a live caller with the provider mapped is
    /// admitted at module level: one attempted caller, a `Mapped`
    /// edge to a module that proves the required object (so the
    /// binder's own module-find succeeds), no outcome, no gap. The
    /// provider is a shared object the test process already maps
    /// (found in its own maps, no hard-coded libc path). Needs
    /// `map_files` caps (even self reads are `EPERM` without
    /// `CAP_CHECKPOINT_RESTORE`), like every real-proof test, so it
    /// runs in the privileged campaign, not the default gate.
    /// Mutation: remove the demand confirm and the edge never forms.
    #[test]
    #[ignore = "needs map_files caps; run via scripts/run-privileged-lib-tests.sh"]
    fn demand_t1a_mapped_provider_admits_with_edge() {
        let mut coordinator = coordinator_for_demand();
        let provider = self_mapped_shared_object();
        let (lane, object) = lane_over_file(&provider, "demand-mapped-test");
        let pid = std::process::id();
        let now = crate::attach::monotonic_ns().expect("a test clock reads");
        let raw = RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(
            pid, 11, 1, SLOT, now,
        )]);
        let admission = coordinator.admit_demand_sources(
            &lane,
            &raw,
            NOW,
            &mut detected_now(),
            &mut allowance(4),
        );
        assert!(admission.outcomes.is_empty());
        assert_eq!(admission.attempted.len(), 1);
        let caller = admission.attempted[0].caller();
        assert_eq!(coordinator.adapter().live_id(pid), Some(caller));
        let edges: Vec<_> = coordinator.registry().edges_of(caller).collect();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].mapping, MappingState::Mapped);
        let module = coordinator
            .registry()
            .module(edges[0].module)
            .expect("the edge names a module");
        assert!(
            lane.subset().proves_provider_module(object, &module.key),
            "the demand-made module passes the binder's own proof"
        );
        coordinator.registry_mut().publish();
        assert!(coordinator.registry().gaps().is_empty());
    }

    /// Mint `pid` and edge it to a module forged from the lane
    /// pin's own summary, exactly as the demand confirm would file:
    /// models a pass-proven mapping for unprivileged wiring tests.
    /// The real maps proof needs caps (T1a); everything downstream
    /// of `edge_proves_object` runs identically on this edge.
    fn preedge_caller_for_demand(
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        lane: &AttestedSemanticLane,
        pid: u32,
        object: PinnedObjectId,
        now_ns: u64,
    ) -> CallerId {
        let live = coordinator.adapter().live_id(pid);
        let events = coordinator.adapter_mut().reconcile_one(
            pid,
            live,
            &mut |_| ImageAuthority::ScanPinned,
            now_ns,
            &mut || Some(now_ns),
            SuccessorAdmission::Unrestricted,
        );
        coordinator.apply_reconcile_events(&events, now_ns);
        let caller = coordinator
            .adapter()
            .live_id(pid)
            .expect("the harness pid mints");
        let summary = lane
            .subset()
            .pins()
            .summary(object)
            .expect("the lane pins the required object");
        let key = ModuleKey::physical(
            summary.key.device.major,
            summary.key.device.minor,
            summary.key.inode,
            (!summary.sha256.is_empty()).then(|| summary.sha256.to_string()),
            summary.path,
        );
        coordinator.registry_mut().apply_demand_mapping(
            caller,
            pid,
            ModuleInfo {
                path: summary.path.to_string(),
                key,
                double_loaded: false,
                build_id: summary.build_id.map(str::to_string),
                identity_source: Some(summary.identity_source.to_string()),
                admission: AdmissionState::Admitted,
                admission_class: None,
                admission_endpoints: None,
                admission_reasons: Vec::new(),
            },
            now_ns,
        );
        assert!(
            coordinator
                .registry()
                .edges_of(caller)
                .any(|edge| edge.mapping == MappingState::Mapped),
            "the harness edge lands mapped"
        );
        caller
    }

    /// T6: a demand admission leaves every pass-owned field
    /// identical: pass clock, priors, freshness inputs and
    /// accumulators. The caller record, edge and filed gaps are
    /// demand's own and do change (T1a). One field is
    /// pre-populated so clearing reads as a change too. Runs on a
    /// pre-proven edge (unprivileged); the maps confirm reads no
    /// pass state by construction. Mutation: advance the pass clock
    /// (or clear a prior) in the demand step and this fails.
    #[test]
    fn demand_t6_pass_state_untouched_by_admission() {
        let mut coordinator = coordinator_for_demand();
        let provider = self_mapped_shared_object();
        let (lane, object) = lane_over_file(&provider, "demand-t6-test");
        let pid = std::process::id();
        let now = crate::attach::monotonic_ns().expect("a test clock reads");
        preedge_caller_for_demand(&mut coordinator, &lane, pid, object, now);
        coordinator.track_exec_newcomer(4242);
        let before = coordinator.pass_state_snapshot_for_test();
        assert_eq!(before.pending_exec_newcomers.len(), 1);
        let raw = RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(
            pid, 11, 1, SLOT, now,
        )]);
        let admission = coordinator.admit_demand_sources(
            &lane,
            &raw,
            NOW,
            &mut detected_now(),
            &mut allowance(4),
        );
        assert_eq!(admission.attempted.len(), 1);
        assert_eq!(coordinator.pass_state_snapshot_for_test(), before);
    }

    /// T5: the catalog funnel carries the collection stamp to the
    /// shield end to end: a complete scan from an older collection
    /// lacking the module leaves the demand-made edge mapped; the
    /// same scan from a newer collection ends it. Mutation: pass
    /// `None` (or `now_ns`) instead of the stamp and the older
    /// catalog ends the edge.
    #[test]
    fn demand_t5_catalog_stamp_shields_older_absence() {
        use crate::inspect_system::{
            AdmissionSummary, Catalog, CompleteMemberScan, MemberGeneration, MemberStatus,
            MemberWorkDisposition, ProcessRecord,
        };
        let mut coordinator = coordinator_for_demand();
        let provider = self_mapped_shared_object();
        let (lane, object) = lane_over_file(&provider, "demand-t5-test");
        let pid = std::process::id();
        let first_call = crate::attach::monotonic_ns().expect("a test clock reads");
        let caller = preedge_caller_for_demand(&mut coordinator, &lane, pid, object, first_call);
        let raw = RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(
            pid, 11, 1, SLOT, first_call,
        )]);
        let admission = coordinator.admit_demand_sources(
            &lane,
            &raw,
            NOW,
            &mut detected_now(),
            &mut allowance(4),
        );
        assert_eq!(admission.attempted.len(), 1);
        let start_time = coordinator
            .adapter()
            .record(caller)
            .expect("the caller minted")
            .start_time;
        let module = coordinator
            .registry()
            .edges_of(caller)
            .next()
            .expect("the pre-edge lands")
            .module;
        let catalog = |stamp: u64| -> Catalog {
            let generation = MemberGeneration {
                start_time,
                exe: None,
            };
            Catalog {
                collection_start_ns: Some(stamp),
                scan_status: "complete",
                lowering: None,
                enumerated: 1,
                selected: 1,
                scanned: 1,
                maps_matched: 0,
                unexamined: 0,
                unexamined_objects: 0,
                snapshots_unavailable: 0,
                attribution_losses: BTreeMap::new(),
                cap: 256,
                scan_ms: 0,
                wall_ms: None,
                processes: vec![ProcessRecord {
                    application: crate::inspect_identity::InspectApplicationResult::Unknown(
                        crate::inspect_identity::InspectIdentityUnknown::NotExamined,
                    ),
                    complete_scan: Some(CompleteMemberScan::scripted(
                        generation.clone(),
                        stamp,
                        stamp + 1,
                    )),
                    hints_examined: false,
                    pid,
                    status: MemberStatus::Scanned,
                    work_disposition: MemberWorkDisposition::NoBudgetStop,
                    own_work: 0,
                    objects: Vec::new(),
                    generation: Some(generation),
                }],
                objects: Vec::new(),
                relationships: Vec::new(),
                admission: AdmissionSummary {
                    uncorroborated_candidates: 0,
                    module_ambiguous: 0,
                    admitted: 0,
                    partial: 0,
                    refused: 0,
                    unresolved: 0,
                },
                admission_scope: crate::plan::AdmissionScope::Shared,
                skipped: Vec::new(),
                notes: Vec::new(),
                explanation: None,
                excluded: Vec::new(),
                exclude_inputs: Vec::new(),
                stage_timings: crate::timing::StageTimings::new(),
                sweep_digests: BTreeMap::new(),
            }
        };
        coordinator.project_catalog(&catalog(first_call - 1), &BTreeMap::new(), first_call + 10);
        coordinator.registry_mut().publish();
        let edge = coordinator
            .registry()
            .edge(caller, module)
            .expect("the edge survives");
        assert_eq!(edge.mapping, MappingState::Mapped);
        assert_eq!(edge.mapping_interruptions, 0);
        coordinator.project_catalog(&catalog(first_call + 1), &BTreeMap::new(), first_call + 20);
        coordinator.registry_mut().publish();
        let edge = coordinator
            .registry()
            .edge(caller, module)
            .expect("the edge row survives");
        assert_eq!(edge.mapping, MappingState::Ended);
    }

    /// T1b (unprivileged wiring): a caller the pass already proved
    /// flows admit → restricted picks → verdicts without touching
    /// maps: attempted, the binder picks it with a module (it sees
    /// the edge), and `Bound` maps to `BoundFirstQuantum`. The maps
    /// confirm itself needs caps (T1a); prepare/consume run in the
    /// cells. Mutation: remove the restricted rotation and no pick
    /// covers the caller.
    #[test]
    fn demand_t1b_preproven_caller_flows_to_bound_verdict() {
        let mut coordinator = coordinator_for_demand();
        let provider = self_mapped_shared_object();
        let (lane, object) = lane_over_file(&provider, "demand-t1b-test");
        let pid = std::process::id();
        let now = crate::attach::monotonic_ns().expect("a test clock reads");
        let caller = preedge_caller_for_demand(&mut coordinator, &lane, pid, object, now);
        let raw = RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(
            pid, 11, 1, SLOT, now,
        )]);
        let admission = coordinator.admit_demand_sources(
            &lane,
            &raw,
            NOW,
            &mut detected_now(),
            &mut allowance(4),
        );
        assert!(admission.outcomes.is_empty());
        assert_eq!(admission.attempted.len(), 1);
        assert_eq!(admission.attempted[0].caller(), caller);
        let picks = coordinator.demand_refresh_attempts(&lane, &BTreeSet::from([caller]));
        assert_eq!(picks.len(), 1);
        assert_eq!(picks[0].caller, caller);
        assert!(
            picks[0].module.is_some(),
            "the binder finds the demand edge's module"
        );
        let outcomes = coordinator.note_demand_binder_verdicts(
            admission.attempted,
            &[(caller, DemandBindVerdict::Bound)],
        );
        assert_eq!(
            outcomes,
            vec![DemandOutcome::BoundFirstQuantum {
                caller,
                pid,
                slot: SLOT,
                calls: 1,
            }]
        );
    }

    /// T10: a quantum the preflight refuses never reaches the demand
    /// step: the call errors, and the coordinator reads identical
    /// before and after (no intake, no mint, no pass-state move).
    /// A cut-less scripted quantum refuses; unlinked standin
    /// producers match nothing. Mutation: run the demand step
    /// before (or without) the preflight and the queue/records
    /// change.
    #[test]
    fn demand_t10_refused_quantum_never_intakes() {
        let mut coordinator = coordinator_for_demand();
        let provider = self_mapped_shared_object();
        let (mut lane, _object) = lane_over_file(&provider, "demand-t10-test");
        let pid = std::process::id();
        let now = crate::attach::monotonic_ns().expect("a test clock reads");
        let mut raw = RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(
            pid, 11, 1, SLOT, now,
        )]);
        let producers = crate::attach::SessionDrainProducers::test_pair_unlinked(
            crate::attach::capture::NativeDomainId::try_mint().expect("test domains mint"),
            crate::events::EventsDomain::test_standin(0xd310),
        );
        let before = coordinator.pass_state_snapshot_for_test();
        let refused = crate::inventory_semantics::bind_collected_semantic_callers(
            &mut coordinator,
            &mut lane,
            &mut raw,
            &producers,
        );
        assert!(refused.is_err());
        assert!(coordinator.demand.queue.is_empty());
        assert_eq!(coordinator.adapter().live_id(pid), None);
        assert_eq!(coordinator.pass_state_snapshot_for_test(), before);
    }

    /// T9: a held exec hook older than the call does not move the
    /// source (the stale hook is skipped); an exec newer than the
    /// call reports `ImageMoved`. Both directions through the
    /// stash. Mutation: compare `>=` (or drop the hook check) and
    /// the stale-hook leg moves.
    #[test]
    fn demand_t9_exec_hook_order_decides_moved() {
        // The hook offset applies to the leg's own call instant (lane
        // building takes ~100 ms, so an outer clock cannot place it).
        let try_with_hook_offset = |offset_ns: i64| {
            let mut coordinator = coordinator_for_demand();
            let provider = self_mapped_shared_object();
            let (lane, object) = lane_over_file(&provider, "demand-t9-test");
            let pid = std::process::id();
            let first_call = crate::attach::monotonic_ns().expect("a test clock reads");
            preedge_caller_for_demand(&mut coordinator, &lane, pid, object, first_call);
            let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
            record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
            record.binding_id = 11;
            record.hook_ts_ns = first_call.saturating_add_signed(offset_ns);
            record.pid_tgid = u64::from(pid) << 32;
            let batch = crate::attach::capture::DiscoveryBatch::scripted(
                lane.domain(),
                vec![record],
                first_call,
            );
            coordinator.stash_exec_exes(&batch);
            assert_eq!(
                coordinator.exec_exe_len_for_test(),
                1,
                "the exec hook stashes"
            );
            let raw = RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(
                pid, 11, 1, SLOT, first_call,
            )]);
            coordinator.admit_demand_sources(
                &lane,
                &raw,
                NOW,
                &mut detected_now(),
                &mut allowance(4),
            )
        };
        // Stale hook: admitted, no outcome.
        let stale = try_with_hook_offset(-1_000);
        assert!(stale.outcomes.is_empty());
        assert_eq!(stale.attempted.len(), 1);
        // Fresh hook: the pid exec'd after the call; the source moved.
        let fresh = try_with_hook_offset(1_000_000);
        assert!(fresh.attempted.is_empty());
        assert_eq!(fresh.outcomes.len(), 1);
        assert!(matches!(
            fresh.outcomes[0],
            DemandOutcome::ImageMoved { calls: 1, .. }
        ));
    }

    /// T7: nine sources intaked in one quantum attempt 4 + 4 + 1
    /// over three quanta in first-seen order, with the unreached
    /// rest reported deferred each quantum. Dead pids keep it
    /// unprivileged (every attempt ends `Exited`; the order is what
    /// matters). Mutation: pop from the back (or sort) and the
    /// second quantum's pids come out wrong.
    #[test]
    fn demand_t7_nine_sources_attempt_in_first_seen_order() {
        let mut coordinator = coordinator_for_demand();
        let lane = lane_for_demand();
        // Top-of-range pids: the kernel never mints them
        // (`PID_MAX_LIMIT` is ~2^22), so every attempt ends `Exited`.
        let records: Vec<_> = (0..9)
            .map(|i| decoded_record_for_test(u32::MAX - 8 + i, 100 + i as u64, 1, SLOT, 100))
            .collect();
        let full = RawJointQuantum::scripted_for_test(records);
        let empty = RawJointQuantum::scripted_for_test(Vec::new());
        let exited_pids = |outcomes: &[DemandOutcome]| -> Vec<u32> {
            outcomes
                .iter()
                .filter_map(|outcome| match outcome {
                    DemandOutcome::Exited { pid, .. } => Some(*pid),
                    _ => None,
                })
                .collect()
        };
        let deferred = |outcomes: &[DemandOutcome]| -> usize {
            outcomes
                .iter()
                .filter(|outcome| matches!(outcome, DemandOutcome::Deferred { .. }))
                .count()
        };
        let first = coordinator.admit_demand_sources(
            &lane,
            &full,
            NOW,
            &mut detected_now(),
            &mut allowance(4),
        );
        let base = u32::MAX - 8;
        assert_eq!(
            exited_pids(&first.outcomes),
            vec![base, base + 1, base + 2, base + 3]
        );
        assert_eq!(deferred(&first.outcomes), 5);
        let second = coordinator.admit_demand_sources(
            &lane,
            &empty,
            NOW,
            &mut detected_now(),
            &mut allowance(4),
        );
        assert_eq!(
            exited_pids(&second.outcomes),
            vec![base + 4, base + 5, base + 6, base + 7]
        );
        assert_eq!(deferred(&second.outcomes), 1);
        let third = coordinator.admit_demand_sources(
            &lane,
            &empty,
            NOW,
            &mut detected_now(),
            &mut allowance(4),
        );
        assert_eq!(exited_pids(&third.outcomes), vec![base + 8]);
        assert_eq!(deferred(&third.outcomes), 0);
        assert!(coordinator.demand.queue.is_empty());
    }

    /// T8: the restricted rotation never moves the fairness cursor:
    /// an ordinary rotation picks identically whether a demand
    /// rotation ran before it. Two coordinators over one lane prove
    /// it behaviorally (no cursor accessor needed). Mutation: drop
    /// the cursor restore and the second ordinary rotation starts
    /// past the demand picks.
    #[test]
    fn demand_t8_restricted_rotation_preserves_cursor() {
        let provider = self_mapped_shared_object();
        let (lane, object) = lane_over_file(&provider, "demand-t8-test");
        let now = crate::attach::monotonic_ns().expect("a test clock reads");
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .die_with_parent()
            .spawn()
            .expect("a second live pid");
        let other = child.id();
        let mut first = coordinator_for_demand();
        let caller_a =
            preedge_caller_for_demand(&mut first, &lane, std::process::id(), object, now);
        preedge_caller_for_demand(&mut first, &lane, other, object, now);
        let demand_picks = first.demand_refresh_attempts(&lane, &BTreeSet::from([caller_a]));
        assert_eq!(demand_picks.len(), 1);
        assert_eq!(demand_picks[0].caller, caller_a);
        let after_demand = first.semantic_refresh_attempts(&lane, None, |_| true);
        let mut second = coordinator_for_demand();
        preedge_caller_for_demand(&mut second, &lane, std::process::id(), object, now);
        preedge_caller_for_demand(&mut second, &lane, other, object, now);
        let plain = second.semantic_refresh_attempts(&lane, None, |_| true);
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(after_demand.len(), plain.len());
        assert!(
            after_demand
                .iter()
                .zip(plain.iter())
                .all(|(a, b)| a.caller == b.caller && a.slot == b.slot && a.module == b.module),
            "the ordinary rotation is blind to the demand rotation before it"
        );
    }

    /// A provider file rotated after pinning never confirms here:
    /// on identity filesystems the proof trusts the key, so the
    /// source falls back (the pass re-pins and retries) with one
    /// aggregated note. Mutation: drop the unchanged pre-check and
    /// the rotated file reports map loss instead of falling back.
    #[test]
    fn demand_rotated_provider_falls_back_to_pass() {
        let mut coordinator = coordinator_for_demand();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provider.so");
        std::fs::copy("/bin/true", &path).unwrap();
        let (lane, _object) = lane_over_file(&path, "demand-rotated-test");
        std::fs::write(&path, "p11scope-fixture:rotated-bytes").unwrap();
        let pid = std::process::id();
        let now = crate::attach::monotonic_ns().expect("a test clock reads");
        let raw = RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(
            pid, 11, 1, SLOT, now,
        )]);
        let admission = coordinator.admit_demand_sources(
            &lane,
            &raw,
            NOW,
            &mut detected_now(),
            &mut allowance(4),
        );
        assert!(admission.attempted.is_empty());
        assert_eq!(
            admission.outcomes,
            vec![DemandOutcome::FallbackToPass {
                pid,
                slot: SLOT,
                calls: 1,
            }]
        );
        coordinator.registry_mut().publish();
        let gaps = coordinator.registry().gaps();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].subject, "demand fallback to pass");
        assert_eq!(
            coordinator.registry().gap_classes(),
            &[GapClass::Note(NoteKind::DemandFallback)]
        );
    }

    /// T4: a live caller whose maps genuinely lack the required
    /// object reports the loss vocabulary, with no edge and one
    /// gap. The call proves past use; the fresh confirmation proves
    /// it unloaded since.
    #[test]
    fn demand_t4_unmapped_provider_reports_map_loss() {
        let mut coordinator = coordinator_for_demand();
        let (_dir, lane, _object) = lane_over_unmapped_file("provider.so");
        let pid = std::process::id();
        let now = crate::attach::monotonic_ns().expect("a test clock reads");
        let raw = RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(
            pid, 11, 1, SLOT, now,
        )]);
        let admission = coordinator.admit_demand_sources(
            &lane,
            &raw,
            NOW,
            &mut detected_now(),
            &mut allowance(4),
        );
        assert!(admission.attempted.is_empty());
        assert_eq!(
            admission.outcomes,
            vec![DemandOutcome::MapLoss {
                pid,
                slot: SLOT,
                loss: AttributionLoss::MappingChanged,
                calls: 1,
            }]
        );
        let caller = coordinator
            .adapter()
            .live_id(pid)
            .expect("the live caller stays admitted");
        assert_eq!(coordinator.registry().edges_of(caller).count(), 0);
        coordinator.registry_mut().publish();
        let gaps = coordinator.registry().gaps();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].subject, "demand maps attribution failed");
    }

    /// The incarnation rule, both directions: an ancient birth
    /// cannot postdate the call; a future birth provably does; a
    /// missing birth proves nothing.
    #[test]
    fn demand_incarnation_rule_directions() {
        assert!(
            !InventoryCoordinator::<OsProcessSource>::incarnation_moved_after_call(None, 1_000,)
        );
        assert!(
            !InventoryCoordinator::<OsProcessSource>::incarnation_moved_after_call(
                Some(1),
                u64::MAX / 2,
            )
        );
        let tick_ns = crate::discovery::pause::clock_tick_ns();
        let mono_now = crate::attach::monotonic_ns().expect("a test clock reads");
        let future_ticks = (mono_now + 3_600_000_000_000).div_ceil(tick_ns) + 1;
        assert!(
            InventoryCoordinator::<OsProcessSource>::incarnation_moved_after_call(
                Some(future_ticks),
                mono_now,
            )
        );
    }

    /// The exec rule follows hook order: a post-call exec moves, a
    /// pre-call (stale) exec and a missing stash entry do not.
    #[test]
    fn demand_exec_rule_follows_hook_order() {
        let mut coordinator = coordinator_for_demand();
        let lane = lane_for_demand();
        let domain = lane.domain();
        let entry = entry_for(50, 11, 0, 1);
        assert!(!coordinator.exec_moved_after_call(domain, &entry));
        coordinator.exec_exe.insert(
            DomainCookie::new(domain, 11),
            super::super::StashedExec {
                dev: 8,
                ino: 99,
                hook_ts_ns: 50,
                pid_host: 50,
                gone_since: None,
            },
        );
        assert!(!coordinator.exec_moved_after_call(domain, &entry));
        coordinator.exec_exe.insert(
            DomainCookie::new(domain, 11),
            super::super::StashedExec {
                dev: 8,
                ino: 99,
                hook_ts_ns: 150,
                pid_host: 50,
                gone_since: None,
            },
        );
        assert!(coordinator.exec_moved_after_call(domain, &entry));
    }

    /// The demand step's mint instant is the installed scripted
    /// clock when present, else the real monotonic clock: scripted
    /// scenes mint in their scripted domain, production always at
    /// the real clock.
    #[test]
    fn demand_step_now_prefers_the_installed_test_clock() {
        fn scripted() -> Option<u64> {
            Some(1_005)
        }
        let mut coordinator = coordinator_for_demand();
        let real = coordinator.demand_step_now().expect("the real clock reads");
        assert_ne!(real, 1_005);
        coordinator.set_demand_test_clock(scripted);
        assert_eq!(coordinator.demand_step_now(), Some(1_005));
    }
}
