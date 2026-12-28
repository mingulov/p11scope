//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator/admission.rs
//!
//! One attempt to admit a queued source: pin, prove the image, confirm the
//! mapping, make the edge.

use super::demand::{AttemptedDemand, DEMAND_ATTEMPTS_PER_SOURCE, DemandOutcome};
use super::*;
use crate::discovery::caller_registry::SuccessorAdmission;
use crate::discovery::engine::sweep_process_maps;
use crate::discovery::sweep_attribution::{
    MemberProbe, PinnedMemberOutcome, SweepAttribution, WatchedChecks, WitnessedProbe,
    attribute_pinned_member,
};
use crate::semantics_objects::journal::joint_driver::PendingCallSource;

/// What one attempt decided: admitted for the binder, a terminal
/// pre-bind outcome, or back to the front (the maps budget died, so
/// nothing further can probe this Binding).
pub(super) enum DemandAttempt {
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
    #[allow(clippy::too_many_arguments)] // One seam; each argument is a separate allowance or proof.
    pub(super) fn attempt_demand_source(
        &mut self,
        lane: &AttestedSemanticLane,
        mut entry: DemandEntry,
        now_ns: u64,
        detected: &mut dyn FnMut() -> Option<u64>,
        budget: &mut CaptureWorkBudget,
        probe: &mut dyn MemberProbe,
        deadline: Instant,
    ) -> DemandAttempt {
        // The record names the process by the kernel's number; `/proc` may
        // number processes otherwise, and would then show a stranger.
        if !crate::pidns::numbering().agrees() {
            return DemandAttempt::Outcome(DemandOutcome::FallbackToPass {
                pid: entry.pid,
                slot: entry.slot,
                calls: entry.calls,
            });
        }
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
            self.leader_exit.clocks_diverged(&mut self.binder);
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
                let exe = self.note_demand_exited(&entry, deadline);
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
        self.newcomers.shown_as_caller(entry.pid);
        if self.exec_moved_after_call(&entry) {
            self.note_demand_moved(&entry, deadline);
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
            self.note_demand_moved(&entry, deadline);
            return DemandAttempt::Outcome(DemandOutcome::ImageMoved {
                pid: entry.pid,
                image: (entry.image.task_cookie, entry.image.exec_id),
                slot: entry.slot,
                calls: entry.calls,
            });
        }
        if !Self::edge_proves_object(&self.registry, lane.subset(), caller, entry.object) {
            match self.probe_and_edge(lane, caller, &entry, now_ns, budget, probe, deadline) {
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
        self.note_first_call(lane.subset(), caller, &entry);
        DemandAttempt::Admitted(AttemptedDemand { entry, caller })
    }

    /// Confirm the required object in the pid's fresh maps and edge
    /// it: the pass's C1b proof, one member, one object, through the
    /// shared [`attribute_pinned_member`]. Reads only the maps the
    /// pass reads; pins nothing anew (the lane's retained subset pin
    /// anchors the per-range proof). The exe read around the
    /// confirmation voids it on a mid-confirm incarnation change.
    #[allow(clippy::too_many_arguments)] // As above.
    fn probe_and_edge(
        &mut self,
        lane: &AttestedSemanticLane,
        caller: CallerId,
        entry: &DemandEntry,
        now_ns: u64,
        budget: &mut CaptureWorkBudget,
        probe: &mut dyn MemberProbe,
        deadline: Instant,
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
                let exe = self.note_demand_exited(entry, deadline);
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
        let overlay = pins.overlay_file(entry.object);
        let mut witness = crate::discovery::overlay_witness::KernelSweepWitness::new();
        let files_of = |_| [overlay.clone(), None];
        let mut witnessed;
        let probe: &mut dyn MemberProbe = match &overlay {
            Some(_) => {
                witnessed = WitnessedProbe {
                    inner: probe,
                    witness: &mut witness,
                    files_of: &files_of,
                };
                &mut witnessed
            }
            None => probe,
        };
        if attribute_pinned_member(
            &mut attribution,
            entry.pid,
            phase_one,
            entry.object,
            summary.path,
            &pins.maps_keys(entry.object),
            &WatchedChecks(pins),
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
        // No program at all is a process that is ending, not another
        // program. The pass may still bind its calls by what was proven
        // while it lived, and names them if it does not.
        if exe_before.is_some() && exe_after.is_none() && !attribution.exited.contains(&entry.pid) {
            return EdgeOutcome::Outcome(DemandOutcome::FallbackToPass {
                pid: entry.pid,
                slot: entry.slot,
                calls: entry.calls,
            });
        }
        if exe_after != exe_before
            && !(attribution.exited.contains(&entry.pid) && exe_after.is_none())
        {
            self.note_demand_moved(entry, deadline);
            return EdgeOutcome::Outcome(DemandOutcome::ImageMoved {
                pid: entry.pid,
                image: (entry.image.task_cookie, entry.image.exec_id),
                slot: entry.slot,
                calls: entry.calls,
            });
        }
        if attribution.exited.contains(&entry.pid) {
            let exe = self.note_demand_exited(entry, deadline);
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
                    // The pass asks again, and about its other file.
                    loss if !loss.fails_the_pass() => {
                        return EdgeOutcome::Outcome(DemandOutcome::FallbackToPass {
                            pid: entry.pid,
                            slot: entry.slot,
                            calls: entry.calls,
                        });
                    }
                    // No identity was proven at pin time, and only the
                    // pass may map the file to learn it.
                    AttributionLoss::MapFilesUnavailable
                        if pins.pinned_mapped_identity(entry.object).is_none() =>
                    {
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
        // As the pass names it: containers show one file under several numbers.
        let shown = pins.reported_key(entry.object).unwrap_or(summary.key);
        let key = ModuleKey::physical(
            shown.device.major,
            shown.device.minor,
            shown.inode,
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
        let admitted = Admitted {
            caller,
            pid: entry.pid,
            start_time: self
                .adapter
                .record(caller)
                .and_then(|record| record.start_time),
        };
        self.registry.apply_admitted(admitted, info, now_ns);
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
    /// the provider object its slot names identify it (every slot of
    /// one provider is one entry); instants and counts fold.
    pub(super) fn same_source(
        entry: &DemandEntry,
        source: &PendingCallSource,
        object: PinnedObjectId,
    ) -> bool {
        entry.pid == source.pid
            && entry.image.task_cookie == source.image.task_cookie
            && entry.image.exec_id == source.image.exec_id
            && entry.object == object
    }

    /// The lane-required object behind a call slot, if the slot is
    /// one the lane binds (count-only plan slots are not).
    pub(super) fn required_object(
        lane: &AttestedSemanticLane,
        slot: u32,
    ) -> Option<PinnedObjectId> {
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

    /// Date the edge of the called library. The edge is there: this step
    /// proved it, and an edge refused at the registry's limit ended the
    /// attempt before. An ended edge of the same file is not the one called.
    fn note_first_call(&mut self, subset: &AttestedSubset, caller: CallerId, entry: &DemandEntry) {
        let module = self
            .registry
            .edges_of(caller)
            .filter(|edge| edge.mapping == MappingState::Mapped)
            .map(|edge| edge.module)
            .find(|module| {
                self.registry
                    .module(*module)
                    .is_some_and(|module| subset.proves_provider_module(entry.object, &module.key))
            });
        if let Some(module) = module {
            self.registry
                .note_first_call(caller, module, entry.first_call_ns);
        }
    }

    /// Whether an exec of this pid landed after the staged call, on the
    /// call's own clock: the live process then runs another image (even a
    /// same-binary re-exec mints a new exec id). An exec whose record is
    /// still unread shows when the bound image is compared.
    pub(super) fn exec_moved_after_call(&self, entry: &DemandEntry) -> bool {
        self.programs.exec_after(entry.pid, entry.first_call_ns)
    }

    /// Whether the staged call provably predates the pinned incarnation. A
    /// call within a tick of the birth, the short-lived-driver norm, binds.
    /// Missing clocks cannot prove.
    pub(super) fn incarnation_moved_after_call(
        start_time: Option<u64>,
        first_call_ns: u64,
    ) -> bool {
        use crate::process::{At, There, there_at};
        start_time
            .is_some_and(|start| there_at(start, At::Record(first_call_ns)) == There::BornLater)
    }
}
