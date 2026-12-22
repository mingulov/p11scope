//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/loader/loader_arm.rs

use super::*;

impl Engine {
    /// Mints one exec rearm for an exec-refreshed view: the refresh request
    /// still names this exact matched owner at the tick's checked serial,
    /// original custody is live, and the rescan re-accepted the same static
    /// targets. System/Cgroup file links survive caller exec, so their token
    /// carries no forced slots. Anything else mints nothing: a renewed serial
    /// or a lost generation stays owned by a later attempt, and changed PID
    /// targets stay owned by the ordinary delta.
    pub(in crate::discovery::engine) fn prepare_exec_rearm(
        &self,
        session: &mut dyn EngineSession,
        view: ProcessViewId,
        serial: u64,
        candidate: &LiveCandidate,
    ) -> Option<PreparedExecRearm> {
        let Some(retained) = self.view_table.views.iter().find(|old| old.id() == view) else {
            crate::attach::reexec_diagnostic::observe!(session, |diag| {
                diag.note(
                    DiagnosticPhase::Rearm,
                    DiagnosticOutcome::NoOwner,
                    [None; 4],
                );
            });
            return None;
        };
        if !retained.still_the_same() {
            crate::attach::reexec_diagnostic::observe!(session, |diag| {
                diag.note(
                    DiagnosticPhase::Rearm,
                    DiagnosticOutcome::NoOwner,
                    [None; 4],
                );
            });
            return None;
        }
        let Some(request) = self.refresh_queue.get(&retained.pid()) else {
            crate::attach::reexec_diagnostic::observe!(session, |diag| {
                diag.note(
                    DiagnosticPhase::Rearm,
                    DiagnosticOutcome::NoOwner,
                    [None; 4],
                );
            });
            return None;
        };
        if request.owner != Some(view) || request.serial != serial {
            crate::attach::reexec_diagnostic::observe!(session, |diag| {
                diag.note(
                    DiagnosticPhase::Rearm,
                    DiagnosticOutcome::SerialChanged,
                    [None; 4],
                );
            });
            return None;
        }
        crate::attach::reexec_diagnostic::observe!(session, |diag| {
            let renewed = diag.serial(Some(serial));
            diag.note(
                DiagnosticPhase::Request,
                if renewed {
                    DiagnosticOutcome::Renewed
                } else {
                    DiagnosticOutcome::Queued
                },
                [
                    Some(self.refresh_queue.len() as u64),
                    Some(self.view_table.exec_rearm_views.len() as u64),
                    None,
                    None,
                ],
            );
        });
        let slots = if matches!(self.inputs.scope, Scope::Pid(_)) {
            let slots = Self::unchanged_exec_targets(view, candidate);
            if slots.is_empty() {
                crate::attach::reexec_diagnostic::observe!(session, |diag| {
                    diag.note(
                        DiagnosticPhase::Rearm,
                        DiagnosticOutcome::NoTargets,
                        [Some(0), None, None, None],
                    );
                });
                return None;
            }
            slots
        } else {
            Vec::new()
        };
        let ordinary: Vec<_> = candidate
            .delta
            .retire
            .iter()
            .chain(&candidate.delta.replace)
            .cloned()
            .collect();
        crate::attach::reexec_diagnostic::observe!(session, |diag| {
            if request.exec_binding.is_none() {
                diag.note(
                    DiagnosticPhase::Rearm,
                    DiagnosticOutcome::NoBinding,
                    [Some(slots.len() as u64), None, None, None],
                );
            }
        });
        let preservation = request.exec_binding.as_ref().and_then(|binding| {
            session.prepare_preservation(
                binding,
                retained,
                serial,
                &slots,
                &ordinary,
                &candidate.pinned,
            )
        });
        let completed = if preservation.is_none() {
            request.exec_binding.as_ref().and_then(|binding| {
                session.prepare_completed_rearm(
                    binding,
                    retained,
                    serial,
                    &slots,
                    &ordinary,
                    &candidate.pinned,
                )
            })
        } else {
            None
        };
        crate::attach::reexec_diagnostic::observe!(session, |diag| {
            diag.note(
                DiagnosticPhase::Rearm,
                if preservation.is_some() {
                    DiagnosticOutcome::Preserved
                } else if completed.is_some() {
                    DiagnosticOutcome::Accepted
                } else {
                    DiagnosticOutcome::Forced
                },
                [
                    Some(slots.len() as u64),
                    Some(ordinary.len() as u64),
                    Some(u64::from(request.exec_binding.is_some())),
                    None,
                ],
            );
        });
        Some(PreparedExecRearm {
            view,
            serial,
            slots,
            preservation,
            completed,
        })
    }

    /// Lowers one minted rearm into the existing replacement transaction: the
    /// unchanged accepted PID targets detach and reattach at their same
    /// object/offset/slot through `detach_slots`/`replace_targets`. The
    /// request binding is rechecked first: a renewal since minting owns the
    /// retry, and this attempt retires without touching the delta. A global
    /// token leaves the ordinary delta intact and only settles after apply.
    pub(in crate::discovery::engine) fn consume_exec_rearm(
        &self,
        candidate: &mut LiveCandidate,
        prepared: PreparedExecRearm,
    ) -> bool {
        let current = self
            .view_table
            .views
            .iter()
            .find(|view| view.id() == prepared.view)
            .and_then(|view| self.refresh_queue.get(&view.pid()));
        let renewed = current.is_none_or(|request| {
            request.owner != Some(prepared.view) || request.serial != prepared.serial
        });
        if renewed {
            return false;
        }
        if let Some(receipt) = prepared.preservation {
            candidate.exec_preservations.push(PreparedPreservation {
                view: prepared.view,
                serial: prepared.serial,
                receipt,
            });
        } else if let Some(receipt) = prepared.completed {
            candidate.exec_completions.push(PreparedCompletedRearm {
                view: prepared.view,
                serial: prepared.serial,
                receipt,
            });
        } else {
            candidate.delta.replace.extend(prepared.slots);
        }
        true
    }

    /// Forces PID exec-refreshed views whose rescan re-accepted the same static
    /// targets through the existing detach/replace transaction. Global scope
    /// markers settle with their context refresh without forced slots. Only
    /// views carrying a matched-EXEC marker, a matched owner at the tick's checked
    /// serial, and live original custody mint a rearm, and only their own
    /// unchanged active targets are lowered — unrelated views' links are
    /// never touched. Lowering reports the consumed views but clears nothing:
    /// the caller clears them only after the apply mutates (a completed
    /// rearm, or an ordinary delta that already churned every attributable
    /// target). A tick that aborts after lowering — stale views, a refused
    /// preflight, a refused apply — keeps every marker, so the retry the
    /// retained request owns re-forces the same unchanged links instead of
    /// completing with them silently dead.
    pub(in crate::discovery::engine) fn lower_exec_rearms(
        &mut self,
        session: &mut dyn EngineSession,
        candidate: &mut LiveCandidate,
        refreshed: &BTreeSet<ProcessViewId>,
        serviced: &BTreeMap<u32, u64>,
    ) -> Vec<(ProcessViewId, u64)> {
        crate::attach::reexec_diagnostic::observe!(session, |diag| {
            diag.note(
                DiagnosticPhase::Candidate,
                DiagnosticOutcome::Ok,
                [
                    Some(candidate.delta.new.len() as u64),
                    Some(candidate.delta.replace.len() as u64),
                    Some(candidate.delta.retire.len() as u64),
                    Some(candidate.exec_preservations.len() as u64),
                ],
            );
            let old: Vec<_> = self
                .publish
                .plan
                .slots
                .iter()
                .take(136)
                .filter(|slot| self.publish.plan.is_active(slot.index))
                .collect();
            let current: Vec<_> = candidate
                .plan
                .slots
                .iter()
                .take(136)
                .filter(|slot| candidate.plan.is_active(slot.index))
                .collect();
            let mut same_id = 0u64;
            let mut same_file = 0u64;
            let mut unknown = 0u64;
            for before in &old {
                same_id += u64::from(current.iter().any(|after| {
                    before.object == after.object && before.file_offset == after.file_offset
                }));
                if let Some(identity) = self.publish.plan.target_object_of(before) {
                    same_file += u64::from(current.iter().any(|after| {
                        before.file_offset == after.file_offset
                            && candidate.plan.target_object_of(after).as_ref() == Some(&identity)
                    }));
                } else {
                    unknown += 1;
                }
            }
            diag.note(
                DiagnosticPhase::Identity,
                if self.publish.plan.slots.len() > 136 || candidate.plan.slots.len() > 136 {
                    DiagnosticOutcome::Incomplete
                } else {
                    DiagnosticOutcome::Ok
                },
                [
                    Some(same_id),
                    Some(same_file),
                    Some(unknown),
                    Some(old.len() as u64),
                ],
            );
        });
        let marked: Vec<ProcessViewId> = refreshed
            .iter()
            .copied()
            .filter(|view| self.view_table.exec_rearm_views.contains_key(view))
            .collect();
        let mut lowered = Vec::new();
        for view in marked {
            let serial = self
                .view_table
                .views
                .iter()
                .find(|old| old.id() == view)
                .map(ProcessView::pid)
                .and_then(|pid| serviced.get(&pid).copied());
            let Some(serial) = serial else {
                continue;
            };
            if let Some(prepared) = self.prepare_exec_rearm(session, view, serial, candidate)
                && self.consume_exec_rearm(candidate, prepared)
            {
                lowered.push((view, serial));
                continue;
            }
            let current = self
                .view_table
                .views
                .iter()
                .find(|old| old.id() == view)
                .and_then(|old| self.refresh_queue.get(&old.pid()));
            if current
                .is_some_and(|request| request.owner == Some(view) && request.serial == serial)
                && self.view_table.exec_rearm_views.get(&view) == Some(&Some(serial))
                && Self::exec_rearm_moot(view, candidate)
            {
                crate::attach::reexec_diagnostic::observe!(session, |diag| {
                    diag.note(
                        DiagnosticPhase::Rearm,
                        DiagnosticOutcome::Moot,
                        [Some(0), None, None, None],
                    );
                });
                lowered.push((view, serial));
            }
        }
        lowered
    }

    pub(in crate::discovery::engine) fn settle_exec_rearms(
        &mut self,
        serviced: impl IntoIterator<Item = (ProcessViewId, u64)>,
    ) {
        for (view, serial) in serviced {
            if self.view_table.exec_rearm_views.get(&view) == Some(&Some(serial)) {
                self.view_table.exec_rearm_views.remove(&view);
            }
        }
    }

    /// Completed-pair acknowledgement is positive publication authority.
    /// Existing destructive/conservative recovery retains its settlement rule.
    pub(in crate::discovery::engine) fn settle_applied_exec_rearms(
        &mut self,
        serviced: impl IntoIterator<Item = (ProcessViewId, u64)>,
        completed: &BTreeSet<(ProcessViewId, u64)>,
        outcome: &ApplyOutcome,
    ) {
        if !outcome.retains_intent() {
            self.settle_exec_rearms(
                serviced
                    .into_iter()
                    .filter(|key| outcome.accepted() || !completed.contains(key)),
            );
        }
    }

    /// Whether an exec marker's work is already done: none of the view's
    /// attributable targets is both active and absent from the delta, so the
    /// ordinary transaction retired, replaced, or never owned every one.
    pub(in crate::discovery::engine) fn exec_rearm_moot(
        view: ProcessViewId,
        candidate: &LiveCandidate,
    ) -> bool {
        Self::unchanged_exec_targets(view, candidate).is_empty()
    }
}
