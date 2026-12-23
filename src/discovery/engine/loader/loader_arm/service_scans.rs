//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/loader/loader_arm.rs

use super::validated_scan::{LOOK_INCOMPLETE, LOOK_SUBJECT};
use super::*;

impl Engine {
    /// 7.10b: arm extensive mode from `--track-short-lived` before
    /// the session starts (run flow only; inventory never calls this,
    /// so its surface is unchanged). Arming splits by scope: the gap
    /// consumer on generation-admitting scopes, the PID target-exec
    /// consumer on exact-PID scope (profile `--pid`) or for the owned
    /// direct child (`run`, via `owned`). A counter policy arms
    /// neither consumer, even if asked. Arming snapshots the pinned
    /// watched providers; the kernel bit publishes with the session.
    pub(crate) fn arm_extensive(
        &mut self,
        track_short_lived: bool,
        policy: CapturePolicy,
        owned: Option<u32>,
    ) {
        self.owned_run.track_extensive(owned);
        let detailed = track_short_lived && policy.allows_track_short_lived();
        // An owned run never arms the gap consumer, even under the
        // run-tree cgroup scope; it arms the PID consumer for its
        // direct child instead.
        let gap = detailed && self.admits_generations() && owned.is_none();
        let pid = detailed && (matches!(self.inputs.scope(), Scope::Pid(_)) || owned.is_some());
        self.extensive.set_enabled(gap || pid);
        self.extensive.set_pid_target(pid);
        // 7.10b: aggregate policy stamps no EXEC ticket, so the gap
        // stash seeds ticketless there. Detailed keeps the ticket
        // rule; PID scope never seeds the gap stash.
        self.extensive
            .set_seed_without_ticket(gap && matches!(policy, CapturePolicy::AggregateOnly));
        // 6.14 Option A: the exit-mapping split arms with the gap
        // consumer only, and only where instance hooks can attach;
        // under metrics the key stays absent instead of reading an
        // all-`unknown` split. `gap_exit_mappings` reads `None`
        // unless armed.
        self.leader_exit
            .split_exit_mappings(gap && policy.wants_instance_hooks());
        if gap || pid {
            self.extensive.snapshot_watched(self.publish.pinned());
        }
    }

    #[allow(clippy::too_many_arguments)]
    /// Loader catch-up service (fix2): per-process step failures degrade
    /// to the counted catch-up gap; only observer-wide/internal failures
    /// return typed `Err(ObserverFatal)` (no `?` on the loader transaction:
    /// `LoaderStepError` has no `From` impl, so bypassing the match below
    /// fails to compile).
    pub(in crate::discovery::engine) fn service_loader_arm_scans(
        &mut self,
        due: BTreeSet<PendingLoaderScanKey>,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        records_pending: bool,
    ) -> Result<DiscoveryRecordOutcome, ObserverFatal> {
        let mut changed = false;
        let mut complete = true;
        if !self.loader.take_look_turn() || self.loader.look_shortage_waits() {
            return Ok(DiscoveryRecordOutcome::applied(false, due.is_empty()));
        }
        // New processes wait for their hooks behind these looks. So one look
        // always runs, more of them only within a quarter of the frame, and
        // after looks that took longer the inventory tick has its turn first.
        let last = self.loader.look_turn == LookTurn::Last;
        let share_ends = crate::attach::monotonic_ns()
            .filter(|_| !last)
            .map(|now| now.saturating_add(self.frame.work_budget_ns() / 4));
        for key in self.loader.looks_in_turn(due) {
            if self.loader.look_turn == LookTurn::Spent {
                complete = false;
                break;
            }
            if !self.loader.pending_loader_arm_scans.contains(&key) {
                continue;
            }
            if !*additions_allowed
                || self.cancellation_requested()
                || session.mutation_stopped()
                || self.frame_work_exhausted()
                || self.budget.stopped_now().is_some()
                || records_pending
                // At the end no frame works records off before the look.
                || (last && self.retire.barrier_pending())
                || (!last && self.discovery_backlog_pending(session.staged_discovery_len()))
                || !self.pressure.is_idle()
                || !self.terminal.is_clear()
                || !pending_views.is_empty()
                || !self.retire.queued().is_empty()
            {
                complete = false;
                break;
            }
            let position = self
                .view_table
                .views()
                .iter()
                .position(|view| view.id() == key.view);
            let Some(position) = position else {
                // The view retired: the retirement path owns the evidence.
                self.loader.pending_loader_arm_scans.remove(&key);
                continue;
            };
            let pid = self.view_table.views()[position].pid();
            if self.refresh_queue.contains_key(&pid) {
                // Superseded: the owed refresh rescans this view whole.
                self.loader.pending_loader_arm_scans.remove(&key);
                continue;
            }
            if !self.view_table.views()[position].still_the_same() {
                // A provable exit is the ordinary end of a process and stays
                // silent; an unreadable live view is loss with a named gap.
                if !self.exit_proven(key.view) {
                    self.mark_partial(
                        "post-arm provider discovery",
                        "the one-shot loader-arm catch-up scan was skipped: the retained view was unreadable",
                    );
                }
                self.loader.pending_loader_arm_scans.remove(&key);
                continue;
            }
            // The proof settles before any deferral check: a failed proof is
            // decided here (never dropped by a later break), and a fatal
            // proof ends the capture even when the frame is spent.
            let proof = self.loader_arm_scan_authority(position, key);
            // The allowance ended inside the proof, which says nothing about
            // the process: the look stays owed, unless that happened too
            // often.
            if self.budget.waits_for_next_pass()
                && matches!(
                    proof,
                    AuthorityOutcome::Proven(_)
                        | AuthorityOutcome::Failed(LoaderStepError::PerProcess(_))
                )
                && !self.exit_proven(key.view)
            {
                self.loader.last_cut_look = Some(key);
                if !self.retry_cut_scan(pid) {
                    self.mark_partial(LOOK_SUBJECT, LOOK_INCOMPLETE);
                    self.loader.pending_loader_arm_scans.remove(&key);
                }
                complete = false;
                break;
            }
            let authority = match proof {
                AuthorityOutcome::Proven(authority) => authority,
                // Named mismatch (absent, tombstoned, changed, unproven
                // binding): nothing to scan, silent as before; the proof
                // rides on diagnostics for triage.
                AuthorityOutcome::Mismatch(proof) => {
                    if crate::run::capture_diagnostics_on() {
                        eprintln!(
                            "p11scope: loader catch-up authority mismatch ({proof:?}); scan skipped"
                        );
                    }
                    self.loader.pending_loader_arm_scans.remove(&key);
                    continue;
                }
                // Re-proof failed (notably a transient interpreter open that
                // exhausted its bounded retries): exit proof wins (silent
                // ordinary end); otherwise per-process failures file the
                // named gap and only observer-wide failures end the
                // capture.
                AuthorityOutcome::Failed(LoaderStepError::PerProcess(gap)) => {
                    if self.exit_proven(key.view) {
                        if crate::run::capture_diagnostics_on() {
                            eprintln!(
                                "p11scope: loader catch-up authority failed after proven exit; scan skipped"
                            );
                        }
                        self.loader.pending_loader_arm_scans.remove(&key);
                        continue;
                    }
                    self.mark_partial(
                        "post-arm provider discovery",
                        &format!(
                            "the one-shot loader-arm catch-up scan was skipped during authority re-proof: {}",
                            gap.detail()
                        ),
                    );
                    self.loader.pending_loader_arm_scans.remove(&key);
                    continue;
                }
                AuthorityOutcome::Failed(LoaderStepError::Fatal(fatal)) => {
                    return Err(fatal);
                }
            };
            // No memory scan started: keep the exact key when preparation
            // alone spent this opportunity, without renewing its budget.
            if self.frame_work_exhausted()
                || self.budget.stopped_now().is_some()
                || self.cancellation_requested()
                || session.mutation_stopped()
            {
                complete = false;
                break;
            }
            self.loader.unpaused_loader_views.insert(key.view);
            let looked = self.process_validated_loader_scan(
                position,
                key.context,
                None,
                Some(authority),
                None,
                &[],
                LoaderScanMode::Memory,
                session,
                additions_allowed,
                pending_views,
                None,
            );
            if share_ends
                .zip(crate::attach::monotonic_ns())
                .is_some_and(|(ends, now)| now >= ends)
            {
                self.loader.look_turn = LookTurn::Spent;
            }
            // The allowance ended in this look, whatever it says of itself:
            // the next pass looks again, unless that happened too often.
            let cut = matches!(looked, Ok(DiscoveryRecordOutcome::LoaderScanCut { .. }));
            if !cut
                && !matches!(looked, Err(LoaderStepError::Fatal(_)))
                && self.budget.waits_for_next_pass()
                && !self.exit_proven(key.view)
                && self.retry_cut_scan(pid)
            {
                self.loader.last_cut_look = Some(key);
                complete = false;
                changed |= looked.is_ok_and(|outcome| outcome.changed());
                break;
            }
            let outcome = match looked {
                Ok(outcome) => outcome,
                Err(LoaderStepError::PerProcess(gap)) => {
                    // Post-scan step failure (pin/apply; scan failures are
                    // absorbed inside with the same gap): exit proof wins
                    // (silent ordinary end); otherwise the counted catch-up
                    // gap, never fatal. The site rides on diagnostics.
                    if self.exit_proven(key.view) {
                        if crate::run::capture_diagnostics_on() {
                            eprintln!(
                                "p11scope: loader catch-up {:?}/{:?} failed after proven exit (silent): {}",
                                gap.step(),
                                gap.helper(),
                                gap.detail()
                            );
                        }
                        self.loader.pending_loader_arm_scans.remove(&key);
                        continue;
                    }
                    if crate::run::capture_diagnostics_on() {
                        eprintln!(
                            "p11scope: loader catch-up {:?}/{:?} failed (counted gap): {}",
                            gap.step(),
                            gap.helper(),
                            gap.detail()
                        );
                    }
                    self.mark_partial(
                        "live loader discovery",
                        "the one-shot loader-arm catch-up scan did not complete",
                    );
                    self.loader.pending_loader_arm_scans.remove(&key);
                    complete = false;
                    continue;
                }
                Err(LoaderStepError::Fatal(fatal)) => {
                    return Err(fatal);
                }
            };
            if matches!(outcome, DiscoveryRecordOutcome::LoaderScanDeferred) {
                // The table is full for every remaining key too: this
                // context stays owed; file one gap and end the service.
                self.file_handles_wait_gap();
                self.loader.note_look_shortage(key);
                complete = false;
                break;
            }
            if let DiscoveryRecordOutcome::LoaderScanCut {
                changed: cut_changed,
            } = outcome
            {
                // Whatever cut it stops the rest as well.
                changed |= cut_changed;
                return Ok(DiscoveryRecordOutcome::LoaderScanCut { changed });
            }
            self.loader.look_shortage = None;
            // Applied: only now is the look no longer owed.
            self.loader.pending_loader_arm_scans.remove(&key);
            changed |= outcome.changed();
            complete &= outcome.required_complete();
        }
        Ok(DiscoveryRecordOutcome::applied(changed, complete))
    }
}
