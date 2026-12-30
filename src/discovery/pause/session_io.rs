//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/pause.rs
//!
//! The capture session implementation of the pause I/O.

use super::*;
use crate::attach::HooksQuiet;
use anyhow::Context as _;

/// Fixed production adapter. It lends the coordinator the existing Session
/// queue/map/link surface and the existing Engine application authority for
/// one service call; it never exposes Aya handles or creates a second scanner.
pub(crate) struct SessionPauseIo<'a> {
    pub(super) engine: &'a mut Engine,
    pub(super) session: &'a mut dyn EngineSession,
    pub(super) child: &'a OwnedChild,
    pub(super) marker_seen: &'a dyn Fn() -> Result<bool, String>,
    pub(super) cancelled: &'a dyn Fn() -> Result<bool, String>,
    pub(super) plan_changed: bool,
    pub(super) malformed: u64,
    pub(super) stop_candidate_seen: bool,
    /// The batch being applied is the look after an arm.
    looking: bool,
}

impl<'a> SessionPauseIo<'a> {
    pub(crate) fn new(
        engine: &'a mut Engine,
        session: &'a mut dyn EngineSession,
        child: &'a OwnedChild,
        marker_seen: &'a dyn Fn() -> Result<bool, String>,
        cancelled: &'a dyn Fn() -> Result<bool, String>,
    ) -> Self {
        Self {
            engine,
            session,
            child,
            marker_seen,
            cancelled,
            plan_changed: false,
            malformed: 0,
            stop_candidate_seen: false,
            looking: false,
        }
    }

    pub(crate) fn plan_changed(&self) -> bool {
        self.plan_changed
    }
}

impl PauseIo for SessionPauseIo<'_> {
    fn now_ns(&mut self) -> Result<u64, String> {
        attach::monotonic_ns().ok_or_else(|| "monotonic clock read failed".into())
    }

    fn wait_one_ms(&mut self) -> Result<(), String> {
        crate::clock::sleep(Duration::from_millis(1));
        Ok(())
    }

    fn task_states(&mut self, pid: u32) -> Result<BTreeMap<u32, u8>, String> {
        read_task_states(pid)
    }

    fn task_samples(&mut self, pid: u32) -> Result<BTreeMap<u32, TaskSample>, String> {
        read_task_samples(pid)
    }

    fn last_hook_attach_boot_ns(&mut self) -> Option<u64> {
        last_hook_attach_boot_ns()
    }

    fn boot_now_ns(&mut self) -> Option<u64> {
        boot_ns()
    }

    fn dequeue(&mut self) -> Result<Option<DiscoveryItem>, String> {
        // Shared allowance, enforced structurally: a staged pop is a
        // credit transfer and always proceeds, but a ring read needs a
        // free credit. At zero room the coordinator gets an explicit
        // capacity block — never an empty observation — so its cycle
        // fails honestly instead of over-admitting.
        let staged = self.session.staged_discovery_len();
        if staged == 0
            && staged.saturating_add(self.engine.discovery_held_len()) >= DISCOVERY_HELD_CAP
        {
            return Err("live discovery pull stopped at the shared storage allowance with records still unread".into());
        }
        let item = self
            .session
            .discovery_dequeue()
            .map_err(|error| format!("discovery dequeue failed: {error:#}"))?;
        #[cfg(test)]
        if matches!(item, Some(DiscoveryItem::Record(_))) {
            super::cell::race::outlast_cycle();
        }
        if matches!(item, Some(DiscoveryItem::Malformed)) {
            self.malformed = self.malformed.saturating_add(1);
        }
        Ok(item)
    }

    fn arm(
        &mut self,
        cell: &mut HeldCell,
        authority: &PauseAuthority,
    ) -> Result<ArmOutcome, String> {
        cell.taken_from(self.session)
            .and_then(|cell| {
                let tgid = cell
                    .owned_tgid()
                    .context("this session has no owned pause generation")?;
                Ok((self.session.pause_filter_token(tgid)?, cell))
            })
            .map_err(|error| format!("{error:#}"))
            .and_then(|(token, cell)| cell.arm(authority, token))
            .map_err(|error| format!("pause arm failed: {error}"))
    }

    fn authorization(&mut self, cell: &HeldCell) -> Result<Authorization, String> {
        cell.state()
            .map_err(|error| format!("pause authorization read failed: {error}"))
    }

    fn disarm(
        &mut self,
        cell: &mut HeldCell,
        authority: &PauseAuthority,
        quiet: Option<HooksQuiet>,
    ) -> Result<Disarmed, String> {
        cell.disarm(authority, quiet)
            .map_err(|error| format!("pause authorization removal failed: {error}"))
    }

    fn hooks_quiet(&mut self) -> Option<HooksQuiet> {
        self.session.hooks_quiet()
    }

    fn wait_hooks_out(&mut self, cell: &mut HeldCell) -> bool {
        cell.wait_hooks_out()
    }

    fn stop_landed(&mut self, pid: u32) -> Result<bool, String> {
        read_stop_landed(pid)
    }

    fn apply_batch(
        &mut self,
        records: Vec<DiscoveryRecord>,
        deadline: Option<u64>,
        additions_allowed: bool,
        pause_owned: bool,
        terminal_batch: &mut Option<TerminalBatch>,
    ) -> Result<PauseBatchOutcome, PauseBatchError> {
        self.reconcile_terminal_authority(terminal_batch)
            .map_err(|error| PauseBatchError::new(error, None))?;
        let child = self.child;
        let stop_candidate_seen = &mut self.stop_candidate_seen;
        let nested_deadline = std::cell::Cell::new(false);
        // Every nested pull in this batch shares one budget seeded from
        // the shared allowance beside the batch-local records; merges of
        // those locals into pending are transfers, already counted.
        let malformed = std::mem::take(&mut self.malformed);
        // The reconcile above may hold the terminal batch
        // coordinator-side: its records are still owned, so they count
        // against fresh acquisition until the install below moves them
        // back into the engine.
        let coordinator_held = terminal_batch.as_ref().map_or(0, TerminalBatch::len);
        let pull_budget = std::cell::Cell::new(
            DISCOVERY_HELD_CAP
                .saturating_sub(self.session.staged_discovery_len())
                .saturating_sub(self.engine.discovery_held_len())
                .saturating_sub(records.len())
                .saturating_sub(malformed as usize)
                .saturating_sub(coordinator_held),
        );
        let mut collect = |session: &mut dyn EngineSession| {
            collect_timed_retirement(
                session,
                child,
                deadline,
                stop_candidate_seen,
                pause_owned,
                &nested_deadline,
                &pull_budget,
            )
        };
        let terminal_dispatch = terminal_batch.is_some();
        // Move-only: the batch and its records move into the engine. The
        // install is prechecked before the move, so a refusal restores the
        // batch without needing a second owned copy.
        let records = match terminal_batch.take() {
            Some(batch) => {
                if let Err(error) = self.engine.terminal_batch_installable(&batch) {
                    *terminal_batch = Some(batch);
                    self.malformed = self.malformed.saturating_add(malformed);
                    return Err(PauseBatchError::new(
                        format!("terminal discovery batch restore failed: {error:#}"),
                        None,
                    ));
                }
                if let Err(error) = self.engine.install_terminal_batch(batch, records) {
                    self.malformed = self.malformed.saturating_add(malformed);
                    return Err(PauseBatchError::new(
                        format!("terminal discovery batch restore failed: {error:#}"),
                        None,
                    ));
                }
                Vec::new()
            }
            None => records,
        };
        let before_ns = attach::monotonic_ns();
        self.engine.set_pause_owned_batch(pause_owned);
        let applied = if self.looking {
            self.engine
                .look_after_arms(self.session, malformed, &mut collect)
        } else {
            self.engine.apply_discovery_batch_with(
                self.session,
                records,
                malformed,
                additions_allowed,
                terminal_dispatch,
                &mut collect,
                deadline,
            )
        };
        self.engine.set_pause_owned_batch(false);
        let result = match applied {
            Ok(outcome) => {
                self.plan_changed |= outcome.changed;
                Ok(outcome.required_complete)
            }
            Err(error) => {
                let error = match error.downcast::<DeferredDiscoveryItem>() {
                    Ok(mut deferred) => {
                        *terminal_batch = deferred.terminal_batch.take();
                        anyhow::Error::new(deferred)
                    }
                    Err(error) => error,
                };
                Err(format!("discovery batch application failed: {error:#}"))
            }
        };
        let after_ns = attach::monotonic_ns();
        let diagnostic = classify_apply_diagnostic(
            before_ns,
            after_ns,
            deadline,
            result.as_ref().copied().unwrap_or(true),
            nested_deadline.get(),
        );
        let result = result.map_err(|message| PauseBatchError::new(message, diagnostic));
        let result = result.map(|required_complete| PauseBatchOutcome {
            required_complete,
            diagnostic,
        });
        if let Err(error) = self.reconcile_terminal_authority(terminal_batch) {
            let diagnostic = result
                .as_ref()
                .map_or_else(|error| error.diagnostic, |outcome| outcome.diagnostic);
            return Err(match result {
                Ok(_) => PauseBatchError::new(
                    format!("terminal discovery authority reconciliation failed: {error:#}"),
                    diagnostic,
                ),
                Err(apply) => PauseBatchError::new(
                    format!(
                        "{}; terminal discovery authority reconciliation failed: {error:#}",
                        apply.message
                    ),
                    diagnostic.or(apply.diagnostic),
                ),
            });
        }
        result
    }

    fn account_unvalidated_records(&mut self, count: u64) {
        self.engine.account_unvalidated_discovery(count);
    }

    fn reconcile_terminal_authority(
        &mut self,
        terminal_batch: &mut Option<TerminalBatch>,
    ) -> Result<(), String> {
        self.engine
            .reconcile_terminal_authority(terminal_batch)
            .map_err(|error| {
                format!("terminal discovery authority reconciliation failed: {error:#}")
            })
    }

    fn cleanup_terminal_batch_without_replay(
        &mut self,
        terminal_batch: &mut Option<TerminalBatch>,
    ) -> Result<(), String> {
        if terminal_batch.is_some() {
            self.engine
                .cleanup_terminal_batch_without_replay(terminal_batch)
                .map_err(|error| {
                    format!("terminal discovery cleanup without replay failed: {error:#}")
                })?;
        } else {
            self.engine
                .cleanup_started_terminal_journal()
                .map_err(|error| {
                    format!("terminal discovery cleanup-only retry failed: {error:#}")
                })?;
        }
        Ok(())
    }

    fn hand_back_terminal_batch(
        &mut self,
        terminal_batch: &mut Option<TerminalBatch>,
    ) -> Result<(), String> {
        let Some(batch) = terminal_batch.take() else {
            return Ok(());
        };
        let installed = match self.engine.terminal_batch_installable(&batch) {
            Ok(()) => self.engine.install_terminal_batch(batch, []),
            Err(error) => {
                *terminal_batch = Some(batch);
                Err(error)
            }
        };
        installed.map_err(|error| format!("terminal discovery batch hand-back failed: {error:#}"))
    }

    fn look_after_arms(
        &mut self,
        terminal_batch: &mut Option<TerminalBatch>,
    ) -> Result<(), PauseBatchError> {
        if !self.engine.owes_a_look() || terminal_batch.is_some() {
            return Ok(());
        }
        self.looking = true;
        let applied = self.apply_batch(Vec::new(), None, true, false, terminal_batch);
        self.looking = false;
        applied.map(|_| ())
    }

    fn terminal_authority_pending(&self) -> bool {
        self.engine.terminal_authority_pending()
    }

    fn revalidate_after_release(
        &mut self,
        pause_owned: bool,
    ) -> Result<PauseRevalidationOutcome, String> {
        let child = self.child;
        let stop_candidate_seen = &mut self.stop_candidate_seen;
        let nested_deadline = std::cell::Cell::new(false);
        // Nested pulls in this revalidation share one budget seeded from
        // the shared allowance beside what the Engine already holds.
        let pull_budget = std::cell::Cell::new(
            DISCOVERY_HELD_CAP
                .saturating_sub(self.session.staged_discovery_len())
                .saturating_sub(self.engine.discovery_held_len()),
        );
        let mut collect = |session: &mut dyn EngineSession| {
            collect_timed_retirement(
                session,
                child,
                None,
                stop_candidate_seen,
                pause_owned,
                &nested_deadline,
                &pull_budget,
            )
        };
        let outcome =
            match self
                .engine
                .revalidate_owned_session_with(self.child, self.session, &mut collect)
            {
                Ok(outcome) => outcome,
                Err(error) => match error.downcast::<DeferredDiscoveryItem>() {
                    Ok(deferred) => {
                        return Ok(PauseRevalidationOutcome::Deferred(TimedItem {
                            before_ns: deferred.before_ns,
                            after_ns: deferred.after_ns,
                            item: deferred.item,
                            terminal_batch: deferred.terminal_batch,
                        }));
                    }
                    Err(error) if pause_owned => {
                        return Err(format!("owned-child revalidation failed: {error:#}"));
                    }
                    // Without a pause no process can stay stopped by this. The
                    // program runs and its hooks count, so the capture goes on.
                    Err(error) => {
                        self.engine.note_exec_look_failed(&error);
                        return Ok(PauseRevalidationOutcome::Complete(PauseBatchOutcome {
                            required_complete: false,
                            diagnostic: None,
                        }));
                    }
                },
            };
        self.plan_changed |= outcome.changed;
        Ok(PauseRevalidationOutcome::Complete(PauseBatchOutcome {
            required_complete: outcome.required_complete,
            diagnostic: None,
        }))
    }

    fn marker_seen(&mut self) -> Result<bool, String> {
        (self.marker_seen)()
    }

    fn resume(&mut self, _: &PauseAuthority) -> Result<(), String> {
        self.child.pin().send_signal(libc::SIGCONT)
    }

    fn detach_pause_links(&mut self) -> Result<(), String> {
        // The stop gate was requested before pause cleanup; the links move
        // to the background cleanup worker after publication instead of
        // detaching here, so a held child is always resumed first and the
        // run detach time is measured once, at the real teardown.
        Ok(())
    }

    fn same_generation(&mut self, pid: u32, generation: u64) -> Result<bool, String> {
        if self.child.pid() != pid || self.child.generation().get() != generation {
            return Ok(false);
        }
        owned_generation_retained(self.child)
    }

    fn original_exited(&mut self) -> Result<bool, String> {
        self.child.pin().original_exited()
    }

    fn ring_loss(&mut self) -> Result<u64, String> {
        self.session
            .counter_snapshot()
            .map(|snapshot| snapshot.ring_loss)
            .map_err(|error| format!("discovery ring-loss read failed: {error:#}"))
    }

    fn cancelled(&mut self) -> Result<bool, String> {
        (self.cancelled)()
    }

    fn take_stop_candidate_seen(&mut self) -> bool {
        std::mem::take(&mut self.stop_candidate_seen)
    }

    fn publication_pending(&mut self) -> bool {
        self.engine.owned_publication_pending(self.child.pid())
    }

    fn providers_known(&mut self) -> OwnedProviders {
        self.engine.owned_providers_known(self.child.pid())
    }

    fn note_unpaused_publication(&mut self) {
        self.engine.note_owned_pause_gap(MSG_UNPAUSED_PUBLICATION);
        self.engine.note_unprotected_owned(self.child.pid());
    }

    fn note_unconfirmed_cycle(&mut self) {
        self.engine.note_unprotected_owned(self.child.pid());
    }

    fn note_stop_doubt(&mut self, why: StopDoubt) {
        self.engine.note_owned_pause_gap(why.reason());
    }

    fn note_arm_failed(&mut self) {
        self.engine
            .note_owned_pause_gap(crate::report_reasons::PAUSE_ARM_FAILED_REASON);
    }

    fn note_release_unproven(&mut self) {
        self.engine
            .note_owned_pause_gap(crate::report_reasons::PAUSE_RELEASE_UNPROVEN_REASON);
    }
}
