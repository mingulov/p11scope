//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/cleanup_worker.rs

use super::*;

impl CleanupWorker {
    pub(in crate::attach) fn collected_admission(&self) -> Result<(), String> {
        self.live_admission()?;
        let state = self
            .state
            .lock()
            .map_err(|_| "cleanup worker state is poisoned")?;
        if state.uncertain != 0 || state.transfer_failed != 0 || !state.failures.is_empty() {
            return Err("collected cleanup refuses existing uncertain ownership".into());
        }
        Ok(())
    }

    pub(crate) fn live_admission(&self) -> Result<(), String> {
        if let Some(error) = &self.start_error {
            return Err(error.clone());
        }
        if self
            .handle
            .as_ref()
            .is_none_or(std::thread::JoinHandle::is_finished)
        {
            return Err("cleanup worker is unavailable for live retirement".into());
        }
        let state = self
            .state
            .lock()
            .map_err(|_| "cleanup worker state is poisoned")?;
        if let Some(error) = &state.pool_error {
            return Err(error.clone());
        }
        if state.counts_invalid {
            return Err("cleanup worker accounting is uncertain".into());
        }
        if state.terminal_started_at.is_some() {
            return Err("terminal cleanup has already begun".into());
        }
        Ok(())
    }

    /// Queue one tagged live batch without joining or stopping the worker.
    /// Only this batch's successful closes can settle its ticket.
    pub(crate) fn submit_live(
        &self,
        links: Vec<(OwnedLink, ProducerProgram)>,
        leases: FileLeases,
        order: DetachOrder,
    ) -> Result<BatchTicket, SubmissionFailure> {
        if let Err(message) = self.live_admission() {
            self.note_transfer_failed(links.len());
            self.note_failure(message.clone());
            return Err(SubmissionFailure::new(message, links, leases, None));
        }
        self.submit_batch(links, leases, order, None)
    }

    /// Fixed-size, same-rank collected submission; the original pool guard
    /// follows every owning branch. Legacy FileLeases behavior is unchanged.
    pub(in crate::attach) fn submit_collected(
        &self,
        links: Vec<(OwnedLink, ProducerProgram)>,
        leases: FileLeases,
        retention: Arc<CollectedCleanupRetention>,
    ) -> Result<BatchTicket, SubmissionFailure> {
        let rank = links
            .first()
            .map(|(_, producer)| DetachOrder.rank(producer));
        if links.is_empty()
            || links.len() > 4
            || links
                .iter()
                .any(|(_, producer)| Some(DetachOrder.rank(producer)) != rank)
        {
            return Err(SubmissionFailure::new(
                "collected cleanup requires one nonempty fixed rank chunk".into(),
                links,
                leases,
                Some(retention),
            ));
        }
        if self.shutdown_sent {
            let message =
                "cleanup worker is shutting down; submission refused with ownership retained"
                    .to_string();
            self.note_transfer_failed(links.len());
            self.note_failure(message.clone());
            return Err(SubmissionFailure::new(
                message,
                links,
                leases,
                Some(retention),
            ));
        }
        if let Err(message) = self.collected_admission() {
            self.note_transfer_failed(links.len());
            self.note_failure(message.clone());
            return Err(SubmissionFailure::new(
                message,
                links,
                leases,
                Some(retention),
            ));
        }
        self.submit_batch(links, leases, DetachOrder, Some(retention))
    }

    pub(in crate::attach) fn retain_collected_abandoned(
        &self,
        links: Vec<(OwnedLink, ProducerProgram)>,
        leases: FileLeases,
        retention: Arc<CollectedCleanupRetention>,
    ) {
        self.note_transfer_failed(links.len());
        self.retain_unsubmitted(SubmissionFailure::new(
            "collected destructor could not prove one ordered terminal handoff".into(),
            links,
            leases,
            Some(retention),
        ));
    }

    /// Moves the actual final guard; release tickets retain no guard alias.
    /// This command carries no native FD credit and cannot settle before all
    /// actual owner graphs, their files and backing lease drop on this worker.
    pub(in crate::attach) fn submit_collected_release(
        &self,
        retention: Arc<CollectedCleanupRetention>,
    ) -> Result<BatchTicket, SubmissionFailure> {
        let leases = Arc::new(Vec::new());
        if self.shutdown_sent {
            let message =
                "cleanup worker is shutting down; retained release refused with ownership retained"
                    .to_string();
            self.note_failure(message.clone());
            return Err(SubmissionFailure::new(
                message,
                Vec::new(),
                leases,
                Some(retention),
            ));
        }
        if let Err(message) = self.collected_admission() {
            self.note_failure(message.clone());
            return Err(SubmissionFailure::new(
                message,
                Vec::new(),
                leases,
                Some(retention),
            ));
        }
        let mut state = self.state.lock().unwrap();
        let Some(pending) = state.retained_pending.checked_add(1) else {
            state.counts_invalid = true;
            return Err(SubmissionFailure::new(
                "retained release accounting overflow".into(),
                Vec::new(),
                leases,
                Some(retention),
            ));
        };
        state.retained_pending = pending;
        drop(state);
        let batch = Arc::new(Mutex::new(BatchState {
            total: 0,
            released: 0,
            failed: false,
            retention_pending: true,
            _leases: leases,
            _retention: None,
        }));
        match self.tx.send(Command::ReleaseRetained {
            retention,
            batch: Arc::clone(&batch),
        }) {
            Ok(()) => Ok(BatchTicket {
                owner: Arc::clone(&self.state),
                state: batch,
            }),
            Err(mpsc::SendError(Command::ReleaseRetained { retention, batch })) => {
                batch.lock().unwrap().failed = true;
                let message =
                    "retained owner release channel failed; actual guard remains owned".to_string();
                let mut state = self.state.lock().unwrap();
                state.retained_pending -= 1;
                state.failures.push(message.clone());
                drop(state);
                let leases = Arc::clone(&batch.lock().unwrap()._leases);
                Err(SubmissionFailure::new(
                    message,
                    Vec::new(),
                    leases,
                    Some(retention),
                ))
            }
            Err(_) => unreachable!("submitted one retained-owner release"),
        }
    }

    pub(super) fn submit_batch(
        &self,
        mut links: Vec<(OwnedLink, ProducerProgram)>,
        leases: FileLeases,
        order: DetachOrder,
        retention: Option<Arc<CollectedCleanupRetention>>,
    ) -> Result<BatchTicket, SubmissionFailure> {
        if self.shutdown_sent {
            let message =
                "cleanup worker is shutting down; submission refused with ownership retained"
                    .to_string();
            self.note_transfer_failed(links.len());
            self.note_failure(message.clone());
            return Err(SubmissionFailure::new(message, links, leases, retention));
        }
        links.sort_by_key(|(_, producer)| order.rank(producer));
        let singles = count_single_links(&links);
        let mut state = self.state.lock().unwrap();
        if let Some(total) = state.total.checked_add(links.len()) {
            state.total = total;
            // Advisory estimate input only: saturate instead of
            // invalidating completion accounting on overflow.
            state.single_links = state.single_links.saturating_add(singles);
        } else {
            state.counts_invalid = true;
            let message = "cleanup submitted-link count overflow".to_string();
            state.failures.push(message.clone());
            return Err(SubmissionFailure::new(message, links, leases, retention));
        }
        drop(state);
        let batch = Arc::new(Mutex::new(BatchState {
            total: links.len(),
            released: 0,
            failed: false,
            retention_pending: false,
            _leases: Arc::clone(&leases),
            _retention: retention.clone(),
        }));
        match self.tx.send(Command::Submit {
            links,
            batch: Arc::clone(&batch),
            leases,
            retention,
        }) {
            Ok(()) => Ok(BatchTicket {
                owner: Arc::clone(&self.state),
                state: batch,
            }),
            Err(mpsc::SendError(Command::Submit {
                links,
                batch,
                leases,
                retention,
            })) => {
                batch.lock().unwrap().failed = true;
                let message =
                    "cleanup submission failed; owned native links remain quarantined".to_string();
                let mut state = self.state.lock().unwrap();
                if let Some(uncertain) = state.uncertain.checked_add(links.len()) {
                    state.uncertain = uncertain;
                } else {
                    state.counts_invalid = true;
                }
                state.failures.push(message.clone());
                Err(SubmissionFailure::new(message, links, leases, retention))
            }
            Err(mpsc::SendError(
                Command::Shutdown | Command::ReleaseRetained { .. } | Command::Shed { .. },
            )) => unreachable!("submitted a link batch"),
        }
    }

    /// Submit links for background closing, lowest [`DetachOrder`] rank
    /// first, with up to four closes in flight within one rank. All earlier live submissions remain in
    /// the cumulative receipt, while elapsed time starts at terminal cleanup.
    pub(crate) fn submit(
        &self,
        links: Vec<(OwnedLink, ProducerProgram)>,
        leases: FileLeases,
        order: DetachOrder,
    ) {
        self.begin_terminal();
        if let Err(failure) = self.submit_batch(links, leases, order, None) {
            self.retain_unsubmitted(failure);
        }
    }

    /// Preserve ownership after a refused channel handoff. The failure was
    /// already accounted by submission; retaining it cannot credit a close.
    pub(crate) fn retain_unsubmitted(&self, failure: SubmissionFailure) {
        self.unsubmitted.lock().unwrap().push(failure);
    }
}
