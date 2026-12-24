//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/promotion/lifecycle.rs

use super::*;

#[allow(clippy::large_enum_variant)] // DR37: one state per service; the payloads move once per promotion.
pub(super) enum ServiceState {
    Idle,
    Preparing {
        request: PromotionRequest,
        capacity: PromotionInstallCapacity,
        source: Box<dyn NativeActivationSource>,
        outcome: std::sync::mpsc::Receiver<PreparationOutcome>,
        /// The worker thread. Dropped (detached, never joined) once
        /// its message is reaped: delivery ends the worker's role,
        /// and no tick waits out thread termination — not even
        /// behind `is_finished`, which goes true before thread-local
        /// destruction runs while `join` waits for it.
        worker: Option<std::thread::JoinHandle<()>>,
        /// Cancel/stop was requested while the worker ran: the CAS is
        /// skipped and the outcome is disposed, never installed.
        cancel: Option<PromotionEnd>,
        /// Tests-only retention identity for the worker channel: the
        /// live-worker twin observes this specific channel surviving,
        /// never a shared counter.
        #[cfg(test)]
        channel_id: u64,
    },
    Disposing {
        request: PromotionRequest,
        outcome: DisposingOutcome,
        terminal: TerminalDisposition,
    },
    /// The install handoff is in driver hands. The driver confirms
    /// with [`SelectedLifecycleService::note_installed`] or reclaims
    /// with [`SelectedLifecycleService::reclaim_install`].
    Installing {
        request: PromotionRequest,
    },
}

/// The DR37 preparation worker service (D2): one worker thread per
/// preparation, polled from the driver tick. Single-flight: a second
/// `start` while busy refuses with [`PromotionRefusal::Busy`].
///
/// State flow: `Idle -> Preparing -> Installing -> Idle`, with
/// `Disposing` between any refused/cancelled outcome and its terminal
/// status. Every terminal status is emitted exactly once, from the
/// held request, after genuine disposal; `Active` is emitted only via
/// `note_installed`, after the driver reports a genuine coordinator
/// install.
pub(crate) struct SelectedLifecycleService {
    pub(super) state: ServiceState,
    pub(super) unproved: Vec<UnprovedOwner>,
    /// Tests-only negative control: disable retention itself while
    /// recording still runs, so the destruction probe must observe
    /// the owner die. Production always retains.
    #[cfg(test)]
    pub(super) retention_disabled: bool,
    /// Tests-only post-send rendezvous: the next `start` moves this
    /// sender into its worker, which signals after its outcome send
    /// resolves (delivered, or settled after a failed late send),
    /// so retention twins check survival after
    /// delivery/destruction — never on a naked sleep past the
    /// job's own pre-send signal.
    #[cfg(test)]
    pub(super) post_send_hook: Option<std::sync::mpsc::Sender<()>>,
}

impl SelectedLifecycleService {
    pub(crate) fn new() -> Self {
        Self {
            state: ServiceState::Idle,
            unproved: Vec::new(),
            #[cfg(test)]
            retention_disabled: false,
            #[cfg(test)]
            post_send_hook: None,
        }
    }

    /// Tests-only negative control: disable retention itself (not
    /// recording) so the twin's destruction probe must observe the
    /// owner die.
    #[cfg(test)]
    pub(crate) fn disable_retention_for_test(&mut self) {
        self.retention_disabled = true;
    }

    /// Arm the post-send rendezvous for the next `start`: the
    /// worker signals the returned receiver after its outcome send
    /// resolves. Consumed by `start`; a refused start keeps the
    /// armed hook for the next attempt.
    #[cfg(test)]
    pub(crate) fn observe_post_send_for_test(&mut self) -> std::sync::mpsc::Receiver<()> {
        let (tx, rx) = std::sync::mpsc::channel();
        self.post_send_hook = Some(tx);
        rx
    }

    /// Process-lifetime custody for one teardown owner. Production
    /// always retains; tests disable retention for the negative
    /// control above.
    pub(super) fn retain_custody<T>(&self, owner: T) {
        #[cfg(test)]
        if self.retention_disabled {
            drop(owner);
            return;
        }
        retain_for_process_exit(owner);
    }

    pub(crate) fn is_idle(&self) -> bool {
        matches!(self.state, ServiceState::Idle)
    }

    /// Start preparing one taken request on the worker thread. The
    /// capacity was reserved before the CAS (it refunds by drop on
    /// every refused path); the source mints the native CAS receipt
    /// after the worker delivers a closed preparation and the sealed
    /// conversion runs consumer-side. Refuses `Busy` unless idle:
    /// preparations never overlap.
    pub(crate) fn start(
        &mut self,
        request: PromotionRequest,
        capacity: PromotionInstallCapacity,
        source: Box<dyn NativeActivationSource>,
        job: impl FnOnce() -> PreparationOutcome + Send + 'static,
    ) -> Result<(), PromotionRefusal> {
        self.start_on(crate::threads::builder(), request, capacity, source, job)
    }

    /// [`Self::start`] on a given thread builder. A worker that cannot be
    /// created refuses the request and leaves the service idle.
    pub(crate) fn start_on(
        &mut self,
        builder: std::thread::Builder,
        request: PromotionRequest,
        capacity: PromotionInstallCapacity,
        source: Box<dyn NativeActivationSource>,
        job: impl FnOnce() -> PreparationOutcome + Send + 'static,
    ) -> Result<(), PromotionRefusal> {
        if !self.is_idle() {
            return Err(PromotionRefusal::Busy);
        }
        #[cfg(test)]
        let post_send_hook = self.post_send_hook.take();
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = builder.spawn(move || {
            let outcome = job();
            if let Err(returned) = tx.send(outcome) {
                // The service is gone (process teardown past the
                // stop bound): settle in-worker on a bounded best
                // effort instead of dropping a live native owner.
                // Best effort only: teardown already gave up polling.
                settle_outcome_best_effort(returned.0);
            }
            // Tests-only: the send resolved (delivered, or settled
            // after the late send failed), so a twin waiting here
            // observes survival after delivery/destruction.
            #[cfg(test)]
            if let Some(hook) = post_send_hook {
                let _ = hook.send(());
            }
        });
        let Ok(worker) = worker else {
            return Err(PromotionRefusal::PreparationFailed);
        };
        #[cfg(test)]
        let channel_id = NEXT_CUSTODY_TEST_ID.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.state = ServiceState::Preparing {
            request,
            capacity,
            source,
            outcome: rx,
            worker: Some(worker),
            cancel: None,
            #[cfg(test)]
            channel_id,
        };
        Ok(())
    }

    /// Operator cancel or run stop while work is outstanding. A
    /// preparing worker runs to its genuine end (blocking native work
    /// cannot be killed), then its outcome is disposed and the end
    /// confirmed; nothing installs after this call.
    pub(crate) fn note_cancel(&mut self, end: PromotionEnd) {
        match &mut self.state {
            ServiceState::Preparing { cancel, .. } => {
                *cancel = Some(match (*cancel, end) {
                    (Some(PromotionEnd::RunStopped), _) | (_, PromotionEnd::RunStopped) => {
                        PromotionEnd::RunStopped
                    }
                    _ => PromotionEnd::Cancelled,
                });
            }
            ServiceState::Disposing { terminal, .. } => {
                *terminal = match (*terminal, end) {
                    (TerminalDisposition::Ended(PromotionEnd::RunStopped), _)
                    | (_, PromotionEnd::RunStopped) => {
                        TerminalDisposition::Ended(PromotionEnd::RunStopped)
                    }
                    _ => TerminalDisposition::Ended(PromotionEnd::Cancelled),
                };
            }
            // Idle holds nothing; Installing already handed the
            // proof, lane and capacity to the driver, which observes
            // the stop/cancel itself and reclaims for disposal.
            ServiceState::Idle | ServiceState::Installing { .. } => {}
        }
    }

    /// Poll once (driver tick): reap a delivered worker outcome, run
    /// the CAS + mint for a sealed lane, advance joined disposal, and
    /// emit at most one event. Never blocks on the worker: a reaped
    /// delivery detaches its thread (delivery ends the worker's role;
    /// the thread exits on its own) and handles the outcome at once.
    /// Disposal diagnostics sink here; the terminal report path
    /// carries the finite reason.
    pub(crate) fn poll(&mut self, out: &mut dyn std::io::Write) -> Option<LifecycleEvent> {
        // Reap a delivery first, without holding state borrows across
        // the detach and the outcome handling below.
        let delivery: Option<Option<PreparationOutcome>> = match &mut self.state {
            ServiceState::Preparing { outcome, .. } => Some(match outcome.try_recv() {
                Err(std::sync::mpsc::TryRecvError::Empty) => return None,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => None,
                Ok(delivered) => Some(delivered),
            }),
            _ => None,
        };
        if let Some(delivery) = delivery {
            let ServiceState::Preparing {
                request,
                capacity,
                source,
                worker,
                cancel,
                ..
            } = std::mem::replace(&mut self.state, ServiceState::Idle)
            else {
                unreachable!("delivery implies preparing");
            };
            // Detach, never join: the message (or the sender's death)
            // is the complete handoff. Joining here would wait out
            // thread termination on the tick; the detached thread
            // exits on its own and the OS reclaims it. A panicked
            // worker still reports through the panic hook exactly as
            // before; its payload was never read.
            drop(worker);
            return match delivery {
                // The worker died without delivering (panic or
                // abort): nothing retained, nothing installed.
                None => {
                    drop(capacity);
                    drop(source);
                    let update = request.status_update(PromotionOutcome::Refused {
                        reason: PromotionRefusal::PreparationFailed,
                    });
                    Some(LifecycleEvent::Status(update))
                }
                Some(delivered) => {
                    self.outcome_received(request, capacity, source, delivered, cancel)
                }
            };
        }
        match &mut self.state {
            ServiceState::Idle
            | ServiceState::Installing { .. }
            | ServiceState::Preparing { .. } => None,
            ServiceState::Disposing {
                request,
                outcome,
                terminal,
            } => {
                let status = match outcome {
                    DisposingOutcome::Preparation(failure) => failure.poll_cleanup(out),
                    DisposingOutcome::Lane(lane) => lane.poll_dispose(out),
                };
                match status {
                    crate::attach::selected_detailed::SelectedCleanupStatus::Pending => None,
                    crate::attach::selected_detailed::SelectedCleanupStatus::Settled => {
                        let update = request.status_update(terminal.into_outcome());
                        self.state = ServiceState::Idle;
                        Some(LifecycleEvent::Status(update))
                    }
                    crate::attach::selected_detailed::SelectedCleanupStatus::Unproved => {
                        // Retain for process lifetime, never retry;
                        // the terminal status still reports honestly.
                        let update = request.status_update(terminal.into_outcome());
                        let old = std::mem::replace(&mut self.state, ServiceState::Idle);
                        if let ServiceState::Disposing { outcome, .. } = old {
                            self.unproved.push(match outcome {
                                DisposingOutcome::Preparation(failure) => {
                                    UnprovedOwner::Preparation(failure)
                                }
                                DisposingOutcome::Lane(lane) => UnprovedOwner::Lane(lane),
                            });
                        }
                        Some(LifecycleEvent::Status(update))
                    }
                }
            }
        }
    }

    /// Handle a delivered worker outcome: worker detached, parts
    /// reaped. Cancel wins over install: a cancelled outcome is
    /// disposed and ends, never CASed. Otherwise a sealed lane runs
    /// the native CAS plus proof mint and hands to the driver for
    /// install.
    pub(super) fn outcome_received(
        &mut self,
        request: PromotionRequest,
        capacity: PromotionInstallCapacity,
        mut source: Box<dyn NativeActivationSource>,
        delivered: PreparationOutcome,
        cancel: Option<PromotionEnd>,
    ) -> Option<LifecycleEvent> {
        // Convert eagerly, even on cancel: the conversion is
        // tick-safe validation, and its refusal retains the Session
        // in the same failure owner the disposal poll drains.
        let converted = match delivered {
            PreparationOutcome::Ready(work) => work
                .into_provisional_lane()
                .map_err(DisposingOutcome::Preparation),
            PreparationOutcome::Failed(failure) => Err(DisposingOutcome::Preparation(failure)),
        };
        if let Some(end) = cancel {
            drop(capacity);
            self.state = ServiceState::Disposing {
                request,
                outcome: match converted {
                    Ok(lane) => DisposingOutcome::Lane(lane),
                    Err(outcome) => outcome,
                },
                terminal: TerminalDisposition::Ended(end),
            };
            return None;
        }
        match converted {
            Err(outcome) => {
                drop(capacity);
                self.state = ServiceState::Disposing {
                    request,
                    outcome,
                    terminal: TerminalDisposition::Refused(PromotionRefusal::PreparationFailed),
                };
                None
            }
            Ok(lane) => {
                let binding = lane.activation_binding();
                let receipt = match lane
                    .live_session()
                    .map(|session| source.activate_with_lane(session, &binding, &lane))
                {
                    Some(Ok(receipt)) => receipt,
                    _ => {
                        drop(capacity);
                        self.state = ServiceState::Disposing {
                            request,
                            outcome: DisposingOutcome::Lane(lane),
                            terminal: TerminalDisposition::Refused(
                                PromotionRefusal::ActivationFailed,
                            ),
                        };
                        return None;
                    }
                };
                match SelectedActivationProof::mint(&request, binding, receipt) {
                    Ok(proof) => {
                        self.state = ServiceState::Installing { request };
                        Some(LifecycleEvent::Install(PendingInstall {
                            proof,
                            lane,
                            capacity,
                        }))
                    }
                    Err(_) => {
                        drop(capacity);
                        self.state = ServiceState::Disposing {
                            request,
                            outcome: DisposingOutcome::Lane(lane),
                            terminal: TerminalDisposition::Refused(
                                PromotionRefusal::ActivationFailed,
                            ),
                        };
                        None
                    }
                }
            }
        }
    }

    /// The driver installed the handoff through the coordinator entry:
    /// confirm `Active` for the exact requested pair, from the held
    /// request. Returns `None` unless an install is outstanding.
    pub(crate) fn note_installed(&mut self) -> Option<PromotionStatusUpdate> {
        match std::mem::replace(&mut self.state, ServiceState::Idle) {
            ServiceState::Installing { request } => {
                Some(request.status_update(PromotionOutcome::Active {
                    pair: PromotionPair::new(request.caller().0, request.provider().0),
                }))
            }
            other => {
                self.state = other;
                None
            }
        }
    }

    /// Tests-only pose of the `Installing` state for a handoff the
    /// scene built: stands in for the worker + poll + CAS + mint chain
    /// (unrunnable unprivileged). Panics unless Idle. The posed
    /// request must be the handoff's own taken request. Reclaim-path
    /// scenes only (I4).
    #[cfg(test)]
    pub(crate) fn seed_installing_for_test(&mut self, request: PromotionRequest) {
        assert!(self.is_idle(), "Installing poses only from Idle");
        self.state = ServiceState::Installing { request };
    }

    /// The driver could not install (cancelled while held, or the
    /// install entry refused): reclaim the handoff for genuine lane
    /// disposal. `end` selects the terminal status once disposal
    /// settles; `None` reports `ActivationFailed`.
    #[allow(clippy::result_large_err)] // DR37: cold path returning the handoff for disposal, never in a loop.
    pub(crate) fn reclaim_install(
        &mut self,
        pending: PendingInstall,
        end: Option<PromotionEnd>,
    ) -> Result<(), PendingInstall> {
        if !matches!(self.state, ServiceState::Installing { .. }) {
            return Err(pending);
        }
        let ServiceState::Installing { request } =
            std::mem::replace(&mut self.state, ServiceState::Idle)
        else {
            unreachable!("installing checked above");
        };
        let (_proof, lane, capacity) = pending.into_parts();
        // The proof authorizes exactly the install it just failed;
        // its scope ends here unconsumed, and dropping the capacity
        // refunds its precharge. The lane still needs joined disposal
        // below.
        drop(capacity);
        let terminal = match end {
            Some(end) => TerminalDisposition::Ended(end),
            None => TerminalDisposition::Refused(PromotionRefusal::ActivationFailed),
        };
        self.state = ServiceState::Disposing {
            request,
            outcome: DisposingOutcome::Lane(lane),
            terminal,
        };
        Ok(())
    }

    /// Retain one unresolved lane for process lifetime: the
    /// driver-drop path for a held handoff the service would not take
    /// back.
    pub(crate) fn retain_lane_for_process_exit(lane: ProvisionalSelectedLane) {
        retain_for_process_exit(UnprovedOwner::Lane(lane));
    }

    /// Mint one custody-twin identity: each twin tags its own failure
    /// (or observes its own channel), so parallel twins can never
    /// satisfy each other.
    #[cfg(test)]
    pub(crate) fn next_custody_test_id_for_test() -> u64 {
        NEXT_CUSTODY_TEST_ID.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    }

    /// The identities that reached process-lifetime custody in this
    /// process: twins assert their own identity is present, never a
    /// shared counter increase.
    #[cfg(test)]
    pub(crate) fn custody_retained_ids_for_test() -> Vec<u64> {
        CUSTODY_RETAINED_IDS
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    /// The live worker channel's retention identity, while preparing:
    /// the channel twins observe this specific channel surviving.
    #[cfg(test)]
    pub(crate) fn preparing_channel_id_for_test(&self) -> Option<u64> {
        match &self.state {
            ServiceState::Preparing { channel_id, .. } => Some(*channel_id),
            _ => None,
        }
    }
}

/// Tests-only retention identity for an unproved owner: tagged
/// failures carry their twin's id; lanes and ready outcomes record
/// nothing (no custody twin tags them).
#[cfg(test)]
pub(super) fn unproved_owner_test_id(owner: &UnprovedOwner) -> Option<u64> {
    match owner {
        UnprovedOwner::Preparation(failure) => failure.retention_test_id(),
        UnprovedOwner::Outcome(PreparationOutcome::Failed(failure)) => failure.retention_test_id(),
        UnprovedOwner::Outcome(PreparationOutcome::Ready(_)) | UnprovedOwner::Lane(_) => None,
    }
}

impl Default for SelectedLifecycleService {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for SelectedLifecycleService {
    /// Teardown retention: unproved owners, a queued worker outcome
    /// and any disposal in flight move to process-lifetime custody
    /// instead of dying with the service. Never blocks, never joins:
    /// a live worker is detached and its late send lands in the
    /// retained channel; a dead worker's handle detaches.
    fn drop(&mut self) {
        #[cfg(test)]
        let preparing_channel_id = match &self.state {
            ServiceState::Preparing { channel_id, .. } => Some(*channel_id),
            _ => None,
        };
        for owner in std::mem::take(&mut self.unproved) {
            #[cfg(test)]
            if let Some(id) = unproved_owner_test_id(&owner) {
                record_retained_id(id);
            }
            self.retain_custody(owner);
        }
        let state = std::mem::replace(&mut self.state, ServiceState::Idle);
        match state {
            ServiceState::Preparing {
                outcome, worker, ..
            } => {
                // Detach first: no join on any teardown path.
                drop(worker);
                match outcome.try_recv() {
                    Ok(delivered) => {
                        #[cfg(test)]
                        if let PreparationOutcome::Failed(failure) = &delivered
                            && let Some(id) = failure.retention_test_id()
                        {
                            record_retained_id(id);
                        }
                        self.retain_custody(UnprovedOwner::Outcome(delivered));
                    }
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        // The worker died without delivering: nothing
                        // was ever retained, nothing to keep.
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => {
                        // The worker is still live: retain the channel
                        // itself so its late send lands in custody
                        // instead of dying with the receiver. The
                        // detached worker then exits on its own.
                        #[cfg(test)]
                        if let Some(id) = preparing_channel_id {
                            record_retained_id(id);
                        }
                        self.retain_custody(outcome);
                    }
                }
            }
            ServiceState::Disposing { outcome, .. } => {
                let owner = match outcome {
                    DisposingOutcome::Preparation(failure) => UnprovedOwner::Preparation(failure),
                    DisposingOutcome::Lane(lane) => UnprovedOwner::Lane(lane),
                };
                #[cfg(test)]
                if let Some(id) = unproved_owner_test_id(&owner) {
                    record_retained_id(id);
                }
                self.retain_custody(owner);
            }
            // Idle holds nothing; Installing already handed its parts
            // to the driver, which reclaims them on its own drop.
            ServiceState::Idle | ServiceState::Installing { .. } => {}
        }
    }
}

// The worker thread moves the job in and the outcome out: both must
// be Send in every build. This guard fails future !Send regressions
// (including test-only fields) at compile time.
const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<PreparationBundle>();
    assert_send::<PreparationOutcome>();
    assert_send::<PreparedSelectedWork>();
    assert_send::<crate::attach::Session>();
    assert_send::<crate::attach::selected_detailed::SelectedPreparationFailure>();
    assert_send::<PromotionRequest>();
    assert_send::<PromotionInstallCapacity>();
    assert_send::<NativeCasReceipt>();
};

/// Teardown-only best effort: the service stopped polling (process
/// teardown past the stop bound), so the worker settles its own
/// outcome before exiting instead of dropping a live native owner.
/// Bounded (100 x 10ms, the preparation sleep precedent): whatever is
/// still pending at the bound is dropped at thread exit, which is the
/// documented teardown fate, not a polled path.
pub(super) fn settle_outcome_best_effort(outcome: PreparationOutcome) {
    use crate::attach::selected_detailed::SelectedCleanupStatus;
    let mut sink = std::io::sink();
    match outcome {
        PreparationOutcome::Ready(work) => match work.into_provisional_lane() {
            Ok(mut lane) => {
                for _ in 0..100 {
                    if lane.poll_dispose(&mut sink) != SelectedCleanupStatus::Pending {
                        return;
                    }
                    crate::clock::sleep(std::time::Duration::from_millis(10));
                }
            }
            Err(mut failure) => {
                for _ in 0..100 {
                    if failure.poll_cleanup(&mut sink) != SelectedCleanupStatus::Pending {
                        return;
                    }
                    crate::clock::sleep(std::time::Duration::from_millis(10));
                }
            }
        },
        PreparationOutcome::Failed(mut failure) => {
            for _ in 0..100 {
                if failure.poll_cleanup(&mut sink) != SelectedCleanupStatus::Pending {
                    return;
                }
                crate::clock::sleep(std::time::Duration::from_millis(10));
            }
        }
    }
}
