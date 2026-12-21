//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/inventory/capture.rs

use super::*;

/// Every begin_stop branch transfers the same root-owning book here, including
/// active and failed captures. No optional root clone or default scope exists.
pub(super) fn retiring_capture(
    inner: RetiringInner,
    book: CaptureBook,
    failure: Option<String>,
) -> RetiringCapture {
    RetiringCapture {
        inner,
        book,
        failure,
    }
}

pub(super) enum RetiringInner {
    /// Never activated; holds the prepared PID pin, if any.
    Unactivated(Option<PidPin>),
    Retiring(Box<RetiringInventory>),
}

/// A capture whose producers are being detached. Dropping it is the
/// blocking, explicitly abandoned reclamation path.
#[must_use]
pub(crate) struct RetiringCapture {
    pub(super) inner: RetiringInner,
    pub(super) book: CaptureBook,
    pub(super) failure: Option<String>,
}

impl RetiringCapture {
    pub(crate) fn domain(&self) -> NativeDomainId {
        self.book.domain
    }

    /// The failure that preceded stop, when the capture had failed.
    pub(crate) fn failure(&self) -> Option<&str> {
        self.failure.as_deref()
    }

    /// True once every link has had its close attempt.
    pub(crate) fn poll_completion(&mut self, deadline: Instant) -> Result<bool> {
        match &mut self.inner {
            RetiringInner::Unactivated(_) => Ok(true),
            RetiringInner::Retiring(retiring) => retiring.poll_completion(deadline),
        }
    }

    /// True once every link had its close attempt, even while the
    /// INFO scrub still blocks the ownership transfer.
    pub(crate) fn detach_completed(&self) -> bool {
        match &self.inner {
            RetiringInner::Unactivated(_) => true,
            RetiringInner::Retiring(retiring) => retiring.detach_completed(),
        }
    }

    pub(crate) fn service_discovery(&mut self, window: ReadWindow) -> DiscoveryBatch {
        match &mut self.inner {
            RetiringInner::Unactivated(_) => DiscoveryBatch::empty(self.book.domain),
            RetiringInner::Retiring(retiring) => {
                service_with(&mut self.book, window, |max, deadline, dispatch| {
                    let (result, high_water) = retiring.service_discovery(max, deadline, dispatch);
                    (result, retiring.discovery_head_pending(), high_water)
                })
            }
        }
    }

    /// Keymeta Task 7 (spec §17.4): drain remaining INFO records
    /// after stop began (the session marks the last quantum of its
    /// terminal cut, which reports the observed backlog).
    pub(crate) fn service_info(&mut self, window: ReadWindow) -> InfoBatch {
        match &mut self.inner {
            RetiringInner::Unactivated(_) => InfoBatch::empty(self.book.domain),
            RetiringInner::Retiring(retiring) => {
                service_info_quantum(&mut self.book, window, retiring.as_mut())
            }
        }
    }

    /// A read after stop began: custody is re-polled first (C5.2 M-3), so
    /// the terminal read never reports the last active poll's verdict.
    pub(crate) fn read_witnesses(&mut self, window: ReadWindow) -> WitnessBatch {
        // A retiring capture with no state holds no pin: the poll reads
        // lost (the pin is no longer held).
        let pin = match &self.inner {
            RetiringInner::Unactivated(pin) => pin.as_ref(),
            RetiringInner::Retiring(retiring) => retiring.state().and_then(InventoryState::pid_pin),
        };
        poll_book(&mut self.book, pin);
        let state = match &mut self.inner {
            RetiringInner::Unactivated(_) => None,
            RetiringInner::Retiring(retiring) => retiring.state_mut(),
        };
        read_witnesses_from(state, &mut self.book, CapturePhase::Retiring, window)
    }

    pub(crate) fn query_cookie(&self, pin: &PidPin) -> CookieQuery {
        let ebpf = match &self.inner {
            RetiringInner::Unactivated(_) => None,
            RetiringInner::Retiring(retiring) => retiring.state().map(InventoryState::ebpf),
        };
        query_cookie_in(ebpf, self.book.domain, pin)
    }

    /// Transfers the completed retirement, or returns this capture intact.
    /// The stop `deadline` bounds the INFO stash scrub's native work:
    /// nothing starts at or past it.
    pub(crate) fn try_finish(
        self,
        deadline: Instant,
    ) -> std::result::Result<RetiredCapture, Box<Self>> {
        let Self {
            inner,
            book,
            failure,
        } = self;
        match inner {
            RetiringInner::Unactivated(pin) => Ok(RetiredCapture {
                inner: None,
                unactivated_pin: pin,
                book,
                cleanup: CleanupSummary::default(),
                failure,
            }),
            RetiringInner::Retiring(retiring) => match retiring.try_finish(deadline) {
                Ok(retired) => {
                    let cleanup = CleanupSummary {
                        attempted: retired.cleanup.attempted,
                        closed: retired.cleanup.closed,
                        failures: retired
                            .cleanup
                            .failures
                            .iter()
                            .map(|failure| format!("{:?}: {:#}", failure.target, failure.error))
                            .collect(),
                        retained_links: 0,
                        info_teardown_unproven: retired.cleanup.info_teardown_unproven,
                        info_scrub_error: retired.cleanup.info_scrub_error.clone(),
                    };
                    let mut retired = RetiredCapture {
                        inner: Some(Box::new(retired)),
                        unactivated_pin: None,
                        book,
                        cleanup,
                        failure,
                    };
                    retired.cleanup.retained_links = retired
                        .inner
                        .as_mut()
                        .map_or(0, |inner| inner.state_mut().live_links());
                    Ok(retired)
                }
                Err(retiring) => Err(Box::new(Self {
                    inner: RetiringInner::Retiring(retiring),
                    book,
                    failure,
                })),
            },
        }
    }

    /// The INFO stash teardown outcome for the operator (spec §17.4).
    pub(crate) fn info_teardown(&self) -> InfoTeardown {
        match &self.inner {
            RetiringInner::Unactivated(_) => InfoTeardown::Proven,
            RetiringInner::Retiring(retiring) => retiring.info_teardown(),
        }
    }

    /// Give up reclamation for process exit: keep every native owner
    /// alive without joining the retirement job.
    pub(crate) fn abandon_for_process_exit(self) {
        crate::inventory_capture::ExitRetention::hold(self)
    }
}

/// A retired capture: maps and pins stay readable until it drops.
pub(crate) struct RetiredCapture {
    pub(super) inner: Option<Box<RetiredInventory>>,
    /// The prepared PID pin of a capture that was never activated.
    pub(super) unactivated_pin: Option<PidPin>,
    pub(super) book: CaptureBook,
    pub(super) cleanup: CleanupSummary,
    pub(super) failure: Option<String>,
}

impl RetiredCapture {
    pub(crate) fn domain(&self) -> NativeDomainId {
        self.book.domain
    }

    pub(crate) fn cleanup(&self) -> &CleanupSummary {
        &self.cleanup
    }

    pub(crate) fn failure(&self) -> Option<&str> {
        self.failure.as_deref()
    }

    /// The terminal read: custody is re-polled first (C5.2 M-3).
    pub(crate) fn read_witnesses(&mut self, window: ReadWindow) -> WitnessBatch {
        let pin = match &self.inner {
            Some(inner) => inner.state().pid_pin(),
            None => self.unactivated_pin.as_ref(),
        };
        poll_book(&mut self.book, pin);
        let state = self.inner.as_mut().map(|inner| inner.state_mut());
        read_witnesses_from(state, &mut self.book, CapturePhase::Retired, window)
    }

    pub(crate) fn service_discovery(&mut self, window: ReadWindow) -> DiscoveryBatch {
        match self.inner.as_mut() {
            None => DiscoveryBatch::empty(self.book.domain),
            Some(inner) => {
                let state = inner.state_mut();
                service_with(&mut self.book, window, |max, deadline, dispatch| {
                    let mut high_water = state.discovery_fill_bytes();
                    let result = service_inventory_discovery_with(
                        max,
                        deadline,
                        || {
                            high_water = high_water.max(state.discovery_fill_bytes());
                            state.dequeue_discovery()
                        },
                        dispatch,
                    );
                    (result, state.discovery_head_pending(), high_water)
                })
            }
        }
    }

    /// Keymeta Task 7 (spec §17.4): one INFO quantum for the
    /// session's terminal cut, which reports the observed backlog
    /// (never certified loss).
    pub(crate) fn service_info(&mut self, window: ReadWindow) -> InfoBatch {
        match self.inner.as_mut() {
            None => InfoBatch::empty(self.book.domain),
            Some(inner) => service_info_quantum(&mut self.book, window, inner.state_mut()),
        }
    }

    pub(crate) fn query_cookie(&self, pin: &PidPin) -> CookieQuery {
        let ebpf = self.inner.as_ref().map(|inner| inner.state().ebpf());
        query_cookie_in(ebpf, self.book.domain, pin)
    }

    /// Give up reclamation for process exit: keep the retired owners
    /// alive instead of dropping them.
    pub(crate) fn abandon_for_process_exit(self) {
        crate::inventory_capture::ExitRetention::hold(self)
    }
}

pub(super) type Dispatch<'a> = &'a mut dyn FnMut(DiscoveryRecord) -> Result<()>;
