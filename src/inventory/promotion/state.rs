//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! DR37 promotion request/state core: the pure-std UI-side control.
//!
//! No crate dependencies: the request/state seam iterates standalone
//! (`rustc +1.98.1 --test` on this file). The outer promotion module
//! binds these serials to the real `Presentation` and caller/module
//! IDs; this core only orders serials, a one-slot mailbox and the
//! visible state machine. Nothing here grants semantic or native
//! authority — values are expected identities for the runtime owner
//! to re-validate, never proof.

/// Opaque Inventory-run identity, minted by the runtime owner once per
/// run and bound at enable time. Requests stamp it; the runtime rejects
/// replays naming a foreign capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct CaptureId(u64);

#[cfg_attr(not(test), allow(dead_code))] // STAGED (DR37): constructed by the runtime owner per run; compared here today.
impl CaptureId {
    pub(crate) fn new(raw: u64) -> Self {
        Self(raw)
    }

    pub(crate) fn get(self) -> u64 {
        self.0
    }
}

/// Displayed-frame serial, minted by the display at frame-install time
/// (each frame actually viewed gets a unique revision). The request
/// binds the viewed revision, never a redrawn row index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct ViewRevision(u64);

impl ViewRevision {
    /// Reserved marker: the view counter reached it, so no further
    /// frame can take a serial. Compared, never issued.
    pub(crate) const EXHAUSTED: u64 = u64::MAX;

    pub(crate) fn new(raw: u64) -> Self {
        Self(raw)
    }

    pub(crate) fn get(self) -> u64 {
        self.0
    }
}

/// Per-run request serial, minted by this control. Serial 0 is never
/// issued; [`RequestId::EXHAUSTED`] is never issued either and marks
/// the exhausted counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct RequestId(u64);

impl RequestId {
    /// Reserved marker: the counter reached it, so no further request
    /// can take a serial. Compared, never issued.
    pub(crate) const EXHAUSTED: u64 = u64::MAX;

    #[cfg_attr(not(test), allow(dead_code))] // STAGED (DR37): tests mint serials directly; the runtime reads them from taken requests.
    pub(crate) fn new(raw: u64) -> Self {
        Self(raw)
    }

    pub(crate) fn get(self) -> u64 {
        self.0
    }
}

/// The exact caller/provider pair selected on screen, as raw display
/// IDs (`c{caller}/m{provider}`). Display data, not authority: the
/// runtime re-resolves both against live state before doing anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct PromotionPair {
    caller: u32,
    provider: u32,
}

impl PromotionPair {
    pub(crate) fn new(caller: u32, provider: u32) -> Self {
        Self { caller, provider }
    }

    pub(crate) fn caller(self) -> u32 {
        self.caller
    }

    pub(crate) fn provider(self) -> u32 {
        self.provider
    }
}

/// Why a promotion request was refused. The UI-side variants are
/// produced by [`PromotionControl::request`]; the runtime-side variants
/// arrive through status updates once the runtime owner integrates.
/// Every variant renders as plain static words plus numeric IDs only.
#[cfg_attr(not(test), allow(dead_code))]
// STAGED (DR37): runtime-side variants are constructed by the runtime owner via status updates; labels render today.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PromotionRefusal {
    /// The control was never enabled for this run.
    Disabled,
    /// Other promotion work is outstanding (a different pair, or the
    /// lane is winding down).
    Busy,
    /// The same pair is already requested and in flight.
    Duplicate,
    /// The same pair is already actively detailed.
    AlreadyDetailed,
    /// The per-run request serial counter is exhausted.
    Exhausted,
    /// The request names a foreign capture run.
    ForeignCapture,
    /// The bound view expired before preparation finished.
    StaleView,
    /// The caller is unknown to the live coordinator.
    UnknownCaller,
    /// The caller retired (exit, exec, reuse) before validation.
    CallerRetired,
    /// The caller's live identity no longer matches the expected one.
    CallerChanged,
    /// The mapped provider changed (inode, bytes, digest).
    ProviderChanged,
    /// The provider unloaded before validation.
    ProviderUnloaded,
    /// No retained manifest permission covers the pair.
    ManifestUnavailable,
    /// The selected endpoints are ambiguous.
    EndpointAmbiguous,
    /// The selection needs dependency endpoints outside the closure.
    EndpointDependency,
    /// The parent scope ended before activation.
    ScopeEnded,
    /// The parent scope kind is not qualified for selected
    /// preparation (live but unsupported, never ended).
    ScopeUnsupported,
    /// Preparation failed.
    PreparationFailed,
    /// Activation failed.
    ActivationFailed,
    /// Install capacity reservation refused (resource pressure).
    Capacity,
}

impl PromotionRefusal {
    /// Plain static words for the status line (ASCII, no escapes).
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Disabled => "control disabled",
            Self::Busy => "another promotion is outstanding",
            Self::Duplicate => "same pair already requested",
            Self::AlreadyDetailed => "pair already detailed",
            Self::Exhausted => "request serials exhausted",
            Self::ForeignCapture => "foreign capture",
            Self::StaleView => "view expired",
            Self::UnknownCaller => "unknown caller",
            Self::CallerRetired => "caller retired",
            Self::CallerChanged => "caller identity changed",
            Self::ProviderChanged => "provider changed",
            Self::ProviderUnloaded => "provider unloaded",
            Self::ManifestUnavailable => "no manifest permission",
            Self::EndpointAmbiguous => "ambiguous endpoints",
            Self::EndpointDependency => "dependency endpoints outside closure",
            Self::ScopeEnded => "parent scope ended",
            Self::ScopeUnsupported => "parent scope unsupported",
            Self::PreparationFailed => "preparation failed",
            Self::ActivationFailed => "activation failed",
            Self::Capacity => "install capacity unavailable",
        }
    }
}

/// How a promotion lane ended (as distinct from refused).
#[cfg_attr(not(test), allow(dead_code))]
// STAGED (DR37): LaneClosed is reported by the runtime owner; Cancelled/RunStopped are produced here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PromotionEnd {
    /// The operator cancelled the request.
    Cancelled,
    /// The run stopped with promotion work outstanding.
    RunStopped,
    /// The runtime closed an active lane (scope leave, exec, exit).
    LaneClosed,
}

impl PromotionEnd {
    /// Plain static words for the status line (ASCII, no escapes).
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled by operator",
            Self::RunStopped => "run stopped",
            Self::LaneClosed => "lane closed",
        }
    }
}

/// The visible promotion state machine. `Active` is reported only when
/// the runtime owner supplies a genuine activation result through a
/// status update — this control never self-activates.
#[cfg_attr(not(test), allow(dead_code))]
// STAGED (DR37): Preparing/Validating/Active/Refused/Ended are entered via runtime status updates; Queued/Stopping/Idle transitions run today.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PromotionState {
    /// Nothing requested (or the control is disabled).
    Idle,
    /// A request is accepted and awaits (or awaits acknowledgement of)
    /// runtime pickup.
    Queued,
    /// The runtime is preparing the selected lane.
    Preparing,
    /// The runtime is validating the selected pair.
    Validating,
    /// Detailed capture is armed for the pair (runtime-confirmed).
    Active,
    /// The request ended refused.
    Refused(PromotionRefusal),
    /// Cancellation was requested; the runtime confirms the end.
    Stopping,
    /// The request ended without refusal.
    Ended(PromotionEnd),
}

/// A runtime outcome for the outstanding request. Consumed by
/// [`PromotionControl::set_status`]; an accepted update consumes the
/// mailbox (the runtime evidently holds the request).
#[cfg_attr(not(test), allow(dead_code))] // STAGED (DR37): constructed by the runtime owner; consumed by set_status today.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PromotionOutcome {
    Preparing,
    Validating,
    /// Activation is genuine only for the outstanding pair; a
    /// mismatched pair is rejected, never recorded.
    Active {
        pair: PromotionPair,
    },
    Refused {
        reason: PromotionRefusal,
    },
    Ended {
        reason: PromotionEnd,
    },
}

/// One runtime status update: the capture it answers, the request
/// serial and the outcome. The runtime builds it from the exact held
/// request (see `PromotionRequest::status_update`), never from a
/// global last request. A capture that is not the bound one, or a
/// serial that is not the outstanding one, is stale/foreign and
/// ignored before any mailbox/state/note change.
#[cfg_attr(not(test), allow(dead_code))] // STAGED (DR37): constructed by the runtime owner; consumed by set_status today.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PromotionStatusUpdate {
    pub(crate) capture: CaptureId,
    pub(crate) request: RequestId,
    pub(crate) outcome: PromotionOutcome,
}

#[cfg_attr(not(test), allow(dead_code))] // STAGED (DR37): constructed by the runtime owner from its held request; consumed by set_status today.
impl PromotionStatusUpdate {
    pub(crate) fn new(capture: CaptureId, request: RequestId, outcome: PromotionOutcome) -> Self {
        Self {
            capture,
            request,
            outcome,
        }
    }
}

/// The accepted request ticket held by the one-slot mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RequestTicket {
    pub(crate) id: RequestId,
    pub(crate) view: ViewRevision,
    pub(crate) pair: PromotionPair,
}

/// What an operator cancel did, honestly distinguished.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PromotionCancel {
    /// Nothing outstanding: no state changed.
    NothingToCancel,
    /// The pending request had not reached the runtime: dropped
    /// synchronously, lane ended cancelled.
    Cancelled,
    /// Work may have reached the runtime: cancellation requested, the
    /// runtime confirms the end.
    Stopping,
}

/// The last transient key outcome, kept in one bounded slot so it
/// survives frame coalescing until superseded by the next accepted
/// request, status update or key outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PromotionNote {
    Busy,
    Duplicate,
    AlreadyDetailed,
    Exhausted,
    NoSelection,
    StaleSelection,
    NothingToCancel,
}

impl PromotionNote {
    /// Map a request refusal to its sticky note, if it has one.
    /// Runtime-only and disabled refusals are unreachable from the key
    /// path and map to nothing.
    pub(crate) fn for_refusal(refusal: PromotionRefusal) -> Option<Self> {
        match refusal {
            PromotionRefusal::Busy => Some(Self::Busy),
            PromotionRefusal::Duplicate => Some(Self::Duplicate),
            PromotionRefusal::AlreadyDetailed => Some(Self::AlreadyDetailed),
            PromotionRefusal::Exhausted => Some(Self::Exhausted),
            _ => None,
        }
    }

    /// Plain static words for the status line (ASCII, no escapes).
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::Duplicate => "duplicate of in-flight request",
            Self::AlreadyDetailed => "already detailed",
            Self::Exhausted => "request serials exhausted",
            Self::NoSelection => "no pair selected",
            Self::StaleSelection => "selection left the displayed view",
            Self::NothingToCancel => "nothing to cancel",
        }
    }
}

/// UI-side promotion control: enable gate, per-run serials, one pending
/// mailbox slot and the visible state machine. Single-threaded: the
/// sole driver polls it between normal capture work.
#[derive(Debug)]
pub(crate) struct PromotionControl {
    enabled: bool,
    capture: Option<CaptureId>,
    next_serial: u64,
    outstanding: Option<RequestTicket>,
    state: PromotionState,
    /// The mailbox slot was consumed (by `take_ticket` or by an
    /// accepted status update, which implies runtime custody).
    taken: bool,
    note: Option<PromotionNote>,
    /// Irreversible shutdown latch: the terminal run stopped (restore).
    /// Closes future request/enable/take admission. Transferred work
    /// still awaits its genuine runtime disposal; only untaken work
    /// ends synchronously.
    run_stopped: bool,
}

impl PromotionControl {
    /// Disabled, idle, serials from 1. The runtime/CLI enables the
    /// control explicitly per run; default behavior stays unchanged.
    pub(crate) fn new() -> Self {
        Self {
            enabled: false,
            capture: None,
            next_serial: 1,
            outstanding: None,
            state: PromotionState::Idle,
            taken: false,
            note: None,
            run_stopped: false,
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        self.enabled
    }

    /// The bound capture, if enabled.
    pub(crate) fn capture(&self) -> Option<CaptureId> {
        self.capture
    }

    pub(crate) fn state(&self) -> PromotionState {
        self.state
    }

    /// The current (or, after a terminal transition, last) request
    /// ticket. Displayed, never re-issued.
    pub(crate) fn outstanding(&self) -> Option<RequestTicket> {
        self.outstanding
    }

    pub(crate) fn note(&self) -> Option<PromotionNote> {
        self.note
    }

    pub(crate) fn set_note(&mut self, note: Option<PromotionNote>) {
        self.note = note;
    }

    /// Accept a request for `pair` viewed at `view`. At most one
    /// request is outstanding: a second distinct request is [`Busy`](PromotionRefusal::Busy),
    /// a repeat of the in-flight pair is [`Duplicate`](PromotionRefusal::Duplicate),
    /// and a repeat of the active pair is [`AlreadyDetailed`](PromotionRefusal::AlreadyDetailed).
    /// Terminal states accept a fresh serial; the exhausted counter refuses.
    /// After the run stopped, every request refuses with
    /// [`ScopeEnded`](PromotionRefusal::ScopeEnded): the parent run is
    /// closed, even when no work is outstanding.
    pub(crate) fn request(
        &mut self,
        view: ViewRevision,
        pair: PromotionPair,
    ) -> Result<RequestId, PromotionRefusal> {
        if !self.enabled {
            return Err(PromotionRefusal::Disabled);
        }
        if self.run_stopped {
            return Err(PromotionRefusal::ScopeEnded);
        }
        let same_pair = self.outstanding.is_some_and(|ticket| ticket.pair == pair);
        match self.state {
            PromotionState::Active => {
                return Err(if same_pair {
                    PromotionRefusal::AlreadyDetailed
                } else {
                    PromotionRefusal::Busy
                });
            }
            PromotionState::Queued | PromotionState::Preparing | PromotionState::Validating => {
                return Err(if same_pair {
                    PromotionRefusal::Duplicate
                } else {
                    PromotionRefusal::Busy
                });
            }
            PromotionState::Stopping => return Err(PromotionRefusal::Busy),
            PromotionState::Idle | PromotionState::Refused(_) | PromotionState::Ended(_) => {}
        }
        if self.next_serial == RequestId::EXHAUSTED {
            return Err(PromotionRefusal::Exhausted);
        }
        let id = RequestId(self.next_serial);
        self.next_serial += 1;
        self.outstanding = Some(RequestTicket { id, view, pair });
        self.taken = false;
        self.state = PromotionState::Queued;
        self.note = None;
        Ok(id)
    }

    /// Operator cancel. A pending request the runtime never took is
    /// dropped synchronously; anything that may have reached the
    /// runtime (including an active lane) requests `Stopping` and waits
    /// for runtime confirmation. Never fabricates an end for work in
    /// runtime hands.
    pub(crate) fn cancel(&mut self) -> PromotionCancel {
        match self.state {
            PromotionState::Idle | PromotionState::Refused(_) | PromotionState::Ended(_) => {
                PromotionCancel::NothingToCancel
            }
            PromotionState::Stopping => PromotionCancel::Stopping,
            // An active lane is never synchronously ended from the UI:
            // the runtime winds it down and confirms.
            PromotionState::Active => {
                self.state = PromotionState::Stopping;
                PromotionCancel::Stopping
            }
            PromotionState::Queued | PromotionState::Preparing | PromotionState::Validating => {
                if self.taken {
                    self.state = PromotionState::Stopping;
                    PromotionCancel::Stopping
                } else {
                    self.taken = true;
                    self.state = PromotionState::Ended(PromotionEnd::Cancelled);
                    PromotionCancel::Cancelled
                }
            }
        }
    }

    /// The terminal run stopped (restore): request stop and close
    /// admission. Restoring termios/output never certifies that runtime
    /// owners disposed their work — in the real driver the Retiring
    /// callback restores BEFORE the native lane stops — so transferred
    /// work stays `Stopping` until its genuine matching disposal
    /// confirms the end. Only a request the runtime never took ends
    /// synchronously. Sets the irreversible shutdown latch: future
    /// request/enable/take refuse. Idempotent: a second call changes
    /// nothing. Returns true when this call newly closed the run with
    /// outstanding work (ended sync or requested stop).
    pub(crate) fn note_run_stopped(&mut self) -> bool {
        if self.run_stopped {
            return false;
        }
        self.run_stopped = true;
        match self.state {
            PromotionState::Idle | PromotionState::Refused(_) | PromotionState::Ended(_) => false,
            PromotionState::Queued if !self.taken => {
                self.taken = true;
                self.state = PromotionState::Ended(PromotionEnd::RunStopped);
                true
            }
            PromotionState::Queued
            | PromotionState::Preparing
            | PromotionState::Validating
            | PromotionState::Active
            | PromotionState::Stopping => {
                self.state = PromotionState::Stopping;
                true
            }
        }
    }

    /// Test seam: park the serial counter (exhaustion tests).
    #[cfg(test)]
    pub(crate) fn test_set_next_serial(&mut self, serial: u64) {
        self.next_serial = serial;
    }
}

#[cfg_attr(not(test), allow(dead_code))] // STAGED (DR37): the runtime owner drives enable/take/set_status; the UI key paths run today.
impl PromotionControl {
    /// Bind the control to one capture run. Idempotent for the same
    /// capture; a different capture never silently rebinds. After the
    /// run stopped, every enable refuses (even the same capture): the
    /// shutdown latch is irreversible.
    pub(crate) fn enable(&mut self, capture: CaptureId) -> bool {
        if self.run_stopped {
            return false;
        }
        if !self.enabled {
            self.enabled = true;
            self.capture = Some(capture);
            return true;
        }
        self.capture == Some(capture)
    }

    /// Yield the pending request ticket at most once. A second take
    /// (or a take after the runtime already reported on the request)
    /// yields nothing and never duplicates custody. After the run
    /// stopped, every take refuses: untaken work already ended
    /// synchronously and transferred work awaits its own disposal.
    pub(crate) fn take_ticket(&mut self) -> Option<RequestTicket> {
        if self.run_stopped {
            return None;
        }
        if self.taken {
            return None;
        }
        match self.state {
            PromotionState::Queued => {
                self.taken = true;
                self.outstanding
            }
            _ => None,
        }
    }

    /// Apply a runtime outcome. Accepted only for the bound capture
    /// and the outstanding serial in a non-terminal state, along legal
    /// transitions: no activation (or further preparation) once
    /// stopping was requested, no refusal after activation, and an
    /// activation pair must match the requested pair. A foreign capture
    /// rejects before any mailbox/state/note change. Returns the new
    /// state, or `None` for a stale/foreign/illegal update (unchanged).
    pub(crate) fn set_status(&mut self, update: PromotionStatusUpdate) -> Option<PromotionState> {
        if Some(update.capture) != self.capture {
            return None;
        }
        let outstanding = self.outstanding?;
        if outstanding.id != update.request {
            return None;
        }
        let next = match (self.state, update.outcome) {
            (PromotionState::Queued, PromotionOutcome::Preparing) => PromotionState::Preparing,
            (PromotionState::Queued, PromotionOutcome::Validating) => PromotionState::Validating,
            (PromotionState::Preparing, PromotionOutcome::Preparing) => PromotionState::Preparing,
            (PromotionState::Preparing, PromotionOutcome::Validating) => PromotionState::Validating,
            (PromotionState::Validating, PromotionOutcome::Validating) => {
                PromotionState::Validating
            }
            (
                PromotionState::Queued | PromotionState::Preparing | PromotionState::Validating,
                PromotionOutcome::Active { pair },
            ) if pair == outstanding.pair => PromotionState::Active,
            (
                PromotionState::Queued
                | PromotionState::Preparing
                | PromotionState::Validating
                | PromotionState::Stopping,
                PromotionOutcome::Refused { reason },
            ) => PromotionState::Refused(reason),
            (
                PromotionState::Queued
                | PromotionState::Preparing
                | PromotionState::Validating
                | PromotionState::Stopping
                | PromotionState::Active,
                PromotionOutcome::Ended { reason },
            ) => PromotionState::Ended(reason),
            _ => return None,
        };
        self.state = next;
        self.taken = true;
        self.note = None;
        Some(next)
    }
}

impl Default for PromotionControl {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[path = "state/tests.rs"]
mod tests;
