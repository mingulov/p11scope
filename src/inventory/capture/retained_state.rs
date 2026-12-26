//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/capture.rs

use super::*;

/// A fixed-rate tick schedule (C5.3): each tick falls due one period after
/// the previous one fell due, not one period after its work ended. Work a
/// tick does after the lifecycle ring's service (the dashboard's draw)
/// therefore never pushes the next ring service later; a tick whose work
/// overran a whole period makes the next one due at once (never a burst).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TickSchedule {
    pub(super) due: Instant,
    pub(super) period: Duration,
}

impl TickSchedule {
    pub(crate) fn starting(now: Instant, period: Duration) -> Self {
        Self {
            due: now + period,
            period,
        }
    }

    /// How long until the next tick is due (zero once it is).
    pub(crate) fn wait(&self, now: Instant) -> Duration {
        self.due.saturating_duration_since(now)
    }

    /// The tick that was due has run (its work ended at `now`).
    pub(crate) fn advance(&mut self, now: Instant) {
        self.due += self.period;
        if self.due < now {
            self.due = now;
        }
    }
}

/// What the loop hands its publisher after each commit.
pub(crate) enum Publish<'a> {
    /// A committed pass; its events include the native events.
    Pass { report: &'a PassReport, now_ns: u64 },
    /// The native stop begins: `attached` endpoints in `links` kernel
    /// links get up to `budget` to detach before the document reads
    /// unsettled.
    Retiring {
        attached: usize,
        links: usize,
        budget: Duration,
    },
    /// The terminal commit: the native stop's commit with the events it
    /// staged, or a scan-only zero-pass stop's diagnostic commit with no
    /// events. Both stream under a `final` pass marker with zero scan
    /// counts, so gap accounting still sums without claiming a pass.
    Stop {
        events: &'a [CallerEvent],
        now_ns: u64,
    },
}

/// The classic loop, scan or native: passes until the clock ends it (an
/// operator stop or passed deadline ends it before the first pass too:
/// without a collection control the loop gates the host and runs zero
/// passes, like a cancelled scoped startup), service ticks between them,
/// and — for the native lane — the bounded stop and its commit. The final
/// sinks are the caller's.
/// A finalized outcome keeps stopped native ownership through final sinks.
/// An unfinished completion instead returns its original phase and owners;
/// callers must match completion before extracting or dropping the driver.
#[must_use = "match the completion while retaining the original driver and coordinator"]
pub(crate) struct ClassicOutcome<L> {
    pub(crate) stopped: Option<Stopped<L>>,
    pub(crate) error: Option<anyhow::Error>,
    /// `Some` exactly when the run ended with zero completed passes by
    /// stop/deadline (not error): the finalizer emits one stderr line
    /// from it beside the staged scope gap.
    pub(crate) zero_pass: Option<ZeroPassStop>,
    /// Completion still owns work. The native owner may already be stopped;
    /// keep the original driver/coordinator through its final publication.
    pub(crate) retained: Option<RetainedClassicRun<L>>,
}

/// These states record once-only work, never inferred from a readiness flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AppliedPassPhase {
    /// Applied while the run drains: its first commit has not begun.
    NewlyApplied,
    FirstCommit,
    FirstCommitAttempted,
    FirstPublished,
    ScopedCompletionAttempted,
    /// The first commit published and finish_pass was called exactly once.
    /// It mutated this report before failing; do not invoke it again.
    ScopedCompletionFailed,
    ScopedFinished,
    /// Scoped completion and the after-cgroup hook (or its stop skip) have
    /// already run once. Only the original second publication may resume.
    ScopedReceipts,
    ScopedReceiptsAttempted,
    ReadyToEmit,
    EmissionAttempted,
    Emitted,
}

/// One call's cooperative work allowance, separate from the run's stop clock.
pub(crate) struct RetainedWorkBudget {
    pub(crate) remaining_actions: usize,
    pub(crate) deadline: Instant,
}

/// Only the actual owning driver can reconcile these states. No readiness
/// flag, retry or generic error conversion supplies that disposition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetainedBlock {
    /// The original unapplied collection still needs its owned disposition.
    Collected,
    /// Scoped completion was attempted; preserve the same mutated report.
    ScopedCompletion,
    /// A commit or publisher callback failed; its attempt cannot be replayed.
    Publication,
    /// Native stop admission was refused; keep the original native phase.
    Native,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RetainedServiceCursor {
    Poll,
    HoldNative,
    ServiceNative,
    Tick,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetainedTerminalPhase {
    ScopedStartupGap,
    ScopedStartupCommit,
    ScopedStartupCommitAttempted,
    FailureGap,
    ZeroPassGap,
    Retiring,
    RetiringAttempted,
    NativeStop,
    LaneStopped,
    FinalCommit,
    FinalCommitAttempted,
    EmitStop,
    EmitStopAttempted,
    Complete,
}

// The original capture moves once through these phases. Keep that bounded
// ownership inline rather than allocate while returning a failed operation.
#[allow(clippy::large_enum_variant)]
pub(crate) enum RetainedNative<L> {
    Live(NativeLane<L>),
    Stopping(NativeStop<L>),
    Stopped(Stopped<L>),
}

// Move the bounded original owners inline; boxing would add a fallible
// allocation and resource charge precisely on this failure handoff.
#[allow(clippy::large_enum_variant)]
pub(crate) enum RetainedPass {
    /// Publication began before any new pass. Never fabricate a collection
    /// or report just to return the existing driver/native ownership.
    BeforeCollection,
    /// A first pass still goes in once the publication before it is out, as
    /// long as the host is not stopped. Any other one is thrown away.
    Collected {
        collected: CollectedPass,
        scan_now_ns: u64,
    },
    Applied {
        report: PassReport,
        phase: AppliedPassPhase,
    },
    /// The original pass was disposed or emitted successfully. Terminal
    /// progress owns its native state and diagnostic accounting separately.
    Terminal { phase: RetainedTerminalPhase },
}

/// An unfinished completion, any existing pass and the same native owner,
/// with the loop's original stop accounting. This is not a second work
/// queue or a terminal receipt. Default synchronous drivers never
/// retain a run; only the suspending path builds one.
pub(crate) struct RetainedClassicRun<L> {
    pub(crate) pass: RetainedPass,
    pub(crate) native: Option<RetainedNative<L>>,
    pub(crate) control: Option<CollectionControl>,
    pub(crate) completed_passes: u64,
    pub(crate) discarded_collections: u64,
    pub(crate) elapsed: Duration,
    pub(crate) stop_cause: Option<ZeroPassCause>,
    pub(crate) host_stopped: bool,
    pub(crate) block: Option<RetainedBlock>,
    /// Best-effort scan diagnostic failures retain their error without
    /// changing the ordinary run-status channel (F9).
    pub(crate) terminal_callback_error: Option<anyhow::Error>,
    pub(super) loop_started_at: Instant,
    pub(super) service: RetainedServiceCursor,
    pub(super) terminal_zero_pass: Option<ZeroPassStop>,
}

// Move the bounded original owners inline; boxing would add a fallible
// allocation and resource charge precisely on this failure handoff.
#[allow(clippy::large_enum_variant)]
pub(crate) enum ClassicCompletion<L> {
    Finalized {
        stopped: Option<Stopped<L>>,
        error: Option<anyhow::Error>,
        zero_pass: Option<ZeroPassStop>,
    },
    Retained {
        run: RetainedClassicRun<L>,
        error: Option<anyhow::Error>,
    },
}

impl<L> ClassicOutcome<L> {
    /// A retained result must stay beside its original driver/coordinator.
    /// Reject malformed mixed outcomes without dropping either owner.
    #[allow(clippy::result_large_err)] // Returning the original owners is the failure contract.
    pub(crate) fn into_completion(self) -> std::result::Result<ClassicCompletion<L>, Self> {
        if self.retained.is_some() && (self.stopped.is_some() || self.zero_pass.is_some()) {
            return Err(self);
        }
        Ok(match self.retained {
            Some(run) => ClassicCompletion::Retained {
                run,
                error: self.error,
            },
            None => ClassicCompletion::Finalized {
                stopped: self.stopped,
                error: self.error,
                zero_pass: self.zero_pass,
            },
        })
    }
}

impl<L> std::fmt::Debug for ClassicOutcome<L> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClassicOutcome")
            .field("stopped", &self.stopped.is_some())
            .field("retained", &self.retained.is_some())
            .field("error", &self.error)
            .field("zero_pass", &self.zero_pass)
            .field(
                "terminal_callback_error",
                &self
                    .retained
                    .as_ref()
                    .and_then(|run| run.terminal_callback_error.as_ref()),
            )
            .finish()
    }
}

/// Select the retained native stop disposition: an error stops through the
/// error path, a lane with completed passes through completion, a scoped
/// lane through scoped cancellation, and any other sampled stop through the
/// unscoped cancellation. No selection means the stop has no admissible
/// disposition yet (N1). The loop arm and block disposal share this one rule.
pub(super) fn select_native_stop_disposition<Pin, L>(
    lane: &NativeLane<L>,
    error_is_some: bool,
    stop_cause: Option<ZeroPassCause>,
    host_stopped: bool,
) -> Option<NativeStopDisposition>
where
    L: CaptureLane<Pin>,
{
    if error_is_some {
        Some(NativeStopDisposition::Error)
    } else if lane.passes > 0 {
        Some(NativeStopDisposition::Completed)
    } else if matches!(lane.capture.scope_coverage(), CaptureScopeCoverage::Cgroup) {
        Some(NativeStopDisposition::CancelledScoped)
    } else if stop_cause.is_some() && host_stopped {
        Some(NativeStopDisposition::CancelledUnscoped)
    } else {
        None
    }
}

/// A published final commit still owes the stop emission while a native
/// owner or a zero-pass diagnostic remains.
pub(super) fn terminal_stop_due<L>(
    native: &Option<RetainedNative<L>>,
    terminal_zero_pass: &Option<ZeroPassStop>,
) -> bool {
    native.is_some() || terminal_zero_pass.is_some()
}
