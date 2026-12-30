//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
pub(crate) use crate::events::DiscoveryItem;
use crate::run::OwnedChild;
use crate::{
    attach,
    discovery::engine::{
        DISCOVERY_HELD_CAP, DeferredDiscoveryItem, DiscoveryCapacityBlocked, Engine, EngineSession,
        IncompleteTerminalDrain, OwnedProviders, TerminalBatch,
    },
};
use p11scope_ebpf_common::{
    COALESCED_NO_HELPER_RC, DISCOVERY_STATUS_COALESCED_NO_HELPER, DiscoveryRecord,
};
use std::collections::BTreeMap;
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

mod cell;
mod coordinator_accounting;
mod coordinator_arm;
mod coordinator_failure;
mod coordinator_received;
mod coordinator_sampling;
mod coordinator_service;
mod diagnostics;
mod hook_clock;
mod pause_io;
mod release;
mod renewed_stops;
mod retirement;
mod session_io;
mod states;
mod task_states;
pub(crate) use self::cell::*;
use self::coordinator_sampling::*;
pub(crate) use self::diagnostics::*;
pub(crate) use self::hook_clock::*;
pub(crate) use self::pause_io::*;
use self::renewed_stops::RenewedStops;
use self::retirement::*;
pub(crate) use self::session_io::*;
pub(crate) use self::states::*;
pub(crate) use self::task_states::*;

#[cfg(test)]
mod cycle_deadline;
#[cfg(test)]
use cycle_deadline::record;

/// The fixed causal deadline: a stop's cycle must finish within this long of
/// its hook. Crate-visible so the run loop's gate tests measure against it.
pub(crate) const CYCLE_NS: u64 = 500_000_000;
const SAMPLE_NS: u64 = 1_000_000;
/// Upper bound on the first sample's settling re-samples: one per sample
/// interval of a cycle. The cycle deadline normally ends it first.
const MAX_SETTLE_SAMPLES: u64 = CYCLE_NS / SAMPLE_NS;
/// Stops in a row that may show no new provider before the chain ends (GT-4).
/// A confirmed stop installs a successor while the child is still stopped, so
/// the owned child's next pause-eligible event (a loader hit, a
/// `C_GetFunctionList` / `C_GetInterface` return) is stopped too and its
/// discovery is applied before the child runs on.
///
/// A stop that shows a provider file or a function table the run had not seen
/// gives the whole budget back. p11-kit's proxy loads every configured module
/// inside one getter call, at about three stops each, and only the return of
/// that call hands out the table the program uses next: a fixed total would be
/// gone before it, however large. What the run has seen is a highest count
/// that never falls while one program runs, so a child that loads ordinary
/// libraries, loads and unloads one provider or calls a getter again and again
/// still runs unpaused after sixteen stops until the next frame re-arms. A
/// child that always shows something new comes to the end of `RenewedStops`.
/// Either end is reported as a gap when tables may still be unpublished
/// (`PauseIo::note_unpaused_publication`).
pub(crate) const MAX_SUCCESSORS_PER_ARM: u8 = 16;
/// Consecutive engine-incomplete re-arms before the chain retires with a
/// counted named gap. The run continues (never-stop); only the pause chain
/// ends, loudly, instead of re-arming once per loader hit without bound.
const MAX_CONSECUTIVE_ENGINE_INCOMPLETE: u32 = 3;
/// Consecutive live-child release failures before the arm-failure retry
/// debt escalates to a lifecycle error: the capture ends and settles
/// instead of leaving a possibly-stopped child with no bound in time.
/// The parent-death `SIGCONT` arm resumes the child when the observer
/// exits. Matches the engine-incomplete cap: small, fixed, and counted
/// from the first unproven release (initial attempt plus retries).
const MAX_RELEASE_FAILURES: u32 = 3;
const MSG_RELEASE_FAILED_REPEATEDLY: &str =
    "owned child release failed repeatedly; ending the capture so the child is not left stopped";
const MSG_UNPAUSED_PUBLICATION: &str = "the owned pause chain ended before all function tables of the providers were published; calls before their probes attach may be unobserved";
/// The owner's own right to arm, disarm and resume (see [`PauseAuthority`]).
const AUTHORITY: PauseAuthority = PauseAuthority::new();
const MAX_FAILURE_ITEMS: usize = 128;
const MSG_ARM_FAILED: &str = "owned child generation changed before pause arm";
const MSG_POST_RELEASE_REVALIDATION_INCOMPLETE: &str =
    "post-release loader revalidation did not close required discovery";
const MSG_PAUSE_HELPER_REJECTED: &str = "pause helper rejected SIGSTOP";
const MSG_NESTED_DEADLINE_BEFORE: &str = "deadline crossed before nested discovery dequeue";
const MSG_NESTED_DEADLINE_AFTER: &str = "deadline crossed after nested discovery dequeue";
const MSG_DEADLINE_BEFORE_DEQUEUE: &str = "deadline crossed before discovery dequeue";
const MSG_DEADLINE_AFTER_DEQUEUE: &str = "deadline crossed after discovery dequeue";
const MSG_PAUSE_CONFIRMATION_DEADLINE: &str = "pause confirmation deadline crossed";
const MSG_PAUSE_RESUME_DEADLINE: &str = "pause resume observation deadline crossed";
const MSG_PAUSE_CAUSAL_DEADLINE: &str = "pause causal deadline crossed";
const MSG_COALESCED_RECORD_DEADLINE: &str = "coalesced record crossed winner deadline";
const MSG_UNSERVICED_AT_CLEANUP: &str = "the capture ended before a pause cycle serviced its stop";
const MSG_TASK_SET_CHANGED: &str = "task set changed or was not entirely stopped";

/// One source of truth for the policy: the coordinator uses the exact type the
/// CLI parses, so a spelling can never mean one thing at the command line and
/// another here. Re-used, not re-exported: `discovery::pause` stays
/// crate-private.
pub(crate) use crate::cli::PausePolicy;

pub(crate) struct PauseCoordinator {
    policy: PausePolicy,
    pid: u32,
    generation: u64,
    expected_tasks: BTreeMap<u32, u8>,
    /// Kernel start time (boot-relative ticks) of each expected task: thread
    /// identity is the (tid, start time) pair, so a reused tid never passes
    /// as the thread the preflight saw.
    expected_starts: BTreeMap<u32, u64>,
    counters: PauseCounters,
    /// Why the pause did not hold, once a failed cycle records one.
    /// `None` unless a lifecycle failure ended the run; rendered as
    /// `evidence.pause_refused`.
    refused: Option<PauseRefusal>,
    epoch: PauseEpoch,
    armed: bool,
    /// Monotonic clock read immediately *before* the exchange that installed
    /// the live authorization, so it is a lower bound on when the kernel could
    /// first see it. `None` when no arm recorded one, which keeps every record
    /// a candidate.
    armed_at_ns: Option<u64>,
    /// First arm's `armed_at_ns` snapshot: the hold's start bound. Never
    /// overwritten by successor installs, which only move the live arm.
    hold_start_ns: Option<u64>,
    /// A first arm already ran: the start snapshot is first-arm-only, so a
    /// re-arm after a clockless first arm cannot smuggle in a later bound.
    hold_armed_once: bool,
    /// Latest stopped-sample instant of the first epoch, frozen at the
    /// first completing resume; later cycles never move it, and the
    /// accessor publishes it only once frozen.
    hold_end_ns: Option<u64>,
    /// Sticky pre-freeze gap latch (fail-closed): any unproven break
    /// before the first resume voids the from-start claim.
    hold_void: bool,
    /// The first pause cycle completed its resume: the hold is frozen.
    hold_frozen: bool,
    rearming_enabled: bool,
    may_be_stopped: bool,
    attempt_open: bool,
    /// A cleanup discovered an unserviced stop (it opened the attempt) that
    /// no successful cleanup has classified yet. Survives a failed cleanup;
    /// the first successful cleanup after discovery applies it, so the retry
    /// does not lose the classification to the attempt-open transition.
    unserviced_stop_pending: bool,
    ring_loss_baseline: u64,
    active_deadline: Option<u64>,
    failure_deadline: Option<u64>,
    failure_items: usize,
    pending_records: Vec<DiscoveryRecord>,
    unvalidated_records: u64,
    terminal_batch: Option<TerminalBatch>,
    /// The engine refused its terminal batch, which ended the pause.
    hand_back_refused: bool,
    pending_diagnostic: Option<PauseDiagnostic>,
    diagnostic_annotated: bool,
    /// Consecutive engine-incomplete cycles. Reset on every confirmed
    /// cycle and on every non-incomplete failure, so "consecutive" stays
    /// literal; reaching the cap retires the chain with a counted named
    /// gap instead of re-arming again.
    consecutive_engine_incomplete: u32,
    /// Engine-incomplete cap retirements this run. Each is one counted
    /// partial with a named retirement line, surfaced in JSON as
    /// `evidence.pause_engine_incomplete_retirements`.
    engine_incomplete_retirements: u64,
    /// Per-kind partial-diagnostic emission counts this run. Stderr
    /// shows each kind once (first occurrence); the retirement count
    /// above is what JSON consumers read.
    diagnostic_emit_counts: BTreeMap<PauseDiagnostic, u64>,
    /// Successors this arm may still install (`MAX_SUCCESSORS_PER_ARM`).
    successors_left: u8,
    /// The most provider files and tables of the child's present program known
    /// at any stop.
    providers_seen: OwnedProviders,
    /// Successors this arm may install without a renewal.
    unrenewed_left: u8,
    renewed: RenewedStops,
    cleaning: bool,
    cleaned: bool,
    /// An arm-failure disarm is still unproven: the kernel may hold a
    /// key nobody services, so every disabled pass retries the removal
    /// and releases any stop that landed on it.
    disarm_owed: bool,
    /// An arm-failure release is still unproven: a `SIGCONT` after a
    /// failed arm failed while the owned child lived (or its liveness
    /// was unreadable), so every disabled pass retries the release
    /// while the child lives. A release the child never needed (it
    /// was already gone) owes nothing and files nothing.
    release_owed: bool,
    /// Consecutive live-or-doubted release failures, from the first
    /// unproven release (initial attempt plus disabled-pass retries).
    /// A proven release or a proven-gone child resets it; reaching
    /// `MAX_RELEASE_FAILURES` escalates to a lifecycle error.
    release_failures: u32,
    /// A pause key was issued to the kernel at least once (an `arm`
    /// write succeeded, even if its readback failed). Before the first
    /// issuance the session's map holds no key by construction, so a
    /// failed first arm owes no disarm read; after it, doubt reads.
    key_issued: bool,
    /// Our own removal is why the key is absent; until the next arm that is
    /// no sign of a hook's win.
    key_withdrawn: bool,
    /// The right to stop the child: dropping it removes a key left behind.
    cell: HeldCell,
}

enum TimedDequeueError {
    Deadline(String),
    Failure(String),
}

impl TimedDequeueError {
    fn lifecycle(&self) -> bool {
        matches!(self, Self::Failure(_))
    }

    fn cause(&self) -> PauseDiagnostic {
        match self {
            Self::Deadline(_) => PauseDiagnostic::LaterPauseBoundary,
            Self::Failure(_) => PauseDiagnostic::other(PauseOtherReason::DequeueFailed),
        }
    }

    fn message(self) -> String {
        match self {
            Self::Deadline(message) | Self::Failure(message) => message,
        }
    }
}

fn clamp_deadline(slot: &mut Option<u64>, candidate: u64) -> u64 {
    let deadline = slot.map_or(candidate, |existing| existing.min(candidate));
    *slot = Some(deadline);
    deadline
}

/// Test-only hook for the SIGINT-during-hold cell: when armed, the first
/// proven hold raises SIGINT to the test process — the real signal through
/// the production stop flag, like `raise_sigint_on_activation` — so the
/// next cancellation check observes an operator stop during the hold.
/// One-shot: the raise disarms it. Inert unless a cell arms it.
#[cfg(test)]
static TEST_SIGINT_WHILE_HELD: AtomicBool = AtomicBool::new(false);

/// Holds a loader hook's attach until the child has loaded its library, when
/// a test asked for that order.
#[cfg(test)]
pub(crate) fn outlast_load_for_test() {
    cell::race::outlast_load();
}

/// Arms the one-shot SIGINT-while-held hook (the cell's guard disarms it).
#[cfg(test)]
pub(crate) fn arm_test_sigint_while_held() {
    TEST_SIGINT_WHILE_HELD.store(true, Ordering::SeqCst);
}

/// Disarms the hook without firing.
#[cfg(test)]
pub(crate) fn disarm_test_sigint_while_held() {
    TEST_SIGINT_WHILE_HELD.store(false, Ordering::SeqCst);
}

/// Fires the armed hook once: a real SIGINT to this process, caught by the
/// run under test's own stop-flag handler.
#[cfg(test)]
fn raise_test_sigint_while_held() {
    if TEST_SIGINT_WHILE_HELD.swap(false, Ordering::SeqCst) {
        // SAFETY: raising SIGINT to self; the cell arms this only around a
        // `run_owned` that installed its stop-flag handler first.
        unsafe {
            libc::raise(libc::SIGINT);
        }
    }
}

impl PauseCoordinator {
    pub(crate) fn preflight(
        policy: PausePolicy,
        child: &OwnedChild,
        io: &mut impl PauseIo,
    ) -> Result<Self, PauseError> {
        if policy == PausePolicy::Never {
            return Ok(Self::new(
                policy,
                child.pid(),
                child.generation().get(),
                BTreeMap::new(),
            ));
        }
        child
            .pin()
            .probe_signal_authority()
            .map_err(|error| Self::policy_error(policy, error, true))?;
        let samples = io
            .task_samples(child.pid())
            .map_err(|error| Self::policy_error(policy, error, true))?;
        let expected_tasks: BTreeMap<u32, u8> = samples
            .iter()
            .map(|(tid, sample)| (*tid, sample.state))
            .collect();
        if expected_tasks.is_empty() || !child.pin().still_the_same() {
            return Err(Self::policy_error(
                policy,
                "owned child generation changed during pause preflight",
                true,
            ));
        }
        let mut coordinator = Self::new(
            policy,
            child.pid(),
            child.generation().get(),
            expected_tasks,
        );
        let tids: Vec<u32> = coordinator.expected_tasks.keys().copied().collect();
        for tid in tids {
            let Some(start) = samples.get(&tid).and_then(|sample| sample.start) else {
                return Err(Self::policy_error(
                    policy,
                    format!("cannot read task {tid} start time during pause preflight"),
                    true,
                ));
            };
            coordinator.expected_starts.insert(tid, start);
        }
        Ok(coordinator)
    }

    /// An `auto` preflight that could not even start degrades to this
    /// instead of failing the child: one counted partial attempt, arming
    /// disabled, no hold. The lattice reads `partial`, so the run reports
    /// `PARTIAL` with the named pause cause while the child runs free.
    /// `always` never takes this path: it refuses.
    pub(crate) fn degraded_auto(pid: u32, generation: u64) -> Self {
        let mut degraded = Self::new(PausePolicy::Auto, pid, generation, BTreeMap::new());
        degraded.rearming_enabled = false;
        degraded.counters.attempts = 1;
        degraded.counters.partial = 1;
        degraded.hold_void = true;
        debug_assert!(degraded.counters.valid());
        degraded
    }

    fn new(
        policy: PausePolicy,
        pid: u32,
        generation: u64,
        expected_tasks: BTreeMap<u32, u8>,
    ) -> Self {
        Self {
            policy,
            pid,
            generation,
            expected_tasks,
            expected_starts: BTreeMap::new(),
            counters: PauseCounters::default(),
            refused: None,
            epoch: PauseEpoch::default(),
            armed: false,
            armed_at_ns: None,
            hold_start_ns: None,
            hold_armed_once: false,
            hold_end_ns: None,
            hold_void: false,
            hold_frozen: false,
            rearming_enabled: policy != PausePolicy::Never,
            may_be_stopped: false,
            attempt_open: false,
            unserviced_stop_pending: false,
            ring_loss_baseline: 0,
            active_deadline: None,
            failure_deadline: None,
            failure_items: 0,
            pending_records: Vec::new(),
            unvalidated_records: 0,
            terminal_batch: None,
            hand_back_refused: false,
            pending_diagnostic: None,
            diagnostic_annotated: false,
            consecutive_engine_incomplete: 0,
            engine_incomplete_retirements: 0,
            diagnostic_emit_counts: BTreeMap::new(),
            successors_left: MAX_SUCCESSORS_PER_ARM,
            providers_seen: OwnedProviders::default(),
            unrenewed_left: MAX_SUCCESSORS_PER_ARM,
            renewed: RenewedStops::default(),
            cleaning: false,
            cleaned: false,
            disarm_owed: false,
            release_owed: false,
            release_failures: 0,
            key_issued: false,
            key_withdrawn: false,
            cell: HeldCell::default(),
        }
    }

    #[cfg(test)]
    fn for_test(
        policy: PausePolicy,
        pid: u32,
        generation: u64,
        expected_tasks: BTreeMap<u32, u8>,
    ) -> Self {
        let mut coordinator = Self::new(policy, pid, generation, expected_tasks);
        // The scripted seam dates every unscripted task at tick zero, so the
        // default baseline matches it; birth-dating tests overwrite this.
        coordinator.expected_starts = coordinator
            .expected_tasks
            .keys()
            .map(|tid| (*tid, 0))
            .collect();
        coordinator
    }

    #[cfg(test)]
    pub(crate) fn hold_for_test(&mut self, cell: HeldCell) {
        self.cell = cell;
    }

    #[cfg(test)]
    fn arm_for_test(&mut self) {
        self.armed = true;
    }
}

pub(crate) struct TimedItem {
    before_ns: u64,
    after_ns: u64,
    item: DiscoveryItem,
    terminal_batch: Option<TerminalBatch>,
}

#[cfg(test)]
impl TimedItem {
    /// A received discovery record stamped at `at_ns`, for seam tests that
    /// script the pause I/O (post-release revalidation deferrals).
    pub(crate) fn record_for_test(record: DiscoveryRecord, at_ns: u64) -> Self {
        Self {
            before_ns: at_ns,
            after_ns: at_ns,
            item: DiscoveryItem::Record(record),
            terminal_batch: None,
        }
    }
}

fn exact_pid(record: &DiscoveryRecord) -> u32 {
    (record.pid_tgid >> 32) as u32
}

fn cycle_deadline(hook_ns: u64) -> Result<u64, String> {
    hook_ns
        .checked_add(CYCLE_NS)
        .ok_or_else(|| "pause deadline overflow".into())
}

/// Why a received record fails its causal validation. Typed so the
/// partial names its cause without matching message text.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ReceiveError {
    ReversedClocks,
    CausalDeadline,
    FutureRecord,
}

impl ReceiveError {
    fn cause(&self) -> PauseDiagnostic {
        match self {
            Self::ReversedClocks | Self::FutureRecord => {
                PauseDiagnostic::other(PauseOtherReason::RecordClockInvalid)
            }
            Self::CausalDeadline => PauseDiagnostic::LaterPauseBoundary,
        }
    }

    fn message(self) -> String {
        match self {
            Self::ReversedClocks => "monotonic dequeue clocks were reversed".into(),
            Self::CausalDeadline => MSG_PAUSE_CAUSAL_DEADLINE.into(),
            Self::FutureRecord => "pause record timestamp is in the future".into(),
        }
    }
}

fn validate_received(
    received: &TimedItem,
    record_ns: u64,
    deadline: u64,
) -> Result<(), ReceiveError> {
    if received.after_ns < received.before_ns {
        return Err(ReceiveError::ReversedClocks);
    }
    if received.before_ns > deadline || received.after_ns > deadline || record_ns > deadline {
        return Err(ReceiveError::CausalDeadline);
    }
    if record_ns > received.after_ns {
        return Err(ReceiveError::FutureRecord);
    }
    Ok(())
}

#[cfg(test)]
#[path = "pause/tests.rs"]
mod tests;
