//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics/joint/machine.rs

use super::*;

/// Reborrow an acquisition handle for one more call.
pub(super) fn reborrow_acquisition<'a, 'b: 'a>(
    acquisition: &'a mut Option<&'b mut (dyn ImageAcquisition + 'b)>,
) -> Option<&'a mut (dyn ImageAcquisition + 'a)> {
    match acquisition {
        Some(handle) => Some(&mut **handle),
        None => None,
    }
}

/// Consecutive running Idle ticks an unpaid ingest-break void may yield
/// before it takes the named disposition path.
pub(crate) const MAX_UNPAID_VOID_YIELDS: u32 = 64;

/// Running quanta one lane may abandon and re-arm past per rolling
/// [`RUNNING_REARM_WINDOW`]. Each re-arm disposes one refused quantum
/// through the named exit abandon; past the bound the latch stands
/// and the lane is held, named. A rate, not a run total: a long run
/// with sparse interruptions never stops for its age, while a dense
/// storm (back-to-back re-arms) still stops. Sized from the heavy
/// soaks: the stopping runs re-armed about 4 times per minute (32
/// over eight minutes), so the window admits that pace. The bound
/// stops a lane interrupted more than 16 times a minute (those
/// re-arms landing inside one 2-minute window); a slower lane, even
/// one refusing every pass, may keep re-arming — the work stays
/// bounded and each continuation is counted and named.
pub(crate) const RUNNING_REARM_LIMIT: u32 = 32;
/// Rolling window of the running re-arm bound: at most
/// [`RUNNING_REARM_LIMIT`] re-arms per window, measured on the
/// suspend-tolerant boot clock, so "in the last 2 minutes" stays
/// true in wall time across a suspend.
pub(crate) const RUNNING_REARM_WINDOW: Duration = Duration::from_secs(120);
/// Gap subject of one abandoned running quantum the lane continued past.
pub(crate) const RUNNING_REARM_SUBJECT: &str = "semantic quantum abandoned; lane continues";

/// Why one running re-arm was refused, recorded on the machine at
/// the refusal: the stop gap names the cause instead of a bare
/// phase label, so the next soak confirms or redirects the
/// hypothesis. A re-arm never attempted (no latched disposition)
/// records nothing; a success clears the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunningRearmRefusal {
    /// Defensive: the re-arm flag is already spent, yet the
    /// current latch has the admittable shape. The refusal came
    /// from outside the audited pass: the unlinked discovery reader
    /// stops the lane without an eligibility check, so it can latch
    /// at the audit step (Auditing, or Audited with the frame held).
    /// This names that outside refusal.
    Consumed,
    /// The latched refusal is permanent, not the transient
    /// `Unavailable` a re-arm admits.
    NotTransient,
    /// A Finish (or its original) is already underway.
    FinishActive,
    /// A finish no-progress trip already stands. A running audit trip
    /// never refuses: it re-arms past the stuck frame (owner
    /// partial-not-stop), abandoning that frame's stuck session with
    /// counted named gaps while healthy sessions continue exact.
    WatchdogTripped,
    /// The Audited phase kept no frame to abandon.
    FrameMissing,
    /// The latch sits at a phase the abandon cannot dispose in
    /// full: only a refusal at the audit step (Auditing or Audited)
    /// or while staging (Staging, whose ingested quantum and
    /// prepared batch dispose exactly like the audit step's)
    /// re-arms.
    WrongPhase,
    /// The re-arm rate bound is spent. The stop gap renders
    /// this as the count sentence, not [`Self::describe`].
    BoundSpent,
    /// The boot-clock read the rate window needs failed: without
    /// a stamp the window cannot bound, so the lane stops, named
    /// for the clock rather than the spent bound.
    ClockUnread,
    /// The lane is no longer live: not live, finished,
    /// exit-retained, or its domain moved.
    LaneNotLive,
    /// The next collect cannot re-sync: a stopped adapter, or a
    /// spent frontier on a linked lane.
    CannotResync,
    /// The abandon left the unfinished publication standing.
    PublicationPending,
    /// The untaken H3 disposition at the audit step is bound to
    /// another producer pair: the slot is stuck, so the re-arm stops
    /// instead of continuing past custody it cannot take.
    H3SlotHeld,
}

impl RunningRearmRefusal {
    /// The plain user-facing clause the stop gap renders after
    /// "the lane could not continue".
    pub(crate) fn describe(self) -> &'static str {
        match self {
            Self::Consumed => "the refusal came from outside the audited pass",
            Self::NotTransient => "the refusal was permanent, not transient",
            Self::FinishActive => "the lane was already finishing",
            Self::WatchdogTripped => "a no-progress trip was already standing",
            Self::FrameMissing => "the audited pass had nothing left to abandon",
            Self::WrongPhase => "only a refusal at the audit or staging step can be continued past",
            Self::BoundSpent => "the interruption limit was already spent",
            Self::ClockUnread => "the clock could not be read",
            Self::LaneNotLive => "the lane was no longer live",
            Self::CannotResync => "the journal stream could not re-sync",
            Self::PublicationPending => "the unfinished pass was still standing after the abandon",
            Self::H3SlotHeld => {
                "the interrupted work was still held for another part of the capture"
            }
        }
    }
}

/// Total wire rows one pre-grant quantum may attempt. This doubles as
/// the collection's allocation limit (the quantum reserves exactly
/// this many row slots and refuses allocator over-reservation), so a
/// raise must stay allocation-exact for all three row Vecs or every
/// collection refuses. At 4,096 it coincides with the BEGIN table
/// (MAX_UNSETTLED_STAGED): a quantum's setup row consumes the wire
/// budget first, so the wire bound closes a full quantum before the
/// table fills. An engineering limit: it may be raised, never lowered.
pub(super) const RAW_CAPACITY: usize = 4_096;
// Wall-time bound on a pre-grant linked quantum's extension: at most
// this long from the quantum's first poll. An engineering limit: it
// may be raised, never lowered.
pub(crate) const PREGRANT_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Inputs to the pre-grant extension decision: the Collecting arm
/// precomputes each scheduling fact, and [`should_extend`] conjoins
/// them purely so unit tests pin every bound exactly.
#[derive(Clone, Copy)]
pub(super) struct PregrantExtendInputs {
    /// No grant minted yet: the quantum is still pre-grant.
    pub(super) pre_grant: bool,
    /// The lane's producers carry a journal feed.
    pub(super) journal_linked: bool,
    /// Collection failed: a failed quantum never extends.
    pub(super) failed: bool,
    /// Stop, request or Q: a request always closes.
    pub(super) requested: bool,
    /// Total wire rows attempted by this quantum.
    pub(super) attempted: usize,
    /// Pending H0 records held by this quantum.
    pub(super) pending_h0: usize,
    /// The BEGIN table is full, or a record already refused.
    pub(super) begin_table_full_or_refused: bool,
    /// An in-flight journaled START, or only count-only setup calls.
    pub(super) hold_open: bool,
    /// The wall-time bound expired (or was never stamped).
    pub(super) timed_out: bool,
}

/// Pure pre-grant close decision (R1): a pre-grant quantum on a linked
/// lane stays open while a journaled affecting START is in flight or
/// only count-only setup calls are present — within the wire
/// (RAW_CAPACITY), H0 (MAX_PENDING), BEGIN-table and wall-time bounds,
/// and never past a failed collection, a request, or Q.
pub(super) fn should_extend(inputs: PregrantExtendInputs) -> bool {
    inputs.pre_grant
        && inputs.journal_linked
        && !inputs.failed
        && !inputs.requested
        && inputs.attempted < RAW_CAPACITY
        && inputs.pending_h0 < MAX_PENDING
        && !inputs.begin_table_full_or_refused
        && inputs.hold_open
        && !inputs.timed_out
}

/// Why one pre-grant linked quantum declined extension: the first
/// failing [`should_extend`] conjunct. Diagnostic only (F4); the R2
/// decision reads these counts instead of inferring the trigger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PregrantCloseReason {
    /// The wall-time bound expired.
    Timeout,
    /// The wire-capacity bound filled.
    RawCapacity,
    /// The H0 pending bound filled.
    MaxPending,
    /// A finish Q stood in front of the quantum.
    Q,
    /// A stop or publication request stood in front of it.
    Request,
    /// The collection failed audit (malformed, discarded, counter or
    /// fault): the quantum lost custody of a clean stream.
    Custody,
    /// The BEGIN table filled, or a record already refused.
    BeginTable,
    /// No hold stood: the END arrived or nothing journaled was open.
    NoHold,
}

/// Diagnostic close-reason counts for pre-grant linked quanta.
/// Increments are the only production effect.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PregrantCloseCounts {
    pub(crate) timeout: u64,
    pub(crate) raw_capacity: u64,
    pub(crate) max_pending: u64,
    pub(crate) q: u64,
    pub(crate) request: u64,
    pub(crate) custody: u64,
    pub(crate) begin_table: u64,
    pub(crate) no_hold: u64,
}

/// The first failing [`should_extend`] conjunct for a pre-grant
/// linked quantum that declined extension, `None` when it would
/// extend. Callers gate on pre-grant + linked; `q_present` splits a
/// request into Q vs demand.
pub(super) fn pregrant_close_reason(
    inputs: PregrantExtendInputs,
    q_present: bool,
) -> Option<PregrantCloseReason> {
    if should_extend(inputs) {
        return None;
    }
    Some(if inputs.failed {
        PregrantCloseReason::Custody
    } else if inputs.requested {
        if q_present {
            PregrantCloseReason::Q
        } else {
            PregrantCloseReason::Request
        }
    } else if inputs.attempted >= RAW_CAPACITY {
        PregrantCloseReason::RawCapacity
    } else if inputs.pending_h0 >= MAX_PENDING {
        PregrantCloseReason::MaxPending
    } else if inputs.begin_table_full_or_refused {
        PregrantCloseReason::BeginTable
    } else if !inputs.hold_open {
        PregrantCloseReason::NoHold
    } else {
        debug_assert!(inputs.timed_out, "a declined extension names its cause");
        PregrantCloseReason::Timeout
    })
}
// The actual shared binder selects at most four caller/provider pairs. Its
// no-call receipts join the same original H0 report, never a second stage.
pub(super) const REFRESHES_PER_BIND: usize = 4;
// Consecutive true no-job stalls before the guard expires the stuck
// waiters as unobserved and publishes with the joined outcomes kept.
// A pass counts only when it appends no outcome or receipt AND attempts
// no scan for an awaited key AND no job for an awaited key has a future
// deadline AND no retained hold is inside its horizon. Refused-scan
// passes never count: a scan attempted (even if refused), a future
// deadline, a hold inside its horizon, or any appended outcome or
// receipt resets the count, so honest slow drains and deadline waits
// can never trip it.
pub(super) const H0_NO_PROGRESS_BOUND: u32 = 16;

// Wall-time bound on a consecutive no-progress Audited stall inside one
// Joint Finish: polls that spend no budget action and publish nothing.
// The stall clock starts at the first consecutive stall; any spending,
// publication or non-finish visit resets it, and reaching the bound
// records a named gap and refuses, so a wedged finish ends finitely
// through the disposition hold instead of polling Pending forever.
// Calibrated to the retained 600-poll horizon: the retained stop wait
// paces every poll to 10 ms, so 600 polls is about 6 s there. Unlike a
// poll count, the wall-time horizon is the same on the retained wait
// and the promotion-winding tick path (whose unpaced polls would
// otherwise trip the same count far sooner). Matches the cells'
// established wedge threshold; legitimate stalls are handfuls of polls
// over milliseconds.
pub(crate) const JOINT_FINISH_NO_PROGRESS_TIMEOUT: Duration =
    Duration::from_millis(10 * (JOINT_FINISH_NO_PROGRESS_LIMIT as u64));

// Wall-time backstop for the driver's Joint Finish settle loop: twice
// the machine's Audited no-progress timeout plus a margin, so a
// consecutively stalled finish always trips the machine's correctly
// named bound first (the next settle step then abandons via the latch)
// and the settle bound only fires on finishes that keep making
// progress yet never complete. The settle measures total time, never
// progress, so its gap is worded as total time with its own cause.
pub(crate) const JOINT_FINISH_SETTLE_TIMEOUT: Duration =
    Duration::from_millis(10 * (JOINT_FINISH_NO_PROGRESS_LIMIT as u64) * 2 + 1000);

#[cfg(test)]
thread_local! {
    pub(super) static SCRIPTED_FINISH_COMPLETES_POSED_FOR_TEST: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// Make this thread's publishing scripted finish polls complete a
/// posed coordinator publication (test only).
#[cfg(test)]
pub(crate) fn scripted_finish_completes_posed_for_test(on: bool) {
    SCRIPTED_FINISH_COMPLETES_POSED_FOR_TEST.with(|cell| cell.set(on));
}

/// Named saturation gap: staging stopped at the queue bounds with the
/// ring still holding records. The ring keeps the rest and kernel ring
/// loss counts any overflow; the repeats count how many services
/// observed saturation. Recorded by the service step.
pub(crate) const EVENTS_STAGE_SATURATED_SUBJECT: &str = "joint events staging saturated";
/// Named saturation gap, reason half of [`EVENTS_STAGE_SATURATED_SUBJECT`].
pub(crate) const EVENTS_STAGE_SATURATED_REASON: &str = "the staged events queue is full while the kernel ring still holds records; the ring keeps the rest and kernel ring loss counts any overflow";
