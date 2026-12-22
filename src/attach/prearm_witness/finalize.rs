//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/prearm_witness.rs

use super::*;

// P2-5 finalize seam (RED stubs).

/// One walk attempt outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum WalkOutcome {
    /// Walk reached END cleanly (EAGAIN resumptions included).
    Done,
    /// Walk failure (create, read error, deadline, output): keep windows.
    Fatal(String),
}

/// Per-file finalize verdict (P-C phase 2, §6.1: clean or a reason).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FileVerdict {
    /// All conditions hold: the engine may clear the window.
    Clear,
    /// Keep today's window, for the named reason.
    Keep(KeepReason),
}

/// Why a slot keeps today's window: the §6.1 vocabulary over §8 groups 3-5.
/// Global reasons (walk, close, evidence) apply to every slot; per-slot
/// latch/torn/found apply to their slot only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeepReason {
    /// `latch_slots` has this slot's bit (§8 group 5).
    Latched,
    /// `torn_slots` has this slot's bit (§8 group 5).
    Torn,
    /// `found_slots` has this slot's bit (§8 group 5).
    Found,
    /// A scope member migrated out while active (§8 group 5).
    Migration,
    /// Departures still unresolved at close (§8 group 5).
    Pending,
    /// Kernel faults, or an unreadable close-time state (§8 groups 4-5).
    Fault,
    /// A stuck iterator or hook at close (§8 group 5).
    Stuck,
    /// Verifier recursion misses on a witness program (§8 group 4).
    Recursion,
    /// `ftrace_enabled` dropped before close (§8 group 4).
    Ftrace,
    /// Walk failure: link/iterator, read error, deadline, or END count
    /// (§8 group 3).
    Walk,
    /// The close never quiesced (§8 group 4).
    Quiesce,
    /// The witness fd's own pin changed between startup and finalize
    /// (a copy-up rewrites ctime): the slot keeps its window even when
    /// the walk was clean. `start_with` calibration failures abort with
    /// `Unavailable` before any verdict exists; only `finalize` emits
    /// this reason.
    Calibration,
}

impl KeepReason {
    /// The exact §6.1 lowercase spelling, for twin assertions.
    #[cfg(test)]
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Latched => "latched",
            Self::Torn => "torn",
            Self::Found => "found",
            Self::Migration => "migration",
            Self::Pending => "pending",
            Self::Fault => "fault",
            Self::Stuck => "stuck",
            Self::Recursion => "recursion",
            Self::Ftrace => "ftrace",
            Self::Walk => "walk",
            Self::Quiesce => "quiesce",
            Self::Calibration => "calibration",
        }
    }

    /// Every §6.1 reason, for exhaustive twin coverage.
    #[cfg(test)]
    pub(crate) fn all() -> [Self; 12] {
        [
            Self::Latched,
            Self::Torn,
            Self::Found,
            Self::Migration,
            Self::Pending,
            Self::Fault,
            Self::Stuck,
            Self::Recursion,
            Self::Ftrace,
            Self::Walk,
            Self::Quiesce,
            Self::Calibration,
        ]
    }
}

/// One finalized slot: the per-slot verdict plus the witness fd identity
/// the engine matches against the trusted pin (§6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WitnessSlot {
    pub(crate) verdict: FileVerdict,
    pub(crate) fd_dev: u64,
    pub(crate) fd_ino: u64,
    /// The witness fd's open-time pin, for the condition-4 baseline join.
    pub(crate) pin: scopekit_identity::file::change::Pin,
}

/// The driver's finalize product (§6.1): stamps plus one slot per input
/// path, in input order. The engine keys slots to objects by pin identity
/// and adds the recorded scope stamp (engine domain) per object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WitnessVerdict {
    pub(crate) active_ns: u64,
    pub(crate) scope_start_ns: Option<u64>,
    pub(crate) walk_started_ns: u64,
    pub(crate) slots: Vec<WitnessSlot>,
}

/// Quiescent-close deadline (§4.6 step 3): 1 s as busy-poll flips.
/// Each flip is one 1 ms sleep plus a state read.
pub(crate) const QUIESCE_MAX_FLIPS: u32 = 1000;

/// Backend operations for finalize (extends the start seam).
pub(crate) trait FinalizeBackend {
    type Error: std::fmt::Debug;
    /// Run one presence walk to EOF.
    fn run_walk(&mut self) -> Result<WalkOutcome, Self::Error>;
    /// Read PW_STATE.
    fn read_state(&mut self) -> Result<PwState, Self::Error>;
    /// Deactivate (active = 0).
    fn deactivate(&mut self) -> Result<(), Self::Error>;
    /// Poll busy until 0; returns true if quiesced within `max_flips` reads.
    fn settle_busy(&mut self, max_flips: u32) -> Result<bool, Self::Error>;
    /// Poll departure balance (idle and `pending_in == pending_out`);
    /// returns true if observed within `max_flips` reads. Best-effort:
    /// finalize proceeds either way and the close-time check decides.
    fn settle_balanced(&mut self, max_flips: u32) -> Result<bool, Self::Error>;
    /// Release hooks and close the object.
    fn release(&mut self) -> Result<(), Self::Error>;
    /// Verifier recursion misses for one program (0 when healthy).
    fn recursion_misses(&mut self, program: &str) -> Result<u64, Self::Error>;
}

/// Balance-drain deadline: 1 s as poll flips, mirroring
/// [`QUIESCE_MAX_FLIPS`]. Each flip is one 1 ms sleep plus a state read.
/// Entries still uncompleted after the drain are pinned or leaked-alive,
/// never slow: measured stuck entries persist past 7 s, so a longer
/// bound only delays the sound Pending verdict.
pub(crate) const BALANCE_MAX_FLIPS: u32 = 1000;

/// Poll departure balance through `read` (which reports
/// `(busy, pending_in, pending_out)` or `None` when the state could
/// not be read): true once an idle balanced read is observed, false
/// after `max_flips` misses. A missed read sleeps once, including the
/// last one; zero flips never read and report false. Read gaps are
/// misses, never errors: the close-time read still decides.
pub(crate) fn settle_balance_with(
    mut read: impl FnMut() -> Option<(u64, u64, u64)>,
    max_flips: u32,
    mut sleep: impl FnMut(),
) -> bool {
    for _ in 0..max_flips {
        if read()
            .is_some_and(|(busy, pending_in, pending_out)| busy == 0 && pending_in == pending_out)
        {
            return true;
        }
        sleep();
    }
    false
}

/// Finalize: one walk, deactivate, balance drain, settle, read,
/// release. Returns per-slot verdicts; any failure keeps windows with
/// its §8 group 3-5 reason. Ordering (walk vs attach) is the engine
/// builder's: only `finish_prearm_capture` knows each object's exact
/// attach stamp. Checks run in close order; the first failure wins for
/// every slot.
///
/// The walk runs exactly once: an abandoned walk emits no END, so a
/// second walk could never satisfy `walk_end == 1` (§8 group 3).
/// EAGAIN resumes inside the single walk (§4.5).
pub(crate) fn finalize_with<B: FinalizeBackend>(
    backend: &mut B,
    slots: usize,
    ftrace_enabled: Option<String>,
) -> Vec<FileVerdict> {
    let keep_all = |reason: KeepReason| vec![FileVerdict::Keep(reason); slots];
    let walk_ok = matches!(backend.run_walk(), Ok(WalkOutcome::Done));
    // Close ordering: deactivate, settle, read, release (always
    // release). A failed deactivate still drains the close, but the
    // state read is then untrusted: the hooks may have stayed live.
    let deactivated = backend.deactivate().is_ok();
    // Balance drain (busy-host churn): the deactivate above froze new
    // departures (their hook stays gated), while torn-completions are
    // ungated by design, so lagged completions keep landing through
    // this settle instead of freezing as PENDING. Best-effort and
    // verdict-neutral: a timeout (a genuinely pinned teardown) proceeds
    // exactly as today, and the close-time Pending check below still
    // decides. Skipped when the walk already failed or the deactivate
    // did, so a doomed close fails fast.
    if walk_ok && deactivated {
        let _ = backend.settle_balanced(BALANCE_MAX_FLIPS);
    }
    let settled = backend.settle_busy(QUIESCE_MAX_FLIPS).unwrap_or(false);
    // Single close-time read (§4.6 step 4): pending is frozen after
    // deactivate + settle, so re-reading cannot observe a change.
    let state = backend.read_state().ok();
    let _ = backend.release();
    if !walk_ok {
        return keep_all(KeepReason::Walk);
    }
    if !deactivated {
        return keep_all(KeepReason::Quiesce);
    }
    if !settled {
        return keep_all(KeepReason::Quiesce);
    }
    let state = match state {
        Some(state) => state,
        // An unreadable close-time state is a fault, not evidence.
        None => return keep_all(KeepReason::Fault),
    };
    // Global conditions (§2.5-7).
    if state.walk_end != 1 {
        return keep_all(KeepReason::Walk);
    }
    if state.faults != 0 {
        return keep_all(KeepReason::Fault);
    }
    if state.stuck != 0 {
        return keep_all(KeepReason::Stuck);
    }
    if state.pending_in != state.pending_out {
        return keep_all(KeepReason::Pending);
    }
    if state.migrations != 0 {
        return keep_all(KeepReason::Migration);
    }
    if ftrace_enabled.as_deref().map(str::trim) != Some("1") {
        return keep_all(KeepReason::Ftrace);
    }
    for program in [
        PROGRAM_UNMAP,
        PROGRAM_DEPART_EXIT,
        PROGRAM_DEPART_EXEC,
        PROGRAM_DEPART,
        PROGRAM_TORN,
        PROGRAM_MIGRATE,
        PROGRAM_WALK,
    ] {
        // Missing programs report 0 misses (not attached on this
        // kernel); an unreadable count on a loaded program is missing
        // health evidence, not a clean bill.
        if !matches!(backend.recursion_misses(program), Ok(0)) {
            return keep_all(KeepReason::Recursion);
        }
    }
    // Per-slot lattice: any bit keeps that slot. A slot with several
    // bits reports found first, then latch, then torn: a positive
    // sighting at close dominates (mprotect splits fire the unmap hook
    // via vma_prepare/complete without detaching anything, so latch can
    // be spurious while found is ground truth); a live detach dominates
    // exit-path (accounted) activity. Pinned live by the P2-7
    // mprotect-dance cell.
    (0..slots)
        .map(|slot| {
            let bit = 1u64 << slot;
            if state.found_slots & bit != 0 {
                FileVerdict::Keep(KeepReason::Found)
            } else if state.latch_slots & bit != 0 {
                FileVerdict::Keep(KeepReason::Latched)
            } else if state.torn_slots & bit != 0 {
                FileVerdict::Keep(KeepReason::Torn)
            } else {
                FileVerdict::Clear
            }
        })
        .collect()
}
