//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal.rs

use super::*;

mod expiry;
mod marks;
mod refusals;

owned_state! {
    /// Which images are tainted, why, and when a quarantine ends.
    pub(super) struct Taint {
        /// Individually retained taints, capped at the sighting bound (the
        /// same image population). Past the cap, `taint_overflow` latches
        /// and every untracked image counts as tainted — the conservative
        /// bounded fallback: no per-image retention, no silent admission.
        tainted_images: Tracked<BTreeSet<(u64, u64)>>,
        /// Taint evidence per retained tainted image: `Some(ordinal)` when
        /// every contradiction evidences explicitly voided history (a
        /// void-wiped invocation's ordinal — re-presented voided records
        /// contradicting retained floors), `None` once any contradiction
        /// evidences unknown effects (a genuine inconsistency, an
        /// unaccounted abandonment, disposed raw content). A `Some` taint
        /// lifts for fresh births at/above the void fence covering it; a
        /// `None` taint never lifts by fence (the TTL quarantine still
        /// expires it after 16 passes). Same cap as the taint set;
        /// entries leave with their taint.
        taint_evidence: Tracked<BTreeMap<(u64, u64), Option<u64>>>,
        taint_overflow: Tracked<bool>,
        /// Taint-overflow key marks still owed: images whose taint
        /// overflowed the retained set, each with its resume cursor
        /// into its per-image key list. The irreversible refusal
        /// (overflow latch plus dropped sighting) publishes at enqueue;
        /// the per-key marks land through the bounded drain, one unit
        /// per key, so one credit never marks a whole image at once.
        /// Bounded by the keyed images; an overflowed image admits no
        /// new keys, so cursors never invalidate.
        taint_overflow_pending: BTreeMap<(u64, u64), usize>,
        /// Resume cursor for the overflow drain: the image completed
        /// last (`None` restarts at the first pending image, wrapping
        /// past newly enqueued predecessors).
        taint_overflow_after: Option<(u64, u64)>,
        /// Quarantine expiry index: one `(stamp + TTL, image)` row per
        /// retained stamped taint, moved on every restamp. Discovery pops
        /// only due rows (one unit each), so a pass with nothing due
        /// spends nothing and no live quarantine is ever re-examined.
        taint_expiry: BTreeSet<(u64, (u64, u64))>,
        /// Images a restamp took out of the drain (their fresh
        /// quarantine has not expired), with the tainted-era claims
        /// their interrupted prune already dropped. They stay
        /// sweep-owned (blocked, never lifted: the record is owed) and
        /// rejoin the drain when their new expiry row comes due, so a
        /// restamped image never holds the drain for other expiries.
        sweep_carried: BTreeMap<(u64, u64), usize>,
        /// Expired images awaiting their bounded sweep (fix3 B2): the
        /// prune cursors below walk the claim store once for all of
        /// them, then each finalizes (purge, unblock, record). An image
        /// stays blocked until its sweep finishes.
        sweep_pending: BTreeMap<(u64, u64), SweepPendingTaint>,
        /// Claim-prune cursor (fix3 B2): the last identity fully
        /// examined, plus the last claimant key finished within the
        /// current identity. A deque that exhausts the slice resumes
        /// from its front (keeps are idempotent, drops already
        /// counted), so no positional claim cursor can go stale under
        /// concurrent file/consume.
        sweep_claims_after: Option<CallIdentity>,
        sweep_claim_key_after: Option<JournalDomainKey>,
        /// Whether the prune cycle completed for the current pending
        /// set (fix3 B2): finalize runs only past this.
        sweep_prune_done: bool,
        /// Absence-purge cursor (fix3 B2): the last derived-absence
        /// key removed for the image currently finalizing.
        sweep_purge_after: Option<((u64, u64), JournalNativeKey)>,
        /// Shed-only taint provenance (JK-19b): tainted images whose only
        /// cause is a shed refusal, hence eligible to lift on timely
        /// binding. Any non-shed taint promotes the image to permanent by
        /// removing it here — including re-taints before the early
        /// return — so a genuine contradiction during grace is never
        /// cleared by the lift. Terminals expected-absent because of
        /// taint never reach `taint_image`, so a bursting shed-tainted
        /// image's own later ENDs do not promote. A lifted image leaves
        /// this set; a later fresh shed re-enters it. Capped at the
        /// sighting bound; past it the taint lands but never lifts (fail
        /// closed).
        shed_only_taints: BTreeSet<(u64, u64)>,
        /// Pass (`fallback_pass`) of each retained tainted image's last
        /// taint: the TTL quarantine clock. Restamped on every taint
        /// (even an already-tainted image's: fresh contradictions
        /// refresh the quarantine). Entries leave with their taint.
        taint_passes: BTreeMap<(u64, u64), u64>,
        /// Last taint cause per retained tainted image, for the typed
        /// expiry row. Entries leave with their taint.
        taint_causes: BTreeMap<(u64, u64), TaintCause>,
        /// Terminals expected-absent because the journal deliberately
        /// released their BEGIN (JK-19b): (image, native key) pairs whose
        /// BEGIN was refused-due-to-taint, dropped by a taint, disposed
        /// as an unclaimable original, or wiped by a void — each with
        /// the released call's function ordinal. Their terminal keeps the
        /// Contradiction disposition and telemetry, but it is the release
        /// working as intended — a bursting shed-tainted image's own later
        /// ENDs — not new evidence, so it never promotes to a permanent
        /// taint. Consumed on arrival: a second terminal for one key is
        /// genuinely duplicative and promotes. Image-scoped, so one
        /// image's refused keys never excuse another image's unmatched
        /// terminal. The stored function lets a shed-taint lift purge
        /// state-changing absences (their terminals must still taint)
        /// and lets an untainted arrival require an effect-neutral call
        /// with a clean return. Capped at the open-table bound (the same
        /// key population); past the cap new keys are not recorded and
        /// their terminals promote (fail closed).
        derived_absent: BTreeMap<((u64, u64), JournalNativeKey), u32>,
        /// Shed-taints lifted by timely binding (JK-19b): images whose
        /// pre-bind sheds stay first-observed / not attributed, eligible
        /// for the Exec-to-attach birth fallback. Capped like the taint
        /// set; past the cap the taint stays (fail closed). Only
        /// `untaint_shed_image` inserts.
        lifted_images: BTreeSet<(u64, u64)>,
    }
}

impl Taint {
    /// The individually retained taints.
    pub(super) fn tainted_images(&self) -> &Tracked<BTreeSet<(u64, u64)>> {
        &self.tainted_images
    }

    pub(super) fn evidence(&self) -> &Tracked<BTreeMap<(u64, u64), Option<u64>>> {
        &self.taint_evidence
    }

    /// Latched once a taint could not be retained.
    pub(super) fn overflow(&self) -> &Tracked<bool> {
        &self.taint_overflow
    }

    pub(super) fn derived_absent(&self) -> &BTreeMap<((u64, u64), JournalNativeKey), u32> {
        &self.derived_absent
    }

    pub(super) fn new() -> Self {
        Self {
            tainted_images: Tracked::new(BTreeSet::new()),
            taint_evidence: Tracked::new(BTreeMap::new()),
            taint_overflow: Tracked::new(false),
            taint_overflow_pending: BTreeMap::new(),
            taint_overflow_after: None,
            taint_expiry: BTreeSet::new(),
            sweep_carried: BTreeMap::new(),
            sweep_pending: BTreeMap::new(),
            sweep_claims_after: None,
            sweep_claim_key_after: None,
            sweep_prune_done: false,
            sweep_purge_after: None,
            shed_only_taints: BTreeSet::new(),
            taint_passes: BTreeMap::new(),
            taint_causes: BTreeMap::new(),
            derived_absent: BTreeMap::new(),
            lifted_images: BTreeSet::new(),
        }
    }
}

/// Why one image was tainted: an ingest contradiction, a
/// negative-only invalidation, a sighting failure, an
/// other-caller refusal, or a seal-time claim gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TaintCause {
    Contradiction(JournalContradiction),
    NegativeOnlyInvalidated,
    SightingFailure,
    OtherCallerRefused,
    ClaimAmbiguity,
    ClaimUnmatched,
    UnclaimedInvalidation,
}

impl TaintCause {
    /// Frozen snake_case name for diagnostics.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Contradiction(kind) => kind.label(),
            Self::NegativeOnlyInvalidated => "negative_only_invalidated",
            Self::SightingFailure => "sighting_failure",
            Self::OtherCallerRefused => "other_caller_refused",
            Self::ClaimAmbiguity => "claim_ambiguity",
            Self::ClaimUnmatched => "claim_unmatched",
            Self::UnclaimedInvalidation => "unclaimed_invalidation",
        }
    }
}

/// Diagnostic-only ingest-taint telemetry: contradiction counts by
/// kind plus the first taint's cause. Global counts and one frozen
/// label only — no image identities; disclosed beside the stop
/// line while stage timings are requested, never a contract.
#[derive(Debug, Clone, Copy)]
pub(crate) struct JournalContradictionDiagnosis {
    pub(crate) duplicate_begin: u64,
    pub(crate) terminal_before_begin: u64,
    pub(crate) duplicate_terminal: u64,
    pub(crate) sequence_regression: u64,
    pub(crate) no_end_completed: u64,
    pub(crate) end_begin_mismatch: u64,
    pub(crate) call_and_end: u64,
    pub(crate) ambiguous_return: u64,
    pub(crate) floor_exhausted: u64,
    pub(crate) refused_overflow: u64,
    pub(crate) unclosed_endpoint: u64,
    pub(crate) negative_only_invalidated: u64,
    pub(crate) sighting_failure: u64,
    pub(crate) other_caller_refused: u64,
    pub(crate) claim_ambiguity: u64,
    pub(crate) claim_unmatched: u64,
    pub(crate) unclaimed_invalidation: u64,
    /// Total contradiction events, including re-taints of one image.
    pub(crate) events: u64,
    pub(crate) first_cause: &'static str,
}

impl Default for JournalContradictionDiagnosis {
    fn default() -> Self {
        Self {
            duplicate_begin: 0,
            terminal_before_begin: 0,
            duplicate_terminal: 0,
            sequence_regression: 0,
            no_end_completed: 0,
            end_begin_mismatch: 0,
            call_and_end: 0,
            ambiguous_return: 0,
            floor_exhausted: 0,
            refused_overflow: 0,
            unclosed_endpoint: 0,
            negative_only_invalidated: 0,
            sighting_failure: 0,
            other_caller_refused: 0,
            claim_ambiguity: 0,
            claim_unmatched: 0,
            unclaimed_invalidation: 0,
            events: 0,
            first_cause: "none",
        }
    }
}

impl JournalContradictionDiagnosis {
    pub(crate) fn note(&mut self, cause: TaintCause) {
        self.events = self.events.saturating_add(1);
        if self.first_cause == "none" {
            self.first_cause = cause.label();
        }
        match cause {
            TaintCause::Contradiction(JournalContradiction::DuplicateBegin) => {
                self.duplicate_begin = self.duplicate_begin.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::TerminalBeforeBegin) => {
                self.terminal_before_begin = self.terminal_before_begin.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::DuplicateTerminal) => {
                self.duplicate_terminal = self.duplicate_terminal.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::SequenceRegression) => {
                self.sequence_regression = self.sequence_regression.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::NoEndCompleted) => {
                self.no_end_completed = self.no_end_completed.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::EndBeginMismatch) => {
                self.end_begin_mismatch = self.end_begin_mismatch.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::CallAndEnd) => {
                self.call_and_end = self.call_and_end.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::AmbiguousReturn) => {
                self.ambiguous_return = self.ambiguous_return.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::FloorExhausted) => {
                self.floor_exhausted = self.floor_exhausted.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::RefusedOverflow) => {
                self.refused_overflow = self.refused_overflow.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::UnclosedEndpoint) => {
                self.unclosed_endpoint = self.unclosed_endpoint.saturating_add(1);
            }
            TaintCause::NegativeOnlyInvalidated => {
                self.negative_only_invalidated = self.negative_only_invalidated.saturating_add(1);
            }
            TaintCause::SightingFailure => {
                self.sighting_failure = self.sighting_failure.saturating_add(1);
            }
            TaintCause::OtherCallerRefused => {
                self.other_caller_refused = self.other_caller_refused.saturating_add(1);
            }
            TaintCause::ClaimAmbiguity => {
                self.claim_ambiguity = self.claim_ambiguity.saturating_add(1);
            }
            TaintCause::ClaimUnmatched => {
                self.claim_unmatched = self.claim_unmatched.saturating_add(1);
            }
            TaintCause::UnclaimedInvalidation => {
                self.unclaimed_invalidation = self.unclaimed_invalidation.saturating_add(1);
            }
        }
    }
}
