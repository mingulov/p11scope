//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/journal.rs

use super::*;

mod abandonment;
mod barrier;
mod counts;
mod entry;
mod results;
mod visits;
pub(crate) use counts::*;
pub(crate) use results::*;
use visits::ended_inside;

/// One deferred adapter rejection, activated when it reaches the head
/// of the queue (activation clears the per-void wipe record, exactly
/// as the synchronous void did when it ran).
pub(super) struct RejectionPlan {
    pub(super) ticket: u64,
    pub(super) mode: RecoveryMode,
    pub(super) upper: u64,
    /// Whether the failure scope (every key in key order) is
    /// accumulated by the cursor.
    pub(super) scope: bool,
    pub(super) retire: Option<super::state::DomainRetirement>,
    /// A seal-time doom's key and frozen live set.
    pub(super) doom: Option<(JournalDomainKey, BTreeSet<JournalDomainKey>)>,
}

/// A finished deferred rejection: the effects its cursor applied, for
/// all-key rejections the failure scope it accumulated, and a gap the
/// cursor decided (an S1-only negative's image fallback).
pub(crate) struct CompletedRejection {
    pub(super) ticket: u64,
    pub(super) effects: ObjectEffects,
    pub(super) scope: Option<Vec<ObjectDomain>>,
    pub(super) gap: Option<JournalGap>,
}

/// One image's preservation liveness basis under construction:
/// live keys collected so far, key-table membership and scan
/// extent frozen at first touch, resume cursor into the frozen
/// extent, and completion. The per-image key list never removes
/// or reorders, so indices below the frozen length stay stable
/// across slices; keys attested after first touch stay out of
/// this basis (fail closed: their absence routes toward taint,
/// never toward a forged doom).
#[derive(Clone)]
pub(in crate::semantics_objects) struct PreservedBasis {
    /// Indexed membership: a decision's claimant check is one lookup
    /// per claimant, never a scan of the completed basis.
    pub(in crate::semantics_objects) live: BTreeSet<JournalDomainKey>,
    pub(in crate::semantics_objects) keyed: bool,
    pub(in crate::semantics_objects) next: usize,
    pub(in crate::semantics_objects) frozen_len: usize,
    pub(in crate::semantics_objects) done: bool,
}

impl PreservedBasis {
    /// A basis whose key-list membership and extent froze at first touch.
    pub(in crate::semantics_objects) fn frozen(keyed: bool, frozen_len: usize) -> Self {
        Self {
            live: BTreeSet::new(),
            keyed,
            next: 0,
            frozen_len,
            done: false,
        }
    }
}

/// Outcome of one bounded production-seal scan (every staged-row
/// predicate a seal decides on, one cursor, one paid unit per visit).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum BarrierCheck {
    /// Unbound staging bars seals (birth covers, barrier stands).
    Barrier,
    /// No barrier stands and every row and identity was examined.
    Clear,
    /// Birth does not cover retained staged history for this key.
    BirthMismatch,
    /// Budget exhausted mid-scan: call again to resume.
    Yielded,
}

/// Resumable watchdog barrier-scan cursor (park check): open resumes by
/// key, refused by index. Its inputs stamp drops it whenever any
/// barrier input (open, refused, image bindings) changed, so a visited
/// prefix never stands for rows that changed under it.
#[derive(Clone, Debug)]
pub(crate) struct BarrierScan {
    pub(super) stamp: (u64, u64, u64, u64),
    pub(super) open_after: Option<JournalNativeKey>,
    pub(super) refused_index: usize,
    pub(super) refused_phase: bool,
}

/// The revisions of every adapter input a production seal scan or its
/// decision reads. Each field is a [`Tracked`] or [`OpenTable`]
/// wrapper whose only mutable access bumps its revision, so equal
/// revisions prove no input changed since the scan stamped them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SealInputRevision {
    pub(super) open: u64,
    pub(super) refused: u64,
    pub(super) image_keys: u64,
    pub(super) claims: u64,
    pub(super) keys: u64,
    pub(super) tainted_images: u64,
    pub(super) taint_evidence: u64,
    pub(super) taint_overflow: u64,
    pub(super) sightings: u64,
    pub(super) voided_through: u64,
    pub(super) void_wiped: u64,
}

/// What a production seal scan serves: a seal attempt (birth coverage
/// refuses early), or the disposed-frame terminal check (no birth).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SealScanMode {
    Seal,
    AwaitsOnly,
}

/// The exact inputs one scan's partial and completed answers depend
/// on: every adapter input's revision plus the seal target. A scan
/// whose stamp differs from the current one is dropped whole (cursor,
/// accumulators, identity facts, prepaid credit) and restarts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SealScanStamp {
    pub(super) inputs: SealInputRevision,
    pub(super) frontier: u64,
    pub(super) key: JournalDomainKey,
    pub(super) birth_cut: u64,
    pub(super) mode: SealScanMode,
}

/// Resume position of one production seal scan.
#[derive(Clone, Copy, Debug)]
pub(super) enum SealScanPhase {
    /// Open rows past the key (`None` starts at the first).
    Open { after: Option<JournalNativeKey> },
    /// Refused begins from the index.
    Refused { index: usize },
    /// Per-identity claim coverage past the identity.
    Identities { after: Option<CallIdentity> },
    /// Every row and identity examined: the facts are final.
    Done,
}

/// Per-identity aggregates over this image's staged rows: the same
/// counts the attribution, terminal and invocation-claim checks keyed
/// by identity before, gathered on the one paid row visit.
#[derive(Clone, Copy, Default)]
pub(super) struct IdentityFacts {
    /// Staged calls at or below the frontier attributing here
    /// (unconverted opens plus refused begins).
    pub(super) mine: u64,
    /// Of those, unconverted opens (the terminal check's count).
    pub(super) mine_open: usize,
    /// Contradiction evidence over the open `mine` rows: the latest
    /// void-wiped ordinal, or permanent once any row has none.
    pub(super) evidence_max: u64,
    pub(super) evidence_perm: bool,
    /// The last such open row's staged END at or below the frontier.
    pub(super) candidate_end: Option<p11scope_ebpf_common::Event>,
    /// Every retained staged BEGIN of this identity (any key, any
    /// conversion state).
    pub(super) total: usize,
}

impl std::fmt::Debug for IdentityFacts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityFacts")
            .field("mine", &self.mine)
            .field("mine_open", &self.mine_open)
            .field("evidence_max", &self.evidence_max)
            .field("evidence_perm", &self.evidence_perm)
            .field("candidate_end", &self.candidate_end.is_some())
            .field("total", &self.total)
            .finish()
    }
}

/// The first invocation-claim validation failure in identity order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ClaimValidation {
    /// Two staged BEGINs share an identity, or the claim count is not
    /// exactly one: taint the identity's image.
    Ambiguous((u64, u64)),
    /// The claim's admission or END fingerprint is not loss-audited.
    H3Pending,
}

/// Every fact a seal decides on after the barrier, accumulated over
/// one paid scan instead of one synchronous table pass per gate.
#[derive(Clone, Copy, Debug)]
pub(super) struct SealScanFacts {
    pub(super) birth_mismatch: bool,
    /// The deciding birth mismatch is a straddler of the predecessor's
    /// fallback fence: its begin ordinal (see
    /// [`JournalDeathMarks::straddler`]).
    pub(super) straddler_begin: Option<u64>,
    /// The scan stopped at its deciding birth mismatch, under an
    /// inherited fallback fence, with staged rows it never visited:
    /// straddlers past the charge are unknown, not absent.
    pub(super) straddlers_unscanned: bool,
    /// A process without a history left a record of a call that is over.
    pub(super) left_over: Option<(u64, u64)>,
    pub(super) barrier: bool,
    /// Some barrier row is settled history this frame already holds:
    /// an unbound open BEGIN with its terminal at or below the
    /// frontier, or an unbound refused BEGIN.
    pub(super) barrier_settled: bool,
    /// The lowest begin ordinal of the unbound open BEGINs still in
    /// flight at the cut (no terminal at or below the frontier): their
    /// return, and the S1 call that disposes or refuses their image,
    /// can only arrive in a later quantum.
    pub(super) barrier_in_flight_min: Option<u64>,
    pub(super) attribution_pending: bool,
    /// See [`ended_inside`].
    pub(super) ended_inside: bool,
    pub(super) unmatched_perm: bool,
    pub(super) unmatched_max: Option<u64>,
    pub(super) claims_cover: bool,
    pub(super) terminal_blocked: bool,
    pub(super) terminal_waiting: bool,
    pub(super) terminal_uncovered: bool,
    pub(super) staged_history: bool,
    pub(super) history_through: bool,
    pub(super) pending_bound: Option<u64>,
    pub(super) held: Option<u64>,
    pub(super) dooming: bool,
    pub(super) doom_capable: bool,
    pub(super) abandon_unready: bool,
    pub(super) refused_unready: bool,
    pub(super) validation: Option<ClaimValidation>,
}

impl Default for SealScanFacts {
    fn default() -> Self {
        Self {
            birth_mismatch: false,
            straddler_begin: None,
            straddlers_unscanned: false,
            left_over: None,
            barrier: false,
            barrier_settled: false,
            barrier_in_flight_min: None,
            attribution_pending: false,
            ended_inside: false,
            unmatched_perm: false,
            unmatched_max: None,
            claims_cover: true,
            terminal_blocked: false,
            terminal_waiting: false,
            terminal_uncovered: false,
            staged_history: false,
            history_through: false,
            pending_bound: None,
            held: None,
            dooming: false,
            doom_capable: false,
            abandon_unready: false,
            refused_unready: false,
            validation: None,
        }
    }
}

impl SealScanFacts {
    pub(super) fn note_unmatched(&mut self, evidence: Option<u64>) {
        match evidence {
            None => self.unmatched_perm = true,
            Some(at) => {
                self.unmatched_max = Some(self.unmatched_max.map_or(at, |kept| kept.max(at)));
            }
        }
    }

    /// Whether the frontier's staging waits only on a future terminal
    /// (the settlement's fallback for undecided waits).
    pub(super) fn awaits_terminal(&self) -> bool {
        !self.barrier && !self.terminal_blocked && self.terminal_waiting && !self.terminal_uncovered
    }
}

/// One seal outcome decided over a clear scan's final facts, before
/// its own table work runs (prepaid first, see
/// [`JournalAdapter::seal_decision_cost`]).
#[derive(Clone, Copy, Debug)]
pub(super) enum SealDecision {
    /// A staged call no claim can ever name: taint the image.
    Unmatched(Option<u64>),
    /// A thread ended inside a call.
    EndedInside,
    /// A gate that waits on more input.
    Wait(SealStageGate, SealWait),
    CutExhausted,
    /// A completed era with no new history seals empty.
    CompletedEra,
    /// A staged unbounded abandonment refuses the key.
    Doom {
        capable: bool,
    },
    /// An ambiguous invocation claim taints its image.
    Ambiguous((u64, u64)),
    H3Pending,
    /// Every rule passed: convert and settle under this model fence.
    Convert {
        fence: Option<u64>,
    },
}

/// Whether an `UnboundStaging` barrier whose lowest in-flight row is
/// `in_flight_min` (None when any barrier row is settled history) gets
/// its grace frame at `frontier`, given the last granted frontier: every
/// barrier row must be newer than the last grant, or this is the same
/// frame asking again.
pub(super) fn unbound_in_flight_grace_applies(
    in_flight_min: Option<u64>,
    granted: u64,
    frontier: u64,
) -> bool {
    in_flight_min.is_some_and(|min| min > granted || granted == frontier)
}

/// Open-table row visits one conversion makes per open row after its
/// prepay: the begin selection and the begin actions, the terminal
/// delta, the frozen replay table, the terminal selection and its
/// actions (up to two terminals per row: an end and an abandonment),
/// the settled open list, settlement's walk over the converted calls,
/// and pruning's earliest-open pass and removal pass.
pub(super) const SEAL_CONVERT_OPEN_PASSES: usize = 11;
/// Refused-table row visits one conversion makes per refused row: the
/// cut selection and its model refusals, the corroborated upper, the
/// compaction and the consumed rows' census and claim release.
pub(super) const SEAL_CONVERT_REFUSED_PASSES: usize = 5;
/// Row visits an image taint's synchronous drain makes per staged row:
/// the open selection, its derived-absence notes and the removal pass;
/// the refused selection, the retain and the dropped rows' census.
pub(super) const SEAL_TAINT_PASSES: usize = 3;
/// Key-list visits a doom makes per key of its image: the live-set
/// build and its frozen set.
pub(super) const SEAL_DOOM_KEY_PASSES: usize = 2;

/// One production seal scan held by its frame across polls: stamp,
/// resume phase, accumulated facts, the per-identity aggregates, the
/// per-call disposals it classified, and the credit prepaid toward the
/// decided outcome's own table work.
#[derive(Clone, Debug)]
pub(super) struct SealScan {
    pub(super) stamp: SealScanStamp,
    pub(super) phase: SealScanPhase,
    pub(super) facts: SealScanFacts,
    pub(super) identities: BTreeMap<CallIdentity, IdentityFacts>,
    pub(super) disposable: BTreeSet<JournalNativeKey>,
    pub(super) prepaid: usize,
}

/// Production-seal scan work held by its frame: the resumable scan and,
/// once it finishes, its final facts. Both survive same-frame retries
/// while the stamp stands; any input change drops them on next use.
#[derive(Clone, Debug, Default)]
pub(crate) struct SealBarrierState {
    pub(super) scan: Option<SealScan>,
}

impl SealBarrierState {
    #[cfg(test)]
    pub(crate) fn progress_for_test(&self) -> Option<SealScanProgress> {
        self.scan.as_ref().map(|scan| SealScanProgress {
            identities: scan.identities.len(),
            prepaid: scan.prepaid,
            done: matches!(scan.phase, SealScanPhase::Done),
        })
    }
}

/// One production-seal attempt: either a decided seal outcome, or a
/// yielded barrier scan that spent its slice and must resume with
/// more budget before the seal can decide.
#[allow(clippy::large_enum_variant)] // Seal attempts stay allocation-free; Yielded is a transient fuel signal, Decided moves its large outcome once per seal.
pub(crate) enum SealAttempt {
    Decided(Result<SealSuccess, SealFailure>),
    Yielded,
}

/// Row-scale units per seal credit (INV-2): one machine seal or
/// delivery call funds its barrier scan from a fresh slice of this
/// many units while its steps draw from the shared action pool. Never
/// raise this: an unfinished scan takes its next slice while the poll has
/// time, else it resumes on the next poll's.
pub(crate) const SEAL_CREDIT_UNITS: usize = 64;

/// The scan work of one poll: a slice of [`SEAL_CREDIT_UNITS`], and further
/// ones while the poll has time. The seal takes them itself: to come back
/// for each slice would read its process again for every 64 rows.
pub(crate) struct ScanSlices {
    units: usize,
    more: usize,
    until: Option<std::time::Instant>,
}

impl ScanSlices {
    /// One slice and no more.
    #[cfg(test)]
    pub(crate) fn one() -> Self {
        Self {
            units: SEAL_CREDIT_UNITS,
            more: 0,
            until: None,
        }
    }

    /// At most `more` slices after the first, and none past `until`.
    pub(crate) fn within(more: usize, until: std::time::Instant) -> Self {
        Self {
            units: SEAL_CREDIT_UNITS,
            more,
            until: Some(until),
        }
    }

    /// A fresh slice for the next call of the same poll.
    pub(crate) fn begin_call(&mut self) {
        self.units = SEAL_CREDIT_UNITS;
    }

    /// Whether the slice at hand is spent: the look it paid is unfinished.
    pub(crate) fn spent(&self) -> bool {
        self.units == 0
    }

    /// Take one more slice; false when the poll is over.
    pub(crate) fn take_next(&mut self) -> bool {
        if self.more == 0 || self.until.is_none_or(|until| crate::clock::now() >= until) {
            return false;
        }
        self.more -= 1;
        self.units = SEAL_CREDIT_UNITS;
        true
    }
}

/// Split seal budgets: row-scale barrier-scan work vs step-scale
/// advance/delivery work. Machine calls split the two (each call
/// funds its scan from a fresh [`SEAL_CREDIT_UNITS`] slice while
/// steps draw from the shared action pool, so a small seal still
/// decides in one service); direct unit calls share one pool for
/// both (the lane's per-row charge model).
pub(crate) enum SealPools<'a> {
    /// One pool for both.
    #[cfg(test)]
    Shared(&'a mut usize),
    Split {
        scan: &'a mut ScanSlices,
        steps: &'a mut usize,
    },
}

impl<'a> SealPools<'a> {
    #[cfg(test)]
    pub(crate) fn shared(pool: &'a mut usize) -> Self {
        Self::Shared(pool)
    }

    pub(crate) fn split(scan: &'a mut ScanSlices, steps: &'a mut usize) -> Self {
        Self::Split { scan, steps }
    }

    pub(crate) fn scan(&mut self) -> &mut usize {
        match self {
            #[cfg(test)]
            Self::Shared(pool) => pool,
            Self::Split { scan, .. } => &mut scan.units,
        }
    }

    pub(crate) fn steps(&mut self) -> &mut usize {
        match self {
            #[cfg(test)]
            Self::Shared(pool) => pool,
            Self::Split { steps, .. } => steps,
        }
    }

    /// Whether an unfinished look may go on at once with a fresh slice.
    pub(crate) fn next_slice(&mut self) -> bool {
        match self {
            #[cfg(test)]
            Self::Shared(_) => false,
            Self::Split { scan, .. } => scan.take_next(),
        }
    }
}

/// An image and how many of its keys were read.
pub(in crate::semantics_objects) type KeysRead = ((u64, u64), usize);

/// Resumable scoped-recovery phases in order.
#[derive(Debug, Clone, Copy)]
pub(in crate::semantics_objects) enum ScopedRecoveryPhase {
    /// Take the keys of the processes that lost a call into the scope: the
    /// image last read and how many of its keys were.
    LostKeys { after: Option<KeysRead> },
    /// Classify open entries past the cursor (None starts at first).
    ClassifyOpen { after: Option<JournalNativeKey> },
    /// Classify refused begins from the index.
    ClassifyRefused { index: usize },
    /// Decide preservation for wiped opens past the cursor
    /// (collect only; nothing applies yet).
    Preserve { after: Option<JournalNativeKey> },
    /// Mark decided image taints past the cursor (irreversible
    /// first, so no later seal can use a doomed image).
    PreserveTaint { after: Option<(u64, u64)> },
    /// Refuse decided abandonment keys past the cursor (tainted
    /// images keep precedence: their keys are skipped).
    PreserveDoom { after: Option<JournalDomainKey> },
    /// Mark owed taint-overflow keys past the adapter cursor (one
    /// unit per key). The refusals already published when their
    /// taints overflowed, so seals refuse throughout the drain.
    OverflowDrain,
    /// Drain tainted images' open entries past the cursor (absence
    /// plus census plus refund per entry).
    TaintDrainOpen { after: Option<JournalNativeKey> },
    /// Drain tainted images' refused begins (read/write cursors).
    TaintDrainRefused { read: usize, write: usize },
    /// Fence the scope's domains past the cursor.
    Fence { after: Option<JournalDomainKey> },
    /// Fence every key past the cursor (stream voids): void fence
    /// plus model loss per key, bootstrap pins cleared, failure
    /// scope accumulated.
    FenceAll { after: Option<JournalDomainKey> },
    /// Release and drop wiped opens past the cursor.
    WipeOpen { after: Option<JournalNativeKey> },
    /// Compact refused begins (read/write cursors into the vec).
    WipeRefused { read: usize, write: usize },
    /// Stop: collect keys with converted open entries past the cursor.
    StopOpen { after: Option<JournalNativeKey> },
    /// Stop: index refused begins by image from the index.
    StopRefused { index: usize },
    /// Stop: decide and refuse each key past the cursor in key order
    /// (`visiting` resumes inside the key's refused list; `None` means
    /// the next key's visit is not yet paid).
    StopKeys {
        after: Option<JournalDomainKey>,
        visiting: Option<StopVisit>,
    },
    /// Stop: drop staged custody (bulk frees, one unit).
    StopClear,
    /// Accumulate the failure scope over every key past the cursor.
    ScopeAll { after: Option<JournalDomainKey> },
    /// Seal-time doom: drop the doomed key's image's open entries that
    /// converted for it or attribute to it.
    DoomOpen { after: Option<JournalNativeKey> },
    /// Seal-time doom: compact its refused begins.
    DoomRefused { read: usize, write: usize },
    /// Localized raw: refuse keys on tainted images past the cursor.
    RawKeys { after: Option<JournalDomainKey> },
    /// Localized raw: drop tainted images' open entries.
    RawOpen { after: Option<JournalNativeKey> },
    /// Localized raw: compact tainted images' refused begins.
    RawRefused { read: usize, write: usize },
    /// Localized raw: drop tainted images' claims per identity.
    RawClaims {
        after: Option<CallIdentity>,
        current: Option<CallIdentity>,
    },
    /// S1-only: collect the subjects' retained domains.
    S1Subjects { after: Option<JournalNativeKey> },
    /// S1-only: add independent tainted-image keys to the union.
    S1Tainted { after: Option<JournalDomainKey> },
    /// S1-only: refuse every key in the frozen union.
    S1Refuse { after: Option<JournalDomainKey> },
    /// S1-only: dispose the exact originals with their own claims.
    S1Dispose { after: Option<JournalNativeKey> },
    /// Retire the standing model domain only.
    Retire,
    /// Rebuild nothing: the census stays incremental (each removal
    /// decrements), so no survivor scan is needed.
    Done,
}
