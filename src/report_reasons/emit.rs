//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/report_reasons.rs
//!
//! From a reason to its public row, and the verdict's per-reason lists.
//! Every decision matches exhaustively with no wildcard, so adding a
//! variant refuses to compile until its rendering is decided here.

use super::ReportReason;
use super::ReportReason::*;

/// How one reason renders in the concise cause histogram: bare (the rows
/// do not say how many programs lack the hook or got such a list), with
/// its count, or not at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HistogramStyle {
    Bare,
    Counted,
    Hidden,
}

impl ReportReason {
    /// The histogram order: one line per named limit present, in canonical
    /// order. The labels are the finite public reasons, never raw skip
    /// text, so no target data can reach the line.
    pub(crate) const HISTOGRAM_ORDER: &[ReportReason; 46] = &[
        LoaderHookUnset,
        LoaderOnOverlay,
        ListNotSeen,
        FileOpenForWriting,
        ProcessViewCapacityExhausted,
        DeepScanSelectionCapped,
        LoaderContextCapacityExhausted,
        LoaderContextChildReserve,
        LoaderScanLedgerExceeded,
        LoaderArmLedgerFull,
        DiscoveryWorkCeilingDeferred,
        MidFlight,
        ExitRescanUnproven,
        ScanBudget,
        LoaderContext,
        LearnedFirstRun,
        LearnedOverflow,
        LearnedCap,
        LearnedTableCap,
        LearnedTableUnbound,
        LearnedTableLate,
        LearnedTableFileOnly,
        LearnedTableSearchEnded,
        LearnedTableTooMany,
        LearnedTableCutShort,
        LearnedUnavailable,
        LearnedReplacedDeleted,
        LearnedUnnamedFile,
        LearnedDisabled,
        LearnedMountNamespace,
        LearnedUnmarked,
        LearnedProofPastRetention,
        LearnedProofScattered,
        LearnedProofWitness,
        LearnedProofRefused,
        MetricsShortLived,
        CoverageRetired,
        PauseArmFailed,
        PauseReleaseUnproven,
        PauseStopDoubtSeen,
        PauseStopDoubtUnread,
        PauseStopDoubtHooks,
        PauseStopDoubtRemoval,
        PauseStopDoubtKey,
        PauseStopDoubtArm,
        MemberStopUnavailable,
    ];

    /// The public row for this reason from the filed internal row. Fixed
    /// reasons ignore the filing; entry reasons keep the function subject;
    /// last-look rows keep the counted reason; handoff reasons keep the
    /// step or gap subject they were filed under. The fold never routes a
    /// handoff row here (the seals file public rows directly), but the arm
    /// states the same rule the seals follow.
    pub(crate) fn emit(&self, subject: &str, reason: &str) -> crate::render::SkippedOut {
        let (name, reason) = match self {
            NullPointer | EntryUnavailable => (subject.to_string(), self.text().to_string()),
            LastLookEnded | LastLookLoaded | LastLookUnchecked => {
                (subject.to_string(), reason.to_string())
            }
            HandoffStepProfile | HandoffStepTrace | HandoffIdentity | HandoffTailRetire
            | HandoffTailCancelled | HandoffTailDeadline | HandoffTailDrain
            | HandoffEventsDrain | HandoffEventsOpen | HandoffCounter | HandoffRingLoss
            | HandoffKernel => (subject.to_string(), self.text().to_string()),
            DiscoveryUnavailable
            | TableUnavailable
            | SharedOverlayUncertainty
            | SameFileFoundLate
            | FileNotProven
            | FileOtherFile
            | FileThirdFile
            | FileForged
            | FileOpenForWriting
            | FileStillChanging
            | PhysicalIdentityAmbiguity
            | StaticGapIncomplete
            | StaticGapRecovered
            | ProcessViewCapacityExhausted
            | DeepScanSelectionCapped
            | LoaderContextCapacityExhausted
            | LoaderContextChildReserve
            | LoaderScanLedgerExceeded
            | LoaderArmLedgerFull
            | DiscoveryWorkCeilingDeferred
            | TickQuantumDeferred
            | AdmissionWindowPending
            | ManifestObjectUnavailable
            | PrearmObjectUnavailable
            | DiscoveryTransportUnavailable
            | MidFlight
            | ExitRescan
            | ExitRescanUnproven
            | ScanBudget
            | LoaderContext
            | MappingsKeptChanging
            | LoaderHookUnset
            | LoaderOnOverlay
            | ListNotSeen
            | RunTreeSurvivors
            | RunTreeDegraded
            | RunTreeMembershipUnknown
            | LearnedFirstRun
            | LearnedOverflow
            | LearnedCap
            | LearnedTableCap
            | LearnedTableUnbound
            | LearnedTableLate
            | LearnedTableFileOnly
            | LearnedTableSearchEnded
            | LearnedTableTooMany
            | LearnedTableCutShort
            | LearnedUnavailable
            | LearnedReplacedDeleted
            | LearnedUnnamedFile
            | LearnedDisabled
            | LearnedMountNamespace
            | LearnedUnmarked
            | LearnedUnjoined
            | LearnedNoteAmbiguous
            | LearnedNoteUnpinned
            | LearnedProofPastRetention
            | LearnedProofScattered
            | LearnedProofWitness
            | LearnedProofRefused
            | LearnedProofBudget
            | MetricsShortLived
            | CoverageRetired
            | RewrittenFile
            | RewrittenFilePause
            | RewrittenFileLeft
            | UnreadFile
            | SecondCopy
            | PauseArmFailed
            | PauseReleaseUnproven
            | PauseStopDoubtSeen
            | PauseStopDoubtUnread
            | PauseStopDoubtHooks
            | PauseStopDoubtRemoval
            | PauseStopDoubtKey
            | PauseStopDoubtArm
            | MemberStopUnavailable
            | StoppedBeforeAttach => (self.subjects()[0].to_string(), self.text().to_string()),
        };
        crate::render::SkippedOut { name, reason }
    }

    /// The reason a public row names, by its sentence alone. Sentences are
    /// unique across the vocabulary, so the first hit is the reason; the
    /// histogram counts rows this way whatever subject filed them.
    pub(crate) fn from_reason_text(reason: &str) -> Option<ReportReason> {
        ReportReason::ALL
            .iter()
            .find(|variant| variant.text() == reason)
            .copied()
    }

    /// The reason a public row names under its subject: last-look rows by
    /// their counted sentence, entry rows under function subjects (and the
    /// gated null slot under its renamed subject), every other reason by
    /// its fixed sentence under one of its fixed subjects. `None` keeps
    /// the caller's fail-closed bucket.
    pub(crate) fn from_public_row(name: &str, reason: &str) -> Option<ReportReason> {
        if p11scope_unseen::read_last_look_row(name, reason).is_some() {
            return match name {
                p11scope_unseen::ENDED_PROGRAMS_SUBJECT => Some(LastLookEnded),
                p11scope_unseen::LOADED_LAST_SUBJECT => Some(LastLookLoaded),
                _ => Some(LastLookUnchecked),
            };
        }
        if reason == super::NULL_POINTER_REASON
            && (crate::kinds::function_id(name).is_some()
                || name == crate::plan::UNKNOWN_FUNCTION_NAME)
        {
            return Some(NullPointer);
        }
        if reason == super::ENTRY_UNAVAILABLE && crate::kinds::function_id(name).is_some() {
            return Some(EntryUnavailable);
        }
        let variant = ReportReason::from_reason_text(reason)?;
        if variant == NullPointer || variant == EntryUnavailable {
            return None;
        }
        variant.subjects().contains(&name).then_some(variant)
    }

    /// How this reason renders in the concise histogram.
    pub(crate) fn histogram(self) -> HistogramStyle {
        match self {
            LoaderHookUnset | LoaderOnOverlay | ListNotSeen | FileOpenForWriting => {
                HistogramStyle::Bare
            }
            ProcessViewCapacityExhausted
            | DeepScanSelectionCapped
            | LoaderContextCapacityExhausted
            | LoaderContextChildReserve
            | LoaderScanLedgerExceeded
            | LoaderArmLedgerFull
            | DiscoveryWorkCeilingDeferred
            | MidFlight
            | ExitRescanUnproven
            | ScanBudget
            | LoaderContext
            | LearnedFirstRun
            | LearnedOverflow
            | LearnedCap
            | LearnedTableCap
            | LearnedTableUnbound
            | LearnedTableLate
            | LearnedTableFileOnly
            | LearnedTableSearchEnded
            | LearnedTableTooMany
            | LearnedTableCutShort
            | LearnedUnavailable
            | LearnedReplacedDeleted
            | LearnedUnnamedFile
            | LearnedDisabled
            | LearnedMountNamespace
            | LearnedUnmarked
            | LearnedProofPastRetention
            | LearnedProofScattered
            | LearnedProofWitness
            | LearnedProofRefused
            | MetricsShortLived
            | CoverageRetired
            | PauseArmFailed
            | PauseReleaseUnproven
            | PauseStopDoubtSeen
            | PauseStopDoubtUnread
            | PauseStopDoubtHooks
            | PauseStopDoubtRemoval
            | PauseStopDoubtKey
            | PauseStopDoubtArm
            | MemberStopUnavailable => HistogramStyle::Counted,
            NullPointer
            | EntryUnavailable
            | DiscoveryUnavailable
            | TableUnavailable
            | SharedOverlayUncertainty
            | SameFileFoundLate
            | FileNotProven
            | FileOtherFile
            | FileThirdFile
            | FileForged
            | FileStillChanging
            | PhysicalIdentityAmbiguity
            | StaticGapIncomplete
            | StaticGapRecovered
            | ManifestObjectUnavailable
            | PrearmObjectUnavailable
            | DiscoveryTransportUnavailable
            | ExitRescan
            | MappingsKeptChanging
            | TickQuantumDeferred
            | AdmissionWindowPending
            | RunTreeSurvivors
            | RunTreeDegraded
            | RunTreeMembershipUnknown
            | LearnedUnjoined
            | LearnedNoteAmbiguous
            | LearnedNoteUnpinned
            | LearnedProofBudget
            | RewrittenFile
            | RewrittenFilePause
            | RewrittenFileLeft
            | UnreadFile
            | SecondCopy
            | HandoffStepProfile
            | HandoffStepTrace
            | HandoffIdentity
            | HandoffTailRetire
            | HandoffTailCancelled
            | HandoffTailDeadline
            | HandoffTailDrain
            | HandoffEventsDrain
            | HandoffEventsOpen
            | HandoffCounter
            | HandoffRingLoss
            | HandoffKernel
            | StoppedBeforeAttach
            | LastLookEnded
            | LastLookLoaded
            | LastLookUnchecked => HistogramStyle::Hidden,
        }
    }

    /// Whether a discovery-subject row with this reason stays out of the
    /// generic discovery-steps bucket: the named exit, budget and hook
    /// rows render on their own (or, for the proven exit row, through the
    /// exit-rescan evidence beside it).
    pub(crate) fn discovery_bucket_excluded(self) -> bool {
        match self {
            MidFlight | ScanBudget | LoaderContext | ExitRescan | ExitRescanUnproven
            | LoaderHookUnset | LoaderOnOverlay | ListNotSeen | FileOpenForWriting => true,
            NullPointer
            | EntryUnavailable
            | DiscoveryUnavailable
            | TableUnavailable
            | SharedOverlayUncertainty
            | SameFileFoundLate
            | FileNotProven
            | FileOtherFile
            | FileThirdFile
            | FileForged
            | FileStillChanging
            | PhysicalIdentityAmbiguity
            | StaticGapIncomplete
            | StaticGapRecovered
            | ProcessViewCapacityExhausted
            | DeepScanSelectionCapped
            | LoaderContextCapacityExhausted
            | LoaderContextChildReserve
            | LoaderScanLedgerExceeded
            | LoaderArmLedgerFull
            | DiscoveryWorkCeilingDeferred
            | TickQuantumDeferred
            | AdmissionWindowPending
            | ManifestObjectUnavailable
            | PrearmObjectUnavailable
            | DiscoveryTransportUnavailable
            | MappingsKeptChanging
            | RunTreeSurvivors
            | RunTreeDegraded
            | RunTreeMembershipUnknown
            | LearnedFirstRun
            | LearnedOverflow
            | LearnedCap
            | LearnedTableCap
            | LearnedTableUnbound
            | LearnedTableLate
            | LearnedTableFileOnly
            | LearnedTableSearchEnded
            | LearnedTableTooMany
            | LearnedTableCutShort
            | LearnedUnavailable
            | LearnedReplacedDeleted
            | LearnedUnnamedFile
            | LearnedDisabled
            | LearnedMountNamespace
            | LearnedUnmarked
            | LearnedUnjoined
            | LearnedNoteAmbiguous
            | LearnedNoteUnpinned
            | LearnedProofPastRetention
            | LearnedProofScattered
            | LearnedProofWitness
            | LearnedProofRefused
            | LearnedProofBudget
            | MetricsShortLived
            | CoverageRetired
            | RewrittenFile
            | RewrittenFilePause
            | RewrittenFileLeft
            | UnreadFile
            | SecondCopy
            | PauseArmFailed
            | PauseReleaseUnproven
            | PauseStopDoubtSeen
            | PauseStopDoubtUnread
            | PauseStopDoubtHooks
            | PauseStopDoubtRemoval
            | PauseStopDoubtKey
            | PauseStopDoubtArm
            | MemberStopUnavailable
            | HandoffStepProfile
            | HandoffStepTrace
            | HandoffIdentity
            | HandoffTailRetire
            | HandoffTailCancelled
            | HandoffTailDeadline
            | HandoffTailDrain
            | HandoffEventsDrain
            | HandoffEventsOpen
            | HandoffCounter
            | HandoffRingLoss
            | HandoffKernel
            | StoppedBeforeAttach
            | LastLookEnded
            | LastLookLoaded
            | LastLookUnchecked => false,
        }
    }

    /// Whether this reason is a row about the last look, rendered verbatim
    /// with its program count instead of through the histogram.
    pub(crate) fn is_last_look(self) -> bool {
        match self {
            LastLookEnded | LastLookLoaded | LastLookUnchecked => true,
            NullPointer
            | EntryUnavailable
            | DiscoveryUnavailable
            | TableUnavailable
            | SharedOverlayUncertainty
            | SameFileFoundLate
            | FileNotProven
            | FileOtherFile
            | FileThirdFile
            | FileForged
            | FileOpenForWriting
            | FileStillChanging
            | PhysicalIdentityAmbiguity
            | StaticGapIncomplete
            | StaticGapRecovered
            | ProcessViewCapacityExhausted
            | DeepScanSelectionCapped
            | LoaderContextCapacityExhausted
            | LoaderContextChildReserve
            | LoaderScanLedgerExceeded
            | LoaderArmLedgerFull
            | DiscoveryWorkCeilingDeferred
            | TickQuantumDeferred
            | AdmissionWindowPending
            | ManifestObjectUnavailable
            | PrearmObjectUnavailable
            | DiscoveryTransportUnavailable
            | MidFlight
            | ExitRescan
            | ExitRescanUnproven
            | ScanBudget
            | LoaderContext
            | MappingsKeptChanging
            | LoaderHookUnset
            | LoaderOnOverlay
            | ListNotSeen
            | RunTreeSurvivors
            | RunTreeDegraded
            | RunTreeMembershipUnknown
            | LearnedFirstRun
            | LearnedOverflow
            | LearnedCap
            | LearnedTableCap
            | LearnedTableUnbound
            | LearnedTableLate
            | LearnedTableFileOnly
            | LearnedTableSearchEnded
            | LearnedTableTooMany
            | LearnedTableCutShort
            | LearnedUnavailable
            | LearnedReplacedDeleted
            | LearnedUnnamedFile
            | LearnedDisabled
            | LearnedMountNamespace
            | LearnedUnmarked
            | LearnedUnjoined
            | LearnedNoteAmbiguous
            | LearnedNoteUnpinned
            | LearnedProofPastRetention
            | LearnedProofScattered
            | LearnedProofWitness
            | LearnedProofRefused
            | LearnedProofBudget
            | MetricsShortLived
            | CoverageRetired
            | RewrittenFile
            | RewrittenFilePause
            | RewrittenFileLeft
            | UnreadFile
            | SecondCopy
            | PauseArmFailed
            | PauseReleaseUnproven
            | PauseStopDoubtSeen
            | PauseStopDoubtUnread
            | PauseStopDoubtHooks
            | PauseStopDoubtRemoval
            | PauseStopDoubtKey
            | PauseStopDoubtArm
            | MemberStopUnavailable
            | HandoffStepProfile
            | HandoffStepTrace
            | HandoffIdentity
            | HandoffTailRetire
            | HandoffTailCancelled
            | HandoffTailDeadline
            | HandoffTailDrain
            | HandoffEventsDrain
            | HandoffEventsOpen
            | HandoffCounter
            | HandoffRingLoss
            | HandoffKernel
            | StoppedBeforeAttach => false,
        }
    }
}
