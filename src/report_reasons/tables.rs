//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/report_reasons.rs
//!
//! The per-reason tables: canonical name, sentence, subjects and report
//! kinds. Every table matches exhaustively with no wildcard, so adding a
//! variant refuses to compile until its row is decided here.

#[cfg(test)]
use super::ReportKind;
use super::ReportReason;
use ReportReason::*;

/// What the engine lanes file: owned runs, profile, trace and metrics.
#[cfg(test)]
const ENGINE: &[ReportKind] = &[
    ReportKind::Run,
    ReportKind::Profile,
    ReportKind::Trace,
    ReportKind::Metrics,
];
/// Owned runs only: the run's own tree, pause, first-map stop, handoff and
/// the loader-context reserve for the run's own command.
#[cfg(test)]
const RUN_ONLY: &[ReportKind] = &[ReportKind::Run];
/// The metrics lane only: metrics never arms file learning, and only
/// metrics files the unseen-list row (the others say it in
/// `interface_selection`).
#[cfg(test)]
const METRICS_ONLY: &[ReportKind] = &[ReportKind::Metrics];
/// The lanes that arm file learning: owned runs learn from their own tree.
#[cfg(test)]
const LEARNING: &[ReportKind] = &[ReportKind::Run, ReportKind::Profile, ReportKind::Trace];
/// Every command: the engine lanes file last-look rows, and inventory
/// files them into its own gap list.
#[cfg(test)]
const ALL_KINDS: &[ReportKind] = &[
    ReportKind::Run,
    ReportKind::Profile,
    ReportKind::Trace,
    ReportKind::Metrics,
    ReportKind::Inventory,
];

/// The marker subject of an entry row: any watched function name.
const FUNCTION_NAME: &str = "function name";

impl ReportReason {
    /// The canonical name: the constant name the checkers use, shared with
    /// the generated file so scripts name reasons without copying sentences.
    #[cfg(test)]
    pub(crate) fn name(self) -> &'static str {
        match self {
            NullPointer => "NULL_POINTER_REASON",
            EntryUnavailable => "ENTRY_UNAVAILABLE",
            DiscoveryUnavailable => "DISCOVERY_UNAVAILABLE",
            TableUnavailable => "TABLE_UNAVAILABLE",
            SharedOverlayUncertainty => "SHARED_OVERLAY_UNCERTAINTY",
            SameFileFoundLate => "SAME_FILE_FOUND_LATE",
            FileNotProven => "FILE_NOT_PROVEN",
            FileOtherFile => "FILE_OTHER_FILE",
            FileThirdFile => "FILE_THIRD_FILE",
            FileForged => "FILE_FORGED",
            FileOpenForWriting => "FILE_OPEN_FOR_WRITING",
            FileStillChanging => "FILE_STILL_CHANGING",
            PhysicalIdentityAmbiguity => "PHYSICAL_IDENTITY_AMBIGUITY",
            StaticGapIncomplete => "STATIC_GAP_INCOMPLETE",
            StaticGapRecovered => "STATIC_GAP_RECOVERED",
            ProcessViewCapacityExhausted => "PROCESS_VIEW_CAPACITY_EXHAUSTED",
            DeepScanSelectionCapped => "DEEP_SCAN_SELECTION_CAPPED",
            LoaderContextCapacityExhausted => "LOADER_CONTEXT_CAPACITY_EXHAUSTED",
            LoaderContextChildReserve => "LOADER_CONTEXT_CHILD_RESERVE",
            LoaderScanLedgerExceeded => "LOADER_SCAN_LEDGER_EXCEEDED",
            LoaderArmLedgerFull => "LOADER_ARM_LEDGER_FULL",
            DiscoveryWorkCeilingDeferred => "DISCOVERY_WORK_CEILING_DEFERRED",
            TickQuantumDeferred => "TICK_QUANTUM_DEFERRED",
            AdmissionWindowPending => "ADMISSION_WINDOW_PENDING",
            ManifestObjectUnavailable => "MANIFEST_OBJECT_UNAVAILABLE",
            PrearmObjectUnavailable => "PREARM_OBJECT_UNAVAILABLE",
            DiscoveryTransportUnavailable => "DISCOVERY_TRANSPORT_UNAVAILABLE",
            MidFlight => "MID_FLIGHT_REASON",
            ExitRescan => "EXIT_RESCAN_PUBLIC_REASON",
            ExitRescanUnproven => "EXIT_RESCAN_UNPROVEN_PUBLIC_REASON",
            ScanBudget => "SCAN_BUDGET_REASON",
            LoaderContext => "LOADER_CONTEXT_REASON",
            MappingsKeptChanging => "MAPPINGS_KEPT_CHANGING",
            LoaderHookUnset => "LOADER_HOOK_UNSET_REASON",
            LoaderOnOverlay => "LOADER_ON_OVERLAY_REASON",
            ListNotSeen => "LIST_NOT_SEEN_REASON",
            RunTreeSurvivors => "RUN_TREE_SURVIVORS",
            RunTreeDegraded => "RUN_TREE_DEGRADED",
            RunTreeMembershipUnknown => "RUN_TREE_MEMBERSHIP_UNKNOWN",
            LearnedFirstRun => "LEARNED_FIRST_RUN_REASON",
            LearnedOverflow => "LEARNED_OVERFLOW_REASON",
            LearnedCap => "LEARNED_CAP_REASON",
            LearnedTableCap => "LEARNED_TABLE_CAP_REASON",
            LearnedTableUnbound => "LEARNED_TABLE_UNBOUND_REASON",
            LearnedTableLate => "LEARNED_TABLE_LATE_REASON",
            LearnedTableFileOnly => "LEARNED_TABLE_FILE_ONLY_REASON",
            LearnedTableSearchEnded => "LEARNED_TABLE_SEARCH_ENDED_REASON",
            LearnedTableTooMany => "LEARNED_TABLE_TOO_MANY_REASON",
            LearnedTableCutShort => "LEARNED_TABLE_CUT_SHORT_REASON",
            LearnedUnavailable => "LEARNED_UNAVAILABLE_REASON",
            LearnedReplacedDeleted => "LEARNED_REPLACED_DELETED_REASON",
            LearnedUnnamedFile => "LEARNED_UNNAMED_FILE_REASON",
            LearnedDisabled => "LEARNED_DISABLED_REASON",
            LearnedMountNamespace => "LEARNED_MOUNT_NAMESPACE_REASON",
            LearnedUnmarked => "LEARNED_UNMARKED_REASON",
            LearnedUnjoined => "LEARNED_UNJOINED_REASON",
            LearnedNoteAmbiguous => "LEARNED_NOTE_AMBIGUOUS_REASON",
            LearnedNoteUnpinned => "LEARNED_NOTE_UNPINNED_REASON",
            LearnedProofPastRetention => "LEARNED_PROOF_PAST_RETENTION_REASON",
            LearnedProofScattered => "LEARNED_PROOF_SCATTERED_REASON",
            LearnedProofWitness => "LEARNED_PROOF_WITNESS_REASON",
            LearnedProofRefused => "LEARNED_PROOF_REFUSED_REASON",
            LearnedProofBudget => "LEARNED_PROOF_BUDGET_REASON",
            MetricsShortLived => "METRICS_SHORT_LIVED_REASON",
            CoverageRetired => "COVERAGE_RETIRED_REASON",
            RewrittenFile => "REWRITTEN_FILE_REASON",
            RewrittenFilePause => "REWRITTEN_FILE_PAUSE_REASON",
            RewrittenFileLeft => "REWRITTEN_FILE_LEFT_REASON",
            UnreadFile => "UNREAD_FILE_REASON",
            SecondCopy => "SECOND_COPY_REASON",
            PauseArmFailed => "PAUSE_ARM_FAILED_REASON",
            PauseReleaseUnproven => "PAUSE_RELEASE_UNPROVEN_REASON",
            PauseStopDoubtSeen => "PAUSE_STOP_DOUBT_SEEN_REASON",
            PauseStopDoubtUnread => "PAUSE_STOP_DOUBT_UNREAD_REASON",
            PauseStopDoubtHooks => "PAUSE_STOP_DOUBT_HOOKS_REASON",
            PauseStopDoubtRemoval => "PAUSE_STOP_DOUBT_REMOVAL_REASON",
            PauseStopDoubtKey => "PAUSE_STOP_DOUBT_KEY_REASON",
            PauseStopDoubtArm => "PAUSE_STOP_DOUBT_ARM_REASON",
            MemberStopUnavailable => "MEMBER_STOP_UNAVAILABLE_REASON",
            HandoffStepProfile => "HANDOFF_REASON_STEP_PROFILE",
            HandoffStepTrace => "HANDOFF_REASON_STEP_TRACE",
            HandoffIdentity => "HANDOFF_REASON_IDENTITY",
            HandoffTailRetire => "HANDOFF_REASON_TAIL_RETIRE",
            HandoffTailCancelled => "HANDOFF_REASON_TAIL_CANCELLED",
            HandoffTailDeadline => "HANDOFF_REASON_TAIL_DEADLINE",
            HandoffTailDrain => "HANDOFF_REASON_TAIL_DRAIN",
            HandoffEventsDrain => "HANDOFF_REASON_EVENTS_DRAIN",
            HandoffEventsOpen => "HANDOFF_REASON_EVENTS_OPEN",
            HandoffCounter => "HANDOFF_REASON_COUNTER",
            HandoffRingLoss => "HANDOFF_REASON_RING_LOSS",
            HandoffKernel => "HANDOFF_REASON_KERNEL",
            StoppedBeforeAttach => "STOPPED_BEFORE_ATTACH_REASON",
            LastLookEnded => "LAST_LOOK_ENDED_REASON",
            LastLookLoaded => "LAST_LOOK_LOADED_REASON",
            LastLookUnchecked => "LAST_LOOK_UNCHECKED_REASON",
        }
    }

    /// The reported sentence, without any count: last-look rows carry
    /// their program count in the row, never in this text.
    pub(crate) const fn text(self) -> &'static str {
        match self {
            NullPointer => super::NULL_POINTER_REASON,
            EntryUnavailable => super::ENTRY_UNAVAILABLE,
            DiscoveryUnavailable => super::DISCOVERY_UNAVAILABLE,
            TableUnavailable => super::TABLE_UNAVAILABLE,
            SharedOverlayUncertainty => super::SHARED_OVERLAY_UNCERTAINTY,
            SameFileFoundLate => super::SAME_FILE_FOUND_LATE,
            FileNotProven => super::FILE_NOT_PROVEN,
            FileOtherFile => super::FILE_OTHER_FILE,
            FileThirdFile => super::FILE_THIRD_FILE,
            FileForged => super::FILE_FORGED,
            FileOpenForWriting => super::FILE_OPEN_FOR_WRITING,
            FileStillChanging => super::FILE_STILL_CHANGING,
            PhysicalIdentityAmbiguity => super::PHYSICAL_IDENTITY_AMBIGUITY,
            StaticGapIncomplete => super::STATIC_GAP_INCOMPLETE,
            StaticGapRecovered => super::STATIC_GAP_RECOVERED,
            ProcessViewCapacityExhausted => super::PROCESS_VIEW_CAPACITY_EXHAUSTED,
            DeepScanSelectionCapped => super::DEEP_SCAN_SELECTION_CAPPED,
            LoaderContextCapacityExhausted => super::LOADER_CONTEXT_CAPACITY_EXHAUSTED,
            LoaderContextChildReserve => super::LOADER_CONTEXT_CHILD_RESERVE,
            LoaderScanLedgerExceeded => super::LOADER_SCAN_LEDGER_EXCEEDED,
            LoaderArmLedgerFull => super::LOADER_ARM_LEDGER_FULL,
            DiscoveryWorkCeilingDeferred => super::DISCOVERY_WORK_CEILING_DEFERRED,
            TickQuantumDeferred => super::TICK_QUANTUM_DEFERRED,
            AdmissionWindowPending => super::ADMISSION_WINDOW_PENDING,
            ManifestObjectUnavailable => super::MANIFEST_OBJECT_UNAVAILABLE,
            PrearmObjectUnavailable => super::PREARM_OBJECT_UNAVAILABLE,
            DiscoveryTransportUnavailable => super::DISCOVERY_TRANSPORT_UNAVAILABLE,
            MidFlight => super::MID_FLIGHT_REASON,
            ExitRescan => super::EXIT_RESCAN_PUBLIC_REASON,
            ExitRescanUnproven => super::EXIT_RESCAN_UNPROVEN_PUBLIC_REASON,
            ScanBudget => super::SCAN_BUDGET_REASON,
            LoaderContext => super::LOADER_CONTEXT_REASON,
            MappingsKeptChanging => super::MAPPINGS_KEPT_CHANGING,
            LoaderHookUnset => super::LOADER_HOOK_UNSET_REASON,
            LoaderOnOverlay => super::LOADER_ON_OVERLAY_REASON,
            ListNotSeen => super::LIST_NOT_SEEN_REASON,
            RunTreeSurvivors => super::RUN_TREE_SURVIVORS,
            RunTreeDegraded => super::RUN_TREE_DEGRADED,
            RunTreeMembershipUnknown => super::RUN_TREE_MEMBERSHIP_UNKNOWN,
            LearnedFirstRun => super::LEARNED_FIRST_RUN_REASON,
            LearnedOverflow => super::LEARNED_OVERFLOW_REASON,
            LearnedCap => super::LEARNED_CAP_REASON,
            LearnedTableCap => super::LEARNED_TABLE_CAP_REASON,
            LearnedTableUnbound => super::LEARNED_TABLE_UNBOUND_REASON,
            LearnedTableLate => super::LEARNED_TABLE_LATE_REASON,
            LearnedTableFileOnly => super::LEARNED_TABLE_FILE_ONLY_REASON,
            LearnedTableSearchEnded => super::LEARNED_TABLE_SEARCH_ENDED_REASON,
            LearnedTableTooMany => super::LEARNED_TABLE_TOO_MANY_REASON,
            LearnedTableCutShort => super::LEARNED_TABLE_CUT_SHORT_REASON,
            LearnedUnavailable => super::LEARNED_UNAVAILABLE_REASON,
            LearnedReplacedDeleted => super::LEARNED_REPLACED_DELETED_REASON,
            LearnedUnnamedFile => super::LEARNED_UNNAMED_FILE_REASON,
            LearnedDisabled => super::LEARNED_DISABLED_REASON,
            LearnedMountNamespace => super::LEARNED_MOUNT_NAMESPACE_REASON,
            LearnedUnmarked => super::LEARNED_UNMARKED_REASON,
            LearnedUnjoined => super::LEARNED_UNJOINED_REASON,
            LearnedNoteAmbiguous => super::LEARNED_NOTE_AMBIGUOUS_REASON,
            LearnedNoteUnpinned => super::LEARNED_NOTE_UNPINNED_REASON,
            LearnedProofPastRetention => super::LEARNED_PROOF_PAST_RETENTION_REASON,
            LearnedProofScattered => super::LEARNED_PROOF_SCATTERED_REASON,
            LearnedProofWitness => super::LEARNED_PROOF_WITNESS_REASON,
            LearnedProofRefused => super::LEARNED_PROOF_REFUSED_REASON,
            LearnedProofBudget => super::LEARNED_PROOF_BUDGET_REASON,
            MetricsShortLived => super::METRICS_SHORT_LIVED_REASON,
            CoverageRetired => super::COVERAGE_RETIRED_REASON,
            RewrittenFile => super::REWRITTEN_FILE_REASON,
            RewrittenFilePause => super::REWRITTEN_FILE_PAUSE_REASON,
            RewrittenFileLeft => super::REWRITTEN_FILE_LEFT_REASON,
            UnreadFile => super::UNREAD_FILE_REASON,
            SecondCopy => super::SECOND_COPY_REASON,
            PauseArmFailed => super::PAUSE_ARM_FAILED_REASON,
            PauseReleaseUnproven => super::PAUSE_RELEASE_UNPROVEN_REASON,
            PauseStopDoubtSeen => super::PAUSE_STOP_DOUBT_SEEN_REASON,
            PauseStopDoubtUnread => super::PAUSE_STOP_DOUBT_UNREAD_REASON,
            PauseStopDoubtHooks => super::PAUSE_STOP_DOUBT_HOOKS_REASON,
            PauseStopDoubtRemoval => super::PAUSE_STOP_DOUBT_REMOVAL_REASON,
            PauseStopDoubtKey => super::PAUSE_STOP_DOUBT_KEY_REASON,
            PauseStopDoubtArm => super::PAUSE_STOP_DOUBT_ARM_REASON,
            MemberStopUnavailable => super::MEMBER_STOP_UNAVAILABLE_REASON,
            HandoffStepProfile => super::HANDOFF_REASON_STEP_PROFILE,
            HandoffStepTrace => super::HANDOFF_REASON_STEP_TRACE,
            HandoffIdentity => super::HANDOFF_REASON_IDENTITY,
            HandoffTailRetire => super::HANDOFF_REASON_TAIL_RETIRE,
            HandoffTailCancelled => super::HANDOFF_REASON_TAIL_CANCELLED,
            HandoffTailDeadline => super::HANDOFF_REASON_TAIL_DEADLINE,
            HandoffTailDrain => super::HANDOFF_REASON_TAIL_DRAIN,
            HandoffEventsDrain => super::HANDOFF_REASON_EVENTS_DRAIN,
            HandoffEventsOpen => super::HANDOFF_REASON_EVENTS_OPEN,
            HandoffCounter => super::HANDOFF_REASON_COUNTER,
            HandoffRingLoss => super::HANDOFF_REASON_RING_LOSS,
            HandoffKernel => super::HANDOFF_REASON_KERNEL,
            StoppedBeforeAttach => super::STOPPED_BEFORE_ATTACH_REASON,
            LastLookEnded => super::LAST_LOOK_ENDED_REASON,
            LastLookLoaded => super::LAST_LOOK_LOADED_REASON,
            LastLookUnchecked => super::LAST_LOOK_UNCHECKED_REASON,
        }
    }

    /// The subjects this reason stands under: fixed subjects by their
    /// owners' constants, entry rows under any watched function name (and
    /// the gated null slot under its renamed subject).
    pub(crate) fn subjects(self) -> &'static [&'static str] {
        use crate::render::{
            CAPTURE_START_SUBJECT, COVERAGE_RETIRED_SUBJECT, DISCOVERY_SUBJECT,
            LEARNED_SKIP_SUBJECT, MEMBER_STOP_SKIP_SUBJECT, METRICS_SHORT_LIVED_SUBJECT,
            PAUSE_SKIP_SUBJECT, RUN_TREE_SUBJECT,
        };
        match self {
            NullPointer => &[FUNCTION_NAME, crate::plan::UNKNOWN_FUNCTION_NAME],
            EntryUnavailable => &[FUNCTION_NAME],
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
            | ListNotSeen => &[DISCOVERY_SUBJECT],
            RunTreeSurvivors | RunTreeDegraded | RunTreeMembershipUnknown => &[RUN_TREE_SUBJECT],
            LearnedFirstRun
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
            | LearnedProofBudget => &[LEARNED_SKIP_SUBJECT],
            MetricsShortLived => &[METRICS_SHORT_LIVED_SUBJECT],
            CoverageRetired | RewrittenFile | RewrittenFilePause | RewrittenFileLeft
            | UnreadFile | SecondCopy => &[COVERAGE_RETIRED_SUBJECT],
            PauseArmFailed
            | PauseReleaseUnproven
            | PauseStopDoubtSeen
            | PauseStopDoubtUnread
            | PauseStopDoubtHooks
            | PauseStopDoubtRemoval
            | PauseStopDoubtKey
            | PauseStopDoubtArm => &[PAUSE_SKIP_SUBJECT],
            MemberStopUnavailable => &[MEMBER_STOP_SKIP_SUBJECT],
            HandoffStepProfile | HandoffStepTrace => &[
                crate::run::HANDOFF_STEP_PAUSE_ARM,
                crate::run::HANDOFF_STEP_EXEC,
                crate::run::HANDOFF_STEP_POST_RELEASE,
            ],
            HandoffIdentity => &[crate::run::HANDOFF_GAP_PROVIDER_IDENTITY],
            HandoffTailRetire | HandoffTailCancelled | HandoffTailDeadline | HandoffTailDrain => {
                &[crate::run::HANDOFF_GAP_ORIGINAL_ROOT_TAIL]
            }
            HandoffEventsDrain | HandoffEventsOpen => &[crate::run::HANDOFF_GAP_EVENTS_DRAIN],
            HandoffCounter => &[crate::run::HANDOFF_GAP_COUNTER_COLLECTION],
            HandoffRingLoss => &[crate::run::HANDOFF_GAP_RING_LOSS],
            HandoffKernel => &[crate::run::HANDOFF_GAP_KERNEL_EVIDENCE],
            StoppedBeforeAttach => &[CAPTURE_START_SUBJECT],
            LastLookEnded => &[p11scope_unseen::ENDED_PROGRAMS_SUBJECT],
            LastLookLoaded => &[p11scope_unseen::LOADED_LAST_SUBJECT],
            LastLookUnchecked => &[p11scope_unseen::UNCHECKED_SUBJECT],
        }
    }

    /// The report kinds this reason can stand in. Owned-only reasons
    /// (handoff, run tree, pause, first-map stop, the child reserve) stand
    /// in run reports only; the metrics scope row and the unseen-list row
    /// stand in metrics reports only; learned rows stand where file
    /// learning arms; last-look rows stand everywhere including inventory.
    #[cfg(test)]
    pub(crate) fn reports(self) -> &'static [ReportKind] {
        match self {
            HandoffStepProfile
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
            | RunTreeSurvivors
            | RunTreeDegraded
            | RunTreeMembershipUnknown
            | PauseArmFailed
            | PauseReleaseUnproven
            | PauseStopDoubtSeen
            | PauseStopDoubtUnread
            | PauseStopDoubtHooks
            | PauseStopDoubtRemoval
            | PauseStopDoubtKey
            | PauseStopDoubtArm
            | MemberStopUnavailable
            | LoaderContextChildReserve => RUN_ONLY,
            MetricsShortLived | ListNotSeen => METRICS_ONLY,
            LearnedFirstRun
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
            | LearnedProofBudget => LEARNING,
            LastLookEnded | LastLookLoaded | LastLookUnchecked => ALL_KINDS,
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
            | CoverageRetired
            | RewrittenFile
            | RewrittenFilePause
            | RewrittenFileLeft
            | UnreadFile
            | SecondCopy
            | StoppedBeforeAttach => ENGINE,
        }
    }
}
