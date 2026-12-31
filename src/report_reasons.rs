//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The one closed vocabulary of report skip reasons.
//!
//! Every sentence that can stand in `evidence.skipped[].reason` (top level
//! or per module), in an inventory gap row about the last look, or in the
//! concise histogram beside them is named here exactly once, as a constant
//! and as a [`ReportReason`] variant carrying its canonical name, its fixed
//! subjects and the report kinds it can stand in. The render fold
//! ([`ReportReason::from_internal_row`]) and the verdict lists
//! ([`ReportReason::histogram`], [`ReportReason::discovery_bucket_excluded`])
//! decide per variant with exhaustive matches and no wildcard, so the
//! compiler refuses a reason until every consumer handles it.
//!
//! How to add a reason: add its text as a constant below, add a variant,
//! and answer the compiler in `tables.rs` (`name`, `text`, `subjects`,
//! `reports`), `parse.rs` (when an internal row folds to it) and `emit.rs`
//! (`emit`, `histogram`, `discovery_bucket_excluded`, `is_last_look`).
//! Then regenerate `docs/schema/reasons-v3.json` (the test there says how)
//! and decide the reason in every judging script (the class test says where).
//! Move, do not reword: the sentences are pinned by goldens, the schema,
//! the checkers and the operator guide.
//!
//! Texts owned elsewhere are referenced, never copied: the file refusals
//! and the second-copy sentence live in `p11scope_providers`, the last-look
//! sentences in `p11scope_unseen`. Subjects stay with their owners; only
//! reason sentences centralize here.

mod emit;
mod parse;
mod tables;
#[cfg(test)]
mod tests;

pub(crate) use emit::HistogramStyle;

// ---------------------------------------------------------------------------
// Entry granularity: one row per function slot that could not be watched.
// ---------------------------------------------------------------------------

/// The skip reason of a NULL function-table entry. A NULL pointer can never
/// be called, so no call can be missed through it: it is a published fact,
/// never an observation gap.
pub(crate) const NULL_POINTER_REASON: &str = "null pointer";
pub(crate) const ENTRY_UNAVAILABLE: &str = "function entry unavailable";

// ---------------------------------------------------------------------------
// Discovery scope: losses that file under `discovery subject`.
// ---------------------------------------------------------------------------

pub(crate) const DISCOVERY_UNAVAILABLE: &str = "discovery unavailable";
pub(crate) const TABLE_UNAVAILABLE: &str = "function table unavailable in file-backed data";
pub(crate) const SHARED_OVERLAY_UNCERTAINTY: &str = "provider files with the same bytes could not be compared by the kernel; a call may be counted at more than one of them, or be missing";
/// The kernel said it when both had hooks and an identity already
/// ([`crate::discovery::identity::TOLD_LATE`]).
pub(crate) const SAME_FILE_FOUND_LATE: &str = "a provider file was found to be the same file as another one only after both were in use; totals can count its calls twice";
/// Another file under a known number got no hooks (`FileRefusal::text`).
pub(crate) const FILE_NOT_PROVEN: &str = p11scope_providers::FileRefusal::NotProven.text();
pub(crate) const FILE_OTHER_FILE: &str = p11scope_providers::FileRefusal::OtherFile.text();
pub(crate) const FILE_THIRD_FILE: &str = p11scope_providers::FileRefusal::ThirdFile.text();
pub(crate) const FILE_FORGED: &str = p11scope_providers::FileRefusal::Forged.text();
pub(crate) const FILE_OPEN_FOR_WRITING: &str =
    p11scope_providers::FileRefusal::OpenForWriting.text();
pub(crate) const FILE_STILL_CHANGING: &str = p11scope_providers::FileRefusal::StillChanging.text();
/// Audit F-13: equal mapping keys carry unequal or unavailable full
/// opened-file identities. A discovery-scope loss, not an entry loss.
pub(crate) const PHYSICAL_IDENTITY_AMBIGUITY: &str =
    "physical identity is ambiguous; the collision group was not attached";
pub(crate) const STATIC_GAP_INCOMPLETE: &str = "static probe coverage gap incomplete";
pub(crate) const STATIC_GAP_RECOVERED: &str = "static probes detached and exact pairs reattached";
/// OD34: fixed product-limit skips name their limit instead of redacting.
pub(crate) const PROCESS_VIEW_CAPACITY_EXHAUSTED: &str =
    "capture process-view capacity was exhausted; remaining generations were not scanned";
pub(crate) const DEEP_SCAN_SELECTION_CAPPED: &str = "discovery deep-scan selection was capped; unselected processes may contain undiscovered providers";
pub(crate) const LOADER_CONTEXT_CAPACITY_EXHAUSTED: &str =
    "loader context capacity 256 is exhausted";
/// The owned-command reserve refuses a descendant arm by its own name.
pub(crate) const LOADER_CONTEXT_CHILD_RESERVE: &str = "loader contexts 249-256 are reserved for the run's own command; a descendant arm past 248 was refused";
pub(crate) const LOADER_SCAN_LEDGER_EXCEEDED: &str =
    "a deferred loader memory scan exceeded the bounded loader-context ledger";
pub(crate) const LOADER_ARM_LEDGER_FULL: &str = "the bounded loader-arm catch-up ledger was full";
/// The renewing work-ceiling gap's finite public reason (controller
/// ruling 11:38): the engine's fixed internal sentence, copied here
/// so public output never drifts with internal rewording.
pub(crate) const DISCOVERY_WORK_CEILING_DEFERRED: &str = "capture discovery work ceiling reached; the interval's remaining work was deferred to the next interval";
/// The tick deep-scan quantum's finite public reason: a tick that
/// exhausted its deep-scan budget deferred its remaining views
/// (refreshed views or still-unadmitted newcomers) to the next tick.
pub(crate) const TICK_QUANTUM_DEFERRED: &str =
    "tick deep-scan quantum exhausted; the tick's remaining views were deferred to the next tick";
/// The tick admission window's finite public reason: newcomers
/// pending beyond the tick's admission budget, held at the window
/// and deferred to the next tick. Newcomer isolation is quantum-
/// caused and folds to the quantum reason, never here.
pub(crate) const ADMISSION_WINDOW_PENDING: &str =
    "tick admission window exhausted; pending new processes were deferred to the next tick";
/// Never-stop discovery gaps: one bad manifest object, pre-arm path,
/// or live-ring dequeue gaps without aborting siblings.
pub(crate) const MANIFEST_OBJECT_UNAVAILABLE: &str = "manifest object unavailable";
pub(crate) const PREARM_OBJECT_UNAVAILABLE: &str = "prearm object unavailable";
pub(crate) const DISCOVERY_TRANSPORT_UNAVAILABLE: &str = "discovery transport unavailable";
/// Gap-noise folds: mid-flight exits, scan-budget stops and
/// loader-context misses file under discovery subject with
/// finite reasons instead of the generic redaction.
pub(crate) const MID_FLIGHT_REASON: &str = "process exited mid-flight";
pub(crate) const SCAN_BUDGET_REASON: &str = "scan budget exhausted";
pub(crate) const LOADER_CONTEXT_REASON: &str = "no unique attached loader context";
/// Exit-rescan skips: the named exit row and its unproven twin.
pub(crate) const EXIT_RESCAN_PUBLIC_REASON: &str = "process exited during its memory re-scan";
pub(crate) const EXIT_RESCAN_UNPROVEN_PUBLIC_REASON: &str = "exit not proven at capture end";
/// A program whose mappings changed during each of up to 30 looks at it.
pub(crate) const MAPPINGS_KEPT_CHANGING: &str = "a program changed its mappings each time p11scope read it, so a library was not looked at in that program; its calls may be missing";
/// The hook in the dynamic loader of a program, which tells of a library that
/// is opened later before its first call, was not set. The engine files the
/// row with this text, or with this text and then its cause.
pub(crate) const LOADER_HOOK_UNSET_REASON: &str =
    "the hook that finds libraries opened later could not be set";
/// The same, where a link on the loader is not safe on this kernel.
pub(crate) const LOADER_ON_OVERLAY_REASON: &str = "the hook that finds libraries opened later could not be set: the loader is on an overlay and its file below was not found";
/// A getter handed out a list more often than its hook saw one: the hook was set
/// later, or a forked child has none.
pub(crate) const LIST_NOT_SEEN_REASON: &str = "a program got a function list that p11scope did not see; calls of functions that only this list has may be missing";

// ---------------------------------------------------------------------------
// Run-tree scope: a run that follows the command's child processes files its
// scope gaps under its own subject with finite reasons. The survivor count
// rides in `evidence.run_tree_handed_back`, never in the reason.
// ---------------------------------------------------------------------------

pub(crate) const RUN_TREE_SURVIVORS: &str = "process-tree members were still present when the command exited; their calls after the run end are out of scope";
pub(crate) const RUN_TREE_DEGRADED: &str = "only the started command is observed";
pub(crate) const RUN_TREE_MEMBERSHIP_UNKNOWN: &str = "handed-back descendants are unknown";

// ---------------------------------------------------------------------------
// Learned-file scope: file-learning gaps under their own subject. The
// staged-file count rides in `evidence.learned_staged_files`, the loss in
// `evidence.learned_event_loss`, the cap excess in
// `evidence.learned_cap_skipped`, never in the reason. The table
// cap shares the file cap's counter: the row names which budget refused.
// ---------------------------------------------------------------------------

pub(crate) const LEARNED_FIRST_RUN_REASON: &str =
    "a provider file was learned after its first use; its earlier calls were not observed";
pub(crate) const LEARNED_OVERFLOW_REASON: &str =
    "file-learning events were lost; some provider files may not have been learned";
pub(crate) const LEARNED_CAP_REASON: &str =
    "file learning reached its 32-file per-capture cap; further provider files were not learned";
pub(crate) const LEARNED_TABLE_CAP_REASON: &str = "table learning reached its 32-module per-capture cap; further provider tables were not learned";
pub(crate) const LEARNED_TABLE_UNBOUND_REASON: &str =
    "a learned provider's tables lost their pinned identity; its calls were not observed";
pub(crate) const LEARNED_TABLE_LATE_REASON: &str = "the function table of a learned provider file was read late or not at all; calls through it to functions that are not exported may be missing before that";
/// A provider can hand out a table that it makes while it runs. Neither the
/// file nor a scan that finds the file's tables in memory tells that. Only a
/// getter seen returning one does.
pub(crate) const LEARNED_TABLE_FILE_ONLY_REASON: &str = "no program was seen receiving the function table of a learned provider file; calls through another table than the ones in the file may be missing";
/// The allowance grows with the bytes that the file occupies. Holes and
/// repeated readings use it up, and some file systems name no bytes at all.
pub(crate) const LEARNED_TABLE_SEARCH_ENDED_REASON: &str = "the search for function tables in a learned provider file used up its allowance before the end of the file; calls through a table it did not reach may be missing";
pub(crate) const LEARNED_TABLE_TOO_MANY_REASON: &str = "a learned provider file has more relocations or function tables than p11scope reads from a file; calls of very short tools through its tables may be missing";
pub(crate) const LEARNED_TABLE_CUT_SHORT_REASON: &str = "a learned provider file became shorter or unreadable while p11scope searched it for function tables; calls through a table it did not reach may be missing";
pub(crate) const LEARNED_UNAVAILABLE_REASON: &str =
    "file learning was unavailable; short-lived first loads of new provider files were not learned";
pub(crate) const LEARNED_REPLACED_DELETED_REASON: &str =
    "a provider file was replaced or deleted before staging; it was not learned";
pub(crate) const LEARNED_UNNAMED_FILE_REASON: &str = "the kernel did not say which file a learned provider in a container is; it got no hooks, so its calls are missing";
pub(crate) const LEARNED_DISABLED_REASON: &str = "file learning was disabled by the operator; short-lived first loads of new provider files were not learned";
pub(crate) const LEARNED_MOUNT_NAMESPACE_REASON: &str = "file learning cannot see filesystems outside the observer's mount namespace; provider files opened only there were not learned";
pub(crate) const LEARNED_UNMARKED_REASON: &str = "some filesystems were not marked for file learning, or a re-mark pass was still pending or could not start; short-lived first loads of new provider files opened only there were not learned";
pub(crate) const LEARNED_UNJOINED_REASON: &str =
    "a learned loader note never joined a planned row; its file is listed unattached";
pub(crate) const LEARNED_NOTE_AMBIGUOUS_REASON: &str =
    "a learned note key names more than one live file; the note is listed without file details";
pub(crate) const LEARNED_NOTE_UNPINNED_REASON: &str =
    "no live pin remains for a learned note key; the note is listed without file details";
pub(crate) const LEARNED_PROOF_PAST_RETENTION_REASON: &str = "a provider file's tables extended past the proof's byte retention, so its exports could not be established; it was not learned";
pub(crate) const LEARNED_PROOF_SCATTERED_REASON: &str = "a provider file's section and dynamic-segment views disagreed, so its exports could not be established; it was not learned";
pub(crate) const LEARNED_PROOF_WITNESS_REASON: &str = "a provider file's exports witness faulted mid-walk, so its exports could not be established; it was not learned";
pub(crate) const LEARNED_PROOF_REFUSED_REASON: &str = "a provider file refused examination, so its exports could not be established; it was not learned";
pub(crate) const LEARNED_PROOF_BUDGET_REASON: &str = "a provider file exhausted the hash-work budget, so its exports could not be established; it was not learned";

// ---------------------------------------------------------------------------
// Metrics short-lived scope: metrics captures never arm file learning, so
// providers mapped only by short-lived processes that exited before any scan
// examined them are never attached there. The gap count rides in
// `evidence.pid_descendant_gaps`, never in the reason. Filed only in the
// metrics lane, and only when the capture actually lost short-lived
// processes: profile and trace learn (with their own rows), owned runs learn
// from their own tree, and a metrics capture that scanned every short-lived
// mapper attached its providers through the scan.
// ---------------------------------------------------------------------------

pub(crate) const METRICS_SHORT_LIVED_REASON: &str = "providers loaded only by short-lived processes are not attached in metrics mode (no file learning)";

// ---------------------------------------------------------------------------
// Counting coverage: live attached counting slots detached by a mid-capture
// global retire, and provider files rewritten mid-capture, file their gap
// rows under their own subject. The affected-slot count rides in
// `evidence.coverage_retired_slots`, the interval in the record's
// `coverage_retired` unobserved window, never in the reason.
// ---------------------------------------------------------------------------

pub(crate) const COVERAGE_RETIRED_REASON: &str =
    "counting probes were retired mid-capture; calls in the retire window were not observed";
/// A provider file rewritten during the capture files its rows under the same
/// subject: its hooks are taken off and set anew.
pub(crate) const REWRITTEN_FILE_REASON: &str = "a provider file was rewritten during the capture; calls just after the change can be counted under the old file, and calls after its hooks were taken off were not counted until its new bytes were hooked";
pub(crate) const REWRITTEN_FILE_PAUSE_REASON: &str = "a provider file was rewritten again and again; its new bytes were read only after a pause of up to 60 seconds, and calls in the pause were not counted";
pub(crate) const REWRITTEN_FILE_LEFT_REASON: &str = "a provider file was rewritten during the capture and --module-only has not hooked its new bytes; its calls from then on are not counted";
pub(crate) const UNREAD_FILE_REASON: &str = "a provider file changed during the capture and its bytes were not read again; its hooks stayed, and calls since the change may be calls of other bytes";
/// A container changed the times or the mode of its library, and a program loaded
/// that copy while another one still uses the file from before.
pub(crate) const SECOND_COPY_REASON: &str = p11scope_providers::SECOND_COPY_REASON;

// ---------------------------------------------------------------------------
// Owned pause: a run whose pause arm failed before the first epoch files its
// gap row under its own subject. The failed arm's count rides in
// `evidence.pause_partial`, never in the reason. A release the failed arm
// could not prove files the second fixed row under the same subject, and an
// authorization withdrawn while a hook could still win it files one that says
// why there is no proof.
// ---------------------------------------------------------------------------

pub(crate) const PAUSE_ARM_FAILED_REASON: &str =
    "the pause arm failed before the first epoch; the owned child ran without pause protection";
pub(crate) const PAUSE_STOP_DOUBT_SEEN_REASON: &str = "the owned pause was withdrawn without proof that no hook had used it (a stop was seen on the child); the owned child may have been stopped and was resumed";
pub(crate) const PAUSE_STOP_DOUBT_UNREAD_REASON: &str = "the owned pause was withdrawn without proof that no hook had used it (the state of the child could not be read); the owned child may have been stopped and was resumed";
pub(crate) const PAUSE_STOP_DOUBT_HOOKS_REASON: &str = "the owned pause was withdrawn without proof that no hook had used it (running hooks could not be waited for); the owned child may have been stopped and was resumed";
pub(crate) const PAUSE_STOP_DOUBT_REMOVAL_REASON: &str = "the owned pause was withdrawn without proof that no hook had used it (the key could not be removed); the owned child may have been stopped and was resumed";
pub(crate) const PAUSE_STOP_DOUBT_KEY_REASON: &str = "the owned pause was withdrawn without proof that no hook had used it (the key was missing or unreadable); the owned child may have been stopped and was resumed";
pub(crate) const PAUSE_STOP_DOUBT_ARM_REASON: &str = "the owned pause was withdrawn without proof that no hook had used it (the result of the arm is not known); the owned child may have been stopped and was resumed";
/// One reason for each way that the proof can be missing.
#[cfg(test)]
pub(crate) const PAUSE_STOP_DOUBT_REASONS: [&str; 6] = [
    PAUSE_STOP_DOUBT_SEEN_REASON,
    PAUSE_STOP_DOUBT_UNREAD_REASON,
    PAUSE_STOP_DOUBT_HOOKS_REASON,
    PAUSE_STOP_DOUBT_REMOVAL_REASON,
    PAUSE_STOP_DOUBT_KEY_REASON,
    PAUSE_STOP_DOUBT_ARM_REASON,
];
pub(crate) const PAUSE_RELEASE_UNPROVEN_REASON: &str = "the release after a failed pause arm could not be proven; the owned child may have waited stopped";

// ---------------------------------------------------------------------------
// Run first-map stop: a run whose member-stop object (or watchdog) could not
// start files its gap row under its own subject. No call count is claimed,
// never guessed.
// ---------------------------------------------------------------------------

pub(crate) const MEMBER_STOP_UNAVAILABLE_REASON: &str =
    "the run first-map stop was unavailable; descendants ran without first-map protection";

// ---------------------------------------------------------------------------
// Owned handoff: a run whose startup step failed after probes attached seals
// a partial report naming the failed step, with every drain and read failure
// behind it as a named gap under its own subject. The failed step rides in
// `name` (one of the handoff step subjects); drain and read failures ride
// under their own gap subjects. Finite handoff step names for the
// partial-report gap: the stderr error carries the step's details, the
// report names the step.
// ---------------------------------------------------------------------------

pub(crate) const HANDOFF_REASON_STEP_PROFILE: &str = "the owned startup step failed before the capture loop; the report holds what was captured up to the failure";
pub(crate) const HANDOFF_REASON_STEP_TRACE: &str = "the owned startup step failed before the capture loop; the trace holds what was captured up to the failure";
pub(crate) const HANDOFF_REASON_IDENTITY: &str =
    "the terminal identity recheck failed; provider sameness is unproven";
pub(crate) const HANDOFF_REASON_TAIL_RETIRE: &str =
    "the reaped child's tail could not be retired; its events may be missing or double-counted";
pub(crate) const HANDOFF_REASON_TAIL_CANCELLED: &str =
    "the reaped child's tail drain was cancelled; its events are unproven";
/// The root-tail drain deadline passed (never a cancellation: a deadline
/// is never relabeled as one).
pub(crate) const HANDOFF_REASON_TAIL_DEADLINE: &str =
    "the reaped child's tail drain reached its deadline; its events are unproven";
pub(crate) const HANDOFF_REASON_TAIL_DRAIN: &str =
    "the reaped child's tail drain failed; its events are unproven";
pub(crate) const HANDOFF_REASON_EVENTS_DRAIN: &str =
    "the terminal event drain failed; calls past the failure are unproven";
pub(crate) const HANDOFF_REASON_EVENTS_OPEN: &str =
    "the EVENTS reader could not be opened; calls are unproven";
pub(crate) const HANDOFF_REASON_COUNTER: &str =
    "the terminal counter read failed; counts are unproven";
pub(crate) const HANDOFF_REASON_RING_LOSS: &str =
    "the ring-loss line could not be emitted; loss is unproven";
pub(crate) const HANDOFF_REASON_KERNEL: &str =
    "the terminal kernel evidence read failed; loss is unproven";
/// Every reason the handoff seals file, for the closed-enum test.
#[cfg(test)]
pub(crate) const HANDOFF_REASONS: &[&str] = &[
    HANDOFF_REASON_STEP_PROFILE,
    HANDOFF_REASON_STEP_TRACE,
    HANDOFF_REASON_IDENTITY,
    HANDOFF_REASON_TAIL_RETIRE,
    HANDOFF_REASON_TAIL_CANCELLED,
    HANDOFF_REASON_TAIL_DEADLINE,
    HANDOFF_REASON_TAIL_DRAIN,
    HANDOFF_REASON_EVENTS_DRAIN,
    HANDOFF_REASON_EVENTS_OPEN,
    HANDOFF_REASON_COUNTER,
    HANDOFF_REASON_RING_LOSS,
    HANDOFF_REASON_KERNEL,
];

// ---------------------------------------------------------------------------
// Capture start: a stop that came while the programs were loaded. Nothing was
// attached, so the report says that, not the generic discovery loss. The
// start-up step in the engine files the row with these two texts.
// ---------------------------------------------------------------------------

pub(crate) const STOPPED_BEFORE_ATTACH_REASON: &str =
    "stopped before the probes were attached; no call was counted";

// ---------------------------------------------------------------------------
// Last look: what a command says about the programs that have no hook on the
// loader. The report writes the count beside the sentence (`programs`); the
// sentence itself is one of these three.
// ---------------------------------------------------------------------------

pub(crate) const LAST_LOOK_ENDED_REASON: &str = p11scope_unseen::ENDED_REASON;
pub(crate) const LAST_LOOK_LOADED_REASON: &str = p11scope_unseen::LOADED_REASON;
pub(crate) const LAST_LOOK_UNCHECKED_REASON: &str = p11scope_unseen::UNCHECKED_REASON;

/// A report kind a reason can stand in: the command that wrote the report.
/// `run` is an owned run (its profile or trace seal); `inventory` carries
/// only the last-look rows, in its own gap list. Read by the conformance
/// test that compares the generated file with the type.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReportKind {
    Run,
    Profile,
    Trace,
    Metrics,
    Inventory,
}

#[cfg(test)]
impl ReportKind {
    /// The file's word for the kind.
    pub(crate) fn slug(self) -> &'static str {
        match self {
            ReportKind::Run => "run",
            ReportKind::Profile => "profile",
            ReportKind::Trace => "trace",
            ReportKind::Metrics => "metrics",
            ReportKind::Inventory => "inventory",
        }
    }
}

/// One reported loss sentence. The variant is the closed identity every
/// consumer matches on; the sentence itself stays a constant above so filing
/// sites keep naming it without going through the fold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReportReason {
    NullPointer,
    EntryUnavailable,
    DiscoveryUnavailable,
    TableUnavailable,
    SharedOverlayUncertainty,
    SameFileFoundLate,
    FileNotProven,
    FileOtherFile,
    FileThirdFile,
    FileForged,
    FileOpenForWriting,
    FileStillChanging,
    PhysicalIdentityAmbiguity,
    StaticGapIncomplete,
    StaticGapRecovered,
    ProcessViewCapacityExhausted,
    DeepScanSelectionCapped,
    LoaderContextCapacityExhausted,
    LoaderContextChildReserve,
    LoaderScanLedgerExceeded,
    LoaderArmLedgerFull,
    DiscoveryWorkCeilingDeferred,
    TickQuantumDeferred,
    AdmissionWindowPending,
    ManifestObjectUnavailable,
    PrearmObjectUnavailable,
    DiscoveryTransportUnavailable,
    MidFlight,
    ExitRescan,
    ExitRescanUnproven,
    ScanBudget,
    LoaderContext,
    MappingsKeptChanging,
    LoaderHookUnset,
    LoaderOnOverlay,
    ListNotSeen,
    RunTreeSurvivors,
    RunTreeDegraded,
    RunTreeMembershipUnknown,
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
    LearnedUnjoined,
    LearnedNoteAmbiguous,
    LearnedNoteUnpinned,
    LearnedProofPastRetention,
    LearnedProofScattered,
    LearnedProofWitness,
    LearnedProofRefused,
    LearnedProofBudget,
    MetricsShortLived,
    CoverageRetired,
    RewrittenFile,
    RewrittenFilePause,
    RewrittenFileLeft,
    UnreadFile,
    SecondCopy,
    PauseArmFailed,
    PauseReleaseUnproven,
    PauseStopDoubtSeen,
    PauseStopDoubtUnread,
    PauseStopDoubtHooks,
    PauseStopDoubtRemoval,
    PauseStopDoubtKey,
    PauseStopDoubtArm,
    MemberStopUnavailable,
    HandoffStepProfile,
    HandoffStepTrace,
    HandoffIdentity,
    HandoffTailRetire,
    HandoffTailCancelled,
    HandoffTailDeadline,
    HandoffTailDrain,
    HandoffEventsDrain,
    HandoffEventsOpen,
    HandoffCounter,
    HandoffRingLoss,
    HandoffKernel,
    StoppedBeforeAttach,
    LastLookEnded,
    LastLookLoaded,
    LastLookUnchecked,
}

impl ReportReason {
    /// Every reason in canonical order: the order the generated file lists.
    pub(crate) const ALL: &[ReportReason; 95] = &[
        ReportReason::NullPointer,
        ReportReason::EntryUnavailable,
        ReportReason::DiscoveryUnavailable,
        ReportReason::TableUnavailable,
        ReportReason::SharedOverlayUncertainty,
        ReportReason::SameFileFoundLate,
        ReportReason::FileNotProven,
        ReportReason::FileOtherFile,
        ReportReason::FileThirdFile,
        ReportReason::FileForged,
        ReportReason::FileOpenForWriting,
        ReportReason::FileStillChanging,
        ReportReason::PhysicalIdentityAmbiguity,
        ReportReason::StaticGapIncomplete,
        ReportReason::StaticGapRecovered,
        ReportReason::ProcessViewCapacityExhausted,
        ReportReason::DeepScanSelectionCapped,
        ReportReason::LoaderContextCapacityExhausted,
        ReportReason::LoaderContextChildReserve,
        ReportReason::LoaderScanLedgerExceeded,
        ReportReason::LoaderArmLedgerFull,
        ReportReason::DiscoveryWorkCeilingDeferred,
        ReportReason::TickQuantumDeferred,
        ReportReason::AdmissionWindowPending,
        ReportReason::ManifestObjectUnavailable,
        ReportReason::PrearmObjectUnavailable,
        ReportReason::DiscoveryTransportUnavailable,
        ReportReason::MidFlight,
        ReportReason::ExitRescan,
        ReportReason::ExitRescanUnproven,
        ReportReason::ScanBudget,
        ReportReason::LoaderContext,
        ReportReason::MappingsKeptChanging,
        ReportReason::LoaderHookUnset,
        ReportReason::LoaderOnOverlay,
        ReportReason::ListNotSeen,
        ReportReason::RunTreeSurvivors,
        ReportReason::RunTreeDegraded,
        ReportReason::RunTreeMembershipUnknown,
        ReportReason::LearnedFirstRun,
        ReportReason::LearnedOverflow,
        ReportReason::LearnedCap,
        ReportReason::LearnedTableCap,
        ReportReason::LearnedTableUnbound,
        ReportReason::LearnedTableLate,
        ReportReason::LearnedTableFileOnly,
        ReportReason::LearnedTableSearchEnded,
        ReportReason::LearnedTableTooMany,
        ReportReason::LearnedTableCutShort,
        ReportReason::LearnedUnavailable,
        ReportReason::LearnedReplacedDeleted,
        ReportReason::LearnedUnnamedFile,
        ReportReason::LearnedDisabled,
        ReportReason::LearnedMountNamespace,
        ReportReason::LearnedUnmarked,
        ReportReason::LearnedUnjoined,
        ReportReason::LearnedNoteAmbiguous,
        ReportReason::LearnedNoteUnpinned,
        ReportReason::LearnedProofPastRetention,
        ReportReason::LearnedProofScattered,
        ReportReason::LearnedProofWitness,
        ReportReason::LearnedProofRefused,
        ReportReason::LearnedProofBudget,
        ReportReason::MetricsShortLived,
        ReportReason::CoverageRetired,
        ReportReason::RewrittenFile,
        ReportReason::RewrittenFilePause,
        ReportReason::RewrittenFileLeft,
        ReportReason::UnreadFile,
        ReportReason::SecondCopy,
        ReportReason::PauseArmFailed,
        ReportReason::PauseReleaseUnproven,
        ReportReason::PauseStopDoubtSeen,
        ReportReason::PauseStopDoubtUnread,
        ReportReason::PauseStopDoubtHooks,
        ReportReason::PauseStopDoubtRemoval,
        ReportReason::PauseStopDoubtKey,
        ReportReason::PauseStopDoubtArm,
        ReportReason::MemberStopUnavailable,
        ReportReason::HandoffStepProfile,
        ReportReason::HandoffStepTrace,
        ReportReason::HandoffIdentity,
        ReportReason::HandoffTailRetire,
        ReportReason::HandoffTailCancelled,
        ReportReason::HandoffTailDeadline,
        ReportReason::HandoffTailDrain,
        ReportReason::HandoffEventsDrain,
        ReportReason::HandoffEventsOpen,
        ReportReason::HandoffCounter,
        ReportReason::HandoffRingLoss,
        ReportReason::HandoffKernel,
        ReportReason::StoppedBeforeAttach,
        ReportReason::LastLookEnded,
        ReportReason::LastLookLoaded,
        ReportReason::LastLookUnchecked,
    ];
}
