//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The original-file witness for overlay deep scans: after an overlayfs
//! copy-up, a process still running the old lower-layer file keeps a
//! mapping whose `(dev, ino)` equals the fresh upper file, so the
//! deep-scan `(dev, ino)` join would attribute the stale mapper to the
//! fresh file. [`original_file_witness_required`] names that shape; the
//! witness proves the association in the kernel (the existing VMA
//! identity session, one examined anchor plus one target run) or the
//! scan reports the row as unknown with the finite gap
//! `original_file_unproven`. A fresh mapper still joins exactly.
//!
//! The witness never takes a userspace fallback: its confirm IO
//! ([`WitnessNoFallback`]) refuses every `map_files` proof, so a kernel
//! run that is unavailable for any reason yields the gap, never an edge.

use crate::discovery::identity::{ExaminedObject, PinnedObjects};
use crate::discovery::kernel_identity::{
    AnchorDeny, AnchorPass, ExaminedCustody, IdentitySession, KernelAnchorExclusions,
    KernelMemberProbe, RunFailure,
};
use crate::discovery::scan::CaptureWorkBudget;
use crate::discovery::sweep_attribution::{
    CensusError, Confirmation, KnownKeyIndex, MemberProbe, OsConfirmIo, RangeProof, SegmentPolicy,
    Slot, WitnessNoFallback,
};
use scopekit_hostenv::lease::ReservationOwner;
use scopekit_identity::file::mapped::MappedFile;
use scopekit_procfs::maps::ObjectKey;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

mod answers;
pub(crate) use answers::{Answers, FileSeen};
mod retry;
pub(crate) use retry::{counts_for_rotation, retry_next_pass, sweep_fate};

/// Witness queries per deep scan. A provider group normally carries one
/// or two caller ranges; eight covers double loads plus margin while
/// bounding the added scan latency to eight anchor-plus-target runs
/// (milliseconds each; the privileged twins and the D1 cost run pin the
/// per-query wall time). Exhaustion fail-closes to the gap, separate
/// from the sweep's `MAX_TARGET_ATTEMPTS_PER_PASS` (per installed pass —
/// each witness query installs its own pass, so that cap cannot bound
/// the witness).
pub(crate) const OVERLAY_WITNESS_QUERIES_PER_SCAN: u32 = 8;

/// Witness queries per sweep pass for watched overlay keys with no sweep
/// kernel route (live capture: attach-set exclusions refuse their sweep
/// anchors). D-P1 budget: one private-session query per watched
/// (pid, key), same 8-query bound as a deep scan; exhaustion keeps the
/// named `overlay_kernel_unavailable` loss, never a userspace join.
/// Attempt-cap, cgroup and oversized paths take no witness query.
pub(crate) const OVERLAY_SWEEP_WITNESS_QUERIES_PER_PASS: u32 = 8;

/// Witness queries per sweep pass with no kernel route at all (auto
/// fell back: a nested observer's numbering mismatch, missing BTF).
/// Every refused overlay candidate proves through the private session
/// — the only prover on such passes — so the budget covers the whole
/// refused set of an inventory-sized sweep (cells need ~300) instead
/// of the rare-exclusion bound above. Each query runs under the same
/// 500 ms ceiling as every target run and the capture deadline still
/// fail-closes it, so the pass cost stays bounded; the rotation
/// accumulates past the bound across passes exactly like the
/// kernel-pass window.
pub(crate) const OVERLAY_SWEEP_WITNESS_QUERIES_PER_PASS_NO_ROUTE: u32 = 1024;

/// The sweep's kernel witness for overlay keys with no sweep route.
/// Production runs the private session below; tests script verdicts.
pub(crate) trait SweepWitness {
    fn prove(
        &mut self,
        pid: u32,
        file: &File,
        held: &MappedFile,
        key: ObjectKey,
        ranges: &[(u64, u64)],
        budget: &mut CaptureWorkBudget,
    ) -> WitnessVerdict;

    /// This pass's witness budget: the window covers one budget of
    /// consecutive refused candidates. The kernel-pass bound unless
    /// overridden.
    fn queries_per_pass(&self) -> u32 {
        OVERLAY_SWEEP_WITNESS_QUERIES_PER_PASS
    }
}

/// Production sweep witness: the private session with no attach-set
/// exclusions, under a per-pass budget (the D-P1 bound, or the
/// no-route bound where no kernel run exists at all).
pub(crate) struct KernelSweepWitness {
    used: u32,
    answered: u32,
    cap: u32,
}

impl KernelSweepWitness {
    pub(crate) fn new() -> Self {
        Self {
            used: 0,
            answered: 0,
            cap: OVERLAY_SWEEP_WITNESS_QUERIES_PER_PASS,
        }
    }

    pub(crate) fn with_budget(queries_per_pass: u32) -> Self {
        Self {
            used: 0,
            answered: 0,
            cap: queries_per_pass,
        }
    }

    /// Queries spent so far: the pass advances its witness rotation
    /// by this count, so the next pass continues past the candidates
    /// this pass already proved.
    pub(crate) fn used(&self) -> u32 {
        self.used
    }

    /// Answers that move the rotation ([`counts_for_rotation`]): every
    /// real question counts, a capped pass none.
    pub(crate) fn answered(&self) -> u32 {
        self.answered
    }
}

impl SweepWitness for KernelSweepWitness {
    fn prove(
        &mut self,
        pid: u32,
        file: &File,
        held: &MappedFile,
        key: ObjectKey,
        ranges: &[(u64, u64)],
        budget: &mut CaptureWorkBudget,
    ) -> WitnessVerdict {
        if self.used >= self.cap {
            return WitnessVerdict::Failed(WitnessFailure::BudgetExhausted);
        }
        self.used += 1;
        // The sweep loss stays the bare `overlay_kernel_unavailable`
        // label: only the deep-scan gap carries the failed stage, and a
        // failed sweep query's stage is visible only in the gated
        // timings line the diagnosed prove step still emits below.
        let outcome = prove_original_file_diagnosed(pid, file, held, key, ranges, budget);
        let verdict = sweep_fate(&outcome);
        self.answered += u32::from(counts_for_rotation(verdict));
        verdict
    }

    fn queries_per_pass(&self) -> u32 {
        self.cap
    }
}

/// The lone anchor of a single-candidate pass always takes slot zero:
/// candidates are numbered positionally
/// (`kernel_identity.rs`, examined push) and a lone anchor has nothing
/// to alias, so the install cannot remap it. Any deviation (a malformed
/// stream, a non-anchor range) compares unequal and fail-closes to a
/// refusal, never a join.
const WITNESS_SINGLE_ANCHOR_SLOT: Slot = Slot(0);

/// The finite public gap: the scan could not prove the mapping is the
/// held file, so the row is unknown. Failure causes stay internal; the
/// four reason strings below are the whole published vocabulary.
pub(crate) const ORIGINAL_FILE_UNPROVEN: &str = "original_file_unproven";

/// The kernel proved the mapping is another file (the stale shape).
pub(crate) const GAP_WITNESS_REFUSED: &str =
    "original_file_unproven: the kernel witness proved another file";
/// The scan spent its witness budget.
pub(crate) const GAP_BUDGET_EXHAUSTED: &str =
    "original_file_unproven: witness query budget exhausted";
/// The kernel proof could not run (no anchor, deadline, failed run).
/// The family prefix: diagnosed refusals append the plain-words stage
/// ([`WitnessDiagnosis::enriched_reason`]).
pub(crate) const GAP_WITNESS_UNAVAILABLE: &str =
    "original_file_unproven: kernel witness unavailable";
/// The held file could not be installed as the witness anchor.
pub(crate) const GAP_ANCHOR_BINDING_FAILED: &str =
    "original_file_unproven: witness anchor binding failed";

/// Mint the next witness generation. Each query mints fresh under the
/// session lock and holds the lock across install and confirm, so both
/// share exactly one generation: a stale-generation confirmation cannot
/// validate, and the only generation failure is counter exhaustion, which
/// fail-closes unavailable. The mint caps at the kernel session's `u32`
/// generation bound, so exhaustion surfaces as `GenerationOverflow`
/// instead of an anchor-binding failure at install.
fn next_witness_generation(current: u64) -> Option<u64> {
    let next = current.checked_add(1)?;
    (next < u64::from(u32::MAX)).then_some(next)
}

/// Why a witness query failed. Internal: the public surface is the gap
/// reason ([`WitnessVerdict::gap_reason`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WitnessFailure {
    BudgetExhausted,
    Unavailable,
    AnchorBindingFailed,
    /// A final failure ([`sweep_fate`]): asking again cannot answer.
    /// Counts for the rotation, reported as never-answered.
    Dead,
}

/// What one witness query concluded about the trigger range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WitnessVerdict {
    SameFile,
    OtherFile,
    Failed(WitnessFailure),
}

impl WitnessVerdict {
    /// The gap reason for a refusal, or `None` for a join. The four
    /// strings are fixed: no pids, paths, addresses or run detail.
    pub(crate) fn gap_reason(&self) -> Option<&'static str> {
        let reason = match self {
            WitnessVerdict::SameFile => None,
            WitnessVerdict::OtherFile => Some(GAP_WITNESS_REFUSED),
            WitnessVerdict::Failed(WitnessFailure::BudgetExhausted) => Some(GAP_BUDGET_EXHAUSTED),
            WitnessVerdict::Failed(WitnessFailure::Unavailable) => Some(GAP_WITNESS_UNAVAILABLE),
            WitnessVerdict::Failed(WitnessFailure::AnchorBindingFailed) => {
                Some(GAP_ANCHOR_BINDING_FAILED)
            }
            WitnessVerdict::Failed(WitnessFailure::Dead) => Some(GAP_WITNESS_UNAVAILABLE),
        };
        if let Some(reason) = reason {
            debug_assert!(
                reason.starts_with(ORIGINAL_FILE_UNPROVEN),
                "gap reason without the finite prefix"
            );
        }
        reason
    }

    fn log_word(&self) -> &'static str {
        match self {
            WitnessVerdict::SameFile => "same_file",
            WitnessVerdict::OtherFile => "other_file",
            WitnessVerdict::Failed(WitnessFailure::BudgetExhausted) => "budget_exhausted",
            WitnessVerdict::Failed(WitnessFailure::Unavailable) => "unavailable",
            WitnessVerdict::Failed(WitnessFailure::AnchorBindingFailed) => "anchor_binding_failed",
            WitnessVerdict::Failed(WitnessFailure::Dead) => "dead",
        }
    }
}

/// Which witness stage failed: the finite vocabulary behind an
/// unavailable verdict. The public gap keeps the canonical prefix and
/// appends the stage's plain-words note. Notes name no pids, paths,
/// addresses or run detail; the functional-probe stage tag is the only
/// interpolation, and it is itself a fixed probe tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WitnessStage {
    /// The pass over a cgroup has asked its share; the next one goes on.
    WaitsForNextPass,
    /// The capture deadline was already spent before the query.
    DeadlineSpent,
    /// The held fd could not be duplicated for the anchor.
    FdClone,
    /// The process-wide session lock was unavailable.
    SessionLock,
    /// The BTF selection deny, by label.
    BtfFixMissing,
    BtfNoTaskIterPidfd,
    BtfUnreadable,
    /// vmlinux BTF would not parse.
    BtfParse,
    /// No exec-capable probe directory.
    ProbeDir,
    /// The identity object failed to load: permission, verifier or
    /// object, a missing program, or an unretainable program fd.
    ObjectLoadPermission,
    ObjectLoadFailed,
    ObjectLoadMissingProgram,
    ObjectLoadFdRetain,
    /// The functional probe failed at its stage tag.
    FunctionalProbe {
        stage: &'static str,
    },
    /// The functional probe ran but its report failed the checks.
    ProbeMismatch,
    /// The capture deadline expired before the run could start.
    CaptureDeadline,
    /// The monotonic clock could not be read to compare against the
    /// capture deadline.
    DeadlineClock,
    /// The target run exceeded its deadline (overdue). Each witness
    /// query resets the deadline streak first, so one overdue run
    /// refuses only itself, never the rest of the inventory.
    TargetOverdue,
    /// Explicit `--identity-backend userspace`: the operator asked for
    /// no BPF, so the deep-scan witness stays off.
    ExplicitUserspace,
    /// The anchor FD census failed.
    FdCensus,
    /// The anchor FD census overran its budget (scheduling stall):
    /// retryable next pass, unlike [`Self::FdCensus`].
    FdCensusTimeout,
    /// The held file was refused as the witness anchor.
    AnchorOffer,
    /// The held file was refused as the witness anchor because its FD
    /// census overran its budget: retryable next pass.
    AnchorOfferTimeout,
    /// The anchor reservation failed to reconcile.
    AnchorReconcile,
    /// The anchor reservation census overran its budget: retryable
    /// next pass.
    AnchorReconcileTimeout,
    /// The witness generation counter overflowed.
    GenerationOverflow,
    /// The kernel run was lost before confirmation.
    ConfirmationLost,
    /// The target exited before confirmation.
    TargetExited,
    /// The kernel run proved no refused range.
    RangeUnproven,
    /// No refused range was passed to prove.
    NoRefusedRange,
}

/// Why one witness query failed. The pre-query early-outs (a pass that
/// has asked its share, a spent deadline) are not queries — no stats, no log
/// line — but the refusal still names the stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WitnessDiagnosis {
    pub(crate) stage: WitnessStage,
}

impl WitnessDiagnosis {
    /// The machine token for the internal log line.
    fn stage_token(self) -> String {
        match self.stage {
            WitnessStage::WaitsForNextPass => "waits_for_next_pass".to_string(),
            WitnessStage::DeadlineSpent => "deadline_spent".to_string(),
            WitnessStage::FdClone => "fd_clone".to_string(),
            WitnessStage::SessionLock => "session_lock".to_string(),
            WitnessStage::BtfFixMissing => "btf_fix_missing".to_string(),
            WitnessStage::BtfNoTaskIterPidfd => "btf_no_task_iter_pidfd".to_string(),
            WitnessStage::BtfUnreadable => "btf_unreadable".to_string(),
            WitnessStage::BtfParse => "btf_parse".to_string(),
            WitnessStage::ProbeDir => "probe_dir".to_string(),
            WitnessStage::ObjectLoadPermission => "object_load_permission".to_string(),
            WitnessStage::ObjectLoadFailed => "object_load_failed".to_string(),
            WitnessStage::ObjectLoadMissingProgram => "object_load_missing_program".to_string(),
            WitnessStage::ObjectLoadFdRetain => "object_load_fd_retain".to_string(),
            WitnessStage::FunctionalProbe { stage } => format!("functional_probe:{stage}"),
            WitnessStage::ProbeMismatch => "probe_mismatch".to_string(),
            WitnessStage::CaptureDeadline => "capture_deadline".to_string(),
            WitnessStage::DeadlineClock => "deadline_clock".to_string(),
            WitnessStage::TargetOverdue => "target_overdue".to_string(),
            WitnessStage::ExplicitUserspace => "explicit_userspace".to_string(),
            WitnessStage::FdCensus => "fd_census".to_string(),
            WitnessStage::FdCensusTimeout => "fd_census_timeout".to_string(),
            WitnessStage::AnchorOffer => "anchor_offer".to_string(),
            WitnessStage::AnchorOfferTimeout => "anchor_offer_timeout".to_string(),
            WitnessStage::AnchorReconcile => "anchor_reconcile".to_string(),
            WitnessStage::AnchorReconcileTimeout => "anchor_reconcile_timeout".to_string(),
            WitnessStage::GenerationOverflow => "generation_overflow".to_string(),
            WitnessStage::ConfirmationLost => "confirmation_lost".to_string(),
            WitnessStage::TargetExited => "target_exited".to_string(),
            WitnessStage::RangeUnproven => "range_unproven".to_string(),
            WitnessStage::NoRefusedRange => "no_refused_range".to_string(),
        }
    }

    /// The plain-words note appended to the canonical gap reason.
    pub(crate) fn note(self) -> String {
        match self.stage {
            WitnessStage::WaitsForNextPass => {
                "this pass has asked its share; the next pass goes on".to_string()
            }
            WitnessStage::DeadlineSpent => "capture deadline already reached".to_string(),
            WitnessStage::FdClone => "held file descriptor could not be duplicated".to_string(),
            WitnessStage::SessionLock => "witness session lock unavailable".to_string(),
            WitnessStage::BtfFixMissing => "kernel BTF lacks the task_vma mm member".to_string(),
            WitnessStage::BtfNoTaskIterPidfd => {
                "kernel BTF has no task-iterator pidfd support".to_string()
            }
            WitnessStage::BtfUnreadable => "kernel BTF is unreadable".to_string(),
            WitnessStage::BtfParse => "kernel BTF could not be parsed".to_string(),
            WitnessStage::ProbeDir => "no exec-capable probe directory".to_string(),
            WitnessStage::ObjectLoadPermission => {
                "identity BPF load refused (permission)".to_string()
            }
            WitnessStage::ObjectLoadFailed => {
                "identity BPF load failed (verifier or object)".to_string()
            }
            WitnessStage::ObjectLoadMissingProgram => {
                "identity object lacks a required program".to_string()
            }
            WitnessStage::ObjectLoadFdRetain => {
                "verified program fd could not be retained".to_string()
            }
            WitnessStage::FunctionalProbe { stage } => {
                format!("kernel identity self-test failed at stage '{stage}'")
            }
            WitnessStage::ProbeMismatch => {
                "kernel identity self-test failed its checks".to_string()
            }
            WitnessStage::CaptureDeadline => "capture deadline reached before the run".to_string(),
            WitnessStage::DeadlineClock => "capture deadline clock unreadable".to_string(),
            WitnessStage::TargetOverdue => "kernel run exceeded its deadline".to_string(),
            WitnessStage::ExplicitUserspace => {
                "explicit userspace disables the kernel witness".to_string()
            }
            WitnessStage::FdCensus => "file-descriptor census unavailable".to_string(),
            WitnessStage::FdCensusTimeout => {
                "file-descriptor census timed out; retryable next pass".to_string()
            }
            WitnessStage::AnchorOffer => "held file refused as witness anchor".to_string(),
            WitnessStage::AnchorOfferTimeout => {
                "held file refused as witness anchor by a census timeout; retryable next pass"
                    .to_string()
            }
            WitnessStage::AnchorReconcile => "witness anchor reservation failed".to_string(),
            WitnessStage::AnchorReconcileTimeout => {
                "witness anchor reservation census timed out; retryable next pass".to_string()
            }
            WitnessStage::GenerationOverflow => "witness generation counter exhausted".to_string(),
            WitnessStage::ConfirmationLost => "kernel run lost before confirmation".to_string(),
            WitnessStage::TargetExited => "target process exited before confirmation".to_string(),
            WitnessStage::RangeUnproven => "kernel run left a refused range unproven".to_string(),
            WitnessStage::NoRefusedRange => "no refused range to prove".to_string(),
        }
    }

    /// The gap reason: the canonical prefix plus the plain-words stage.
    pub(crate) fn enriched_reason(self) -> String {
        format!("{}: {}", GAP_WITNESS_UNAVAILABLE, self.note())
    }
}

/// Whether `reason` is a look that ran out of time: the file-descriptor
/// census stalled while a file was being proven, so the mapping is
/// unproven, never refused. The report names the library, so the
/// operator sees which look at which file gave no answer. The strings
/// stay the stages' own: no second list of them.
pub(crate) fn names_census_timeout(reason: &str) -> bool {
    use WitnessStage::*;
    [FdCensusTimeout, AnchorOfferTimeout, AnchorReconcileTimeout]
        .into_iter()
        .any(|stage| WitnessDiagnosis { stage }.enriched_reason() == reason)
}

/// One witness query's verdict plus its failure diagnosis, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WitnessOutcome {
    pub(crate) verdict: WitnessVerdict,
    pub(crate) diagnosis: Option<WitnessDiagnosis>,
}

/// An unavailable verdict at a stage.
fn unavailable(stage: WitnessStage) -> WitnessOutcome {
    WitnessOutcome {
        verdict: WitnessVerdict::Failed(WitnessFailure::Unavailable),
        diagnosis: Some(WitnessDiagnosis { stage }),
    }
}

/// A verdict without a failure stage (joins, other-file refusals,
/// budget and anchor failures).
fn decided(verdict: WitnessVerdict) -> WitnessOutcome {
    WitnessOutcome {
        verdict,
        diagnosis: None,
    }
}

/// The witness stage for a census-family failure: a timeout (a
/// scheduling stall, retryable next pass) reports its own stage per
/// site, while pressure and hard failures keep the legacy stage. Pure
/// mapping, unit-tested; every census call site reports through it.
fn census_failure_stage(
    timeout: WitnessStage,
    legacy: WitnessStage,
    err: &CensusError,
) -> WitnessStage {
    match err {
        CensusError::Timeout => timeout,
        CensusError::Unavailable(_) => legacy,
    }
}

/// The witness stage for a refused anchor offer: a timeout refusal
/// (the offer's census stalled) reports its own stage, every other
/// refusal (pressure, cap, lease) keeps the legacy stage.
fn offer_failure_stage(deny: Option<AnchorDeny>) -> WitnessStage {
    match deny {
        Some(AnchorDeny::CensusTimeout) => WitnessStage::AnchorOfferTimeout,
        _ => WitnessStage::AnchorOffer,
    }
}

/// The BTF selection deny as a witness stage. The label is kept; the
/// raw detail (paths, io errors) never reaches the note.
fn diagnosis_for_deny(deny: &crate::attach::identity_iter::KernelDeny) -> WitnessDiagnosis {
    use crate::attach::identity_iter::KernelDeny;
    let stage = match deny {
        KernelDeny::FixMissing => WitnessStage::BtfFixMissing,
        KernelDeny::NoTaskIterPidfd => WitnessStage::BtfNoTaskIterPidfd,
        KernelDeny::NoBtf(_) => WitnessStage::BtfUnreadable,
    };
    WitnessDiagnosis { stage }
}

/// The object-load failure as a witness stage: permission vs verifier
/// or object vs a missing program vs an unretainable fd.
fn diagnosis_for_load_error(error: &crate::attach::identity_iter::LoadError) -> WitnessDiagnosis {
    use crate::attach::identity_iter::LoadError;
    let stage = match error {
        LoadError::MissingProgram(_) => WitnessStage::ObjectLoadMissingProgram,
        LoadError::FdClone(_) => WitnessStage::ObjectLoadFdRetain,
        error if crate::inspect_system::load_error_is_permission(error) => {
            WitnessStage::ObjectLoadPermission
        }
        _ => WitnessStage::ObjectLoadFailed,
    };
    WitnessDiagnosis { stage }
}

/// The detailed session-load failure as a witness stage. The probe's
/// stage tag is kept; its raw detail never reaches the note.
fn diagnosis_for_identity_load_failure(
    failure: &crate::discovery::kernel_identity::IdentityLoadFailure,
) -> WitnessDiagnosis {
    use crate::discovery::kernel_identity::IdentityLoadFailure;
    match failure {
        IdentityLoadFailure::ObjectLoad(error) => diagnosis_for_load_error(error),
        IdentityLoadFailure::ProbeFailed(error) => WitnessDiagnosis {
            stage: WitnessStage::FunctionalProbe { stage: error.stage },
        },
        IdentityLoadFailure::ProbeMismatch => WitnessDiagnosis {
            stage: WitnessStage::ProbeMismatch,
        },
    }
}

/// Which confirm shape an unavailable confirmation refused at. Call
/// only for a confirmation [`verdict_for_confirmation`] refused
/// unavailable: a fully proven confirmation has no unproven stage.
fn stage_for_unproven_confirmation(
    confirmation: &Confirmation,
    ranges: &[(u64, u64)],
) -> WitnessStage {
    match confirmation {
        Confirmation::Lost(..) => WitnessStage::ConfirmationLost,
        Confirmation::Exited => WitnessStage::TargetExited,
        Confirmation::Confirmed(_) if ranges.is_empty() => WitnessStage::NoRefusedRange,
        Confirmation::Confirmed(_) => WitnessStage::RangeUnproven,
    }
}

/// Which stage an unavailable witness query refused at. An overdue
/// target run carries its own stage; every other unproven shape keeps
/// its confirm stage.
fn stage_for_witness_unavailable(
    overdue: bool,
    confirmation: &Confirmation,
    ranges: &[(u64, u64)],
) -> WitnessStage {
    if overdue {
        WitnessStage::TargetOverdue
    } else {
        stage_for_unproven_confirmation(confirmation, ranges)
    }
}

/// What a gap says about a file on an overlay that is not proven. Such a scan
/// ran to its end, nothing cut it short.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnprovenFile {
    /// The kernel gave no answer: nothing is known against the file.
    NoAnswer,
    /// The program maps another file.
    Another,
}

impl UnprovenFile {
    /// The one place that knows these reasons.
    pub(crate) fn told_by(reason: &str) -> Option<Self> {
        if reason.starts_with(GAP_WITNESS_REFUSED) {
            Some(Self::Another)
        } else {
            (reason.starts_with(ORIGINAL_FILE_UNPROVEN)).then_some(Self::NoAnswer)
        }
    }
}

/// The internal verdict line: the verdict token, the machine stage
/// token (`-` without a diagnosis) and the plain-words note, if any.
fn witness_log_line(
    verdict: WitnessVerdict,
    diagnosis: Option<WitnessDiagnosis>,
    wall_ms: u128,
) -> String {
    let stage = diagnosis.map_or_else(|| "-".to_string(), |diagnosis| diagnosis.stage_token());
    let mut line = format!(
        "p11scope: overlay-witness verdict={} stage={stage} wall_ms={wall_ms}",
        verdict.log_word(),
    );
    if let Some(diagnosis) = diagnosis {
        line.push_str(&format!(" note=\"{}\"", diagnosis.note()));
    }
    line
}

/// The process-wide witness session. One session serves every deep scan
/// (loading per query would dwarf the millisecond run cost); the sweep
/// cannot lend its session because the userspace backend has none and
/// the witness must behave identically under every backend. Queries run
/// serialized under one lock; a failed load is remembered so later
/// queries fail fast instead of retrying a doomed load.
struct WitnessSession {
    session: Option<IdentitySession>,
    generation: u64,
    unavailable: Option<WitnessDiagnosis>,
}

static WITNESS_SESSION: OnceLock<Mutex<WitnessSession>> = OnceLock::new();
static WITNESS_QUERIES: AtomicU64 = AtomicU64::new(0);
static WITNESS_NANOS: AtomicU64 = AtomicU64::new(0);

/// Completed witness queries and their total wall time, for the cost
/// cells. Production runs read the same numbers from the gated timing
/// lines; tests read them here.
#[cfg(test)]
pub(crate) fn witness_stats_for_test() -> (u64, u64) {
    (
        WITNESS_QUERIES.load(Ordering::SeqCst),
        WITNESS_NANOS.load(Ordering::SeqCst),
    )
}

fn witness_session() -> &'static Mutex<WitnessSession> {
    WITNESS_SESSION.get_or_init(|| {
        Mutex::new(WitnessSession {
            session: None,
            generation: 0,
            unavailable: None,
        })
    })
}

/// Load the process-wide witness session unless already loaded or
/// already failed. Shared by the preload and the lazy query path so
/// the two cannot diverge: a failed load remembers its diagnosis and
/// later calls fail fast with the same stage, without retrying. The
/// loader is injected so tests can stub it without a kernel.
fn ensure_session_loaded_with(
    guard: &mut WitnessSession,
    load: impl FnOnce() -> Result<IdentitySession, WitnessDiagnosis>,
) -> bool {
    if guard.session.is_some() {
        return true;
    }
    if guard.unavailable.is_some() {
        return false;
    }
    match load() {
        Ok(session) => {
            guard.session = Some(session);
            true
        }
        Err(diagnosis) => {
            guard.unavailable = Some(diagnosis);
            false
        }
    }
}

/// Load the process-wide witness session now, outside any
/// time-critical path. The one-time load (BPF verifier plus
/// functional probe) is process setup, not query work: run lazily on
/// the first overlay join it can exceed a 500ms pause-cycle engine
/// apply and fail-close the query unavailable. Owned runs call this
/// before spawning the child; a failed load remembers unavailable
/// exactly like the lazy path, so behavior only ever moves earlier.
/// Returns why nothing can be asked in this run.
pub(crate) fn preload_session() -> Option<WitnessDiagnosis> {
    let mut guard = witness_session().lock().ok()?;
    ensure_session_loaded_with(&mut guard, load_witness_session_diagnosed);
    guard.unavailable
}

/// Prove the trigger range of `pid` is the scan's held file: install a
/// dup of the held fd (never a path reopen) as one examined anchor,
/// confirm the target with a probe that cannot fall back, and read the
/// trigger range's kernel proof directly. Anything unexpected —
/// including a lock, load, install, run or shape anomaly — is
/// [`WitnessFailure::Unavailable`] or [`WitnessFailure::AnchorBindingFailed`],
/// never a join.
/// The diagnosed prove step: the verdict plus the failure stage, if
/// any. Every unavailable verdict carries its diagnosis; joins,
/// other-file refusals and anchor failures carry none. The single
/// choke point for stats and the log line: every path below the
/// early-outs ran a query, so all of them count.
pub(crate) fn prove_original_file_diagnosed(
    pid: u32,
    file: &File,
    held: &MappedFile,
    key: ObjectKey,
    ranges: &[(u64, u64)],
    budget: &mut CaptureWorkBudget,
) -> WitnessOutcome {
    if budget.check_deadline_now().is_some() {
        return unavailable(WitnessStage::DeadlineSpent);
    }
    if budget.has_collection_work() {
        return answers::prove_within_pass(pid, file, held, key, ranges, budget);
    }
    answers::prove_now(pid, file, held, key, ranges, budget)
}

/// One question to the kernel, and how long it took.
fn ask_kernel(
    pid: u32,
    file: &File,
    held: &MappedFile,
    key: ObjectKey,
    ranges: &[(u64, u64)],
    budget: &mut CaptureWorkBudget,
) -> (WitnessOutcome, Duration) {
    let started = crate::clock::now();
    let outcome = prove_original_file_inner(pid, file, held, key, ranges, budget);
    let wall = crate::clock::elapsed(&started);
    WITNESS_QUERIES.fetch_add(1, Ordering::SeqCst);
    WITNESS_NANOS.fetch_add(wall.as_nanos() as u64, Ordering::SeqCst);
    if crate::inspect_system::stage_timings_requested() {
        eprintln!(
            "{}",
            witness_log_line(outcome.verdict, outcome.diagnosis, wall.as_millis())
        );
    }
    (outcome, wall)
}

fn prove_original_file_inner(
    pid: u32,
    file: &File,
    held: &MappedFile,
    key: ObjectKey,
    ranges: &[(u64, u64)],
    budget: &mut CaptureWorkBudget,
) -> WitnessOutcome {
    let anchor = match file.try_clone() {
        Ok(anchor) => anchor,
        Err(_) => return unavailable(WitnessStage::FdClone),
    };
    let mut guard = match witness_session().lock() {
        Ok(guard) => guard,
        Err(_) => return unavailable(WitnessStage::SessionLock),
    };
    if !ensure_session_loaded_with(&mut guard, load_witness_session_diagnosed) {
        let diagnosis = guard
            .unavailable
            .expect("a failed load remembers its stage");
        return WitnessOutcome {
            verdict: WitnessVerdict::Failed(WitnessFailure::Unavailable),
            diagnosis: Some(diagnosis),
        };
    }
    // The install/run ceiling starts after the one-time session load:
    // the load is process setup (like the capture's), not query work,
    // and must not eat the query's deadline. A capture that expired
    // during the load still fail-closes here.
    if budget.check_deadline_now().is_some() {
        return unavailable(WitnessStage::CaptureDeadline);
    }
    let deadline = match witness_deadline(budget) {
        Ok(Some(deadline)) => deadline,
        Ok(None) => return unavailable(WitnessStage::CaptureDeadline),
        Err(stage) => return unavailable(stage),
    };
    let owner = match SegmentPolicy::try_snapshot_typed(0, 0, || crate::clock::now() < deadline) {
        Ok(policy) => ReservationOwner::for_examined(policy, 1),
        Err(err) => {
            return unavailable(census_failure_stage(
                WitnessStage::FdCensusTimeout,
                WitnessStage::FdCensus,
                &err,
            ));
        }
    };
    let mut custody = ExaminedCustody::new(owner, BTreeMap::new());
    let scan = custody.begin_scan();
    let examined = ExaminedObject {
        key,
        identity: held.identity,
        key_is_identity: held.key_is_identity(key),
    };
    if !custody.offer(scan, examined, anchor, || crate::clock::now() < deadline) {
        return unavailable(offer_failure_stage(custody.deny_for(scan, examined.key)));
    }
    let policy = match SegmentPolicy::try_snapshot_typed(1, 1, || crate::clock::now() < deadline) {
        Ok(policy) => policy,
        Err(err) => {
            return unavailable(census_failure_stage(
                WitnessStage::AnchorReconcileTimeout,
                WitnessStage::AnchorReconcile,
                &err,
            ));
        }
    };
    if custody.reconcile(policy).is_err() {
        return unavailable(WitnessStage::AnchorReconcile);
    }
    let pins = PinnedObjects::empty();
    // The witness session is private (own BPF maps, own fresh arena per
    // pass) and maps only the scan's freshly opened file, never a
    // retained lease — so the sweep's capture-anchor exclusions do not
    // apply here. Honoring them refuses every provider key the live
    // capture watches (the D1 shape); the pass builds exclusion-free,
    // exactly like the experiment's `AnchorPass::prepare`.
    let no_exclusions = KernelAnchorExclusions::default();
    let pass = AnchorPass::prepare_excluding(&pins, std::iter::empty(), custody, &no_exclusions);
    if pass.fallback.contains_key(&key) {
        return decided(WitnessVerdict::Failed(WitnessFailure::AnchorBindingFailed));
    }
    let Some(generation) = next_witness_generation(guard.generation) else {
        return unavailable(WitnessStage::GenerationOverflow);
    };
    guard.generation = generation;
    let session = guard.session.as_mut().expect("witness session is loaded");
    // Each query starts its deadline streak fresh: three overdue in a
    // row from a load spike must not blackout the rest of the
    // inventory. Stream corruption stays sticky.
    session.reset_witness_deadline_streak();
    let mut installed = match session.install_anchors(pass, generation, deadline) {
        Ok(installed) => installed,
        Err(_) => return decided(WitnessVerdict::Failed(WitnessFailure::AnchorBindingFailed)),
    };
    let (mut index, _) =
        KnownKeyIndex::build(std::iter::empty(), &BTreeMap::new(), [examined], &pins);
    let mut probe = KernelMemberProbe::new(
        &mut installed,
        WitnessNoFallback::new(OsConfirmIo::with_pool(None)),
        deadline,
    );
    if probe.install_expectations(&mut index).is_err() {
        return decided(WitnessVerdict::Failed(WitnessFailure::AnchorBindingFailed));
    }
    let confirmation = probe.confirm(pid, &BTreeSet::from([key]), budget);
    drop(probe);
    let overdue = installed.failed_target() == Some(RunFailure::Deadline);
    drop(installed);
    let verdict = verdict_for_confirmation(&confirmation, ranges);
    let diagnosis = match verdict {
        WitnessVerdict::Failed(WitnessFailure::Unavailable) => Some(WitnessDiagnosis {
            stage: stage_for_witness_unavailable(overdue, &confirmation, ranges),
        }),
        _ => None,
    };
    WitnessOutcome { verdict, diagnosis }
}

/// The witness session's BTF from the process-wide share: the raw
/// selection deny runs over the shared parse's own bytes, before any
/// loader or BPF call, and the shared parse loads the session. One
/// read and one parse serve the witness and the attach path together;
/// every stage matches the pre-share raw-first order.
fn check_shared_host(
    host: &crate::attach::host_btf::HostBtf,
) -> Result<&aya::Btf, WitnessDiagnosis> {
    let raw = host
        .original_bytes_for(host.btf())
        .expect("the shared parse binds its own raw bytes");
    if let Err(deny) = crate::attach::identity_iter::check_kernel_identity_btf(raw) {
        return Err(diagnosis_for_deny(&deny));
    }
    Ok(host.btf())
}

/// Classify a shared-cache load failure exactly as the pre-share
/// raw-first order did: re-run the raw selection deny over one fresh
/// read (this already-failed path remembers its diagnosis, so the
/// re-read runs at most once per process); a blob the scan accepts
/// stays a parse failure.
fn diagnosis_for_shared_failure(
    read_raw: impl FnOnce() -> Result<Vec<u8>, crate::attach::identity_iter::KernelDeny>,
) -> WitnessDiagnosis {
    let raw = match read_raw() {
        Ok(raw) => raw,
        Err(deny) => return diagnosis_for_deny(&deny),
    };
    match crate::attach::identity_iter::check_kernel_identity_btf(&raw) {
        Ok(()) => WitnessDiagnosis {
            stage: WitnessStage::BtfParse,
        },
        Err(deny) => diagnosis_for_deny(&deny),
    }
}

fn load_witness_session_diagnosed() -> Result<IdentitySession, WitnessDiagnosis> {
    // Fill parses before the deny scan: one parse on deny kernels, reused by attach.
    let host = match crate::attach::host_btf::shared() {
        Ok(host) => host,
        Err(_) => {
            return Err(diagnosis_for_shared_failure(
                crate::attach::identity_iter::read_vmlinux_btf,
            ));
        }
    };
    let parsed = check_shared_host(host)?;
    let dir = match crate::inspect_system::ProbeDir::create("p11scope-witness-probe") {
        Ok(dir) => dir,
        Err(_) => {
            return Err(WitnessDiagnosis {
                stage: WitnessStage::ProbeDir,
            });
        }
    };
    IdentitySession::probe_and_load_detailed(parsed, dir.path())
        .map_err(|failure| diagnosis_for_identity_load_failure(&failure))
}

/// One query's ceiling: 500 ms like every target run, clamped by the
/// capture deadline. `Ok(None)` when the capture is already over deadline;
/// `Err` names the stage when the ceiling itself cannot be computed.
fn witness_deadline(budget: &CaptureWorkBudget) -> Result<Option<Instant>, WitnessStage> {
    witness_deadline_with_clock(
        budget.effective_deadline_ns(),
        crate::attach::monotonic_ns(),
        crate::clock::now(),
    )
}

/// The deadline arithmetic with an injected clock reading, so the
/// clock-failure arm is testable without failing `clock_gettime`.
fn witness_deadline_with_clock(
    limit: Option<u64>,
    clock: Option<u64>,
    now: Instant,
) -> Result<Option<Instant>, WitnessStage> {
    let mut deadline = now + Duration::from_millis(500);
    if let Some(limit) = limit {
        let Some(clock) = clock else {
            return Err(WitnessStage::DeadlineClock);
        };
        let Some(left) = limit.checked_sub(clock) else {
            return Ok(None);
        };
        let Some(clamped) = now.checked_add(Duration::from_nanos(left)) else {
            return Ok(None);
        };
        deadline = deadline.min(clamped);
    }
    if crate::clock::now() >= deadline {
        return Ok(None);
    }
    Ok(Some(deadline))
}

/// Read every refused range's kernel proof from the one confirmation.
/// Only the lone anchor's slot joins, and only when every refused
/// range proves it; one another-file range refuses the whole key, one
/// unproven range fails it closed. A userspace proof is impossible by
/// construction (the confirm IO refuses it) and fail-closes if seen.
fn verdict_for_confirmation(confirmation: &Confirmation, ranges: &[(u64, u64)]) -> WitnessVerdict {
    let Confirmation::Confirmed(read) = confirmation else {
        return WitnessVerdict::Failed(WitnessFailure::Unavailable);
    };
    let mut other = false;
    let mut unknown = false;
    for range in ranges {
        match read.mapped.get(range) {
            Some(RangeProof::Kernel(slot)) if *slot == WITNESS_SINGLE_ANCHOR_SLOT => {}
            Some(RangeProof::Kernel(_)) | Some(RangeProof::KernelNone) => other = true,
            _ => unknown = true,
        }
    }
    if other {
        WitnessVerdict::OtherFile
    } else if unknown || ranges.is_empty() {
        WitnessVerdict::Failed(WitnessFailure::Unavailable)
    } else {
        WitnessVerdict::SameFile
    }
}

#[cfg(test)]
mod tests;
