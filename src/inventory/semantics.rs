//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Private authority carried from retained Inventory inputs to a Detailed lane.

#[path = "semantics/joint.rs"]
mod joint;
#[cfg(test)]
#[path = "semantics/joint_cells.rs"]
mod joint_cells;
#[path = "semantics/selected.rs"]
pub(crate) mod selected;

#[allow(unused_imports)]
// Private Session service types; the ordinary driver remains inactive.
pub(crate) use joint::{
    EVENTS_STAGE_SATURATED_REASON, EVENTS_STAGE_SATURATED_SUBJECT,
    JOINT_FINISH_NO_PROGRESS_TIMEOUT, JOINT_FINISH_SETTLE_TIMEOUT, JointCommitRefusal,
    JointServiceMode, JointServiceProgress, JointWorkBudget, RUNNING_REARM_LIMIT,
    RUNNING_REARM_SUBJECT, RUNNING_REARM_WINDOW, RunningRearmRefusal,
};
pub(crate) use joint::{
    JointCommitIo, JointContinuationView, RetainedJointBirths, bind_semantic_callers_inner,
};
#[cfg(test)]
pub(crate) use joint::{
    JointMachineIo, JointNativeIo, JointOverloadCause, LiveJointMachine, MAX_UNPAID_VOID_YIELDS,
    StagingDetail, bind_collected_semantic_callers, scripted_finish_completes_posed_for_test,
    with_joint_commit_io_for_births_test, with_joint_commit_io_for_test,
};

use crate::attach::capture::NativeDomainId;
use crate::attach::image_query::ImageQueryRefusal;
use crate::attach::{
    AttachedSemanticSet, BackendSelection, ProducerDetachProgress, Scope, Session,
};
use crate::discovery::caller_registry::ModuleKey;
use crate::discovery::caller_registry::{OsProcessSource, now_ns};
use crate::discovery::engine::inventory::image_guard::ImageAcquisition;
use crate::discovery::engine::inventory_coordinator::InventoryCoordinator;
use crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding;
use crate::discovery::identity::RetainedInventoryTarget;
use crate::process::PidPin;
use crate::run::{STOP_QUIESCE_BUDGET, StopState, TerminalQuiescence};
use crate::semantic_capture::{
    CoverageFailureCause, CurrentPartitionReceipt, CurrentReceiptRefusal, Endpoint,
    InvalidationScope, PhysicalSemanticGap, ReloadNotExcludedReport, SemanticCapture, TickLimits,
    TickOutcome, TickReport, union_reload_disclosures, unjoined_shed_counts,
};
use crate::semantics_edge::resources::{
    OWNED_ALLOCATION_PADDING, ResourceLease, SemanticResourceRefusal,
};
use crate::semantics_objects::journal::JournalAdapter;
use crate::semantics_objects::journal::joint_driver::RawJointQuantum;
use p11scope_ebpf_common::ImageIdentity;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
#[cfg(test)]
use std::{cell::Cell, rc::Rc};

/// Finite refusal; no private manifest or native record is rendered here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SemanticRefusal {
    ManifestInput,
    Unattested,
    IncompleteProvider,
    Attachment(AttachmentSite),
    Descriptor,
    ProviderInstanceUnproven(UnprovenSite),
    /// Instance continuity tracking was refused for the session, so no
    /// provider load instance can be proven (the typed cause names why).
    InstanceTracking(crate::attach::InstanceHooksCause),
    ProviderStorage,
    /// The lane cannot serve this operation yet: Task 5 owns Session
    /// startup and H0 driving; the Task 3 shell refuses honestly.
    Unavailable,
}

/// Which attachment check refused with
/// [`SemanticRefusal::Attachment`]. Finite vocabulary for gap reasons
/// and verbose text: the reason carries
/// `semantic_attachment_refused:<label>`, mirroring
/// [`AdmissionUnavailableSite`]. Every producer of the refusal names
/// its exact site; no attachment detail beyond the site is rendered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttachmentSite {
    /// The attach-generation mint failed (native attach cell or test seal).
    SealMint,
    /// The seal gate: receipt domain or activation policy mismatch.
    SealDomainPolicy,
    /// A required index has no slot in the subset plan.
    SealPlanSlot,
    /// A required index has no retained static target.
    SealRetained,
    /// A count-only-switched slot kept its semantic descriptor.
    SealCountOnly,
    /// A retained slot disagrees with the plan slot.
    SealSlot,
    /// A required slot lacks its owned entry side.
    SealEntrySide,
    /// A required slot lacks its owned return side.
    SealReturnSide,
    /// A retained ABI disagrees with the subset pins.
    SealAbi,
    /// A retained attach path disagrees with the subset pins.
    SealPath,
    /// An object table froze against a foreign domain.
    FreezeDomain,
    /// An eligibility query fell outside the frozen binding.
    FrozenSlot,
    /// The attested start refused its journal preparation.
    SessionJournalPrepare,
    /// The attested start refused inside the session factory (probe/load/attach).
    SessionFactory,
    /// The attested start refused its object-decode freeze.
    SessionObjectDecode,
    /// The attested start found no native domain.
    SessionNativeDomain,
    /// The live owner failed its post-start revalidation.
    LiveRevalidate,
    /// A provider-subject admission failed its revalidation.
    AdmissionRevalidate,
    /// The joint commit I/O found mismatched native domains.
    JointDomain,
    /// The joint absence scan met an object without slots.
    JointAbsenceSlot,
    /// The selected conversion failed its validation.
    SelectedConversion,
    /// The selected preparation failed before any link existed.
    SelectedBeforeLinks,
    /// The selected preparation failed retaining its session.
    SelectedRetaining,
    /// A scripted unproved selected failure. Tests only.
    #[cfg_attr(not(test), allow(dead_code))]
    SelectedScripted,
}

impl AttachmentSite {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::SealMint => "seal_mint",
            Self::SealDomainPolicy => "seal_domain_policy",
            Self::SealPlanSlot => "seal_plan_slot",
            Self::SealRetained => "seal_retained",
            Self::SealCountOnly => "seal_count_only",
            Self::SealSlot => "seal_slot",
            Self::SealEntrySide => "seal_entry_side",
            Self::SealReturnSide => "seal_return_side",
            Self::SealAbi => "seal_abi",
            Self::SealPath => "seal_path",
            Self::FreezeDomain => "freeze_domain",
            Self::FrozenSlot => "frozen_slot",
            Self::SessionJournalPrepare => "session_journal_prepare",
            Self::SessionFactory => "session_factory",
            Self::SessionObjectDecode => "session_object_decode",
            Self::SessionNativeDomain => "session_native_domain",
            Self::LiveRevalidate => "live_revalidate",
            Self::AdmissionRevalidate => "admission_revalidate",
            Self::JointDomain => "joint_domain",
            Self::JointAbsenceSlot => "joint_absence_slot",
            Self::SelectedConversion => "selected_conversion",
            Self::SelectedBeforeLinks => "selected_before_links",
            Self::SelectedRetaining => "selected_retaining",
            Self::SelectedScripted => "selected_scripted",
        }
    }
}

/// Which instance proof refused with
/// [`SemanticRefusal::ProviderInstanceUnproven`]. Finite vocabulary,
/// rendered as `provider_instance_unproven:<label>`, mirroring
/// [`AttachmentSite`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnprovenSite {
    /// The seal found stale subset pins.
    SealPinsChanged,
    /// The seal found no watched file for a required object.
    SealWatchedMissing,
    /// The seal's watched target mismatched the subset pins.
    SealTargetMismatch,
    /// A provider-subject admission failed its validation.
    AdmissionValidation,
    /// A provider-subject admission failed its subject checks.
    AdmissionSubject,
    /// A provider-subject admission had no provider module.
    AdmissionNoModule,
}

impl UnprovenSite {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::SealPinsChanged => "seal_pins_changed",
            Self::SealWatchedMissing => "seal_watched_missing",
            Self::SealTargetMismatch => "seal_target_mismatch",
            Self::AdmissionValidation => "admission_validation",
            Self::AdmissionSubject => "admission_subject",
            Self::AdmissionNoModule => "admission_no_module",
        }
    }
}

impl std::fmt::Display for SemanticRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Attachment(site) => {
                write!(f, "{}:{}", self.code(), site.label())
            }
            Self::ProviderInstanceUnproven(site) => {
                write!(f, "{}:{}", self.code(), site.label())
            }
            Self::InstanceTracking(cause) => {
                write!(f, "{}:{}", self.code(), cause.label())
            }
            _ => f.write_str(self.code()),
        }
    }
}

impl SemanticRefusal {
    /// The operator-facing reason: the finite code (with its site), led by
    /// one plain sentence and the next step where the refusal has one. A
    /// single segment (no `;`), since the key-operations line shows the
    /// reason's first segment.
    pub(crate) fn plain_reason(self) -> String {
        use crate::attach::InstanceHooksCause as Cause;
        match self {
            Self::InstanceTracking(Cause::KernelConfigUnreadable) => format!(
                "no readable kernel build config proves the kernel was built without LTO, \
                 so provider instances cannot be tracked ({self}), next: make \
                 /boot/config-$(uname -r) readable to p11scope (in a container add \
                 -v /boot:/boot:ro)"
            ),
            Self::InstanceTracking(Cause::LtoKernel) => format!(
                "this kernel is built with LTO, so provider instances cannot be tracked \
                 ({self}), next: use a kernel built without LTO for per-key rows"
            ),
            Self::InstanceTracking(_) => {
                format!("provider instance tracking is unavailable ({self})")
            }
            _ => self.to_string(),
        }
    }
}

impl SemanticRefusal {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::ManifestInput => "manifest_input_refused",
            Self::Unattested => "unattested",
            Self::IncompleteProvider => "incomplete_provider",
            Self::Attachment(_) => "semantic_attachment_refused",
            Self::Descriptor => "semantic_descriptor_refused",
            Self::ProviderInstanceUnproven(_) => "provider_instance_unproven",
            Self::InstanceTracking(_) => "instance_tracking_unavailable",
            Self::ProviderStorage => "provider_storage_refused",
            Self::Unavailable => "semantic_unavailable",
        }
    }
}

/// Which admission-preparation site refused with
/// [`SemanticRefusal::Unavailable`]. Finite vocabulary for the
/// `semantic admission refused` gap (and, for [`Self::NoReceipt`], the
/// non-loss `semantic admission deferred` note): the reason carries
/// `semantic_unavailable:<label>`. The production-live leg is the
/// refresh scan outcome ([`Self::NoReceipt`]); the rest are
/// teardown races, defense-in-depth (a lane that lost its live
/// owner between the driver's liveness guard and the check) or
/// test/collected-only legs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdmissionUnavailableSite {
    /// The test H0 seam refused (gate or scripted refusal). Tests only.
    #[cfg_attr(not(test), allow(dead_code))]
    RefreshTestSeam,
    /// The lane holds no live H0 owner.
    RefreshNoLive,
    /// The live lane finished, or gated before a terminal collection.
    RefreshFinishedOrGated,
    /// The terminal collection I/O was unavailable.
    RefreshCollectionIo,
    /// The H0 refresh itself errored (foreign domain, stopped capture).
    RefreshFailed,
    /// The refresh minted no receipt for this caller and slot: its
    /// scan refused (the live pre-cookie leg).
    NoReceipt,
    /// The provider-subject attachment check found no live owner.
    ProviderSubjectUnavailable,
    /// The collected quantum failed refresh preflight.
    CollectedRefreshInvalid,
    /// The collected quantum failed Q validation.
    CollectedQInvalid,
}

impl AdmissionUnavailableSite {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::RefreshTestSeam => "refresh_test_seam",
            Self::RefreshNoLive => "refresh_no_live",
            Self::RefreshFinishedOrGated => "refresh_finished_or_gated",
            Self::RefreshCollectionIo => "refresh_collection_io",
            Self::RefreshFailed => "refresh_failed",
            Self::NoReceipt => "no_receipt",
            Self::ProviderSubjectUnavailable => "provider_subject_unavailable",
            Self::CollectedRefreshInvalid => "collected_refresh_invalid",
            Self::CollectedQInvalid => "collected_q_invalid",
        }
    }
}

/// An admission-preparation refusal: the finite [`SemanticRefusal`]
/// plus, for `Unavailable`, the exact firing site. Displays as the
/// refusal code, with `:<site>` appended for `Unavailable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AdmissionPreparationError {
    refusal: SemanticRefusal,
    site: Option<AdmissionUnavailableSite>,
}

impl AdmissionPreparationError {
    /// Total constructor: every production prepare leg is `Unavailable`;
    /// only the test seam passes other refusals through.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn refused(refusal: SemanticRefusal) -> Self {
        Self {
            refusal,
            site: None,
        }
    }
    pub(crate) fn unavailable(site: AdmissionUnavailableSite) -> Self {
        Self {
            refusal: SemanticRefusal::Unavailable,
            site: Some(site),
        }
    }
    /// The plain refusal, for the compatibility wrapper below.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn refusal(self) -> SemanticRefusal {
        self.refusal
    }
    /// The firing site, set only for `Unavailable`.
    #[cfg(test)]
    pub(crate) fn site(self) -> Option<AdmissionUnavailableSite> {
        self.site
    }
    /// A receipt-less refresh pass ([`AdmissionUnavailableSite::NoReceipt`])
    /// defers admission to the next pass: the caller stays an
    /// unbound candidate and is retried, its queued calls wait for
    /// that retry, and any call shed while it stays unbound is
    /// disclosed under `semantic calls unrouted`. The deferral itself
    /// loses no call, so it is a note, not a loss gap.
    pub(crate) fn is_deferral(self) -> bool {
        self.refusal == SemanticRefusal::Unavailable
            && self.site == Some(AdmissionUnavailableSite::NoReceipt)
    }
}

impl std::fmt::Display for AdmissionPreparationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.refusal, self.site) {
            (SemanticRefusal::Unavailable, Some(site)) => {
                write!(f, "{}:{}", self.refusal.code(), site.label())
            }
            // Full display, so a wrapped attachment refusal keeps its site.
            _ => write!(f, "{}", self.refusal),
        }
    }
}

pub(crate) use crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset;

/// The actual attached provider, proved by the Detailed owner before scope's
/// final sample. Coordinates select the retained file; they never mint it.
pub(crate) struct SemanticProviderTarget {
    module: ModuleKey,
    endpoint: Endpoint,
    _retained: RetainedInventoryTarget,
    _storage: ResourceLease,
}

impl SemanticProviderTarget {
    pub(crate) fn module(&self) -> &ModuleKey {
        &self.module
    }
    pub(crate) fn matches(&self, endpoint: Endpoint) -> bool {
        self.endpoint.object == endpoint.object && self.endpoint.file_slot == endpoint.file_slot
    }

    pub(crate) fn has_file_slot(&self, file_slot: u32) -> bool {
        self.endpoint.file_slot == file_slot
    }

    pub(crate) fn same_association(&self, other: &Self) -> bool {
        self.module == other.module && self.matches(other.endpoint)
    }

    pub(crate) fn conflicts_with(&self, other: &Self) -> bool {
        self.endpoint.object == other.endpoint.object
            || self.endpoint.file_slot == other.endpoint.file_slot
    }

    /// Requested copies plus the final real inline type. The latter also
    /// conservatively covers the move-only prepared target before insertion;
    /// retained container capacity is reserved independently.
    fn copy_charge(module: &ModuleKey, watched: &RetainedInventoryTarget) -> Option<usize> {
        let text = match module {
            ModuleKey::Physical { sha256, .. } => sha256.as_ref(),
            ModuleKey::Unidentified { path } => Some(path),
        };
        let module_bytes = match text.filter(|text| text.capacity() != 0) {
            Some(text) => text.capacity().checked_add(OWNED_ALLOCATION_PADDING)?,
            None => 0,
        };
        std::mem::size_of::<Self>()
            .checked_add(std::mem::size_of::<SemanticCallerBinding>())?
            .checked_add(watched.retained_copy_allocation_charge()?)?
            .checked_add(module_bytes)
    }
}

/// Borrowed coordinates checked against this lane's actual attachment. Only
/// the owner validator below can turn them into a retained provider; this
/// private stack value cannot move or replace the original Current/New.
struct CurrentProviderSubject<'a> {
    receipt: &'a CurrentPartitionReceipt,
    module: &'a ModuleKey,
}

/// Move-only bootstrap evidence. The owner receipt is delivered exactly once
/// to normal finalization after consuming (or refusing) scoped admission.
pub(crate) struct PreparedSemanticAdmission {
    receipt: CurrentPartitionReceipt,
    // Even a refused validation follows an accepted owner scan. Its original
    // receipt must reach the coordinator's refusal-only history exactly once.
    provider: Result<SemanticProviderTarget, SemanticRefusal>,
}

impl PreparedSemanticAdmission {
    pub(crate) fn into_parts(
        self,
    ) -> (
        CurrentPartitionReceipt,
        Result<SemanticProviderTarget, SemanticRefusal>,
    ) {
        (self.receipt, self.provider)
    }
}

/// Lane-staged negative facts: the accompanying negatives one owned H0
/// outcome batch carries. The cut barrier ordinal is H0-timeline evidence
/// (allocated by H0's checked counter after all issued positions), never
/// caller-selected; tests script it exactly as H2 scripts positions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))] // Task5 lane stages negatives.
pub(crate) enum LaneNegative {
    /// One coalesced physical cut applied before every unpublished call.
    CutBarrier { ordinal: u64 },
    /// A refused collection, recorded through the audited path.
    CollectionRefused { reason: LaneCollectionRefusal },
}

/// Finite lane-collection refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))] // Task5 lane stages negatives.
pub(crate) enum LaneCollectionRefusal {
    Backpressure,
    CollectionFailed,
}

impl LaneCollectionRefusal {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::Backpressure => "backpressure",
            Self::CollectionFailed => "collection_failed",
        }
    }
}

/// One owned H0 outcome batch plus its current-partition receipts and
/// lane-staged negative facts. Move-only: private fields, no
/// Clone/Default/from_parts, redacted Debug. The lane alone constructs
/// it; the coordinator finalizer alone consumes it.
pub(crate) struct SemanticBatch {
    domain: NativeDomainId,
    outcomes: Vec<TickOutcome>,
    current: Vec<CurrentPartitionReceipt>,
    negatives: Vec<LaneNegative>,
    observed_ns: u64,
    /// H3 disposition inputs carried from the tick report: the
    /// route-waiting floor, the merge-shed floor, and exhaustion.
    awaiting_floor: Option<u64>,
    shed_floor: Option<u64>,
    exhausted: bool,
    /// Guard signals carried from the tick report: whether any scan was
    /// attempted for an awaited key, and whether any awaited job or hold
    /// is still pending. Bools only, so the pinned batch size is unchanged.
    has_pending_scans: bool,
    awaited_jobs_pending: bool,
    awaited_hold_pending: bool,
    /// B17 W2 disclosure quadrant carried from the tick report: the
    /// drained per-identity reload qualifications plus the
    /// capture-monotonic router count snapshots at drain time.
    reload_not_excluded: Vec<ReloadNotExcludedReport>,
    continued_across_global: u64,
    joined_across_global: u64,
    /// B17 carried disclosure-identity shed: identities shed past an
    /// accumulator cap upstream. Saturating u32, so the pinned batch
    /// size holds; the ledger folds it into its cumulative counter
    /// at stage time. Never a refused endpoint.
    reload_shed: u32,
    /// Take-drain refused queued refresh interests, carried to the
    /// stage loss filing: requeue- or ingress-refused interests shed
    /// at the take boundary upstream. Saturating u32, so the pinned
    /// batch size holds; the stager folds it into the lane-wide
    /// aggregate loss accumulator, disclosed as one row at settle.
    /// Never a refused endpoint.
    take_refresh_shed: u32,
    /// Take-drain stale queued refresh interests, carried to the
    /// stage note filing: stale, moved or custody-lost interests shed
    /// at the take boundary upstream. Saturating u32, so the pinned
    /// batch size holds; the stager folds it into the lane-wide
    /// aggregate note accumulator, disclosed as one row at settle.
    /// Never a refused endpoint.
    take_refresh_stale: u32,
}

/// Lane negatives per batch: one cut barrier plus bounded collection
/// refusals for the quantum. H0 outcomes and receipts keep H0's own
/// capacity; the lane re-checks them defensively below.
pub(crate) const MAX_LANE_NEGATIVES: usize = 64;

impl std::fmt::Debug for SemanticBatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SemanticBatch")
            .field("outcomes", &self.outcomes.len())
            .field("current", &self.current.len())
            .field("negatives", &self.negatives.len())
            .field("reload_not_excluded", &self.reload_not_excluded.len())
            .finish_non_exhaustive()
    }
}

impl SemanticBatch {
    /// A final Stop may follow only an empty owned batch. Current receipts or
    /// calls must be prepared/validated/published while Capture is still live.
    pub(crate) fn permits_collected_stop(&self) -> bool {
        self.current.is_empty()
            && !self
                .outcomes
                .iter()
                .any(|outcome| matches!(outcome, TickOutcome::Call(_)))
    }

    pub(crate) fn reserve_collected_stop_union(&mut self) -> Result<(), SemanticRefusal> {
        if !self.permits_collected_stop()
            || self.outcomes.len() >= crate::discovery::instances::MAX_INSTANCES
            || self.outcomes.len() == self.outcomes.capacity()
        {
            return Err(SemanticRefusal::ProviderStorage);
        }
        // The original collected accumulator already paid/reserved its full
        // bounded outcome capacity before any H0 work. Transfer the Stop into
        // that same allocation; never grow an unpaid replacement after Stop.
        Ok(())
    }

    /// The machine holds both incoming/union capacities before actual Stop.
    /// Every refusal leaves the incoming report and this original untouched.
    /// The disclosure quadrant unions through the shared helper: past
    /// the cumulative cap the incoming tail sheds (counted on the
    /// carried shed) and the merge still succeeds — disclosures never
    /// refuse the semantic merge. Only the structural shape (stop
    /// permission, empty current, single outcome, outcome room) refuses.
    pub(crate) fn merge_collected_stop(
        &mut self,
        report: &mut TickReport,
    ) -> Result<(), SemanticRefusal> {
        if !self.permits_collected_stop()
            || !report.current().is_empty()
            || report.outcomes().len() != 1
            || self.outcomes.len() == self.outcomes.capacity()
        {
            return Err(SemanticRefusal::ProviderStorage);
        }
        self.awaiting_floor = report.awaiting_floor();
        self.shed_floor = match (self.shed_floor, report.shed_floor()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        self.exhausted |= report.exhausted();
        let shed = union_reload_disclosures(
            &mut self.reload_not_excluded,
            &mut self.continued_across_global,
            &mut self.joined_across_global,
            std::mem::take(&mut report.reload_not_excluded),
            report.continued_across_global,
            report.joined_across_global,
        );
        self.reload_shed = self
            .reload_shed
            .saturating_add(shed)
            .saturating_add(std::mem::take(&mut report.reload_shed));
        self.take_refresh_shed = self
            .take_refresh_shed
            .saturating_add(std::mem::take(&mut report.take_refresh_shed));
        self.take_refresh_stale = self
            .take_refresh_stale
            .saturating_add(std::mem::take(&mut report.take_refresh_stale));
        let report = std::mem::take(report);
        let (mut outcomes, current) = report.into_parts();
        self.outcomes.append(&mut outcomes);
        drop(outcomes);
        drop(current);
        Ok(())
    }
    /// The lane's batch constructor: bounds-checked before ownership.
    /// The disclosure quadrant travels with the batch: each drained
    /// identity names at least one minted ID, once per identity, so the
    /// disclosure count shares the outcomes/current mint bound.
    pub(crate) fn from_tick_report(
        domain: NativeDomainId,
        mut report: TickReport,
        negatives: Vec<LaneNegative>,
        observed_ns: u64,
    ) -> Result<Self, SemanticRefusal> {
        let awaiting_floor = report.awaiting_floor();
        let shed_floor = report.shed_floor();
        let exhausted = report.exhausted();
        let has_pending_scans = report.pending_scans > 0;
        let awaited_jobs_pending = report.awaited_jobs_pending;
        let awaited_hold_pending = report.awaited_hold_pending;
        let reload_not_excluded = std::mem::take(&mut report.reload_not_excluded);
        let continued_across_global = report.continued_across_global;
        let joined_across_global = report.joined_across_global;
        let reload_shed = std::mem::take(&mut report.reload_shed);
        let take_refresh_shed = std::mem::take(&mut report.take_refresh_shed);
        let take_refresh_stale = std::mem::take(&mut report.take_refresh_stale);
        let (outcomes, current) = report.into_parts();
        if outcomes.len() > crate::discovery::instances::MAX_INSTANCES
            || current.len() > crate::discovery::instances::MAX_INSTANCES
            || negatives.len() > MAX_LANE_NEGATIVES
            || reload_not_excluded.len() > crate::discovery::instances::MAX_INSTANCES
        {
            return Err(SemanticRefusal::Unavailable);
        }
        Ok(Self {
            domain,
            outcomes,
            current,
            negatives,
            observed_ns,
            awaiting_floor,
            shed_floor,
            exhausted,
            has_pending_scans,
            awaited_jobs_pending,
            awaited_hold_pending,
            reload_not_excluded,
            continued_across_global,
            joined_across_global,
            reload_shed,
            take_refresh_shed,
            take_refresh_stale,
        })
    }

    #[cfg(test)]
    pub(crate) fn scripted(
        domain: NativeDomainId,
        negatives: Vec<LaneNegative>,
        observed_ns: u64,
    ) -> Self {
        Self::from_tick_report(domain, TickReport::default(), negatives, observed_ns)
            .expect("scripted batch respects lane bounds")
    }

    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }

    pub(crate) fn observed_ns(&self) -> u64 {
        self.observed_ns
    }

    /// H3 disposition inputs for the finalizer derivation.
    pub(crate) fn awaiting_floor(&self) -> Option<u64> {
        self.awaiting_floor
    }
    pub(crate) fn shed_floor(&self) -> Option<u64> {
        self.shed_floor
    }
    pub(crate) fn exhausted(&self) -> bool {
        self.exhausted
    }

    /// Guard signals for the Joint no-progress tripwire.
    pub(crate) fn has_pending_scans(&self) -> bool {
        self.has_pending_scans
    }
    pub(crate) fn awaited_jobs_pending(&self) -> bool {
        self.awaited_jobs_pending
    }
    pub(crate) fn awaited_hold_pending(&self) -> bool {
        self.awaited_hold_pending
    }

    /// Minimum outcome position without consuming: the unpublished
    /// floor for a staged-but-unfinalized batch. An empty batch
    /// constrains nothing; an unpositioned outcome floors at zero
    /// (undisposed, never skipped).
    pub(crate) fn min_outcome_position(&self) -> Option<u64> {
        if self.outcomes.is_empty() {
            return None;
        }
        Some(
            self.outcomes
                .iter()
                .map(|outcome| outcome.position().unwrap_or(0))
                .min()
                .unwrap_or(0),
        )
    }

    /// Current receipts must reach validation promptly, preserving
    /// their original window even after time spent in the refresh stash.
    pub(crate) fn has_current_receipts(&self) -> bool {
        !self.current.is_empty()
    }

    /// Borrow the original accepted H0 receipts before physical adjudication.
    /// Presence records an observed image; current authority still revalidates.
    pub(crate) fn current_receipts(&self) -> &[CurrentPartitionReceipt] {
        &self.current
    }

    /// Borrow the batch outcomes for drop accounting: a refused batch
    /// sheds its unjoined calls without consuming the batch's negatives.
    pub(crate) fn outcomes(&self) -> &[TickOutcome] {
        &self.outcomes
    }

    /// Borrow the carried reload disclosures for the coordinator
    /// ledger: one entry per newly tainted identity, drained once.
    /// Tests only until a production reader joins the take path.
    #[cfg(test)]
    pub(crate) fn reload_not_excluded(&self) -> &[ReloadNotExcludedReport] {
        &self.reload_not_excluded
    }

    /// The carried router count snapshots at drain time:
    /// capture-monotonic and saturating. Tests only until a
    /// production reader joins the take path.
    #[cfg(test)]
    pub(crate) fn continued_across_global(&self) -> u64 {
        self.continued_across_global
    }
    #[cfg(test)]
    pub(crate) fn joined_across_global(&self) -> u64 {
        self.joined_across_global
    }

    /// The carried upstream disclosure-identity shed. Tests only
    /// until a production reader joins the take path.
    #[cfg(test)]
    pub(crate) fn reload_shed(&self) -> u32 {
        self.reload_shed
    }

    /// Move the disclosure quadrant into the coordinator ledger. The
    /// router drains each identity once, so the batch takes its copy
    /// out exactly once at staging (plus once more for a stop union
    /// appended after staging); later drop paths see nothing left
    /// to lose.
    pub(crate) fn take_reload_disclosures(
        &mut self,
    ) -> (Vec<ReloadNotExcludedReport>, u64, u64, u32) {
        (
            std::mem::take(&mut self.reload_not_excluded),
            std::mem::take(&mut self.continued_across_global),
            std::mem::take(&mut self.joined_across_global),
            std::mem::take(&mut self.reload_shed),
        )
    }

    /// Move the carried take-drain shed out exactly once at
    /// staging (plus once more for a stop union appended after
    /// staging); later drop paths see nothing left to lose.
    pub(crate) fn take_refresh_shed(&mut self) -> u32 {
        std::mem::take(&mut self.take_refresh_shed)
    }

    /// Move the carried take-drain stale count out exactly once at
    /// staging, beside the shed taker above.
    pub(crate) fn take_refresh_stale(&mut self) -> u32 {
        std::mem::take(&mut self.take_refresh_stale)
    }

    /// Whether the batch carries no outcomes, receipts, negatives,
    /// disclosures, count snapshots or carried shed: tests assert
    /// quiet ticks stage or commit nothing. A disclosure, a nonzero
    /// snapshot or a nonzero carried shed (refused or stale) is
    /// evidence, so a disclosure-only batch is not empty.
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.outcomes.is_empty()
            && self.current.is_empty()
            && self.negatives.is_empty()
            && self.reload_not_excluded.is_empty()
            && self.continued_across_global == 0
            && self.joined_across_global == 0
            && self.reload_shed == 0
            && self.take_refresh_shed == 0
            && self.take_refresh_stale == 0
    }

    /// The batch's own cut fence, if any: the maximum cut-barrier
    /// ordinal the lane staged. The finalizer carries the cut's
    /// barrier into the queued ordinary quantum; tokens admitted by
    /// the finalization itself never feed it.
    pub(crate) fn cut_barrier(&self) -> Option<u64> {
        self.negatives
            .iter()
            .filter_map(|negative| match negative {
                LaneNegative::CutBarrier { ordinal } => Some(*ordinal),
                LaneNegative::CollectionRefused { .. } => None,
            })
            .max()
    }

    pub(crate) fn into_parts(
        self,
    ) -> (
        Vec<TickOutcome>,
        Vec<CurrentPartitionReceipt>,
        Vec<LaneNegative>,
    ) {
        // Staged batches are drained at stage-in and after every stop
        // union, so no carried shed may still be aboard here; the
        // ended/foreign arms take theirs before dropping.
        debug_assert_eq!(
            self.take_refresh_shed, 0,
            "staged batches never carry shed into parts"
        );
        debug_assert_eq!(
            self.take_refresh_stale, 0,
            "staged batches never carry stale into parts"
        );
        (self.outcomes, self.current, self.negatives)
    }
}

/// Validated current-partition coverage, decomposed from a receipt the
/// lane owner validated against current retained binding/router state.
/// The coverage is the conversion's registration and standing proof.
pub(crate) struct LaneCoverage {
    domain: NativeDomainId,
    image: ImageIdentity,
    endpoint: Endpoint,
    ids: Vec<crate::discovery::instances::InstanceId>,
}

impl std::fmt::Debug for LaneCoverage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LaneCoverage(<private>)")
    }
}

impl LaneCoverage {
    /// Decompose a receipt the lane owner just validated through H0
    /// into the conversion's registration and standing proof. The
    /// caller validated this exact receipt; the coverage carries its
    /// fields unchanged.
    pub(crate) fn from_validated_receipt(receipt: &CurrentPartitionReceipt) -> Self {
        Self {
            domain: receipt.domain(),
            image: receipt.image(),
            endpoint: receipt.endpoint(),
            ids: receipt.instances().to_vec(),
        }
    }

    #[cfg(test)]
    pub(crate) fn scripted(
        domain: NativeDomainId,
        image: ImageIdentity,
        endpoint: Endpoint,
        ids: Vec<crate::discovery::instances::InstanceId>,
    ) -> Self {
        Self {
            domain,
            image,
            endpoint,
            ids,
        }
    }

    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }

    pub(crate) fn image(&self) -> ImageIdentity {
        self.image
    }

    pub(crate) fn endpoint(&self) -> Endpoint {
        self.endpoint
    }

    pub(crate) fn instances(&self) -> &[crate::discovery::instances::InstanceId] {
        &self.ids
    }
}

/// Counting parts of one substituted refresh: its scan refusals and
/// the (original pin, attachment slot) of each receipt it minted.
#[cfg(test)]
pub(crate) type RefreshCounts = (Vec<ImageQueryRefusal>, Vec<(Arc<PidPin>, u32)>);

/// Tests-only substituted H0 I/O behind the lane: the lane's tick,
/// refresh, receipt validation and stop servicing run the real H0
/// collect→audit→route decisions through this I/O instead of the live
/// Session. No live Session exists in tests, so production never
/// installs it; every batch it produces still funnels through the
/// production stash/merge/batch/finalize/commit path.
#[cfg(test)]
pub(crate) trait LaneTestIo {
    fn stash_pending_floor(&self) -> Option<u64> {
        None
    }
    /// The substituted H0's latched coverage-failure cause, if any.
    /// Owners with a real H0 forward its first-cause record; scripted
    /// owners pose it. The default (no H0) reports none.
    fn coverage_failure_cause(&self) -> Option<CoverageFailureCause> {
        None
    }
    /// Forward a borrow of the actual substituted H0/stash and the producers
    /// retained from its collected input. This scripts no pending fact.
    fn inspect_pending_h3(
        &self,
        _inspect: &mut dyn FnMut(
            &SemanticCapture,
            &RefreshReceiptStash,
            &crate::attach::SessionDrainProducers,
        ),
    ) {
    }
    /// Observe the real driver publication notification; grants no permission.
    fn semantic_published(&mut self) {}
    /// Substitute native terminal ownership I/O beneath the real driver/H0
    /// ordering. A real cleanup worker may own the injected close leaf.
    fn begin_terminal_cleanup(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
    fn finish_terminal_cleanup(
        &mut self,
        _second_signal: &dyn Fn() -> bool,
        _out: &mut dyn std::io::Write,
    ) -> anyhow::Result<()> {
        Ok(())
    }
    /// Substitute owned-detach reap beneath the wound-down poll:
    /// scripted progress for lanes without a live Session. Pending
    /// keeps every original; only Complete advances to retired-file
    /// closing. An Unproved detach is an error the owner keeps.
    fn poll_terminal_detach(
        &mut self,
        _out: &mut dyn std::io::Write,
    ) -> anyhow::Result<ProducerDetachProgress> {
        Ok(ProducerDetachProgress::Pending)
    }
    /// The exact targets the production driver selected for this tick.
    fn tick_targets(&mut self, _pins: &[Arc<PidPin>]) {}
    /// Service only the owned Detailed DISCOVERY reader, without collecting EVENTS.
    fn service_live_discovery(&mut self) {}
    /// Scripted EVENTS ring-loss kernel counter (cumulative). None
    /// when the scripted lane models no readable counter.
    fn events_ring_loss(&mut self) -> Option<u64> {
        None
    }
    /// Scripted EVENTS ring-loss read failure (models a failed
    /// EVIDENCE counter read). False unless the script poses one;
    /// distinct from `events_ring_loss` returning None, which models
    /// no readable counter at all.
    fn events_ring_loss_fails(&mut self) -> bool {
        false
    }
    /// Scripted length-stash kernel counters (cumulative insert
    /// failures, stash mismatches). None when the scripted lane
    /// models no readable counter.
    fn length_stash_loss(&mut self) -> Option<(u64, u64)> {
        None
    }
    /// Scripted length-stash read failure (models a failed EVIDENCE
    /// counter read). False unless the script poses one; distinct
    /// from `length_stash_loss` returning None, which models no
    /// readable counter at all.
    fn length_stash_loss_fails(&mut self) -> bool {
        false
    }
    /// Scripted length-stash insert-failure counter (cumulative).
    /// None when the scripted lane models no readable counter. The
    /// machine polls insert and mismatch independently, one native
    /// lookup per budgeted action.
    fn length_stash_insert_loss(&mut self) -> Option<u64> {
        None
    }
    /// Scripted insert-counter read failure. False unless the script
    /// poses one; distinct from `length_stash_insert_loss`
    /// returning None.
    fn length_stash_insert_loss_fails(&mut self) -> bool {
        false
    }
    /// Scripted length-stash mismatch counter (cumulative). None
    /// when the scripted lane models no readable counter.
    fn length_stash_mismatch_loss(&mut self) -> Option<u64> {
        None
    }
    /// Scripted mismatch-counter read failure. False unless the
    /// script poses one; distinct from `length_stash_mismatch_loss`
    /// returning None.
    fn length_stash_mismatch_loss_fails(&mut self) -> bool {
        false
    }
    /// Scripted collection saturation: the scripted tick stopped at
    /// its record quantum with more possibly waiting.
    fn collection_saturated(&self) -> bool {
        false
    }
    /// First-drain stamp of a retained image, for registration
    /// backdating. Test owners without a real H0 retain nothing.
    fn retained_registration_ns(&self, _image: ImageIdentity) -> Option<u64> {
        None
    }
    /// Substitute Session attachment I/O, retaining the production subset
    /// matching and owner receipt checks around it.
    fn validate_attachment(&mut self, _subset: &AttestedSubset) -> Result<(), SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }
    fn take_refresh_receipt(
        &mut self,
        _pin: &Arc<PidPin>,
        _slot: u32,
    ) -> Option<CurrentPartitionReceipt> {
        None
    }
    /// Machine cadence: re-observe one take-raced key while a
    /// seal retry stalls. Test owners without a substituted H0
    /// stay a pure no-op; owners with one run the real budgeted
    /// step through their substituted I/O and stash.
    fn service_take_refresh_sweep(
        &mut self,
        _budget: &mut usize,
        _service_deadline: Instant,
    ) -> bool {
        false
    }
    fn stash_admission_evidence(
        &mut self,
        _receipts: Vec<CurrentPartitionReceipt>,
        _outcomes: Vec<TickOutcome>,
    ) {
        unreachable!("an admission-capable test owner must retain its evidence")
    }
    /// Optional real H0 cut servicing. A handler drains `gaps`; otherwise
    /// the existing shell cut seam retains them for its own assertions.
    fn physical_gaps(
        &mut self,
        _domain: NativeDomainId,
        _gaps: &mut Vec<PhysicalSemanticGap>,
    ) -> Option<Result<SemanticBatch, SemanticRefusal>> {
        None
    }
    /// Borrow the same actual H0 owner that routed this collected quantum.
    fn validate_collected_preparation(
        &self,
        _raw: &RawJointQuantum,
    ) -> Result<(), SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }
    fn physical_gaps_collected(
        &mut self,
        _domain: NativeDomainId,
        _gaps: &mut Vec<PhysicalSemanticGap>,
        _raw: &mut RawJointQuantum,
    ) -> Option<Result<SemanticBatch, SemanticRefusal>> {
        None
    }
    /// The real H0 collected tick through substituted I/O. The
    /// default refuses, like an unmodelled collected arm.
    fn tick_collected(
        &mut self,
        _domain: NativeDomainId,
        _raw: &mut RawJointQuantum,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }
    /// The real H0 receipt validation through substituted I/O.
    fn validate_current(
        &mut self,
        receipt: &CurrentPartitionReceipt,
        report: &mut TickReport,
    ) -> Result<(), CurrentReceiptRefusal>;
    /// The real H0 tick plus the production stash merge and batch
    /// construction.
    fn tick(&mut self, domain: NativeDomainId) -> Result<SemanticBatch, SemanticRefusal>;
    /// The real H0 refresh plus the production stash and custody
    /// derivation.
    fn refresh(
        &mut self,
        pin: Arc<PidPin>,
        slot: u32,
    ) -> Result<(Vec<ImageIdentity>, Arc<PidPin>), SemanticRefusal>;
    fn refresh_collected(
        &mut self,
        _pin: Arc<PidPin>,
        _slot: u32,
        _raw: &mut RawJointQuantum,
        _adapter: &JournalAdapter,
        _producers: &crate::attach::SessionDrainProducers,
    ) -> Result<(Vec<ImageIdentity>, Arc<PidPin>), SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }
    /// Counting parts of the last refresh this I/O drove: its scan
    /// refusals and the (original pin, attachment slot) of each
    /// receipt it minted, taken once. The lane counts them through
    /// the same admission counting entry the live site uses, into
    /// its tests-only counter mirror. `None` (the default) models an
    /// I/O whose refresh reports carry no counting surface.
    fn take_refresh_counts(&mut self) -> Option<RefreshCounts> {
        None
    }
    /// Whether stashed evidence awaits a tick (the stop pre-flush gate).
    fn has_pending_evidence(&self) -> bool;
    /// The real H0 stop plus the production Finish batch construction.
    fn finish(&mut self, domain: NativeDomainId) -> SemanticBatch;
    /// Whether the substituted producer is quiescent (scripted per
    /// test; servicing advances it).
    fn quiescent(&mut self) -> bool;
    /// Current (consumer, producer) for the owned EVENTS and DISCOVERY
    /// cursors, in that order. `None` is an unreadable ring.
    fn positions(&mut self) -> Option<[(usize, usize); 2]>;
    /// Bounded EVENTS remainder drain to `stop`.
    fn drain_events_to(&mut self, stop: usize, quantum: usize) -> LaneDrainOutcome;
    /// Bounded DISCOVERY drain to `stop`: cursor servicing only.
    fn drain_discovery_to(&mut self, stop: usize, quantum: usize) -> LaneDrainOutcome;
}

/// Fault-injection sites for the Joint Finish latch tests. Each variant
/// names a real `Err` site on the machine Finish path; the machine returns
/// that site's error once when armed. Defined beside the lane because the
/// joint module boundary is owned by another task.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FinishSite {
    ValidateOwner,
    DiscoveryDomain,
    CompleteFinish,
    MissingReceipt,
    PendingReport,
    PendingPhase,
}

/// Bound on retryable `ProviderStorage` refusals inside one Joint Finish.
/// The counter is never reset; the 100th refusal latches the disposition.
pub(crate) const JOINT_FINISH_STORAGE_RETRIES: u16 = 100;

/// Calibration anchor for the wall-time bound on consecutive
/// no-progress Audited polls inside one Joint Finish: polls that spend
/// no budget action and publish nothing. The count itself no longer
/// trips; `JOINT_FINISH_NO_PROGRESS_TIMEOUT` (10 ms times this limit,
/// about 6 s) trips instead, and the consecutive-stall count stays a
/// diagnostic. Matches the cells' established wedge threshold;
/// legitimate stalls are handfuls of polls over milliseconds.
pub(crate) const JOINT_FINISH_NO_PROGRESS_LIMIT: u32 = 600;

/// Grant half of the Finish Q guard (machine `drive_finish`): the Q's
/// retained grant, or the machine's first genuine Raw-minted grant after a
/// grant-less observation. STOP may precede the first Joint admission, so a
/// grant-less Q plus an own-producers grant stays admissible.
pub(crate) fn finish_grant_admissible(
    q: &crate::attach::CollectedFinishQ,
    grant: &crate::semantics_objects::journal::SessionDrainGrant,
    producers: &crate::attach::SessionDrainProducers,
) -> bool {
    q.matches_retained_grant(grant)
        || (q.observed_without_grant() && grant.matches_producers(producers))
}

/// One optional Detailed lane: the Session owner, H0 `SemanticCapture`
/// driver and proof-bearing batch supplier. Without a live Session (no
/// manifests, or a refused startup) every H0-driving method refuses
/// honestly and broad Inventory is preserved; only a live lane drives
/// H0 collect→audit→route, and no other `SemanticCall` producer exists.
pub(crate) struct AttestedSemanticLane {
    subset: AttestedSubset,
    domain: NativeDomainId,
    live: Option<Box<LiveLane>>,
    startup_failed: bool,
    // Negative admission/legacy-Finish gate only. Completion requires the
    // constructor-private token from the matching actual publication below.
    collected_finish_requested: bool,
    /// First Finish refusal latched for this lane: a pre-machine error from
    /// the lane wrapper, or a driver-noted terminal refusal. The machine
    /// holds its own latch; the lane query reports either.
    joint_finish_failure: Option<SemanticRefusal>,
    /// The lane's stop certification: Quiesced only when a finish
    /// proved its own drain (Q observed, discovery drained to Q,
    /// the retained original sealed and delivered at Q, producers
    /// frozen). Lane-level, not session-level: the joint finish
    /// completes the lane, and substituted lanes prove the same
    /// drain without a live Session.
    stop_state: StopState,
    /// Coverage loss declared by an at-Q tick during this lane's Finish.
    /// Kept across retries and later healthy quanta through certification.
    finish_window_loss: bool,
    /// True only beside a Quiesced stop with no declared finish-window loss.
    final_drain: bool,
    /// Set by the I2 abandon: the lane finished without a published
    /// Finish and stays retained for process exit. Wound-down and take
    /// refuse forever; the Session never begins owned detach.
    #[cfg_attr(not(test), allow(dead_code))] // The joint driver consumes the terminal API.
    exit_retained: bool,
    /// Set by the wound-down poll that first reports drained
    /// (§8.3): the recorded wound-down the take requires. Never
    /// cleared; abandon exit-retains past it and refuses anyway.
    wound_down_complete: bool,
    /// The stop-path owner already named this lane's latched
    /// coverage cause on stderr. Armed only by an actual emission
    /// (never by an unlatched read), so every stop-path end can call
    /// the owner and the line still prints exactly once. Never
    /// cleared; the cause itself is first-wins, so a named latch
    /// never needs a second line.
    coverage_named: bool,
    /// The lane shell's first-wins copy of the capture's latched
    /// coverage cause, synced at every H0 entry's close (see
    /// [`Self::sync_coverage_cell`]). The shell outlives the
    /// capture: takes hand the live Session away, the reap
    /// consumes the lane, and substituted test I/O drops with
    /// the take — but the cell stays, so the stop-path owner
    /// reads the cause from here, never from a carrier a take
    /// may already have destroyed. Never cleared.
    coverage_cell: Option<CoverageFailureCause>,
    /// When the lane's latest batch was staged for commit: the driver
    /// stamps it on stage and clears it on publish, bounding the wait
    /// for receipt-free evidence and backing off failed commits.
    staged_at: Option<Instant>,
    /// Calls shed without a route across finalizations (the aggregate
    /// unrouted gap's lifetime total), for the honest stop line.
    disclosed_calls_shed: u64,
    /// Last cumulative EVENTS ring-loss kernel counter read
    /// (EVIDENCE_RING_LOSS); rises disclose.
    events_ring_loss_seen: u64,
    /// Cumulative disclosed EVENTS ring loss; feeds events_lost.
    events_ring_loss: u64,
    /// An EVENTS ring-loss counter read failed: events_lost may
    /// undercount until a later good read restores the exact
    /// cumulative total. Latched, never cleared.
    events_loss_unknown: bool,
    /// The unknown-loss gap was already recorded.
    events_loss_unknown_reported: bool,
    /// Last cumulative length-stash kernel counters read
    /// (insert failures, stash mismatches); rises disclose.
    length_stash_seen: (u64, u64),
    /// Cumulative disclosed length-stash losses; feed the summary.
    length_stash_loss: (u64, u64),
    /// Undisclosed insert-failure rise from the split poll, waiting
    /// for its mismatch half: normal resume and the terminal hold
    /// take it exactly once through
    /// [`Self::take_pending_stash_insert_delta`], so an interrupted
    /// Finish never strands it in a dropped machine phase.
    pending_stash_insert_delta: Option<u64>,
    /// A length-stash counter read failed: the summary may
    /// undercount until a later good read restores the exact
    /// cumulative totals. Latched, never cleared.
    length_loss_unknown: bool,
    /// The unknown-loss gap was already recorded.
    length_loss_unknown_reported: bool,
    /// The most recent lane tick's collection stopped at its record
    /// quantum with more possibly waiting. The driver reads this
    /// right after a successful tick and commits promptly so the
    /// next service drains again. Never on the batch: the 176 B
    /// batch size is pinned.
    last_collection_saturated: bool,
    /// Route-labeled shed from oversized tick reports (batch construction
    /// refused): counted into the stop line at the drop, disclosed by the
    /// next finalize's unrouted gap. At most one entry per route label.
    oversized_drop_shed: BTreeMap<&'static str, u64>,
    /// Tests-only substituted H0 I/O (see [`LaneTestIo`]): installed
    /// by tests that drive the production finalize path without a
    /// live Session.
    #[cfg(test)]
    test_io: Option<Box<dyn LaneTestIo>>,
    /// Tests-only stop/finish state beside `test_io`, mirroring the
    /// live lane's gate: regular ticks refuse once stopping.
    #[cfg(test)]
    test_gated: bool,
    /// Tests-only pre-machine Finish refusal seam: when set, the lane's
    /// machine wrapper refuses before the machine runs, so the lane flag
    /// path is exercised without a live Session.
    #[cfg(test)]
    inject_pre_machine: bool,
    /// Tests-only lane-shell drop spy: bumped when the shell drops.
    /// Cells proving "the lane is kept" watch this, not the I/O:
    /// a take legitimately releases the substituted I/O (production
    /// drops the live capture the same way) while keeping the shell.
    #[cfg(test)]
    drop_spy: Option<Rc<Cell<usize>>>,
    #[cfg(test)]
    test_finished: bool,
    /// Tests-only retained-frame answer, checked first by
    /// `has_joint_frame` (mirrors `test_finished`).
    #[cfg(test)]
    test_joint_frame: bool,
    /// Tests-only joint-machine answer, checked first by
    /// `has_joint_machine`: substituted lanes carry no live
    /// machine, so the seam marks Joint lanes joint. Independent
    /// of the frame: a drained seal (frame clear) stays joint,
    /// exactly like a live machine past its finish.
    #[cfg(test)]
    test_joint_machine: bool,
    /// Tests-only linked-journal answer for the linked live-discovery
    /// pump: substituted lanes carry no live Session to derive linkage
    /// from, so the seam marks linked lanes linked. Independent of the
    /// machine: the pump requires both (§6.06).
    #[cfg(test)]
    test_joint_linked: bool,
    /// Tests-only scripted pump drain: when set, the substituted pump
    /// arm returns this many records instead of zero, so the driver's
    /// shared-budget spend is observable without a live Session.
    #[cfg(test)]
    scripted_pump_drained: Option<usize>,
    /// Tests-only pump fault: when set, the substituted pump arm
    /// refuses `Unavailable` after touching the owner seam, mirroring
    /// a live transport fault that sets the sticky capture status.
    #[cfg(test)]
    scripted_pump_fault: bool,
    /// Tests-only pump work log: every linked pump call records its
    /// `work` here, including zero-work calls that service nothing.
    #[cfg(test)]
    pump_work_seen: Vec<usize>,
    /// Tests-only machine budget log: the driver-hook machine service
    /// records the shared budget's remaining actions at entry.
    #[cfg(test)]
    service_budget_seen: Vec<usize>,
    /// Tests-only hook order log: the pump records `"pump"` and the
    /// driver-hook machine service records `"machine"`, pinning the
    /// R1 pump-first order.
    #[cfg(test)]
    hook_order: Vec<&'static str>,
    /// Tests-only scripted machine spend: when set, the driver-hook
    /// machine service spends this many shared-budget actions instead
    /// of running a live machine, so budget sharing is observable
    /// without privilege. A huge value spends all that remains.
    #[cfg(test)]
    scripted_service_spend: Option<usize>,
    /// Tests-only scripted machine outcome: when set, the driver-hook
    /// machine service answers it instead of running a live machine.
    #[cfg(test)]
    scripted_service_outcome: Option<Result<JointServiceProgress, SemanticRefusal>>,
    /// Tests-only scripted Joint-machine init outcome: when set,
    /// `initialize_joint` answers it without a live Session, so
    /// the driver's D5 wiring runs unprivileged. A scripted Ok
    /// marks the lane Joint, exactly as a live machine would.
    #[cfg(test)]
    scripted_joint_init: Option<Result<(), SemanticRefusal>>,
    /// Tests-only count of `initialize_joint` calls.
    #[cfg(test)]
    joint_init_calls: usize,
    /// Tests-only scripted Joint-commit begin outcome: when set,
    /// `begin_joint_commit` answers it without a live machine, so
    /// the driver's begin-once wiring runs unprivileged.
    #[cfg(test)]
    scripted_joint_begin: Option<Result<(), JointCommitRefusal>>,
    /// Tests-only scripted running re-arm answer, taken once: the
    /// driver's re-arm wiring runs without a live machine.
    #[cfg(test)]
    scripted_joint_rearm: Option<Option<bool>>,
    /// Tests-only posed latched phase: the stop gap's phase naming
    /// runs without a live machine.
    #[cfg(test)]
    scripted_latched_phase: Option<Option<&'static str>>,
    /// Tests-only posed re-arm count: the stop gap's re-arm naming
    /// runs without a live machine.
    #[cfg(test)]
    scripted_running_rearms: Option<u32>,
    /// Tests-only posed re-arm refusal: the stop gap's refusal
    /// naming runs without a live machine.
    #[cfg(test)]
    scripted_rearm_refusal: Option<Option<RunningRearmRefusal>>,
    /// Tests-only posed retained-decoder total: the release
    /// snapshot and tail fallback run without a live drain.
    #[cfg(test)]
    scripted_decoder_malformed: Option<Option<u64>>,
    /// Tests-only count of `begin_joint_commit` calls.
    #[cfg(test)]
    joint_commit_begin_calls: usize,
    /// Tests-only count of `service_joint` calls.
    #[cfg(test)]
    joint_service_calls: usize,
    /// Tests-only scripted Joint-commit poll outcome: when set, each
    /// poll answers it without a live machine. Sticky (an infinite
    /// Pending stands in for an unbounded wedge); tests clear it
    /// explicitly. A scripted error never latches: the driver's
    /// conversion owns the verdict.
    #[cfg(test)]
    scripted_commit_poll: Option<
        Result<
            crate::discovery::engine::inventory_coordinator::JointCommitProgress,
            SemanticRefusal,
        >,
    >,
    /// Tests-only scripted Joint-commit poll sequence: when non-empty,
    /// each poll pops its head without a live machine, ahead of the
    /// sticky `scripted_commit_poll`. Multi-step commit tests script
    /// Pending-then-Published here.
    #[cfg(test)]
    scripted_commit_poll_queue: std::collections::VecDeque<
        Result<
            crate::discovery::engine::inventory_coordinator::JointCommitProgress,
            SemanticRefusal,
        >,
    >,
    /// Tests-only scripted Finish begin outcome: when set, the begin
    /// answers it without a live machine, so the driver's begin-Ok
    /// arm runs unprivileged. Sticky; tests clear it explicitly.
    #[cfg(test)]
    scripted_finish_begin: Option<Result<(), SemanticRefusal>>,
    /// Tests-only scripted Finish poll outcome: when set, each poll
    /// answers it without a live machine. Pending stays sticky
    /// across ticks; a Published answer moves the driver on.
    #[cfg(test)]
    scripted_finish_poll: Option<
        Result<
            crate::discovery::engine::inventory_coordinator::JointCommitProgress,
            SemanticRefusal,
        >,
    >,
    /// Tests-only scripted Finish poll sequence: when non-empty,
    /// each poll pops its head without a live machine, ahead of the
    /// sticky `scripted_finish_poll`. Multi-step finish tests script
    /// Pending-then-Published here.
    #[cfg(test)]
    scripted_finish_poll_queue: std::collections::VecDeque<
        Result<
            crate::discovery::engine::inventory_coordinator::JointCommitProgress,
            SemanticRefusal,
        >,
    >,
    /// Tests-only count of `poll_joint_finish` calls: contract 5a
    /// pins zero polls past Published.
    #[cfg(test)]
    finish_poll_calls: usize,
    /// Tests-only live-derived lifetime counts for the honest stop
    /// disclosure: substituted lanes carry no live Session, so the
    /// stop readers below would report zeros without this. Shed
    /// stays lane-level and real (`note_shed_calls`).
    #[cfg(test)]
    scripted_stop_counts: Option<ScriptedStopCounts>,
    /// Tests-only posed router tally of retry arms refused at the
    /// cap: substituted lanes carry no live capture, so the stop
    /// drain would read zero without this.
    #[cfg(test)]
    scripted_retry_unarmed: u64,
    /// Tests-only mirror of the live lane's admission-deferral
    /// counters: substituted lanes count refresh reports through the
    /// same counting entry into these, so the counting-site wiring
    /// is observable without a live Session.
    #[cfg(test)]
    test_admission_refusals: AdmissionRefusalLedger,
    #[cfg(test)]
    test_scan_refusals: u64,
    #[cfg(test)]
    test_refusal_counts: [u64; 12],
    /// The last wound-down poll's detach error text, if it failed:
    /// the legacy cleanup gap carries it instead of the mapped
    /// refusal code. Fresh each poll.
    wound_down_error: Option<String>,
    #[cfg(test)]
    recorded_gaps: Vec<PhysicalSemanticGap>,
    #[cfg(test)]
    scripted_barrier: Option<u64>,
    #[cfg(test)]
    fail_next_cut: bool,
    /// The conversion barrier the finalizer last carried into queued
    /// calls (the cut floor plus this batch's own negatives): tests
    /// assert the fence queued calls met without forging H0 outcomes.
    #[cfg(test)]
    last_conversion_barrier: Option<u64>,
    /// Tests-only reseed wiring log: every image the Joint machine
    /// sent for reseed re-arm, in order, including on a shell lane
    /// (which re-arms nothing). The machine twin asserts the drain
    /// wiring without forging a live capture.
    #[cfg(test)]
    reseed_rearm_calls: Vec<ImageIdentity>,
}

/// Bound on refresh receipts stashed ahead of the next tick: one tick
/// quantum's worth of quiet no-call registrations.
pub(crate) const MAX_STASHED_REFRESH_RECEIPTS: usize = crate::discovery::instances::MAX_PENDING;

/// Bounded lane stash for refresh evidence: a no-call refresh proves
/// a current partition for a quiet provider, and that proof must reach
/// a batch (the next tick merges it) instead of dropping. The refresh's
/// accompanying outcomes (invalidations from superseded proof) stash
/// beside the receipts, never discarded. Beyond
/// [`MAX_STASHED_REFRESH_RECEIPTS`] the oldest of each shed (counted);
/// a later scan re-mints superseded proof. A disclosing refresh parks
/// its disclosure quadrant beside the receipts for the same merge.
#[derive(Debug, Default)]
pub(crate) struct RefreshReceiptStash {
    stashed: std::collections::VecDeque<CurrentPartitionReceipt>,
    outcomes: std::collections::VecDeque<TickOutcome>,
    /// Stashed reload disclosures in drain order: router identities
    /// drain once, so a disclosing refresh parks its quadrant here for
    /// the next tick merge instead of dropping it. Bounded at the batch
    /// constructor's `MAX_INSTANCES`; past the cap the oldest shed
    /// (counted).
    disclosures: std::collections::VecDeque<ReloadNotExcludedReport>,
    /// Stashed router count snapshots: capture-monotonic, so the
    /// maximum wins at merge time.
    continued_across_global: u64,
    joined_across_global: u64,
    /// Stashed disclosure-identity shed past the cap: carried into
    /// the next tick report's own shed, never a refused endpoint.
    /// Saturating u32, matching the carried-shed vocabulary.
    disclosure_shed: u32,
    /// Stashed take-drain shed refresh interests: carried into the
    /// next tick report's own shed, never a refused endpoint.
    /// Saturating u32, matching the carried-shed vocabulary.
    take_refresh_shed: u32,
    /// Stashed take-drain stale refresh interests: carried into the
    /// next tick report's own stale count, never a refused endpoint.
    /// Saturating u32, matching the carried-shed vocabulary.
    take_refresh_stale: u32,
    /// Birth-bearing receipts shed past the cap. The stop line
    /// reads it, so shed offers are named, never silent.
    birth_shed: u64,
    shed: u64,
    /// Minimum shed outcome position: stash overflow drops positioned
    /// history, so the next merge carries it as a loss barrier. Taken
    /// on handoff; each shed reports exactly once.
    shed_floor: Option<u64>,
}

/// A live lane's original pending custody, borrowed for one read-only
/// disposition check. Construction is private; no scalar floor or supplied
/// record collection can create this continuation authority.
pub(crate) struct PendingH3Continuation<'a> {
    capture: &'a SemanticCapture,
    stash: &'a RefreshReceiptStash,
    producers: &'a crate::attach::SessionDrainProducers,
}

impl PendingH3Continuation<'_> {
    pub(crate) fn matches(
        &self,
        producers: &crate::attach::SessionDrainProducers,
        allocated_below: u64,
        pending_floor: u64,
        fault: u64,
    ) -> bool {
        self.producers.same_producers(producers)
            && self.capture.router().domain() == producers.native_domain()
            && self.stash.shed_floor.is_none()
            && self
                .capture
                .pending_h3_watermark()
                .is_some_and(|(below, awaiting, epoch)| {
                    below == allocated_below
                        && epoch == fault
                        && awaiting
                            .into_iter()
                            .chain(self.stash.min_outcome_position())
                            .min()
                            == Some(pending_floor)
                })
    }

    /// Calls only: a stashed invalidation is not an original. If the
    /// unpublished floor ever becomes decisive while it is an
    /// invalidation, the continuation cannot clear it; the resulting
    /// wedge is bounded by the no-progress guard (about 6 s).
    pub(crate) fn originals(
        &self,
    ) -> impl Iterator<Item = crate::semantic_capture::PendingH3Original<'_>> {
        self.capture
            .pending_h3_originals()
            .chain(self.stash.outcomes.iter().filter_map(|outcome| {
                let TickOutcome::Call(call) = outcome else {
                    return None;
                };
                Some((
                    call.position(),
                    call.collected_origin(),
                    call.record(),
                    call.joint_resource(),
                ))
            }))
    }
}

impl RefreshReceiptStash {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Stash one refresh's receipts and outcomes in order. Returns items
    /// shed past the cap: the caller discloses the count as refused
    /// endpoints. Outcome overflow sheds positives first: an
    /// invalidation is H2's loss boundary (a shed boundary is silent
    /// semantic loss), while a shed call is disclosed through the
    /// refusal count. Positions increase monotonically, so the oldest
    /// outcome still carries the minimum barrier when only
    /// invalidations remain.
    pub(crate) fn push_all(
        &mut self,
        receipts: Vec<CurrentPartitionReceipt>,
        outcomes: Vec<TickOutcome>,
    ) -> u64 {
        let mut shed = 0;
        self.stashed.extend(receipts);
        while self.stashed.len() > MAX_STASHED_REFRESH_RECEIPTS {
            let dropped = self.stashed.pop_front();
            if dropped.is_some_and(|receipt| receipt.birth_quantum().is_some()) {
                self.birth_shed = self.birth_shed.saturating_add(1);
            }
            shed += 1;
        }
        self.outcomes.extend(outcomes);
        while self.outcomes.len() > MAX_STASHED_REFRESH_RECEIPTS {
            let dropped = if let Some(at) = self
                .outcomes
                .iter()
                .position(|outcome| !outcome.is_invalidation())
            {
                self.outcomes.remove(at)
            } else {
                self.outcomes.pop_front()
            };
            if let Some(outcome) = dropped
                && let Some(position) = outcome.position()
            {
                self.shed_floor = Some(self.shed_floor.map_or(position, |at| at.min(position)));
            }
            shed += 1;
        }
        self.shed = self.shed.saturating_add(shed);
        shed
    }

    /// Take the stash's shed floor for one merge handoff, resetting it.
    pub(crate) fn take_shed_floor(&mut self) -> Option<u64> {
        self.shed_floor.take()
    }

    /// Minimum stashed outcome position without consuming: undisposed
    /// history awaiting the next merge. An empty stash constrains
    /// nothing; an unpositioned outcome floors at zero.
    pub(crate) fn min_outcome_position(&self) -> Option<u64> {
        if self.outcomes.is_empty() {
            return None;
        }
        Some(
            self.outcomes
                .iter()
                .map(|outcome| outcome.position().unwrap_or(0))
                .min()
                .unwrap_or(0),
        )
    }

    /// Whether the stash holds nothing to merge. A carried
    /// disclosure shed is evidence too: a shed-only stash must still
    /// merge, so its count reaches the ledger instead of stranding.
    pub(crate) fn is_empty(&self) -> bool {
        self.stashed.is_empty()
            && self.outcomes.is_empty()
            && self.disclosures.is_empty()
            && self.continued_across_global == 0
            && self.joined_across_global == 0
            && self.disclosure_shed == 0
    }

    /// Tests-only shed count: production discloses `push_all`'s return
    /// as refused endpoints instead.
    #[cfg(test)]
    pub(crate) fn shed(&self) -> u64 {
        self.shed
    }

    /// Tests-only carried disclosure-identity shed: production
    /// carries it into the next tick report instead.
    #[cfg(test)]
    pub(crate) fn disclosure_shed(&self) -> u32 {
        self.disclosure_shed
    }

    /// Tests-only stash birth shed: production reads it on the
    /// stop line instead.
    #[cfg(test)]
    pub(crate) fn birth_shed_for_test(&self) -> u64 {
        self.birth_shed
    }

    /// Drain the stashed receipts in order into the next tick batch.
    pub(crate) fn take(&mut self) -> Vec<CurrentPartitionReceipt> {
        std::mem::take(&mut self.stashed).into_iter().collect()
    }

    /// Drain the stashed outcomes in order into the next tick batch.
    pub(crate) fn take_outcomes(&mut self) -> Vec<TickOutcome> {
        std::mem::take(&mut self.outcomes).into_iter().collect()
    }

    /// Stash one refresh's disclosure quadrant beside its receipts:
    /// disclosures append in drain order while the count snapshots
    /// max-merge (router counters are capture-monotonic, so totals
    /// survive even when identities shed). Past `MAX_INSTANCES` the
    /// oldest identities shed, counted on the carried disclosure
    /// shed (never refused endpoints); the merge carries that count
    /// into the next tick report. Returns this call's shed.
    pub(crate) fn push_disclosures(
        &mut self,
        disclosures: Vec<ReloadNotExcludedReport>,
        continued_across_global: u64,
        joined_across_global: u64,
    ) -> u32 {
        const MAX: usize = crate::discovery::instances::MAX_INSTANCES;
        self.continued_across_global = self.continued_across_global.max(continued_across_global);
        self.joined_across_global = self.joined_across_global.max(joined_across_global);
        let mut shed = 0u32;
        self.disclosures.extend(disclosures);
        while self.disclosures.len() > MAX {
            self.disclosures.pop_front();
            shed = shed.saturating_add(1);
        }
        self.disclosure_shed = self.disclosure_shed.saturating_add(shed);
        shed
    }

    /// Drain the stashed disclosures in order plus the merged count
    /// snapshots and the carried disclosure shed into the next tick
    /// batch, resetting the snapshots and the shed.
    pub(crate) fn take_disclosures(
        &mut self,
    ) -> (Vec<ReloadNotExcludedReport>, u64, u64, u32, u32, u32) {
        (
            std::mem::take(&mut self.disclosures).into_iter().collect(),
            std::mem::take(&mut self.continued_across_global),
            std::mem::take(&mut self.joined_across_global),
            std::mem::take(&mut self.disclosure_shed),
            std::mem::take(&mut self.take_refresh_shed),
            std::mem::take(&mut self.take_refresh_stale),
        )
    }

    pub(crate) fn take_for_admission(
        &mut self,
        pin: &Arc<PidPin>,
        slot: u32,
    ) -> Option<CurrentPartitionReceipt> {
        let at = self.stashed.iter().rposition(|receipt| {
            Arc::ptr_eq(receipt.original_pin(), pin) && receipt.attachment_slot() == slot
        })?;
        self.stashed.remove(at)
    }
}

/// Stash one refresh report's receipts, outcomes and disclosure
/// quadrant for the next tick batch, returning the binding-hint images
/// and the receipt/outcome shed count (the refused-endpoints share).
/// Disclosure-identity shed counts on the stash's carried disclosure
/// shed instead, never in this total. Shared by the live refresh
/// path; tests drive it with real H0 reports.
pub(crate) fn stash_refresh_report(
    stash: &mut RefreshReceiptStash,
    report: &mut TickReport,
) -> (Vec<ImageIdentity>, u64) {
    let images = report
        .current()
        .iter()
        .map(|receipt| receipt.image())
        .collect();
    let shed = stash.push_all(report.take_current(), report.take_outcomes());
    let disclosures = std::mem::take(&mut report.reload_not_excluded);
    let continued = std::mem::take(&mut report.continued_across_global);
    let joined = std::mem::take(&mut report.joined_across_global);
    // The disclosure shed is already counted on the stash's carried
    // counter by the push; it rides the next merge, not this total.
    let _ = stash.push_disclosures(disclosures, continued, joined);
    // A stashed report never carries shed today (H0 refresh reports
    // are fresh), but taking it keeps a future carrier honest: shed
    // joins the stash instead of dropping with the report.
    stash.disclosure_shed = stash
        .disclosure_shed
        .saturating_add(std::mem::take(&mut report.reload_shed));
    // The take-drain shed rides beside the disclosure shed: a
    // stashed report's shed joins the stash instead of dropping
    // with the report.
    stash.take_refresh_shed = stash
        .take_refresh_shed
        .saturating_add(std::mem::take(&mut report.take_refresh_shed));
    // The take-drain stale count rides beside the shed count.
    stash.take_refresh_stale = stash
        .take_refresh_stale
        .saturating_add(std::mem::take(&mut report.take_refresh_stale));
    (images, shed)
}

/// One collected H0 tick plus the lane-stash merge behind its
/// report: the single sequencing the live collected path and the
/// held machine I/O share, so the merge cannot be dropped on one
/// path while the other's tests stay green. Returns the report and
/// the merge shed count (the refused-endpoints share; the stashed
/// outcomes themselves join the report even when nothing sheds).
pub(crate) fn tick_collected_with_stash_merge(
    capture: &mut SemanticCapture,
    stash: &mut RefreshReceiptStash,
    tick: impl FnOnce(&mut SemanticCapture) -> anyhow::Result<TickReport>,
) -> anyhow::Result<(TickReport, u64)> {
    let mut report = tick(capture)?;
    let shed = merge_stash_into_report(stash, &mut report);
    Ok((report, shed))
}

/// Merge the lane's stashed refresh evidence behind a tick report's
/// own, returning the receipt/outcome merge shed count (the
/// refused-endpoints share). The stashed and merged disclosure
/// shed joins the report's carried disclosure shed instead, never
/// this total. Shared by regular ticks and terminal quanta so quiet
/// proofs register on every path.
pub(crate) fn merge_stash_into_report(
    stash: &mut RefreshReceiptStash,
    report: &mut TickReport,
) -> u64 {
    let shed = report.merge_stashed_current(stash.take());
    let shed = shed.saturating_add(report.merge_stashed_outcomes(stash.take_outcomes()));
    let (disclosures, continued, joined, stashed_shed, stashed_take_shed, stashed_take_stale) =
        stash.take_disclosures();
    let merged_shed = report.merge_stashed_disclosures(disclosures, continued, joined);
    report.reload_shed = report
        .reload_shed
        .saturating_add(stashed_shed)
        .saturating_add(merged_shed);
    report.take_refresh_shed = report.take_refresh_shed.saturating_add(stashed_take_shed);
    report.take_refresh_stale = report.take_refresh_stale.saturating_add(stashed_take_stale);
    report.absorb_shed_floor(stash.take_shed_floor());
    shed
}

/// The custody Arc H0 actually retained for a refresh report: the
/// minted receipt's pin (adopted across a failed-bind retry), else the
/// passed pin when the refresh minted nothing. Shared by the live
/// refresh path and the retry test so both derive it identically.
pub(crate) fn effective_refresh_custody(report: &TickReport, pin: Arc<PidPin>) -> Arc<PidPin> {
    report
        .current()
        .first()
        .map(|receipt| receipt.original_pin().clone())
        .unwrap_or(pin)
}

/// Finite scan-refusal vocabulary for disclosure surfaces (gaps, stderr
/// counts). Index-aligned with the per-reason counters the live lane keeps
/// beside the existing `refused_endpoints` total.
pub(crate) const SCAN_REFUSAL_LABELS: [&str; 12] = [
    "policy",
    "coverage",
    "custody",
    "deadline",
    "capacity",
    "exhausted",
    "stream",
    "unknown",
    "unstable",
    "empty",
    "fence",
    "present",
];

/// Per-reason slot for one scan refusal. Same order as
/// [`SCAN_REFUSAL_LABELS`].
pub(crate) fn image_query_refusal_index(refusal: ImageQueryRefusal) -> usize {
    match refusal {
        ImageQueryRefusal::Policy => 0,
        ImageQueryRefusal::Coverage => 1,
        ImageQueryRefusal::Custody => 2,
        ImageQueryRefusal::Deadline => 3,
        ImageQueryRefusal::Capacity => 4,
        ImageQueryRefusal::Exhausted => 5,
        ImageQueryRefusal::Stream => 6,
        ImageQueryRefusal::Unknown => 7,
        ImageQueryRefusal::Unstable => 8,
        ImageQueryRefusal::Empty => 9,
        ImageQueryRefusal::Fence => 10,
        ImageQueryRefusal::Present => 11,
    }
}

/// Finite vocabulary label for one scan refusal. Tests pin the
/// vocabulary through this; production formats counts by index.
#[cfg(test)]
pub(crate) fn image_query_refusal_label(refusal: ImageQueryRefusal) -> &'static str {
    SCAN_REFUSAL_LABELS[image_query_refusal_index(refusal)]
}

/// Cap on endpoints with unsettled admission-deferral refusals, the
/// same 16,448-entry bound as the refused-process memory. Past it,
/// new endpoints' refusals still count (and stay named per reason)
/// but are not tracked for settling: overflow is counted in
/// [`AdmissionRefusalLedger::overflow_refusals`] and degrades to
/// over-counting, never hiding.
pub(crate) const MAX_UNSETTLED_ADMISSION_ENDPOINTS: usize = 16_448;

/// Admission-refresh scan refusals that no minted receipt has settled
/// yet, per endpoint (caller task identity plus attachment slot). A
/// receipt-less refresh defers admission to a later pass: its refusals
/// count toward `refused_endpoints` while unsettled, and a later
/// refresh that mints the endpoint's receipt settles them, so a run
/// that admits the endpoint with complete data reports no refused
/// endpoint for it. An endpoint that is never admitted keeps its
/// refusals counted (and named through the per-reason gap). Entries
/// for admitted tasks are forgotten when their task retires
/// (`forget_task`, driven by tick invalidations); entries for tasks
/// that never admitted stay until the cap, so only the cap bounds
/// churned tasks over a long run. The live admission site counts
/// through this ledger; tick scans keep counting directly, as they
/// are not admission deferrals.
#[derive(Default)]
pub(crate) struct AdmissionRefusalLedger {
    unsettled: BTreeMap<(u32, u64, u32), [u64; 12]>,
    /// Refusals counted into the totals but not tracked for settling
    /// because the ledger was at its cap. They stay counted forever.
    overflow_refusals: u64,
}

impl AdmissionRefusalLedger {
    /// The settle key for one endpoint, or `None` when the pin's
    /// generation is unprovable (no retained start time): a mint
    /// under an unprovable generation must never settle, since a
    /// same-pid pin may name a different generation, so its refusals
    /// stay counted. Residual assumption: no pid reuse within one
    /// start-time clock tick (~10 ms) at the same slot.
    fn key(pin: &PidPin, slot: u32) -> Option<(u32, u64, u32)> {
        pin.start_time().map(|start| (pin.pid(), start, slot))
    }

    /// Endpoints currently tracked for settling.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn tracked_endpoints(&self) -> usize {
        self.unsettled.len()
    }

    /// Refusals that counted but could not be tracked past the cap.
    /// The stop scan-refusal gap names this share, so hitting the cap
    /// stays visible on the run.
    pub(crate) fn overflow_refusals(&self) -> u64 {
        self.overflow_refusals
    }

    /// Drop every unsettled entry for this pin's task (it exited or
    /// its image retired, so it can never mint). The counted totals
    /// do not move: a never-admitted task's refusals stay refused.
    /// A start-less pin names no provable generation and drops
    /// nothing.
    pub(crate) fn forget_task(&mut self, pin: &PidPin) {
        let Some(start) = pin.start_time() else {
            return;
        };
        let keys: Vec<_> = self
            .unsettled
            .range((pin.pid(), start, 0)..=(pin.pid(), start, u32::MAX))
            .map(|(key, _)| *key)
            .collect();
        for key in keys {
            self.unsettled.remove(&key);
        }
    }

    /// Count one admission refresh report into the lane totals beside
    /// `total`, settling this endpoint's earlier deferral refusals
    /// when the report mints its receipt (matched by task identity and
    /// attachment slot, so an adopted custody Arc still settles).
    pub(crate) fn count_refresh(
        &mut self,
        pin: &PidPin,
        slot: u32,
        report: &TickReport,
        total: &mut u64,
        counts: &mut [u64; 12],
    ) {
        self.count_parts(
            pin,
            slot,
            &report.scan_refusals,
            report
                .current()
                .iter()
                .map(|receipt| (receipt.original_pin().as_ref(), receipt.attachment_slot())),
            total,
            counts,
        );
    }

    /// The shared counting entry behind `count_refresh`: refusals
    /// count into the totals unconditionally, track per endpoint
    /// while provable and under the cap, and settle when `minted`
    /// names this endpoint's receipt.
    fn count_parts<'a>(
        &mut self,
        pin: &PidPin,
        slot: u32,
        refusals: &[ImageQueryRefusal],
        minted: impl IntoIterator<Item = (&'a PidPin, u32)>,
        total: &mut u64,
        counts: &mut [u64; 12],
    ) {
        *total = total.saturating_add(refusals.len() as u64);
        count_scan_refusals(counts, refusals);
        let key = Self::key(pin, slot);
        if !refusals.is_empty() {
            match key {
                Some(key)
                    if self.unsettled.contains_key(&key)
                        || self.unsettled.len() < MAX_UNSETTLED_ADMISSION_ENDPOINTS =>
                {
                    count_scan_refusals(self.unsettled.entry(key).or_default(), refusals);
                }
                Some(_) => {
                    self.overflow_refusals =
                        self.overflow_refusals.saturating_add(refusals.len() as u64);
                }
                // Unprovable generation: counted above, never tracked.
                None => {}
            }
        }
        let Some(key) = key else {
            return;
        };
        let minted = minted.into_iter().any(|(minted_pin, minted_slot)| {
            minted_slot == slot && Self::key(minted_pin, slot) == Some(key)
        });
        if minted && let Some(settled) = self.unsettled.remove(&key) {
            *total = total.saturating_sub(settled.iter().sum());
            for (count, settled) in counts.iter_mut().zip(settled) {
                *count = count.saturating_sub(settled);
            }
        }
    }
}

/// Forget ledger entries for tasks this tick report retired: a
/// retired task (or its retired image) can never mint, so its
/// entries would otherwise sit tracked for the rest of the run.
/// Counted totals never move here; the helper only drops
/// settle-ability, resolving cookies/images to pins through the
/// bindings the tick was driven with.
fn forget_retired_admission_refusals(
    ledger: &mut AdmissionRefusalLedger,
    bindings: &[SemanticCallerBinding],
    report: &TickReport,
) {
    for outcome in report.outcomes() {
        let TickOutcome::Invalidation(invalidation) = outcome else {
            continue;
        };
        match invalidation.scope() {
            InvalidationScope::TaskRetired(cookie) => {
                for binding in bindings
                    .iter()
                    .filter(|binding| binding.image().task_cookie == *cookie)
                {
                    ledger.forget_task(&binding.pin());
                }
            }
            InvalidationScope::ImageRetired(image) => {
                for binding in bindings.iter().filter(|binding| binding.image() == *image) {
                    ledger.forget_task(&binding.pin());
                }
            }
            _ => {}
        }
    }
}

/// Count one report's scan refusals into per-reason slots. The live
/// tick/refresh sites call this beside the existing total; tests drive
/// it with scripted refusals.
pub(crate) fn count_scan_refusals(into: &mut [u64; 12], refusals: &[ImageQueryRefusal]) {
    for refusal in refusals {
        let slot = &mut into[image_query_refusal_index(*refusal)];
        *slot = slot.saturating_add(1);
    }
}

/// Tests-only shorthand for [`scan_refusals_gap_reason_with_overflow`]
/// with zero overflow: the historical reason, byte for byte.
/// Production always routes through the shared entry so the cap
/// note cannot be dropped by a stale call site.
#[cfg(test)]
pub(crate) fn scan_refusals_gap_reason(counts: &[u64; 12]) -> Option<String> {
    scan_refusals_gap_reason_with_overflow(counts, 0)
}

/// Aggregate gap reason for per-reason scan-refusal counts: the total
/// plus sorted `label=count` pairs, plus an `(N not settled: ledger
/// full)` note when `overflow` refusals counted past the
/// settle-ledger cap. `None` when nothing was refused. Counts only;
/// no pids, paths or payloads.
pub(crate) fn scan_refusals_gap_reason_with_overflow(
    counts: &[u64; 12],
    overflow: u64,
) -> Option<String> {
    let total: u64 = counts.iter().sum();
    if total == 0 {
        return None;
    }
    let mut parts: Vec<String> = counts
        .iter()
        .enumerate()
        .filter(|(_, count)| **count > 0)
        .map(|(index, count)| format!("{}={count}", SCAN_REFUSAL_LABELS[index]))
        .collect();
    parts.sort();
    let mut reason = format!("{total} scan refusals ({})", parts.join(" "));
    if overflow > 0 {
        reason.push_str(&format!(" ({overflow} not settled: ledger full)"));
    }
    Some(reason)
}

/// One stderr stop line for the semantic lane: lifetime collected,
/// joined and shed call counts, lost EVENTS records, bound and
/// refused call counts. Collected covers drained records only, so
/// collected == joined + shed holds with any loss; kernel ring loss
/// rides the separate `lost` term in records, never folded into
/// shed. The tail carries the busy-host cost: kernel hook recursion
/// misses, fault eras (each re-proves every live instance) and instance
/// IDs minted. Counts only; no identities, paths or payloads.
#[allow(clippy::too_many_arguments)] // One flat counts-only line.
pub(crate) fn semantic_stop_line(
    collected: u64,
    joined: u64,
    shed: u64,
    lost: u64,
    bindings: u64,
    refused: u64,
    hook_misses: u64,
    eras: u64,
    instances: u64,
) -> String {
    format!(
        "p11scope: semantic calls: collected {collected}, joined {joined}, \
         shed {shed}, lost {lost}, bindings {bindings}, refused {refused}, \
         hook misses {hook_misses}, eras {eras}, instances {instances}"
    )
}

/// One stderr line naming the run's latched coverage-failure cause:
/// which trigger fired, the failing read and its kind, and the latch
/// time. Emitted beside the stop line only when the run latched;
/// healthy runs disclose nothing. Finite trigger labels, errno
/// detail and the latch time; no identities, paths or payloads.
/// One stderr line naming a lane's latched coverage cause. The
/// line carries the lane's domain (the `domain=` closed
/// vocabulary shared with gap reasons), so two lanes latched in
/// one run print distinguishable lines. Domains are per-run
/// minted counters: no pids, paths or payloads.
pub(crate) fn semantic_coverage_failed_line(
    domain: NativeDomainId,
    cause: &CoverageFailureCause,
) -> String {
    format!("p11scope: semantic coverage failed: domain={domain:?} {cause}")
}

/// One stderr line for the diagnostic settlement-latency summary:
/// cumulative samples with p50/p99/max in ms, overflow past the 10 s
/// buckets, and unknown-timestamp samples. Percentiles print `-`
/// without samples. Counts only; no identities, paths or payloads.
/// Diagnostic-only: printed beside the stop line only while the
/// diagnostic toggle enables recording, never a contract.
pub(crate) fn settlement_latency_line(
    summary: &crate::discovery::caller_registry::SettlementLatencySummary,
) -> String {
    fn ms(value: Option<u64>) -> String {
        value.map_or_else(|| "-".to_string(), |ms| format!("{ms}ms"))
    }
    format!(
        "p11scope: settlement latency: samples={} p50={} p99={} max={}ms overflow={} \
         unknown_ts={} (1ms buckets, entry-based)",
        summary.samples,
        ms(summary.p50_ms),
        ms(summary.p99_ms),
        summary.max_ms,
        summary.overflow,
        summary.unknown_ts,
    )
}

/// One stderr line for the diagnostic admitted-mint summary: continued
/// observations that reported `AdmittedFirst`, receipts that
/// attached the birth, applied Joint feeds, and the mark funnel
/// (mark attempts, duplicate refusals, cap refusals, admissions
/// that found no binding for their image). Counts only; no
/// identities, paths or payloads. Diagnostic-only: printed
/// beside the stop line only while stage timings are requested,
/// never a contract.
pub(crate) fn admitted_mints_line(
    reported: u64,
    attached: u64,
    feeds: u64,
    marks_attempted: u64,
    marks_refused_dup: u64,
    marks_refused_cap: u64,
    admission_binding_miss: u64,
) -> String {
    format!(
        "p11scope: admitted mints: reported={reported} attached={attached} feeds={feeds} \
         marks_attempted={marks_attempted} marks_refused_dup={marks_refused_dup} \
         marks_refused_cap={marks_refused_cap} admission_binding_miss={admission_binding_miss}"
    )
}

/// One stderr line for the diagnostic birth-capacity summary:
/// the first birth-registration `Capacity` arm plus the table
/// sizes then (`none`/0 when no registration ever refused
/// capacity). One frozen label and counts only; no identities,
/// paths or payloads. Diagnostic-only: printed beside the stop
/// line only while stage timings are requested, never a contract.
pub(crate) fn joint_births_line(
    first_arm: &str,
    records: u64,
    grants: u64,
    negatives: u64,
) -> String {
    format!(
        "p11scope: joint births: first_capacity_arm={first_arm} \
         records={records} grants={grants} negatives={negatives}"
    )
}

/// One stderr line for the diagnostic Joint-void summary (Task 0 plus
/// the scope-round split): stream breaks by recording side (dispose vs
/// ingest), seals voided through a failed audit, the re-sync total they
/// should match, seal endings refused at the void-fence check, per-key
/// gauges (total, refused, tainted, pending), the audit-void split by
/// sub-cause (the eight buckets sum to `void_audit`), the router's
/// skip-only fault eras, and the voids that ended at least one Joint
/// feed. Counts only; no identities, paths or payloads.
/// Diagnostic-only: printed beside the stop line only when verbose text
/// is requested, never a contract and never in reports.
#[allow(clippy::too_many_arguments)] // One line, two call sites, like joint_taints_line.
pub(crate) fn joint_voids_line(
    break_dispose: u64,
    break_ingest: u64,
    void_audit: u64,
    void_resync: u64,
    seal_below_fence: u64,
    keys_total: u64,
    keys_refused: u64,
    keys_tainted: u64,
    keys_pending: u64,
    audit_fault_changed_chain: u64,
    audit_fault_changed_reread: u64,
    audit_h3_loss: u64,
    audit_discarded: u64,
    audit_malformed: u64,
    audit_counter_unprovable: u64,
    audit_fault_unreadable: u64,
    audit_resource_unavailable: u64,
    audit_fault_absorbed_chain: u64,
    audit_fault_absorbed_reread: u64,
    skip_eras: u64,
    voids_ended_joint_feed: u64,
) -> String {
    format!(
        "p11scope: joint voids: break_dispose={break_dispose} \
         break_ingest={break_ingest} void_audit={void_audit} \
         void_resync={void_resync} seal_below_fence={seal_below_fence} \
         keys_total={keys_total} keys_refused={keys_refused} \
         keys_tainted={keys_tainted} keys_pending={keys_pending} \
         audit_fault_changed_chain={audit_fault_changed_chain} \
         audit_fault_changed_reread={audit_fault_changed_reread} \
         audit_h3_loss={audit_h3_loss} audit_discarded={audit_discarded} \
         audit_malformed={audit_malformed} \
         audit_counter_unprovable={audit_counter_unprovable} \
         audit_fault_unreadable={audit_fault_unreadable} \
         audit_resource_unavailable={audit_resource_unavailable} \
         audit_fault_absorbed_chain={audit_fault_absorbed_chain} \
         audit_fault_absorbed_reread={audit_fault_absorbed_reread} \
         skip_eras={skip_eras} voids_ended_joint_feed={voids_ended_joint_feed}"
    )
}

/// One stderr line for the terminal retained-decoder count: the
/// single EVENTS drain's malformed-record total (`unknown` without a
/// drain), plus whether that count is unprovable (absent or
/// saturated). Counts only; no identities, paths or payloads.
/// Diagnostic-only: printed beside the Joint-void summary only when
/// verbose text is requested, never a contract and never in reports.
/// The audit-void split above explains the selected cause; this line
/// proves the decoder invariant (zero malformed records).
pub(crate) fn joint_decoder_line(raw_malformed: Option<u64>) -> String {
    match raw_malformed {
        Some(total) if total != u64::MAX => {
            format!(
                "p11scope: joint decoder: raw_malformed={total} \
                 raw_malformed_unprovable=0"
            )
        }
        Some(_) => {
            format!(
                "p11scope: joint decoder: raw_malformed={} \
                 raw_malformed_unprovable=1",
                u64::MAX
            )
        }
        None => "p11scope: joint decoder: raw_malformed=unknown \
             raw_malformed_unprovable=1"
            .to_string(),
    }
}

/// One stderr line for the diagnostic Joint re-entry summary: new
/// keys bound past void-fenced siblings, fresh incarnations minted
/// for dead fenced bindings, fenced taint quarantines lifted, and
/// quarantines ended on new object proof. Counts only; no
/// identities, paths or payloads. Diagnostic-only: printed beside
/// the Joint-void summary only when verbose text is requested, never
/// a contract and never in reports.
pub(crate) fn joint_reentry_line(
    sibling_binds: u64,
    incarnations: u64,
    taint_lifts: u64,
    quarantine_ends: u64,
    uses_quorums: u64,
) -> String {
    format!(
        "p11scope: joint re-entry: sibling_binds={sibling_binds} \
         incarnations={incarnations} taint_lifts={taint_lifts} \
         quarantine_ends={quarantine_ends} uses_quorums={uses_quorums}"
    )
}

/// One stderr line for the diagnostic birth-funnel summary: sighting
/// receipts minted carrying a birth, births installed, and every
/// silent gate's dropped offers. Offers formed minus births
/// installed must equal silent drops plus terminal birth gaps plus
/// pending re-offers (deferred gaps are transient delay notices);
/// anything else is silent loss. Counts only; no identities, paths
/// or payloads. Diagnostic-only: printed beside the stop line only
/// while stage timings are requested, never a contract.
pub(crate) fn joint_birth_funnel_line(
    formed: u64,
    cooled: u64,
    installed: u64,
    funnel: &crate::discovery::engine::inventory_coordinator::semantics::JointBirthFunnel,
    oversized: u64,
    stashed: u64,
    merge_refused: u64,
) -> String {
    format!(
        "p11scope: joint birth funnel: formed={formed} cooled={cooled} installed={installed} \
         unlinked={} prepare_owner={} prepare_cursor={} \
         prepare_entry={} prepare_capacity_count={} prepare_capacity_bytes={} \
         prepare_duplicate={} skip_no_grant={} skip_empty={} abandoned_prepared={} \
         storage_refused={} s1_finalize={} dropped_ended_domain={} \
         dropped_foreign_session={} dropped_backpressure={} dropped_no_lane={} \
         dropped_abandoned={} undecided_at_finish={} resource_ledger={} resource_table={} \
         reoffer_armed={} reoffer_exhausted={} reoffer_declined={} reoffer_ttl_exhausted={} \
         reoffer_oversized={} retry_unarmed_at_cap={} rearm_unarmed={} oversized={oversized} \
         stash_shed={stashed} merge_refused={merge_refused}",
        funnel.unlinked,
        funnel.prepare_owner,
        funnel.prepare_cursor,
        funnel.prepare_entry,
        funnel.prepare_capacity_count,
        funnel.prepare_capacity_bytes,
        funnel.prepare_duplicate,
        funnel.skip_no_grant,
        funnel.skip_empty,
        funnel.abandoned_prepared,
        funnel.storage_refused,
        funnel.s1_finalize,
        funnel.dropped_ended_domain,
        funnel.dropped_foreign_session,
        funnel.dropped_backpressure,
        funnel.dropped_no_lane,
        funnel.dropped_abandoned,
        funnel.undecided_at_finish,
        funnel.resource.ledger,
        funnel.resource.table,
        funnel.reoffer_armed,
        funnel.reoffer_exhausted,
        funnel.reoffer_declined,
        funnel.reoffer_ttl_exhausted,
        funnel.reoffer_oversized,
        funnel.retry_unarmed_at_cap,
        funnel.rearm_unarmed,
    )
}

/// One stderr line for the diagnostic seal-bootstrap summary:
/// which bootstrap check refused a seal, by arm, plus retained
/// takes that succeeded across same-instance drift and
/// take-refresh keys re-scanned by cadence sweeps. Counts only;
/// no identities, paths or payloads. Diagnostic-only: printed
/// beside the Joint-void summary only when verbose text is
/// requested, never a contract. Variant detail lists nonzero slots
/// only (`-` when the bucket is empty).
pub(crate) fn joint_bootstraps_line(
    counts: &crate::semantics_objects::journal::SealBootstrapCounts,
    take_drift_tolerated: u64,
    take_refresh: crate::semantic_capture::TakeRefreshCounts,
) -> String {
    use crate::semantics_objects::journal::SealBootstrapCounts;
    fn detail(slots: &[u64], name: fn(usize) -> Option<&'static str>) -> String {
        let mut parts = Vec::new();
        for (index, count) in slots.iter().enumerate() {
            if *count == 0 {
                continue;
            }
            match name(index) {
                Some(label) => parts.push(format!("{label}:{count}")),
                None => parts.push(format!("slot{index}:{count}")),
            }
        }
        if parts.is_empty() {
            "-".to_string()
        } else {
            parts.join(",")
        }
    }
    format!(
        "p11scope: joint seal bootstraps: take_failed={} \
         take_drift_tolerated={} take_refresh_scans={} take_refresh_yields={} take_refresh_dropped={} \
         take_refresh_deferred={} take_refresh_restarts={} reverify_failed={} covers_failed={} pin_failed={} \
         other_failed={} take_detail={} reverify_detail={}",
        counts.take_failed_total(),
        take_drift_tolerated,
        take_refresh.scans,
        take_refresh.yields,
        take_refresh.dropped,
        take_refresh.deferred,
        take_refresh.restarts,
        counts.reverify_failed_total(),
        counts.covers_failed,
        counts.pin_failed,
        counts.other_failed,
        detail(&counts.take_failed, SealBootstrapCounts::take_arm_name),
        detail(
            &counts.reverify_failed,
            SealBootstrapCounts::reverify_arm_name
        ),
    )
}

/// One stderr line for the diagnostic seal-stage summary: which
/// gate refused, waited or passed each seal, plus current staging
/// gauges. Counts only; no identities, paths or payloads.
/// Diagnostic-only: printed beside the Joint-void summary only when
/// verbose text is requested, never a contract and never in reports.
pub(crate) fn joint_seal_stages_line(
    counts: &crate::semantics_objects::journal::SealStageCounts,
) -> String {
    format!(
        "p11scope: joint seal stages: domain_tainted={} image_tainted={} \
         drain_mismatch={} domain_ended={} closure_stale={} frontier_regression={} \
         below_fence={} unbound_staging={} attribution_pending={} claim_unmatched={} \
         fresh_birth_no_history={} floors_past_frontier={} abandon_return_pending={} \
         refused_return_pending={} h3_pending={} model_refused={} sealed={} \
         stopped={} adapter_invalidated={} resource_unavailable={} cut_exhausted={} \
         open_staged={} refused_staged={} claims_held={}",
        counts.domain_tainted,
        counts.image_tainted,
        counts.drain_mismatch,
        counts.domain_ended,
        counts.closure_stale,
        counts.frontier_regression,
        counts.below_fence,
        counts.unbound_staging,
        counts.attribution_pending,
        counts.claim_unmatched,
        counts.fresh_birth_no_history,
        counts.floors_past_frontier,
        counts.abandon_return_pending,
        counts.refused_return_pending,
        counts.h3_pending,
        counts.model_refused,
        counts.success,
        counts.stopped,
        counts.adapter_invalidated,
        counts.resource_unavailable,
        counts.cut_exhausted,
        counts.open_staged,
        counts.refused_staged,
        counts.claims_held,
    )
}

/// One stderr line for the diagnostic audit-subject summary:
/// staging marks committed, ingested-quantum audits run, and audit
/// refusals split by whether a running re-arm had happened yet.
/// Counts only; no identities, paths or payloads. Diagnostic-only:
/// printed beside the Joint-void summary only when verbose text is
/// requested, never a contract. The additive `joint_audit_subjects`
/// JSON key carries the same counts.
pub(crate) fn joint_audit_subjects_line(
    marks: u64,
    audits: u64,
    refusals_before_first_rearm: u64,
    refusals_after_first_rearm: u64,
) -> String {
    format!(
        "p11scope: joint audit subjects: marks={marks} audits={audits} \
         refusals_before_first_rearm={refusals_before_first_rearm} \
         refusals_after_first_rearm={refusals_after_first_rearm}"
    )
}

/// One stderr line for the diagnostic audit-refusal code: the audit
/// step's internal preflight refusal (`Resource`, `H3Undisposed`,
/// ...) at the latched phase, plus which subject check disagreed
/// with a mark when the code is the subject check
/// (`DispositionMismatch`). Frozen labels only; no identities, paths
/// or payloads. Diagnostic-only: printed beside the re-arm note or
/// the stop gap only when verbose text or capture diagnostics are
/// requested, never a contract and never in reports. Absent when the
/// refusal came from the native construction instead of the audit
/// itself.
pub(crate) fn joint_audit_refusal_line(code: &str, phase: &str, detail: Option<&str>) -> String {
    match detail {
        Some(check) => {
            format!("p11scope: joint audit refusal: code={code} at {phase} check={check}")
        }
        None => format!("p11scope: joint audit refusal: code={code} at {phase}"),
    }
}

/// One stderr line for the diagnostic ingest-taint summary:
/// contradiction counts by kind, other taint causes, total
/// events, and the first taint's cause. Counts and one frozen
/// label only; no identities, paths or payloads.
/// Diagnostic-only: printed beside the stop line only while stage
/// timings are requested, never a contract.
#[allow(clippy::too_many_arguments)] // One line, one call site, like semantic_stop_line.
pub(crate) fn joint_taints_line(
    duplicate_begin: u64,
    terminal_before_begin: u64,
    duplicate_terminal: u64,
    sequence_regression: u64,
    no_end_completed: u64,
    end_begin_mismatch: u64,
    call_and_end: u64,
    ambiguous_return: u64,
    floor_exhausted: u64,
    refused_overflow: u64,
    unclosed_endpoint: u64,
    negative_only_invalidated: u64,
    sighting_failure: u64,
    other_caller_refused: u64,
    claim_ambiguity: u64,
    claim_unmatched: u64,
    unclaimed_invalidation: u64,
    events: u64,
    first_cause: &str,
) -> String {
    format!(
        "p11scope: joint taints: duplicate_begin={duplicate_begin} \
         terminal_before_begin={terminal_before_begin} \
         duplicate_terminal={duplicate_terminal} \
         sequence_regression={sequence_regression} \
         no_end_completed={no_end_completed} \
         end_begin_mismatch={end_begin_mismatch} \
         call_and_end={call_and_end} ambiguous_return={ambiguous_return} \
         floor_exhausted={floor_exhausted} refused_overflow={refused_overflow} \
         unclosed_endpoint={unclosed_endpoint} \
         negative_only_invalidated={negative_only_invalidated} \
         sighting_failure={sighting_failure} \
         other_caller_refused={other_caller_refused} \
         claim_ambiguity={claim_ambiguity} claim_unmatched={claim_unmatched} \
         unclaimed_invalidation={unclaimed_invalidation} events={events} \
         first_cause={first_cause}"
    )
}

/// One stderr line for the diagnostic joint-seal summary: seal
/// attempts by progress kind plus refusal count and the latest
/// refusal label, with the deliver-side record (active-seal
/// delivery outcomes, progress sums, entry snapshots, the
/// failure-path record and the early/other-arm count). Counts and
/// frozen labels only; no identities, paths or payloads.
/// Diagnostic-only: printed beside the stop line only while stage
/// timings are requested, never a contract.
#[allow(clippy::too_many_arguments)] // One line, one call site, like semantic_stop_line.
pub(crate) fn joint_seals_line(
    attempts: u64,
    local_pending: u64,
    await_future_input: u64,
    delivery_ready: u64,
    complete: u64,
    refused: u64,
    last_refusal: &str,
    d_complete: u64,
    d_yielded: u64,
    d_held: u64,
    d_replayed: u64,
    d_disposed: u64,
    d_entry_zero: u64,
    d_entry_exhausted: u64,
    f_visits: u64,
    f_cleared: u64,
    f_progress: u64,
    f_retried: u64,
    f_stuck: u64,
    f_last_gap: &str,
    d_other: u64,
) -> String {
    format!(
        "p11scope: joint seals: attempts={attempts} local_pending={local_pending} \
         await_future_input={await_future_input} delivery_ready={delivery_ready} \
         complete={complete} refused={refused} last_refusal={last_refusal} \
         d_complete={d_complete} d_yielded={d_yielded} d_held={d_held} \
         d_replayed={d_replayed} d_disposed={d_disposed} \
         d_entry_zero={d_entry_zero} d_entry_exhausted={d_entry_exhausted} \
         f_visits={f_visits} f_cleared={f_cleared} f_progress={f_progress} \
         f_retried={f_retried} f_stuck={f_stuck} f_last_gap={f_last_gap} d_other={d_other}"
    )
}

/// The live lane: the owned Detailed `Session` (the sole retained EVENTS
/// cursor, maps and links), its H0 `SemanticCapture` driver, the sealed
/// attachment receipt, and the terminal ownership state. Counts only;
/// no record contents ever leave the H0 path.
pub(crate) struct LiveLane {
    session: Session,
    capture: SemanticCapture,
    attached: AttachedSemanticSet,
    gated: bool,
    finished: bool,
    ticks: u64,
    scan_refusals: u64,
    /// CALL records drained across ticks and the terminal drain.
    collected_calls: u64,
    /// Per-reason scan refusals behind [`Self::scan_refusals`].
    refusal_counts: [u64; 12],
    /// Unsettled admission-deferral refusals behind the totals: a
    /// later minted receipt settles its endpoint's share.
    admission_refusals: AdmissionRefusalLedger,
    continuity_cuts: u64,
    unrouted_returns: u64,
    drained_batches: u64,
    semantic_loss: bool,
    /// Diagnostic-only birth-funnel drops: birth-bearing receipts in
    /// oversized tick reports dropped at batch construction.
    /// Saturating; instrumentation only, never authority.
    oversized_birth_shed: u64,
    stashed_refresh: RefreshReceiptStash,
    /// Lazy, paid from the canonical registry pool at the initial Joint
    /// service. The ordinary driver does not select it in this slice.
    joint_machine: Option<joint::LiveJointMachine>,
}

impl std::fmt::Debug for LiveLane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveLane")
            .field("attached", &self.attached)
            .field("gated", &self.gated)
            .field("finished", &self.finished)
            .field("ticks", &self.ticks)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for AttestedSemanticLane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AttestedSemanticLane(<retained>)")
    }
}

/// Tests-only live-derived lifetime counts for the honest stop
/// disclosure: substituted lanes carry no live Session to read.
/// Shed is not scripted: it stays lane-level and real.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct ScriptedStopCounts {
    pub(crate) refusal_counts: [u64; 12],
    pub(crate) collected_calls: u64,
    pub(crate) joined_calls: u64,
    pub(crate) scan_refusals: u64,
    /// Settle-ledger overflow refusals behind the stop gap's
    /// "not settled" note.
    pub(crate) overflow_refusals: u64,
}

/// Tests-only Joint drive state: lane live/gated/finished/ticks plus the
/// machine's retained phase/demand, in-flight work, prepared base and
/// last Staging diagnosis.
#[cfg(test)]
type JointDriveState = (
    bool,
    bool,
    bool,
    u64,
    &'static str,
    &'static str,
    Option<(usize, usize)>,
    u64,
    Option<joint::StagingDetail>,
);

/// Tests-only lane-shell drop spy: bumped when a spied shell
/// drops. Production builds have no `Drop` here at all.
#[cfg(test)]
impl Drop for AttestedSemanticLane {
    fn drop(&mut self) {
        if let Some(spy) = &self.drop_spy {
            spy.set(spy.get() + 1);
        }
    }
}

impl AttestedSemanticLane {
    pub(crate) fn with_pending_h3_continuation<R>(
        &self,
        inspect: impl FnOnce(PendingH3Continuation<'_>) -> R,
    ) -> Option<R> {
        #[cfg(test)]
        if let Some(io) = &self.test_io {
            let mut inspect = Some(inspect);
            let mut result = None;
            io.inspect_pending_h3(&mut |capture, stash, producers| {
                let inspect = inspect.take().expect("one actual H0 owner");
                result = Some(inspect(PendingH3Continuation {
                    capture,
                    stash,
                    producers,
                }));
            });
            return result;
        }
        let live = self.live.as_ref()?;
        if live.finished {
            return None;
        }
        let producers = live.session.drain_producers()?;
        Some(inspect(PendingH3Continuation {
            capture: &live.capture,
            stash: &live.stashed_refresh,
            producers: &producers,
        }))
    }
    pub(crate) fn start(
        subset: AttestedSubset,
        _scope: &Scope,
        _backend: BackendSelection,
    ) -> Result<Self, SemanticRefusal> {
        // The shell: no Detailed Session, maps, links or cursor. Live
        // startup is `start_live`; the shell refuses H0-driving work.
        if subset.plan().slots.is_empty() {
            return Err(SemanticRefusal::Unattested);
        }
        let domain = NativeDomainId::try_mint().map_err(|_| SemanticRefusal::Unavailable)?;
        Ok(Self {
            subset,
            domain,
            live: None,
            startup_failed: false,
            collected_finish_requested: false,
            joint_finish_failure: None,
            stop_state: StopState::Running,
            finish_window_loss: false,
            final_drain: false,
            exit_retained: false,
            wound_down_complete: false,
            coverage_named: false,
            coverage_cell: None,
            staged_at: None,
            disclosed_calls_shed: 0,
            events_ring_loss_seen: 0,
            events_ring_loss: 0,
            events_loss_unknown: false,
            events_loss_unknown_reported: false,
            length_stash_seen: (0, 0),
            length_stash_loss: (0, 0),
            pending_stash_insert_delta: None,
            length_loss_unknown: false,
            length_loss_unknown_reported: false,
            last_collection_saturated: false,
            oversized_drop_shed: BTreeMap::new(),
            #[cfg(test)]
            test_io: None,
            #[cfg(test)]
            test_gated: false,
            #[cfg(test)]
            inject_pre_machine: false,
            #[cfg(test)]
            drop_spy: None,
            #[cfg(test)]
            test_finished: false,
            #[cfg(test)]
            test_joint_frame: false,
            #[cfg(test)]
            test_joint_machine: false,
            #[cfg(test)]
            test_joint_linked: false,
            #[cfg(test)]
            scripted_pump_drained: None,
            #[cfg(test)]
            scripted_pump_fault: false,
            #[cfg(test)]
            pump_work_seen: Vec::new(),
            #[cfg(test)]
            service_budget_seen: Vec::new(),
            #[cfg(test)]
            hook_order: Vec::new(),
            #[cfg(test)]
            scripted_service_spend: None,
            #[cfg(test)]
            scripted_service_outcome: None,
            #[cfg(test)]
            scripted_joint_init: None,
            #[cfg(test)]
            joint_init_calls: 0,
            #[cfg(test)]
            scripted_joint_begin: None,
            #[cfg(test)]
            scripted_joint_rearm: None,
            #[cfg(test)]
            scripted_latched_phase: None,
            #[cfg(test)]
            scripted_running_rearms: None,
            #[cfg(test)]
            scripted_rearm_refusal: None,
            #[cfg(test)]
            scripted_decoder_malformed: None,
            #[cfg(test)]
            joint_commit_begin_calls: 0,
            #[cfg(test)]
            joint_service_calls: 0,
            #[cfg(test)]
            scripted_commit_poll: None,
            #[cfg(test)]
            scripted_commit_poll_queue: std::collections::VecDeque::new(),
            #[cfg(test)]
            scripted_finish_begin: None,
            #[cfg(test)]
            scripted_finish_poll: None,
            #[cfg(test)]
            scripted_finish_poll_queue: std::collections::VecDeque::new(),
            #[cfg(test)]
            finish_poll_calls: 0,
            #[cfg(test)]
            scripted_stop_counts: None,
            #[cfg(test)]
            scripted_retry_unarmed: 0,
            #[cfg(test)]
            test_admission_refusals: AdmissionRefusalLedger::default(),
            #[cfg(test)]
            test_scan_refusals: 0,
            #[cfg(test)]
            test_refusal_counts: [0; 12],
            wound_down_error: None,
            #[cfg(test)]
            recorded_gaps: Vec::new(),
            #[cfg(test)]
            scripted_barrier: None,
            #[cfg(test)]
            fail_next_cut: false,
            #[cfg(test)]
            last_conversion_barrier: None,
            #[cfg(test)]
            reseed_rearm_calls: Vec::new(),
        })
    }

    /// First-drain stamp of a retained image, for registration
    /// backdating: the calls were observed then, even though the binding
    /// proof only completed later. `None` for images that were never
    /// retained (including every pre-attach image, which sheds at once).
    pub(crate) fn retained_registration_ns(&self, image: ImageIdentity) -> Option<u64> {
        #[cfg(test)]
        if let Some(io) = &self.test_io {
            return io.retained_registration_ns(image);
        }
        self.live
            .as_ref()
            .and_then(|live| live.capture.retained_registration_ns(image))
    }

    /// Arm one admitted birth mint for (image, file) on the live
    /// capture's router: the key's next continued observation
    /// reports `AdmittedFirst`. Only the coordinator's admission
    /// path calls this, after a current admission stages. A shell
    /// lane stages without a capture and marks nothing.
    pub(crate) fn mark_admitted_for(&mut self, image: ImageIdentity, file: u32) {
        if let Some(live) = self.live.as_mut() {
            live.capture.mark_admitted_for(image, file);
        }
    }

    /// Log the images whose reseed re-arm the Births tail opened this
    /// step (tests only; a shell lane logs them too, re-arming
    /// nothing).
    #[cfg(test)]
    pub(crate) fn note_reseed_rearms_for_test(&mut self, images: &[ImageIdentity]) {
        self.reseed_rearm_calls.extend_from_slice(images);
    }

    /// Tests-only reseed wiring log: every image the Joint machine
    /// sent for reseed re-arm, in order. The machine twin asserts the
    /// drain wiring through this.
    #[cfg(test)]
    pub(crate) fn reseed_rearm_calls_for_test(&self) -> &[ImageIdentity] {
        &self.reseed_rearm_calls
    }

    /// Count coordinator admissions that found no binding for their
    /// image. A shell lane stages without a capture and notes
    /// nothing.
    pub(crate) fn note_admission_binding_misses_for(&mut self, misses: u64) {
        if let Some(live) = self.live.as_mut() {
            live.capture.note_admission_binding_misses_for(misses);
        }
    }

    /// Admitted-mint telemetry for the stop disclosure: (reported,
    /// attached). Zeros without a live lane. Counts only.
    pub(crate) fn admitted_mint_counts(&self) -> (u64, usize) {
        self.live
            .as_ref()
            .map_or((0, 0), |live| live.capture.admitted_mint_counts())
    }

    /// Diagnostic-only mark funnel for the stop disclosure:
    /// (attempts, duplicate refusals, cap refusals, binding
    /// misses). Zeros without a live lane. Counts only.
    pub(crate) fn admitted_mark_funnel_counts(&self) -> (u64, u64, u64, u64) {
        self.live.as_ref().map_or((0, 0, 0, 0), |live| {
            live.capture.admitted_mark_funnel_counts()
        })
    }

    /// Retained takes that succeeded across same-instance drift
    /// (diagnostic only; zero without a live lane).
    pub(crate) fn take_drift_tolerated(&self) -> u64 {
        self.live
            .as_ref()
            .map_or(0, |live| live.capture.take_drift_tolerated())
    }

    /// Take-refresh cadence telemetry: keys re-scanned, yields,
    /// consumed interests, deferred health moves and discarded stale
    /// progress (diagnostic only; zero without a live lane).
    pub(crate) fn take_refresh_counts(&self) -> crate::semantic_capture::TakeRefreshCounts {
        self.live
            .as_ref()
            .map_or_else(Default::default, |live| live.capture.take_refresh_counts())
    }

    /// Machine cadence: re-observe one take-raced key while a
    /// seal retry stalls, so the next attempt validates against
    /// current truth. The step report stashes for the next tick
    /// merge (receipts, outcomes and disclosures ride the batch);
    /// scan refusals count beside the tick's. True when a step
    /// ran. Debit before work: an exhausted credit or a past
    /// service deadline preserves every interest with zero new
    /// I/O. No queued interests means no raced take, and the
    /// service stays a pure no-op without spending.
    pub(crate) fn service_take_refresh_sweep(
        &mut self,
        budget: &mut usize,
        service_deadline: Instant,
    ) -> bool {
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            return test.service_take_refresh_sweep(budget, service_deadline);
        }
        if *budget == 0 || Instant::now() >= service_deadline {
            return false;
        }
        let Some(live) = self.live.as_deref_mut() else {
            return false;
        };
        if !live.capture.has_queued_take_refresh() {
            return false;
        }
        let mut report =
            live.capture
                .sweep_take_refresh(&mut live.session, budget, service_deadline);
        live.scan_refusals = live
            .scan_refusals
            .saturating_add(report.scan_refusals.len() as u64);
        count_scan_refusals(&mut live.refusal_counts, &report.scan_refusals);
        let (_, shed) = stash_refresh_report(&mut live.stashed_refresh, &mut report);
        live.scan_refusals = live.scan_refusals.saturating_add(shed);
        true
    }

    /// Diagnostic-only birth-funnel formation for the stop
    /// disclosure (counts only): sighting receipts minted carrying
    /// a birth, and cooldown-withheld births. Zeros without a live
    /// lane. Counts only.
    pub(crate) fn birth_offer_counts(&self) -> (u64, u64) {
        self.live
            .as_ref()
            .map_or((0, 0), |live| live.capture.birth_offer_counts())
    }

    /// Diagnostic-only birth-funnel lane drops for the stop
    /// disclosure (counts only): birth-bearing receipts in dropped
    /// oversized reports. Zero without a live lane. Counts only.
    pub(crate) fn oversized_birth_shed(&self) -> u64 {
        self.live
            .as_ref()
            .map_or(0, |live| live.oversized_birth_shed)
    }

    /// Diagnostic-only birth-funnel stash drops for the stop
    /// disclosure (counts only): birth-bearing refresh receipts shed
    /// past the stash cap. Zero without a live lane. Counts only.
    pub(crate) fn stashed_birth_shed(&self) -> u64 {
        self.live
            .as_ref()
            .map_or(0, |live| live.stashed_refresh.birth_shed)
    }

    /// Diagnostic-only birth-funnel machine drops for the stop
    /// disclosure (counts only): birth-bearing receipts in
    /// merge-refused collected batches. Zero without a live Joint
    /// machine. Counts only.
    pub(crate) fn merge_refused_births(&self) -> u64 {
        self.live.as_ref().map_or(0, |live| {
            live.joint_machine
                .as_ref()
                .map_or(0, |machine| machine.birth_merge_refused())
        })
    }

    /// The live capture for birth re-offer execution, when this
    /// lane runs one (a shell lane stages without a capture and
    /// re-offers nothing).
    pub(crate) fn live_capture_mut(&mut self) -> Option<&mut SemanticCapture> {
        self.live.as_deref_mut().map(|live| &mut live.capture)
    }

    /// Take the live router's undisclosed tally of retry arms the
    /// full table refused (see `InstanceRouter::arm_birth_retry`).
    /// Zero for a shell lane. The stop disclosure and the final
    /// dispatcher drain it, so a refusal no later Births pass took
    /// still reaches the funnel and the report.
    pub(crate) fn take_retry_unarmed_at_cap(&mut self) -> u64 {
        #[cfg(test)]
        if self.test_io.is_some() {
            return std::mem::take(&mut self.scripted_retry_unarmed);
        }
        self.live_capture_mut()
            .map_or(0, |capture| capture.take_retry_unarmed_at_cap())
    }

    /// Pose refused retry arms on a substituted lane (tests only).
    #[cfg(test)]
    pub(crate) fn pose_retry_unarmed_for_test(&mut self, unarmed: u64) {
        self.scripted_retry_unarmed = self.scripted_retry_unarmed.saturating_add(unarmed);
    }

    /// Lane-stash pending floor for the finalizer's disposition: the
    /// minimum stashed (undisposed, awaiting merge) outcome position. A
    /// shell lane stashes nothing. Stash overflow sheds ride the merged
    /// report's shed floor instead (taken at merge handoff).
    pub(crate) fn stash_pending_floor(&self) -> Option<u64> {
        #[cfg(test)]
        if let Some(io) = &self.test_io {
            return io.stash_pending_floor();
        }
        self.live
            .as_ref()
            .and_then(|live| live.stashed_refresh.min_outcome_position())
    }

    /// Live startup over two subset mints from the same retained accepted
    /// sources: `attach_subset` seals the Session attachment (it is
    /// consumed by the seal), `convert_subset` stays the lane's
    /// conversion envelope. A second mint fails only when the retained
    /// inputs moved under the startup, which refuses honestly. The
    /// minted shell domain is replaced with the Session's native domain.
    /// A journal request starts the linked session; `None` stays ordinary.
    pub(crate) fn start_live(
        attach_subset: AttestedSubset,
        convert_subset: AttestedSubset,
        scope: &Scope,
        backend: BackendSelection,
        journal: Option<&crate::attach::journal::JournalSpec>,
    ) -> Result<Self, SemanticRefusal> {
        if convert_subset.plan().slots.is_empty() {
            return Err(SemanticRefusal::Unattested);
        }
        let (session, attached) = Session::start_attested(attach_subset, scope, backend, journal)
            .map_err(|error| {
            let refusal = error.refusal();
            // The typed refusal names the site; the operator also needs
            // the stage's own cause (a factory or decode error carries
            // detail the typed code cannot), once per refused start.
            emit_start_refused_line(start_refused_line(journal.is_some(), &refusal, &error));
            refusal
        })?;
        Self::from_live_owner(session, attached, convert_subset).map_err(|(_, reason)| reason)
    }

    /// Share the real H0 construction with selected startup. A rejected owner
    /// returns its Session so selected preparation can retain and join cleanup.
    /// This private helper cannot extract a usable provisional lane for callers.
    #[allow(clippy::result_large_err)] // Cold startup path: a rejected owner returns its Session for retained joined cleanup.
    fn from_live_owner(
        session: Session,
        attached: AttachedSemanticSet,
        convert_subset: AttestedSubset,
    ) -> Result<Self, (Session, SemanticRefusal)> {
        if convert_subset.plan().slots.is_empty() {
            return Err((session, SemanticRefusal::Unattested));
        }
        if session.validate_semantic_set(&attached).is_err() {
            return Err((
                session,
                SemanticRefusal::Attachment(AttachmentSite::LiveRevalidate),
            ));
        }
        let Some(domain) = session.native_domain() else {
            return Err((session, SemanticRefusal::Unavailable));
        };
        let capture = match SemanticCapture::new(&session, TickLimits::default()) {
            Ok(capture) => capture,
            Err(_) => return Err((session, SemanticRefusal::Unavailable)),
        };
        Ok(Self {
            subset: convert_subset,
            domain,
            live: Some(Box::new(LiveLane {
                session,
                capture,
                attached,
                gated: false,
                finished: false,
                ticks: 0,
                scan_refusals: 0,
                collected_calls: 0,
                refusal_counts: [0; 12],
                admission_refusals: AdmissionRefusalLedger::default(),
                continuity_cuts: 0,
                unrouted_returns: 0,
                drained_batches: 0,
                semantic_loss: false,
                oversized_birth_shed: 0,
                stashed_refresh: RefreshReceiptStash::new(),
                joint_machine: None,
            })),
            startup_failed: false,
            collected_finish_requested: false,
            joint_finish_failure: None,
            stop_state: StopState::Running,
            finish_window_loss: false,
            final_drain: false,
            exit_retained: false,
            wound_down_complete: false,
            coverage_named: false,
            coverage_cell: None,
            staged_at: None,
            disclosed_calls_shed: 0,
            events_ring_loss_seen: 0,
            events_ring_loss: 0,
            events_loss_unknown: false,
            events_loss_unknown_reported: false,
            length_stash_seen: (0, 0),
            length_stash_loss: (0, 0),
            pending_stash_insert_delta: None,
            length_loss_unknown: false,
            length_loss_unknown_reported: false,
            last_collection_saturated: false,
            oversized_drop_shed: BTreeMap::new(),
            #[cfg(test)]
            test_io: None,
            #[cfg(test)]
            test_gated: false,
            #[cfg(test)]
            inject_pre_machine: false,
            #[cfg(test)]
            drop_spy: None,
            #[cfg(test)]
            test_finished: false,
            #[cfg(test)]
            test_joint_frame: false,
            #[cfg(test)]
            test_joint_machine: false,
            #[cfg(test)]
            test_joint_linked: false,
            #[cfg(test)]
            scripted_pump_drained: None,
            #[cfg(test)]
            scripted_pump_fault: false,
            #[cfg(test)]
            pump_work_seen: Vec::new(),
            #[cfg(test)]
            service_budget_seen: Vec::new(),
            #[cfg(test)]
            hook_order: Vec::new(),
            #[cfg(test)]
            scripted_service_spend: None,
            #[cfg(test)]
            scripted_service_outcome: None,
            #[cfg(test)]
            scripted_joint_init: None,
            #[cfg(test)]
            joint_init_calls: 0,
            #[cfg(test)]
            scripted_joint_begin: None,
            #[cfg(test)]
            scripted_joint_rearm: None,
            #[cfg(test)]
            scripted_latched_phase: None,
            #[cfg(test)]
            scripted_running_rearms: None,
            #[cfg(test)]
            scripted_rearm_refusal: None,
            #[cfg(test)]
            scripted_decoder_malformed: None,
            #[cfg(test)]
            joint_commit_begin_calls: 0,
            #[cfg(test)]
            joint_service_calls: 0,
            #[cfg(test)]
            scripted_commit_poll: None,
            #[cfg(test)]
            scripted_commit_poll_queue: std::collections::VecDeque::new(),
            #[cfg(test)]
            scripted_finish_begin: None,
            #[cfg(test)]
            scripted_finish_poll: None,
            #[cfg(test)]
            scripted_finish_poll_queue: std::collections::VecDeque::new(),
            #[cfg(test)]
            finish_poll_calls: 0,
            #[cfg(test)]
            scripted_stop_counts: None,
            #[cfg(test)]
            scripted_retry_unarmed: 0,
            #[cfg(test)]
            test_admission_refusals: AdmissionRefusalLedger::default(),
            #[cfg(test)]
            test_scan_refusals: 0,
            #[cfg(test)]
            test_refusal_counts: [0; 12],
            wound_down_error: None,
            #[cfg(test)]
            recorded_gaps: Vec::new(),
            #[cfg(test)]
            scripted_barrier: None,
            #[cfg(test)]
            fail_next_cut: false,
            #[cfg(test)]
            last_conversion_barrier: None,
            #[cfg(test)]
            reseed_rearm_calls: Vec::new(),
        })
    }

    /// Whether live startup was attempted and refused. The shell stays
    /// for summary; it drives no H0 work.
    pub(crate) fn mark_startup_failed(&mut self) {
        self.live = None;
        self.startup_failed = true;
    }

    /// Whether this lane is a startup-failed shell (see
    /// [`Self::mark_startup_failed`]).
    pub(crate) fn startup_failed(&self) -> bool {
        self.startup_failed
    }

    pub(crate) fn subset(&self) -> &AttestedSubset {
        &self.subset
    }

    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }

    /// Stamp the lane's latest batch staged: the driver calls this
    /// when it stages a tick batch for commit.
    pub(crate) fn note_semantic_staged(&mut self) {
        self.staged_at = Some(Instant::now());
    }

    /// Clear the staged stamp: the driver calls this when a commit
    /// publishes the staged quantum.
    pub(crate) fn note_semantic_published(&mut self) {
        self.staged_at = None;
        #[cfg(test)]
        if let Some(io) = self.test_io.as_mut() {
            io.semantic_published();
        }
    }

    /// How long the staged quantum has awaited publication, if one is
    /// staged: the driver commits stale staged evidence on tick.
    pub(crate) fn staged_semantic_age(&self) -> Option<Duration> {
        self.staged_at.map(|at| at.elapsed())
    }

    /// Backdate the staged stamp (tests age a staged batch without
    /// sleeping through the staleness deadline).
    #[cfg(test)]
    pub(crate) fn age_staged_for_test(&mut self, at: Instant) {
        self.staged_at = Some(at);
    }

    /// Install tests-only substituted H0 I/O (see [`LaneTestIo`]):
    /// the lane then drives the real H0 decisions through it, so tests
    /// exercise the production finalize path without a live Session.
    /// Production never installs it.
    #[cfg(test)]
    pub(crate) fn install_test_io(&mut self, io: Box<dyn LaneTestIo>) {
        self.test_io = Some(io);
    }

    /// Whether the lane owns a live Session and H0 driver (or, in
    /// tests, substituted H0 I/O).
    pub(crate) fn is_live(&self) -> bool {
        #[cfg(test)]
        if self.test_io.is_some() {
            return true;
        }
        self.live.is_some()
    }

    /// Whether the terminal sequence finished (H0 stopped).
    pub(crate) fn is_finished(&self) -> bool {
        #[cfg(test)]
        if self.test_finished {
            return true;
        }
        self.live.as_ref().is_some_and(|live| live.finished)
    }

    /// Note calls shed without a route by one finalization (the
    /// finalizer counts them beside the aggregate unrouted gap).
    pub(crate) fn note_shed_calls(&mut self, shed: u64) {
        self.disclosed_calls_shed = self.disclosed_calls_shed.saturating_add(shed);
    }

    /// Note disclosed EVENTS ring loss: records the kernel refused
    /// while the ring was full. Feeds the report's event-loss
    /// account beside the stop drain's unrouted returns.
    pub(crate) fn note_events_ring_loss(&mut self, shed: u64) {
        self.events_ring_loss = self.events_ring_loss.saturating_add(shed);
    }

    /// Poll the EVENTS ring-loss kernel counter; `Some(delta)` when it
    /// rose since the last poll. The counter is cumulative, so a failed
    /// read only delays disclosure to the next successful poll: the
    /// last good value stands and nothing is invented. A failed read
    /// also latches the unknown-loss flag (a lane without any
    /// readable counter stays quiet). Tests substitute the counter
    /// through [`LaneTestIo`]. Production callers use the
    /// coordinator's merged poll-and-disclose choke point instead of
    /// calling this directly, so a polled delta is never dropped.
    pub(crate) fn poll_events_ring_loss(&mut self) -> Option<u64> {
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            if test.events_ring_loss_fails() {
                self.note_events_loss_unknown();
                return None;
            }
            let total = test.events_ring_loss()?;
            return self.note_ring_loss_total(total);
        }
        let live = self.live.as_mut()?;
        match live.session.events_ring_loss() {
            Ok(total) => self.note_ring_loss_total(total),
            Err(_) => {
                self.note_events_loss_unknown();
                None
            }
        }
    }

    /// Latch unknown EVENTS loss: a counter read failed, so
    /// events_lost may undercount until a later good read restores
    /// the exact total. Latched, never cleared.
    fn note_events_loss_unknown(&mut self) {
        self.events_loss_unknown = true;
    }

    /// Take the unknown-loss disclosure, once per lane: true the
    /// first time a latched failure is collected for its gap, false
    /// before any failure and after the gap is recorded.
    pub(crate) fn take_events_loss_unknown(&mut self) -> bool {
        if self.events_loss_unknown && !self.events_loss_unknown_reported {
            self.events_loss_unknown_reported = true;
            return true;
        }
        false
    }

    /// Fold one cumulative counter read into the lane: `Some(delta)`
    /// on a rise. The kernel counter only grows, so the last read
    /// stands as the next baseline.
    fn note_ring_loss_total(&mut self, total: u64) -> Option<u64> {
        let delta = total.saturating_sub(self.events_ring_loss_seen);
        self.events_ring_loss_seen = total;
        (delta > 0).then_some(delta)
    }

    /// Note disclosed length-stash losses (insert failures plus
    /// stash mismatches); feeds the summary.
    pub(crate) fn note_length_stash_loss(&mut self, insert: u64, mismatch: u64) {
        self.length_stash_loss.0 = self.length_stash_loss.0.saturating_add(insert);
        self.length_stash_loss.1 = self.length_stash_loss.1.saturating_add(mismatch);
    }

    /// Poll the length-stash kernel counters; per-counter deltas on a
    /// rise. Same cumulative-counter contract as
    /// [`Self::poll_events_ring_loss`]: a failed read latches the
    /// unknown-loss flag and delays disclosure to the next good
    /// read. Tests substitute the counters through [`LaneTestIo`].
    pub(crate) fn poll_length_stash_loss(&mut self) -> (Option<u64>, Option<u64>) {
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            if test.length_stash_loss_fails() {
                self.length_loss_unknown = true;
                return (None, None);
            }
            let Some((insert, mismatch)) = test.length_stash_loss() else {
                return (None, None);
            };
            return self.note_length_stash_totals(insert, mismatch);
        }
        let Some(live) = self.live.as_mut() else {
            return (None, None);
        };
        match live.session.length_stash_loss() {
            Ok((insert, mismatch)) => self.note_length_stash_totals(insert, mismatch),
            Err(_) => {
                self.length_loss_unknown = true;
                (None, None)
            }
        }
    }

    /// Poll one length-stash kernel counter; `Some(delta)` on a rise.
    /// Same cumulative-counter contract as
    /// [`Self::poll_length_stash_loss`], one native lookup: a failed
    /// read latches the shared unknown-loss flag and delays that
    /// counter's disclosure to its next good read. The machine polls
    /// insert and mismatch separately, one budgeted action each.
    pub(crate) fn poll_length_stash_insert_loss(&mut self) -> Option<u64> {
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            if test.length_stash_insert_loss_fails() {
                self.length_loss_unknown = true;
                return None;
            }
            let insert = test.length_stash_insert_loss()?;
            return self.note_length_insert_total(insert);
        }
        let live = self.live.as_mut()?;
        match live.session.length_stash_insert_failures() {
            Ok(insert) => self.note_length_insert_total(insert),
            Err(_) => {
                self.length_loss_unknown = true;
                None
            }
        }
    }

    /// Poll the stash-mismatch kernel counter; `Some(delta)` on a
    /// rise. Mirrors [`Self::poll_length_stash_insert_loss`] on the
    /// mismatch half of the shared baseline and unknown flag.
    pub(crate) fn poll_length_stash_mismatch_loss(&mut self) -> Option<u64> {
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            if test.length_stash_mismatch_loss_fails() {
                self.length_loss_unknown = true;
                return None;
            }
            let mismatch = test.length_stash_mismatch_loss()?;
            return self.note_length_mismatch_total(mismatch);
        }
        let live = self.live.as_mut()?;
        match live.session.length_stash_mismatches() {
            Ok(mismatch) => self.note_length_mismatch_total(mismatch),
            Err(_) => {
                self.length_loss_unknown = true;
                None
            }
        }
    }

    /// Take the unknown-loss disclosure, once per lane (mirrors
    /// [`Self::take_events_loss_unknown`]).
    pub(crate) fn take_length_loss_unknown(&mut self) -> bool {
        if self.length_loss_unknown && !self.length_loss_unknown_reported {
            self.length_loss_unknown_reported = true;
            return true;
        }
        false
    }

    /// Fold one cumulative counter read into the lane: per-counter
    /// deltas on a rise. The kernel counters only grow, so the last
    /// read stands as the next baseline.
    fn note_length_stash_totals(
        &mut self,
        insert: u64,
        mismatch: u64,
    ) -> (Option<u64>, Option<u64>) {
        let insert_delta = insert.saturating_sub(self.length_stash_seen.0);
        let mismatch_delta = mismatch.saturating_sub(self.length_stash_seen.1);
        self.length_stash_seen = (insert, mismatch);
        (
            (insert_delta > 0).then_some(insert_delta),
            (mismatch_delta > 0).then_some(mismatch_delta),
        )
    }

    /// Fold one insert-counter read into the lane: `Some(delta)` on
    /// a rise. Updates only the insert half of the shared baseline;
    /// the kernel counter only grows. A rise also waits in
    /// [`Self::pending_stash_insert_delta`] for its mismatch half:
    /// normal resume and the terminal hold take it exactly once, so
    /// an interrupted slice never strands it.
    fn note_length_insert_total(&mut self, insert: u64) -> Option<u64> {
        let delta = insert.saturating_sub(self.length_stash_seen.0);
        self.length_stash_seen.0 = insert;
        if delta > 0 {
            let pending = self
                .pending_stash_insert_delta
                .unwrap_or(0)
                .saturating_add(delta);
            self.pending_stash_insert_delta = Some(pending);
            Some(delta)
        } else {
            None
        }
    }

    /// Take the undisclosed insert-failure rise once, for disclosure
    /// beside its mismatch half. Normal resume and the terminal hold
    /// share this take: whoever discloses first gets the delta, the
    /// other sees `None`, so the rise counts exactly once.
    pub(crate) fn take_pending_stash_insert_delta(&mut self) -> Option<u64> {
        self.pending_stash_insert_delta.take()
    }

    /// Fold one mismatch-counter read into the lane: `Some(delta)`
    /// on a rise. Updates only the mismatch half of the shared
    /// baseline.
    fn note_length_mismatch_total(&mut self, mismatch: u64) -> Option<u64> {
        let delta = mismatch.saturating_sub(self.length_stash_seen.1);
        self.length_stash_seen.1 = mismatch;
        (delta > 0).then_some(delta)
    }

    /// Cumulative disclosed length-stash losses (insert failures,
    /// stash mismatches): the summary's length-loss account.
    pub(crate) fn length_stash_loss_disclosed(&self) -> (u64, u64) {
        self.length_stash_loss
    }

    /// Whether the most recent lane tick's collection stopped at its
    /// record quantum with more possibly waiting. The driver reads
    /// this right after a successful tick and commits promptly so
    /// the next service drains again.
    pub(crate) fn last_collection_saturated(&self) -> bool {
        self.last_collection_saturated
    }

    /// Take stashed oversized-report shed for the next finalize's
    /// disclosure gap. The stop-line count was already noted at the
    /// drop; this drains the labels once.
    pub(crate) fn take_oversized_drop_shed(&mut self) -> BTreeMap<&'static str, u64> {
        std::mem::take(&mut self.oversized_drop_shed)
    }

    /// Calls shed without a route across finalizations.
    #[cfg(test)]
    pub(crate) fn shed_calls_disclosed(&self) -> u64 {
        self.disclosed_calls_shed
    }

    /// Tests-only EVENTS watermark: sample the retained drain's current
    /// producer position once, after the last fixture call can enter the
    /// system-wide ring. Draining until the logical consumer reaches the
    /// sample proves every record committed before it (all fixture calls)
    /// was consumed, without chasing ambient records that arrive later.
    /// `None` without a live lane or drain reads as unknown.
    #[cfg(test)]
    pub(crate) fn events_drain_producer_for_test(&self) -> Option<u64> {
        let live = self.live.as_deref()?;
        live.session
            .ring_positions()
            .events
            .map(|(producer, _consumer)| producer)
    }

    /// Tests-only EVENTS drain progress: the logical consumer has reached
    /// (or passed) `target_producer` in wrapping ring order. Positions are
    /// staging-aware (the logical consumer moves only on consumption), so
    /// staged-but-undelivered records below the watermark still read
    /// unreached. `None` without a live lane or drain reads as unknown,
    /// never reached.
    #[cfg(test)]
    pub(crate) fn events_drain_reached_for_test(&self, target_producer: u64) -> Option<bool> {
        let live = self.live.as_deref()?;
        live.session
            .ring_positions()
            .events
            .map(|(_producer, consumer)| (consumer.wrapping_sub(target_producer) as i64) >= 0)
    }

    /// Cumulative disclosed EVENTS ring loss in records: the stop
    /// line's `lost` term and the report's event-loss account.
    pub(crate) fn events_ring_loss_disclosed(&self) -> u64 {
        self.events_ring_loss
    }

    /// Lifetime (collected, joined, shed, refused) call counters for
    /// the honest stop line. Joined is H0's cumulative router count;
    /// without a live lane only finalized sheds are known.
    pub(crate) fn semantic_stop_call_counts(&self) -> (u64, u64, u64, u64) {
        #[cfg(test)]
        if let Some(scripted) = &self.scripted_stop_counts {
            return (
                scripted.collected_calls,
                scripted.joined_calls,
                self.disclosed_calls_shed,
                scripted.scan_refusals,
            );
        }
        let (collected, joined, refused) = self.live.as_ref().map_or((0, 0, 0), |live| {
            (
                live.collected_calls,
                live.capture.router().counters().joined,
                live.scan_refusals,
            )
        });
        (collected, joined, self.disclosed_calls_shed, refused)
    }

    /// Lifetime hook recursion misses, fault eras and instance IDs minted
    /// (zeros without a live lane), for the stop line. Counts only.
    pub(crate) fn semantic_era_counts(&self) -> (u64, u64, u64) {
        self.live.as_ref().map_or((0, 0, 0), |live| {
            (
                live.capture.hook_misses(),
                live.capture.router().counters().eras,
                live.capture.router().instances_minted() as u64,
            )
        })
    }

    /// The lane capture's latched coverage-failure cause (`None` unless
    /// coverage permanently failed): the live lane reads its capture,
    /// substituted lanes their test I/O. Naming only; the audit
    /// receipt rows read this mid-run while the capture is alive.
    /// The stop-path owner instead reads [`Self::coverage_cell`]:
    /// by stop time a take may already have destroyed the carrier.
    pub(crate) fn coverage_failure_cause(&self) -> Option<CoverageFailureCause> {
        #[cfg(test)]
        if let Some(io) = self.test_io.as_ref()
            && let Some(cause) = io.coverage_failure_cause()
        {
            return Some(cause);
        }
        self.live
            .as_ref()
            .and_then(|live| live.capture.coverage_failure_cause())
    }

    /// Whether the stop-path owner already named this lane's latched
    /// cause on stderr. The owner's once-gate; only the owner arms
    /// it, and only by emitting.
    pub(crate) fn coverage_cause_named(&self) -> bool {
        self.coverage_named
    }

    /// The lane shell's first-wins latched cause for the stop-path
    /// owner: whatever the capture held at the last H0 entry's
    /// close, surviving every later take, drop and reap of the
    /// capture itself. `None` unless a latch was ever synced.
    pub(crate) fn coverage_cell(&self) -> Option<CoverageFailureCause> {
        self.coverage_cell.clone()
    }

    /// Copy the capture's currently latched coverage cause into the
    /// shell cell, first-wins: a filled cell never changes, so the
    /// first latch is the one the stop names. Every H0-driving lane
    /// entry calls this at its close (success and failure alike),
    /// so the cell holds the latch from the moment it lands, long
    /// before any take, drop or reap can destroy the carrier.
    fn sync_coverage_cell(&mut self) {
        if self.coverage_cell.is_none() {
            self.coverage_cell = self.coverage_failure_cause();
        }
    }

    /// Arm the named-gate after emitting the cause line. Only the
    /// stop-path owner calls this, only right after an emission.
    pub(crate) fn mark_coverage_cause_named(&mut self) {
        self.coverage_named = true;
    }

    /// Lifetime skip-only fault eras (zero without a live lane), for the
    /// Joint-void line. Counts only.
    pub(crate) fn semantic_skip_eras(&self) -> u64 {
        self.live
            .as_ref()
            .map_or(0, |live| live.capture.router().counters().skip_eras)
    }

    /// The retained EVENTS decoder's terminal malformed total, for the
    /// Joint-decoder line. `None` without a live lane or drain:
    /// unknown, never zero. Read-only; substituted test lanes carry
    /// no retained drain and read unknown unless posed.
    pub(crate) fn joint_decoder_malformed(&self) -> Option<u64> {
        #[cfg(test)]
        if let Some(posed) = self.scripted_decoder_malformed {
            return posed;
        }
        self.live
            .as_ref()
            .and_then(|live| live.session.events_decoder_malformed())
    }

    /// Lifetime per-reason scan-refusal counts (zeros without a live
    /// lane), index-aligned with [`SCAN_REFUSAL_LABELS`].
    pub(crate) fn scan_refusal_counts(&self) -> [u64; 12] {
        #[cfg(test)]
        if let Some(scripted) = &self.scripted_stop_counts {
            return scripted.refusal_counts;
        }
        self.live
            .as_ref()
            .map_or([0; 12], |live| live.refusal_counts)
    }

    /// Lifetime settle-ledger overflow refusals (zero without a live
    /// lane), for the stop gap's "not settled" note. Counts only.
    pub(crate) fn admission_overflow_refusals(&self) -> u64 {
        #[cfg(test)]
        if let Some(scripted) = &self.scripted_stop_counts {
            return scripted.overflow_refusals;
        }
        self.live
            .as_ref()
            .map_or(0, |live| live.admission_refusals.overflow_refusals())
    }

    pub(crate) fn mark_collected_finish_requested(&mut self) {
        self.collected_finish_requested = true;
    }

    /// The authorization is constructor-private to the actual coordinator
    /// completion, not derived from a Copy batch revision or a Stop callback.
    pub(crate) fn complete_collected_finish(
        &mut self,
        completed: &crate::discovery::engine::inventory_coordinator::semantics::CompletedJointFinish,
        q: &crate::attach::CollectedFinishQ,
    ) -> Result<(), SemanticRefusal> {
        if !self.collected_finish_requested || self.is_finished() {
            return Err(SemanticRefusal::Unavailable);
        }
        #[cfg(test)]
        if let Some(io) = self.test_io.as_ref() {
            let mut matches = false;
            io.inspect_pending_h3(&mut |capture, _, producers| {
                matches = completed.matches_capture(capture, producers);
            });
            if !matches {
                return Err(SemanticRefusal::Unavailable);
            }
            self.test_finished = true;
            self.certify_joint_stop();
            return Ok(());
        }
        let live = self
            .live
            .as_deref_mut()
            .ok_or(SemanticRefusal::Unavailable)?;
        live.session
            .collected_finish_discovery_domain(q)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        let producers = live
            .session
            .drain_producers()
            .ok_or(SemanticRefusal::Unavailable)?;
        if !completed.matches_capture(&live.capture, &producers) {
            return Err(SemanticRefusal::Unavailable);
        }
        live.finished = true;
        live.continuity_cuts = live.capture.continuity_cuts();
        self.certify_joint_stop();
        Ok(())
    }

    /// Record the joint finish's own drain proof: reaching here
    /// means Q was observed, discovery drained to Q, the retained
    /// original sealed and delivered at Q, and producers frozen
    /// (the checks above). Only completion certifies; a refusal
    /// anywhere above leaves the drain unproven. Quiescence remains proven
    /// after a declared finish-window loss, but its drain is not lossless.
    fn certify_joint_stop(&mut self) {
        self.stop_state = StopState::Quiesced { at: Instant::now() };
        self.final_drain = !self.finish_window_loss;
    }

    /// Begin native closes only after the driver's H0 Finish publication.
    /// No wait, success receipt or owner release occurs at this boundary.
    pub(crate) fn begin_owned_terminal_cleanup(&mut self) -> anyhow::Result<()> {
        if !self.is_live() {
            return Ok(());
        }
        anyhow::ensure!(self.is_finished(), "Detailed cleanup preceded H0 Finish");
        #[cfg(test)]
        if let Some(io) = self.test_io.as_mut() {
            return io.begin_terminal_cleanup();
        }
        self.live
            .as_mut()
            .unwrap()
            .session
            .begin_owned_producer_detach()
    }

    /// Consume the complete Detailed owner after Inventory's output/retirement
    /// boundary. Only a real joined successful receipt releases its maps,
    /// readers, H0 state, retained targets and residual Aya registry normally.
    /// Failure/second signal retains the whole owner for process exit, so an
    /// implicit Session/Ebpf destructor cannot introduce foreground blocking.
    pub(crate) fn finish_owned_terminal_cleanup(
        mut self,
        second_signal: &dyn Fn() -> bool,
        out: &mut dyn std::io::Write,
    ) -> anyhow::Result<()> {
        #[cfg(test)]
        if let Some(mut io) = self.test_io.take() {
            let result = if self.test_finished {
                io.finish_terminal_cleanup(second_signal, out)
            } else {
                Err(anyhow::anyhow!("Detailed cleanup preceded H0 Finish"))
            };
            return release_terminal_owner(io, result);
        }
        let Some(mut live) = self.live.take() else {
            return Ok(());
        };
        let result = if live.finished {
            // A failed Finish publication withheld early start; after the
            // output boundary, negative cleanup can still retire ownership.
            live.session.begin_owned_producer_detach().and_then(|()| {
                live.session
                    .finish_owned_producer_detach_driven(second_signal, out)
            })
        } else {
            Err(anyhow::anyhow!("Detailed cleanup preceded H0 Finish"))
        };
        release_terminal_owner(live, result)
    }

    /// Release a promotion-installed lane into its wound-down Session
    /// for completion-polled retire (DR37 A→B). Consumes the lane like
    /// the terminal cleanup: drives the owned producer detach to its
    /// joined receipt under the caller's bound, then hands the live
    /// Session (detach joined, selection terminal, stop requested) to
    /// the completion minter, which proves genuine disposal on poll.
    /// Memory-only lane state (H0 capture, attachment, stash) drops
    /// here; only the Session needs joined disposal. A shell lane has
    /// no native session and yields `None` without a gap: nothing
    /// native ran, so nothing needs proving. Failure retains the whole
    /// owner for process exit through the existing forget path, like
    /// the terminal cleanup.
    pub(crate) fn into_wound_down_session(
        mut self,
        second_signal: &dyn Fn() -> bool,
        out: &mut dyn std::io::Write,
    ) -> anyhow::Result<Option<Session>> {
        #[cfg(test)]
        if let Some(mut io) = self.test_io.take() {
            // Mirror the terminal cleanup's substituted verdict, then
            // yield no native session: substituted lanes never ran one.
            let result = if self.test_finished {
                io.finish_terminal_cleanup(second_signal, out)
            } else {
                Err(anyhow::anyhow!("Detailed cleanup preceded H0 Finish"))
            };
            release_terminal_owner(io, result)?;
            return Ok(None);
        }
        let Some(mut live) = self.live.take() else {
            return Ok(None);
        };
        let result = if live.finished {
            // A failed Finish publication withheld early start; the
            // wind-down still drives the owned detach before handing
            // the Session to the minter.
            live.session.begin_owned_producer_detach().and_then(|()| {
                live.session
                    .finish_owned_producer_detach_driven(second_signal, out)
            })
        } else {
            Err(anyhow::anyhow!("Detailed cleanup preceded H0 Finish"))
        };
        match result {
            Ok(()) => Ok(Some(live.session)),
            Err(error) => release_terminal_owner(live, Err(error)).map(|()| None),
        }
    }

    /// Tests-only Joint drive state for the live root cells'
    /// diagnostics: the lane gates plus the machine's retained
    /// phase/demand, read-only. After a refused service or poll the
    /// retained phase names the exact failing step; a refusal that
    /// advances nothing (same phase as the pre-step line) fired in
    /// the lane wrapper or the owner check.
    #[cfg(test)]
    pub(crate) fn joint_drive_state_for_test(&self) -> JointDriveState {
        let Some(live) = self.live.as_deref() else {
            return (false, false, false, 0, "NoLane", "None", None, 0, None);
        };
        let (phase, demand, work, base) = live
            .joint_machine
            .as_ref()
            .map(joint::LiveJointMachine::diagnostic_snapshot_for_test)
            .unwrap_or(("NoMachine", "None", None, 0));
        let staging = live
            .joint_machine
            .as_ref()
            .and_then(joint::LiveJointMachine::staging_detail_for_test);
        (
            true,
            live.gated,
            live.finished,
            live.ticks,
            phase,
            demand,
            work,
            base,
            staging,
        )
    }

    /// The retained Joint frame's scalar audit tags, if a machine holds
    /// one: failure gap, H3 evidence, staged max, pending floor, active
    /// result. Read-only; names the exact stuck audit on unpublished.
    #[cfg(test)]
    pub(crate) fn joint_audit_diagnostic_for_test(&self) -> Option<String> {
        let live = self.live.as_deref()?;
        let machine = live.joint_machine.as_ref()?;
        machine
            .diagnostic_audit_for_test()
            .map(|diagnostic| format!("{diagnostic:?}"))
    }

    /// Test-only stuck-transaction diagnostic for the live root cells:
    /// the capture's awaiting groups plus the last tick's scans and
    /// refusals. Counts only; no pids, paths or argument values.
    #[cfg(test)]
    pub(crate) fn joint_stuck_diagnostic_for_test(&self) -> Option<String> {
        let live = self.live.as_deref()?;
        Some(
            live.capture
                .stuck_waiters_for_test(std::time::Instant::now()),
        )
    }

    /// First failed collected quantum's audit, if any tick delivered
    /// a failed quantum. Test-visible; production behavior never reads it.
    #[cfg(test)]
    pub(crate) fn first_failed_quantum_audit_for_test(
        &self,
    ) -> Option<crate::semantics_objects::journal::JournalCollection> {
        self.live
            .as_deref()
            .and_then(|live| live.capture.first_failed_quantum_audit_for_test())
    }

    /// Coverage-failure state for the stuck-transaction diagnostic only.
    /// Test-visible; production behavior never reads it.
    #[cfg(test)]
    pub(crate) fn router_coverage_for_test(
        &self,
    ) -> Option<crate::semantic_capture::RouterCoverageForTest> {
        self.live
            .as_deref()
            .map(|live| live.capture.router_coverage_for_test())
    }

    /// The live fault/sticky generation cells, for the
    /// stuck-transaction diagnostic only. None without a live lane
    /// or when the cells cannot be read. Test-visible; production
    /// behavior never reads it.
    #[cfg(test)]
    pub(crate) fn instance_fault_cells_for_test(&self) -> Option<(u64, u64)> {
        self.live
            .as_deref()
            .and_then(|live| live.session.instance_fault_cells_for_test().ok())
    }

    /// Per-hook kernel recursion misses, for the stuck-transaction
    /// diagnostic only. None without a live lane or when the stats
    /// cannot be read. Test-visible; production behavior never
    /// reads it.
    #[cfg(test)]
    pub(crate) fn instance_hook_misses_for_test(&self) -> Option<Vec<(&'static str, u64)>> {
        let live = self.live.as_deref()?;
        live.session.instance_hook_stats().ok().map(|stats| {
            stats
                .into_iter()
                .map(|(name, stats)| (name, stats.recursion_misses))
                .collect()
        })
    }

    /// Test-only no-progress guard trip cause for the current transaction,
    /// if the bound expired a true stall.
    #[cfg(test)]
    pub(crate) fn joint_guard_trip_for_test(&self) -> Option<&'static str> {
        let live = self.live.as_deref()?;
        live.joint_machine.as_ref()?.h0_guard_trip_for_test()
    }

    /// Whether this lane owns a Joint machine (§8.3).
    #[cfg_attr(not(test), allow(dead_code))] // The joint driver consumes the terminal API.
    pub(crate) fn has_joint_machine(&self) -> bool {
        #[cfg(test)]
        if self.test_joint_machine {
            return true;
        }
        self.live
            .as_deref()
            .is_some_and(|live| live.joint_machine.is_some())
    }

    /// Whether the lane retains a Joint frame (§8.3): the test seam,
    /// checked first, or a live machine on an unfinished lane. The
    /// machine phase itself is joint-module state; until Finish
    /// publication marks the lane finished, any lane with a machine
    /// may still hold its frame. Conservative while unfinished, exact
    /// once published; lanes without a machine read false.
    #[cfg_attr(not(test), allow(dead_code))] // The joint driver consumes the terminal API.
    pub(crate) fn has_joint_frame(&self) -> bool {
        #[cfg(test)]
        if self.test_joint_frame {
            return true;
        }
        self.has_joint_machine() && !self.is_finished()
    }

    /// Take the machine's retained audit frame for the exit-hold
    /// abandon, if it holds one. Substituted lanes and frameless
    /// machines yield None (the unapplied abandon needs no frame).
    pub(crate) fn take_joint_frame_for_abandon(
        &mut self,
    ) -> Option<crate::semantics_objects::journal::joint_audit::IngestedJointQuantum> {
        self.live
            .as_mut()
            .and_then(|live| live.joint_machine.as_mut())
            .and_then(|machine| machine.take_abandoned_frame())
    }

    /// Force the retained-frame answer for the retire-gate tests.
    #[cfg(test)]
    pub(crate) fn set_test_joint_frame(&mut self, on: bool) {
        self.test_joint_frame = on;
    }

    /// Watch this shell's drop for the lane-kept cells.
    #[cfg(test)]
    pub(crate) fn set_drop_spy_for_test(&mut self, spy: Rc<Cell<usize>>) {
        self.drop_spy = Some(spy);
    }

    /// Mark the lane Joint through the machine seam (independent of
    /// the frame): substituted lanes carry no live machine.
    #[cfg(test)]
    pub(crate) fn set_test_joint_machine(&mut self, on: bool) {
        self.test_joint_machine = on;
    }

    /// Mark the lane linked through the test seam: substituted lanes
    /// carry no live Session to derive linkage from (§6.06).
    #[cfg(test)]
    pub(crate) fn set_test_joint_linked(&mut self, on: bool) {
        self.test_joint_linked = on;
    }

    /// Script the substituted pump drain (or clear it with `None`):
    /// the pump returns this many records so the driver's spend is
    /// observable without a live Session.
    #[cfg(test)]
    pub(crate) fn set_scripted_pump_drained_for_test(&mut self, drained: Option<usize>) {
        self.scripted_pump_drained = drained;
    }

    /// Script a substituted pump fault: the pump touches the owner
    /// seam then refuses `Unavailable`, mirroring a live fault.
    #[cfg(test)]
    pub(crate) fn set_scripted_pump_fault_for_test(&mut self, on: bool) {
        self.scripted_pump_fault = on;
    }

    /// Script the driver-hook machine spend (or clear it with `None`):
    /// the machine service spends this many shared-budget actions
    /// instead of running a live machine.
    #[cfg(test)]
    pub(crate) fn set_scripted_service_spend_for_test(&mut self, spend: Option<usize>) {
        self.scripted_service_spend = spend;
    }

    /// Script the driver-hook machine outcome (or clear it with
    /// `None`): the machine service answers it instead of running a
    /// live machine.
    #[cfg(test)]
    pub(crate) fn set_scripted_service_outcome_for_test(
        &mut self,
        outcome: Option<Result<JointServiceProgress, SemanticRefusal>>,
    ) {
        self.scripted_service_outcome = outcome;
    }

    /// Pump work observed by this lane, in call order.
    #[cfg(test)]
    pub(crate) fn pump_work_seen_for_test(&self) -> &[usize] {
        &self.pump_work_seen
    }

    /// Shared-budget remaining observed at each driver-hook machine
    /// service, in call order.
    #[cfg(test)]
    pub(crate) fn service_budget_seen_for_test(&self) -> &[usize] {
        &self.service_budget_seen
    }

    /// Hook order observed by this lane (`"pump"`/`"machine"`).
    #[cfg(test)]
    pub(crate) fn hook_order_for_test(&self) -> &[&'static str] {
        &self.hook_order
    }

    /// Fault the live pump through the test seam, so the live
    /// discovery fault twins can fault a real linked lane without
    /// kernel surgery: a malformed marker stages at the head of the
    /// live session's queue, the next pump observes it first, marks
    /// the capture's sticky discovery status and refuses — while the
    /// capture keeps running, as under a genuine discovery fault.
    /// Linkage still derives from the real seal: the seam injects
    /// only the fault, never authority. No live lane means no-op
    /// (the twin's refusal assertion then fails on its own).
    #[cfg(test)]
    pub(crate) fn stage_malformed_discovery_for_test(&mut self) {
        if let Some(live) = self.live.as_mut() {
            live.session.stage_malformed_discovery_for_test();
        }
    }

    /// Read the live seal's attach generation through the test seam
    /// (read-only): the marker-gating twin observes publication
    /// without disturbing the lane. `None` without a live lane.
    #[cfg(test)]
    pub(crate) fn live_seal_generation_for_test(&self) -> Option<u64> {
        self.live.as_ref().map(|live| live.attached.generation())
    }

    /// Script the Joint-machine init outcome (or clear it with
    /// `None`): a scripted Ok marks the lane Joint without a live
    /// machine, so the driver's D5 wiring runs unprivileged.
    #[cfg(test)]
    pub(crate) fn set_scripted_joint_init_for_test(
        &mut self,
        outcome: Option<Result<(), SemanticRefusal>>,
    ) {
        self.scripted_joint_init = outcome;
    }

    /// How many `initialize_joint` calls this lane served.
    #[cfg(test)]
    pub(crate) fn joint_init_calls_for_test(&self) -> usize {
        self.joint_init_calls
    }

    /// Script the Joint-commit begin outcome (or clear it with
    /// `None`): the begin answers it without a live machine, so the
    /// driver's begin-once wiring runs unprivileged.
    #[cfg(test)]
    pub(crate) fn set_scripted_joint_begin_for_test(
        &mut self,
        outcome: Option<Result<(), JointCommitRefusal>>,
    ) {
        self.scripted_joint_begin = outcome;
    }

    /// Script the next running re-arm answer (taken once).
    #[cfg(test)]
    pub(crate) fn set_scripted_joint_rearm_for_test(&mut self, outcome: Option<bool>) {
        self.scripted_joint_rearm = Some(outcome);
    }

    /// Pose the latched phase the stop gap names (tests only).
    #[cfg(test)]
    pub(crate) fn set_scripted_joint_latched_phase_for_test(
        &mut self,
        phase: Option<&'static str>,
    ) {
        self.scripted_latched_phase = Some(phase);
    }

    /// Pose the re-arm count the stop gap names (tests only).
    #[cfg(test)]
    pub(crate) fn set_scripted_joint_rearms_for_test(&mut self, rearms: u32) {
        self.scripted_running_rearms = Some(rearms);
    }

    /// Pose the re-arm refusal the stop gap names (tests only).
    #[cfg(test)]
    pub(crate) fn set_scripted_joint_rearm_refusal_for_test(
        &mut self,
        refusal: Option<RunningRearmRefusal>,
    ) {
        self.scripted_rearm_refusal = Some(refusal);
    }

    /// Pose the retained-decoder total the release snapshot and
    /// tail fallback read (tests only): `Some(n)` stands in for a
    /// live drain's terminal total, `None` for a lane without one.
    #[cfg(test)]
    pub(crate) fn set_scripted_decoder_malformed_for_test(&mut self, total: Option<u64>) {
        self.scripted_decoder_malformed = Some(total);
    }

    /// How many `begin_joint_commit` calls this lane served.
    #[cfg(test)]
    pub(crate) fn joint_commit_begin_calls_for_test(&self) -> usize {
        self.joint_commit_begin_calls
    }

    /// How many `service_joint` calls this lane served.
    #[cfg(test)]
    pub(crate) fn joint_service_calls_for_test(&self) -> usize {
        self.joint_service_calls
    }

    /// Script the Joint-commit poll outcome (or clear it with
    /// `None`): each poll answers it without a live machine.
    #[cfg(test)]
    pub(crate) fn set_scripted_commit_poll_for_test(
        &mut self,
        outcome: Option<
            Result<
                crate::discovery::engine::inventory_coordinator::JointCommitProgress,
                SemanticRefusal,
            >,
        >,
    ) {
        self.scripted_commit_poll = outcome;
    }

    /// Script a Joint-commit poll sequence: each poll pops its head
    /// without a live machine, ahead of the sticky scripted outcome.
    #[cfg(test)]
    pub(crate) fn set_scripted_commit_poll_queue_for_test(
        &mut self,
        outcomes: Vec<
            Result<
                crate::discovery::engine::inventory_coordinator::JointCommitProgress,
                SemanticRefusal,
            >,
        >,
    ) {
        self.scripted_commit_poll_queue = outcomes.into();
    }

    /// Script the Finish begin outcome (or clear it with `None`):
    /// the begin-Ok arm runs without a live machine. A scripted
    /// error latches like a pre-machine refusal on unfinished lanes.
    #[cfg(test)]
    pub(crate) fn set_scripted_finish_begin_for_test(
        &mut self,
        outcome: Option<Result<(), SemanticRefusal>>,
    ) {
        self.scripted_finish_begin = outcome;
    }

    /// Script the Finish poll outcome (or clear it with `None`):
    /// each poll answers it without a live machine.
    #[cfg(test)]
    pub(crate) fn set_scripted_finish_poll_for_test(
        &mut self,
        outcome: Option<
            Result<
                crate::discovery::engine::inventory_coordinator::JointCommitProgress,
                SemanticRefusal,
            >,
        >,
    ) {
        self.scripted_finish_poll = outcome;
    }

    /// Script a Finish poll sequence: each poll pops its head without
    /// a live machine, ahead of the sticky scripted outcome.
    #[cfg(test)]
    pub(crate) fn set_scripted_finish_poll_queue_for_test(
        &mut self,
        outcomes: Vec<
            Result<
                crate::discovery::engine::inventory_coordinator::JointCommitProgress,
                SemanticRefusal,
            >,
        >,
    ) {
        self.scripted_finish_poll_queue = outcomes.into();
    }

    /// How many `poll_joint_finish` calls this lane served.
    #[cfg(test)]
    pub(crate) fn finish_poll_calls_for_test(&self) -> usize {
        self.finish_poll_calls
    }

    /// The substituted lane's admission-deferral (total, per-reason)
    /// scan-refusal counts, mirrored from the live lane's counters:
    /// refreshes through `refresh_candidate_with_custody_inner`
    /// count into these through the shared counting entry.
    #[cfg(test)]
    pub(crate) fn admission_scan_refusals_for_test(&self) -> (u64, [u64; 12]) {
        (self.test_scan_refusals, self.test_refusal_counts)
    }

    /// Script the live-derived stop counts (or clear them with
    /// `None`): the stop readers answer them without a live
    /// Session, so the driver's stop disclosure runs unprivileged
    /// with nonzero counts. Shed stays real (`note_shed_calls`).
    #[cfg(test)]
    pub(crate) fn set_scripted_stop_counts_for_test(&mut self, counts: Option<ScriptedStopCounts>) {
        self.scripted_stop_counts = counts;
    }

    /// Take the last wound-down poll's detach error text, if it
    /// failed: the legacy cleanup gap carries it.
    pub(crate) fn take_wound_down_error_text(&mut self) -> Option<String> {
        self.wound_down_error.take()
    }

    /// Non-consuming wound-down poll for the Joint driver (§8.3):
    /// requires a finished, non-retained lane; begins owned terminal
    /// cleanup (idempotent); reaps the owned detach without joining.
    /// `Pending` keeps the worker and reports false; `Complete`
    /// closes retired graph files (256 per call) and reports true
    /// only once the chain drains. An Unproved detach or an
    /// exit-retained lane refuses; the first error stays owned.
    /// Pending polls print the stop estimate and progress through
    /// `out`, same text as the blocking drive.
    #[cfg_attr(not(test), allow(dead_code))] // The joint driver consumes the terminal API.
    pub(crate) fn poll_wound_down(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        out: &mut dyn std::io::Write,
    ) -> Result<bool, SemanticRefusal> {
        self.wound_down_error = None;
        if self.exit_retained {
            return Err(SemanticRefusal::Unavailable);
        }
        if !self.is_finished() {
            return Err(SemanticRefusal::Unavailable);
        }
        if let Err(error) = self.begin_owned_terminal_cleanup() {
            self.wound_down_error = Some(format!("{error:#}"));
            return Err(SemanticRefusal::Unavailable);
        }
        #[cfg(test)]
        if let Some(io) = self.test_io.as_mut() {
            let progress = match io.poll_terminal_detach(out) {
                Ok(progress) => progress,
                Err(error) => {
                    self.wound_down_error = Some(format!("{error:#}"));
                    return Err(SemanticRefusal::Unavailable);
                }
            };
            return match progress {
                ProducerDetachProgress::Pending => Ok(false),
                ProducerDetachProgress::Complete => {
                    let drained = coordinator.close_retired_graph_files(256);
                    if drained {
                        self.wound_down_complete = true;
                    }
                    Ok(drained)
                }
            };
        }
        let Some(live) = self.live.as_mut() else {
            // No native session: nothing to detach; still drain the
            // shared retired-file chain the Engine may hold.
            let drained = coordinator.close_retired_graph_files(256);
            if drained {
                self.wound_down_complete = true;
            }
            return Ok(drained);
        };
        match live.session.poll_owned_producer_detach(out) {
            Ok(ProducerDetachProgress::Pending) => Ok(false),
            Ok(ProducerDetachProgress::Complete) => {
                let drained = coordinator.close_retired_graph_files(256);
                if drained {
                    self.wound_down_complete = true;
                }
                Ok(drained)
            }
            Err(error) => {
                self.wound_down_error = Some(format!("{error:#}"));
                Err(SemanticRefusal::Unavailable)
            }
        }
    }

    /// Take the wound-down Session for completion-polled retire
    /// (§8.3): `Some` only after the owned detach joined, Finish
    /// published and no Joint frame retained. Memory-only lane state
    /// drops with the handoff, like the promotion wind-down. An
    /// unfinished or framed lane yields `None`; a finished frameless
    /// lane without a recorded wound-down refuses, enforcing the
    /// poll-before-take order in-API. An exit-retained lane refuses.
    #[cfg_attr(not(test), allow(dead_code))] // The joint driver consumes the terminal API.
    pub(crate) fn take_joined_session(&mut self) -> Result<Option<Session>, SemanticRefusal> {
        if self.exit_retained {
            return Err(SemanticRefusal::Unavailable);
        }
        if !self.is_finished() || self.has_joint_frame() {
            return Ok(None);
        }
        if !self.wound_down_complete {
            return Err(SemanticRefusal::Unavailable);
        }
        #[cfg(test)]
        if self.test_io.is_some() {
            // Substituted lanes never ran a native session, but the
            // handoff still happened: production takes the live
            // Session here, so finished, the retained frame and the
            // machine answer go with it. A later `is_finished`
            // reads false, exactly like a taken live lane. The
            // posed decoder total goes with it too: production
            // reads unknown after the handoff (no live drain), so
            // the tests must as well. The posed io goes with it as
            // well: production drops the live capture holding the
            // latch here, so a post-take cause read must not find
            // posed io the live lane no longer has.
            self.test_finished = false;
            self.test_joint_frame = false;
            self.test_joint_machine = false;
            self.scripted_decoder_malformed = None;
            self.test_io = None;
            return Ok(None);
        }
        let Some(live) = self.live.as_mut() else {
            return Ok(None);
        };
        // A Pending poll keeps the worker; only Complete hands over.
        match live
            .session
            .poll_owned_producer_detach(&mut std::io::sink())
        {
            Ok(ProducerDetachProgress::Complete) => {
                let live = self.live.take().expect("session observed above");
                Ok(Some(live.session))
            }
            Ok(ProducerDetachProgress::Pending) | Err(_) => Ok(None),
        }
    }

    /// Finite stop on the lane (I2, §8.4): admitted only on a latched
    /// Finish disposition. A refused graph also latches that
    /// disposition first (its finish progress reports failed), so no
    /// reachable refusal bypasses this gate. Builds the terminal
    /// batch through the H0 stop — unresolved routes expire into
    /// terminal negatives — justifies the abandon with `reason`,
    /// marks the lane finished and exit-retained, and drops nothing:
    /// later wound-down and take refuse forever and the Session never
    /// begins owned detach. A second call refuses: the first abandon
    /// already exit-retained the lane.
    #[cfg_attr(not(test), allow(dead_code))] // The joint driver consumes the terminal API.
    pub(crate) fn abandon_finish_for_exit(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        reason: &'static str,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        self.abandon_finish_with_subject(coordinator, "joint finish abandoned for exit", reason)
    }

    /// Abandon with an explicit gap subject: the exit hold keeps "for
    /// exit"; a mid-run lane-stop conversion names "for lane stop",
    /// so the gap never claims the run is leaving while it continues.
    /// The H0 stop, justification, retention and second-call refusal
    /// are the exit abandon's.
    pub(crate) fn abandon_finish_with_subject(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        subject: &str,
        reason: &'static str,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        if self.exit_retained {
            return Err(SemanticRefusal::Unavailable);
        }
        if !self.joint_finish_disposition_required() {
            return Err(SemanticRefusal::Unavailable);
        }
        let domain = self.domain;
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            let batch = test.finish(domain);
            self.finish_for_exit();
            coordinator.note_scope_gap(subject.into(), reason.into());
            return Ok(batch);
        }
        let batch = match self.live.as_mut() {
            Some(live) => {
                let live = &mut **live;
                let mut io = LiveStopIo {
                    session: &mut live.session,
                    capture: &mut live.capture,
                    pins: Vec::new(),
                    domain,
                    stash: None,
                    collected: &mut live.collected_calls,
                };
                io.finish_h0()
            }
            None => {
                SemanticBatch::from_tick_report(domain, TickReport::default(), Vec::new(), now_ns())
                    .map_err(|_| SemanticRefusal::Unavailable)?
            }
        };
        self.finish_for_exit();
        coordinator.note_scope_gap(subject.into(), reason.into());
        Ok(batch)
    }

    /// Finish an unlatched held lane whose collected finish was
    /// requested: the settle bound (or a second stop) can hold a
    /// finish that never latched a disposition and never completed,
    /// and the latched abandon above refuses it. The request
    /// disabled the H0 stop, so nothing else can finish the lane;
    /// leaving it unfinished stalls the served summary at
    /// partial/not_requested/null. Run the H0 stop, mark the lane
    /// finished and exit-retained, and name the unmatched
    /// remainder. Admitted only for a requested, unfinished,
    /// non-retained lane: unrequested holds (mid-run conversions,
    /// scripted in-flight finishes) keep their pinned no-abandon
    /// shape, the latched abandon stays the only disposition path,
    /// and an already-finished lane is untouched. Returns the
    /// terminal batch for the hold to stage and commit.
    pub(crate) fn finish_unfinished_held_lane(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        cause: &str,
    ) -> Option<SemanticBatch> {
        if self.exit_retained || self.is_finished() {
            return None;
        }
        if !self.collected_finish_requested {
            return None;
        }
        let domain = self.domain;
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            let batch = test.finish(domain);
            self.finish_for_exit();
            coordinator.note_scope_gap(
                "joint finish abandoned for exit".to_string(),
                format!("{cause}; finish incomplete, remainder unstaged"),
            );
            return Some(batch);
        }
        let batch = match self.live.as_mut() {
            Some(live) => {
                let live = &mut **live;
                let mut io = LiveStopIo {
                    session: &mut live.session,
                    capture: &mut live.capture,
                    pins: Vec::new(),
                    domain,
                    stash: None,
                    collected: &mut live.collected_calls,
                };
                io.finish_h0()
            }
            // A shell lane has no H0 to stop; still finish it so
            // the served summary never stalls unfinished.
            None => {
                SemanticBatch::from_tick_report(domain, TickReport::default(), Vec::new(), now_ns())
                    .ok()?
            }
        };
        self.finish_for_exit();
        coordinator.note_scope_gap(
            "joint finish abandoned for exit".to_string(),
            format!("{cause}; finish incomplete, remainder unstaged"),
        );
        Some(batch)
    }

    /// Mark the lane finished and exit-retained: nothing else moves.
    #[cfg_attr(not(test), allow(dead_code))] // The joint driver consumes the terminal API.
    fn finish_for_exit(&mut self) {
        if let Some(live) = self.live.as_mut() {
            live.finished = true;
        }
        #[cfg(test)]
        {
            self.test_finished = true;
        }
        self.exit_retained = true;
    }

    /// Service only the classic lane's own DISCOVERY reader while an original
    /// batch is retained. No EVENTS read, batch or Inventory authority results.
    pub(crate) fn service_live_discovery(&mut self) {
        if self.exit_retained || self.is_finished() || self.has_joint_machine() {
            return;
        }
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            if !self.test_gated {
                test.service_live_discovery();
            }
            return;
        }
        if let Some(live) = self.live.as_mut()
            && !live.gated
            && !live.finished
            && live.joint_machine.is_none()
        {
            live.capture.service_live_discovery(&mut live.session);
        }
    }

    /// Service linked live DISCOVERY on a Joint lane (§6.06): the
    /// driver pump's lane half. Linked-only, machine-required and
    /// bounded: exit-retained, finished, machineless, unlinked or
    /// budget-empty calls answer `Ok(0)` without touching the seam.
    /// A transport fault answers `Err(Unavailable)` and never latches
    /// the machine, but it sets the capture's sticky discovery status,
    /// so the linked lane's coverage fails permanently at the next
    /// audit while publication proceeds with coverage failed.
    /// Complements the machine-side prohibition (linked Joint keeps
    /// its publication-bearing DISCOVERY for its existing owner).
    pub(crate) fn service_linked_live_discovery(
        &mut self,
        work: usize,
        deadline: Instant,
    ) -> Result<usize, SemanticRefusal> {
        if self.exit_retained || self.is_finished() || !self.has_joint_machine() {
            return Ok(0);
        }
        // Linkedness: substituted lanes read the test seam (no live
        // Session to derive from); live lanes derive from the Session's
        // retained sealed fact, the same source `initialize_joint`
        // builds the machine from.
        #[cfg(test)]
        let linked = if self.test_io.is_some() {
            self.test_joint_linked
        } else {
            self.live_linked()
        };
        #[cfg(not(test))]
        let linked = self.live_linked();
        if !linked {
            return Ok(0);
        }
        #[cfg(test)]
        {
            self.pump_work_seen.push(work);
            self.hook_order.push("pump");
        }
        if work == 0 || Instant::now() >= deadline {
            return Ok(0);
        }
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            if !self.test_gated {
                test.service_live_discovery();
            }
            if self.scripted_pump_fault {
                return Err(SemanticRefusal::Unavailable);
            }
            if let Some(drained) = self.scripted_pump_drained {
                return Ok(drained);
            }
            return Ok(0);
        }
        if let Some(live) = self.live.as_mut()
            && !live.gated
            && !live.finished
        {
            // A fault refuses without latching the machine, but sets
            // the sticky discovery status: the next audit fails the
            // lane's coverage permanently while publication proceeds
            // with coverage failed.
            return live
                .capture
                .service_live_discovery_until(&mut live.session, work, deadline)
                .map_err(|_| SemanticRefusal::Unavailable);
        }
        Ok(0)
    }

    /// Machine service for the linked driver hook (§6.06): production
    /// delegates to the Joint machine; tests record the shared-budget
    /// entry and, when scripted, spend and answer without a live
    /// machine so R1 order and budget sharing are observable
    /// unprivileged. Unscripted tests delegate exactly.
    pub(crate) fn service_joint_for_linked_hook(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        mode: JointServiceMode,
        budget: &mut JointWorkBudget,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<JointServiceProgress, SemanticRefusal> {
        #[cfg(test)]
        {
            self.service_budget_seen.push(budget.remaining_actions);
            self.hook_order.push("machine");
            if self.scripted_service_spend.is_some() || self.scripted_service_outcome.is_some() {
                self.joint_service_calls += 1;
                let spend = self.scripted_service_spend.unwrap_or(0);
                budget.remaining_actions = budget.remaining_actions.saturating_sub(spend);
                return self
                    .scripted_service_outcome
                    .unwrap_or(Ok(JointServiceProgress::Pending));
            }
        }
        self.service_joint_with_acquisition(coordinator, mode, budget, acquisition)
    }

    /// Whether this lane tracks keys: a linked journal producer
    /// (substituted lanes read the test seam). False for the ordinary
    /// lane a refused journal start falls back to.
    pub(crate) fn key_tracking_linked(&self) -> bool {
        #[cfg(test)]
        if self.test_io.is_some() {
            return self.test_joint_linked;
        }
        self.live_linked()
    }

    /// Whether the live Session retains a linked journal producer (§6.06).
    fn live_linked(&self) -> bool {
        self.live
            .as_deref()
            .and_then(|live| live.session.drain_producers())
            .is_some_and(|producers| producers.journal_linked())
    }

    /// One H0 collect→audit→route quantum over the bound callers' stable
    /// custody Arcs. The only producer of lane call batches; a gated,
    /// finished or shell lane refuses instead of inventing calls. At
    /// its close (success or refusal) the latched cause, if any, is
    /// synced into the shell stop cell.
    pub(crate) fn tick(
        &mut self,
        bindings: &[SemanticCallerBinding],
    ) -> Result<SemanticBatch, SemanticRefusal> {
        let outcome = self.tick_driving(bindings);
        self.sync_coverage_cell();
        outcome
    }

    /// [`tick`](Self::tick) body: drives H0; the wrapper syncs the
    /// shell stop cell at its close.
    fn tick_driving(
        &mut self,
        bindings: &[SemanticCallerBinding],
    ) -> Result<SemanticBatch, SemanticRefusal> {
        let domain = self.domain;
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            if self.test_gated || self.test_finished {
                return Err(SemanticRefusal::Unavailable);
            }
            // Targets resolve through the substituted I/O; the H0 tick,
            // stash merge and batch construction are the shared ones.
            test.tick_targets(
                &bindings
                    .iter()
                    .filter(|binding| binding.scope_current())
                    .map(SemanticCallerBinding::pin)
                    .collect::<Vec<_>>(),
            );
            let batch = test.tick(domain);
            if batch.is_ok() {
                self.last_collection_saturated = test.collection_saturated();
            }
            return batch;
        }
        let Some(live) = self.live.as_mut() else {
            return Err(SemanticRefusal::Unavailable);
        };
        if live.gated || live.finished || live.joint_machine.is_some() {
            return Err(SemanticRefusal::Unavailable);
        }
        let pins: Vec<Arc<PidPin>> = bindings
            .iter()
            .filter(|binding| binding.scope_current())
            .map(SemanticCallerBinding::pin)
            .collect();
        let mut report = live
            .capture
            .tick(&mut live.session, &pins)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        let saturated = report.collection_saturated;
        live.ticks += 1;
        live.scan_refusals = live
            .scan_refusals
            .saturating_add(report.scan_refusals.len() as u64);
        count_scan_refusals(&mut live.refusal_counts, &report.scan_refusals);
        forget_retired_admission_refusals(&mut live.admission_refusals, bindings, &report);
        live.collected_calls = live
            .collected_calls
            .saturating_add(report.collected_calls as u64);
        live.continuity_cuts = live.capture.continuity_cuts();
        // Quiet no-call registrations stashed since the last tick join
        // this batch behind its own fresh evidence.
        let shed = merge_stash_into_report(&mut live.stashed_refresh, &mut report);
        live.scan_refusals = live.scan_refusals.saturating_add(shed);
        let counted = unjoined_shed_counts(report.outcomes());
        let oversized_births = crate::semantic_capture::count_birth_receipts(report.current());
        self.last_collection_saturated = saturated;
        match SemanticBatch::from_tick_report(domain, report, Vec::new(), now_ns()) {
            Ok(batch) => Ok(batch),
            Err(_) => {
                // Defensive: the report exceeded batch caps (one tick
                // holds at most records + pending resolutions, far below
                // the caps). Its collected calls are already counted
                // above, so its unjoined calls shed here with the
                // oversized label; the next finalize discloses them.
                self.stash_oversized_shed(counted, oversized_births);
                Err(SemanticRefusal::Unavailable)
            }
        }
    }

    /// Count a refused report's unjoined calls into shed now and stash
    /// their route labels for the next finalize's disclosure gap.
    /// Birth-bearing receipts in the dropped report count on the
    /// live funnel, so shed offers are named, never silent.
    fn stash_oversized_shed(&mut self, counted: BTreeMap<&'static str, u64>, births: u64) {
        for (label, count) in counted {
            let slot = self.oversized_drop_shed.entry(label).or_default();
            *slot = slot.saturating_add(count);
            self.disclosed_calls_shed = self.disclosed_calls_shed.saturating_add(count);
        }
        if let Some(live) = self.live.as_deref_mut() {
            live.oversized_birth_shed = live.oversized_birth_shed.saturating_add(births);
        }
    }

    /// Route only the machine's original retained records. This never polls
    /// EVENTS; empty retries resolve the same Capture jobs and merge its stash.
    #[allow(dead_code)] // Actual Session bridge; the live Joint driver ticks here.
    fn tick_collected(
        &mut self,
        bindings: &[SemanticCallerBinding],
        raw: &mut RawJointQuantum,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        self.tick_collected_inner(bindings, raw, None)
    }

    /// Test-only collected tick through substituted H0 I/O (see
    /// [`refresh_candidate`](Self::refresh_candidate)): drives the
    /// production wrapper without a live Session.
    #[cfg(test)]
    pub(crate) fn tick_collected_for_test(
        &mut self,
        bindings: &[SemanticCallerBinding],
        raw: &mut RawJointQuantum,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        self.tick_collected_inner(bindings, raw, None)
    }

    #[allow(dead_code)] // Actual Session bridge; the live Joint driver ticks here.
    fn tick_collected_at_q(
        &mut self,
        bindings: &[SemanticCallerBinding],
        raw: &mut RawJointQuantum,
        q: &crate::attach::CollectedFinishQ,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        self.tick_collected_inner(bindings, raw, Some(q))
    }

    fn tick_collected_inner(
        &mut self,
        bindings: &[SemanticCallerBinding],
        raw: &mut RawJointQuantum,
        q: Option<&crate::attach::CollectedFinishQ>,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        let outcome = self.tick_collected_driving(bindings, raw, q);
        self.sync_coverage_cell();
        outcome
    }

    /// Collected-tick body: drives H0; the `_inner` wrapper syncs
    /// the shell stop cell at its close.
    fn tick_collected_driving(
        &mut self,
        bindings: &[SemanticCallerBinding],
        raw: &mut RawJointQuantum,
        q: Option<&crate::attach::CollectedFinishQ>,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            return test.tick_collected(self.domain, raw);
        }
        let live = self
            .live
            .as_deref_mut()
            .ok_or(SemanticRefusal::Unavailable)?;
        if live.finished || (live.gated && q.is_none()) {
            return Err(SemanticRefusal::Unavailable);
        }
        if let Some(q) = q {
            live.session
                .joint_collection_io_at_q(q)
                .map_err(|_| SemanticRefusal::Unavailable)?;
        }
        let pins: Vec<_> = bindings
            .iter()
            .filter(|binding| binding.scope_current())
            .map(SemanticCallerBinding::pin)
            .collect();
        let (report, shed) = tick_collected_with_stash_merge(
            &mut live.capture,
            &mut live.stashed_refresh,
            |capture| capture.tick_collected(&mut live.session, &pins, raw),
        )
        .map_err(|_| SemanticRefusal::Unavailable)?;
        live.ticks = live.ticks.saturating_add(1);
        live.scan_refusals = live
            .scan_refusals
            .saturating_add(report.scan_refusals.len() as u64);
        count_scan_refusals(&mut live.refusal_counts, &report.scan_refusals);
        forget_retired_admission_refusals(&mut live.admission_refusals, bindings, &report);
        live.collected_calls = live
            .collected_calls
            .saturating_add(report.collected_calls as u64);
        live.continuity_cuts = live.capture.continuity_cuts();
        live.scan_refusals = live.scan_refusals.saturating_add(shed);
        let counted = unjoined_shed_counts(report.outcomes());
        let oversized_births = crate::semantic_capture::count_birth_receipts(report.current());
        match SemanticBatch::from_tick_report(self.domain, report, Vec::new(), now_ns()) {
            Ok(batch) => Ok(batch),
            Err(_) => {
                self.stash_oversized_shed(counted, oversized_births);
                Err(SemanticRefusal::Unavailable)
            }
        }
    }

    /// Expire the Joint no-progress guard's true stall: every remaining
    /// collected waiter becomes disclosed `unobserved`, keeping the
    /// already-joined outcomes for publication. The lane must be live and
    /// unfinished; gating does not block the expiry itself.
    /// Test-only guard-stall pose on the live lane for the
    /// gated-expiry seam: one waiter in the live capture. None
    /// without a live lane or on a finished one. Never production:
    /// real stalls arrive through takes.
    #[cfg(test)]
    pub(crate) fn pose_live_h0_guard_stall_for_test(
        &mut self,
        record: crate::events::DecodedEventRecord,
    ) -> Option<u64> {
        let live = self.live.as_deref_mut()?;
        if live.finished {
            return None;
        }
        Some(live.capture.pose_guard_stall_for_test(record))
    }

    pub(crate) fn expire_joint_h0_stall_for_guard(
        &mut self,
        raw: &mut RawJointQuantum,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        let live = self
            .live
            .as_deref_mut()
            .ok_or(SemanticRefusal::Unavailable)?;
        if live.finished {
            return Err(SemanticRefusal::Unavailable);
        }
        let mut report = TickReport::default();
        live.capture
            .expire_collected_remaining_for_guard(raw, &mut report)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        live.continuity_cuts = live.capture.continuity_cuts();
        let counted = unjoined_shed_counts(report.outcomes());
        let oversized_births = crate::semantic_capture::count_birth_receipts(report.current());
        match SemanticBatch::from_tick_report(self.domain, report, Vec::new(), now_ns()) {
            Ok(batch) => Ok(batch),
            Err(_) => {
                self.stash_oversized_shed(counted, oversized_births);
                Err(SemanticRefusal::Unavailable)
            }
        }
    }

    /// One bounded no-call refresh for an unbound candidate pin through
    /// the same owned Session: the accepted scan's images come back as
    /// binding hints, still to be re-proven by the coordinator proof.
    /// The images are claims only; custody and attachment re-verify. The
    /// scan's receipts stash for the next tick batch, so a quiet
    /// provider's proof registers instead of dropping.
    #[cfg(test)]
    pub(crate) fn refresh_candidate(
        &mut self,
        pin: Arc<PidPin>,
        slot: u32,
    ) -> Result<Vec<ImageIdentity>, SemanticRefusal> {
        self.refresh_candidate_with_custody(pin, slot)
            .map(|(images, _)| images)
    }

    /// The custody-preserving refresh behind [`refresh_candidate`](Self::refresh_candidate):
    /// the same images plus the effective custody Arc H0 retained for
    /// them. An accepted refresh after a failed bind adopts H0's retained
    /// Arc instead of the fresh duplicate, so the stored binding must
    /// share the returned Arc (H0's `ptr_eq` gates refuse any other).
    /// Compatibility wrapper: the plain refusal without the firing
    /// site. Production admission calls the inner function directly;
    /// the test seam keeps this signature.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn refresh_candidate_with_custody(
        &mut self,
        pin: Arc<PidPin>,
        slot: u32,
    ) -> Result<(Vec<ImageIdentity>, Arc<PidPin>), SemanticRefusal> {
        self.refresh_candidate_with_custody_inner(pin, slot, None, None)
            .map_err(|error| error.refusal())
    }

    fn refresh_candidate_with_custody_inner(
        &mut self,
        pin: Arc<PidPin>,
        slot: u32,
        collected: Option<(
            &mut RawJointQuantum,
            &JournalAdapter,
            &crate::attach::SessionDrainProducers,
        )>,
        terminal: Option<&crate::attach::CollectedFinishQ>,
    ) -> Result<(Vec<ImageIdentity>, Arc<PidPin>), AdmissionPreparationError> {
        let outcome = self.refresh_candidate_with_custody_driving(pin, slot, collected, terminal);
        self.sync_coverage_cell();
        outcome
    }

    /// Refresh body: drives H0; the `_inner` wrapper syncs the shell
    /// stop cell at its close.
    fn refresh_candidate_with_custody_driving(
        &mut self,
        pin: Arc<PidPin>,
        slot: u32,
        collected: Option<(
            &mut RawJointQuantum,
            &JournalAdapter,
            &crate::attach::SessionDrainProducers,
        )>,
        terminal: Option<&crate::attach::CollectedFinishQ>,
    ) -> Result<(Vec<ImageIdentity>, Arc<PidPin>), AdmissionPreparationError> {
        use AdmissionUnavailableSite as Site;
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            if self.test_finished || (self.test_gated && terminal.is_none()) {
                return Err(AdmissionPreparationError::unavailable(
                    Site::RefreshTestSeam,
                ));
            }
            let result = match collected {
                Some((raw, adapter, producers)) => {
                    test.refresh_collected(pin.clone(), slot, raw, adapter, producers)
                }
                None => test.refresh(pin.clone(), slot),
            }
            .map_err(|refusal| match refusal {
                SemanticRefusal::Unavailable => {
                    AdmissionPreparationError::unavailable(Site::RefreshTestSeam)
                }
                other => AdmissionPreparationError::refused(other),
            });
            // Count the substituted refresh through the same counting
            // entry the live site below uses, into the tests-only
            // counter mirror beside the ledger.
            if result.is_ok()
                && let Some((refusals, minted)) = test.take_refresh_counts()
            {
                self.test_admission_refusals.count_parts(
                    &pin,
                    slot,
                    &refusals,
                    minted
                        .iter()
                        .map(|(minted_pin, minted_slot)| (minted_pin.as_ref(), *minted_slot)),
                    &mut self.test_scan_refusals,
                    &mut self.test_refusal_counts,
                );
            }
            return result;
        }
        let Some(live) = self.live.as_mut() else {
            return Err(AdmissionPreparationError::unavailable(Site::RefreshNoLive));
        };
        if live.finished || (live.gated && terminal.is_none()) {
            return Err(AdmissionPreparationError::unavailable(
                Site::RefreshFinishedOrGated,
            ));
        }
        if let Some(q) = terminal {
            live.session
                .joint_collection_io_at_q(q)
                .map_err(|_| AdmissionPreparationError::unavailable(Site::RefreshCollectionIo))?;
        }
        let mut report = match collected {
            Some((raw, adapter, producers)) => live.capture.refresh_collected(
                &mut live.session,
                pin.clone(),
                slot,
                raw,
                adapter,
                producers,
            ),
            None => live.capture.refresh(&mut live.session, pin.clone(), slot),
        }
        .map_err(|_| AdmissionPreparationError::unavailable(Site::RefreshFailed))?;
        live.admission_refusals.count_refresh(
            &pin,
            slot,
            &report,
            &mut live.scan_refusals,
            &mut live.refusal_counts,
        );
        // The minted receipt carries the Arc H0 actually retained
        // (adopted across a failed-bind retry, else the passed pin).
        let effective = effective_refresh_custody(&report, pin);
        let (images, shed) = stash_refresh_report(&mut live.stashed_refresh, &mut report);
        live.scan_refusals = live.scan_refusals.saturating_add(shed);
        Ok((images, effective))
    }

    /// Bootstrap from H0's accepted original-custody scan, independent of
    /// Inventory's native identity domain. Every fallible owner/provider read
    /// happens here, before cgroup's final membership sample.
    pub(crate) fn prepare_caller_admission(
        &mut self,
        pin: Arc<PidPin>,
        slot: u32,
        module: &ModuleKey,
        reserve: impl FnOnce(usize) -> Result<ResourceLease, SemanticResourceRefusal>,
    ) -> Result<PreparedSemanticAdmission, AdmissionPreparationError> {
        let (_, effective) = self.refresh_candidate_with_custody_inner(pin, slot, None, None)?;
        self.prepare_refreshed_caller_admission(effective, slot, module, reserve)
    }

    /// The same admission consumer, with New tied to the original collected
    /// prefix before any ordinary H0 input is acknowledged.
    #[allow(clippy::too_many_arguments)] // Original collection and existing owners are borrowed, never duplicated.
    pub(crate) fn prepare_caller_admission_collected(
        &mut self,
        pin: Arc<PidPin>,
        slot: u32,
        module: &ModuleKey,
        raw: &mut RawJointQuantum,
        adapter: &JournalAdapter,
        producers: &crate::attach::SessionDrainProducers,
        reserve: impl FnOnce(usize) -> Result<ResourceLease, SemanticResourceRefusal>,
    ) -> Result<PreparedSemanticAdmission, AdmissionPreparationError> {
        raw.validate_refresh(adapter, producers).map_err(|_| {
            AdmissionPreparationError::unavailable(
                AdmissionUnavailableSite::CollectedRefreshInvalid,
            )
        })?;
        let (_, effective) = self.refresh_candidate_with_custody_inner(
            pin,
            slot,
            Some((raw, adapter, producers)),
            None,
        )?;
        self.prepare_refreshed_caller_admission(effective, slot, module, reserve)
    }

    #[allow(clippy::too_many_arguments)] // Same original/producers/Q precede the retained provider query.
    pub(crate) fn prepare_caller_admission_collected_at_q(
        &mut self,
        pin: Arc<PidPin>,
        slot: u32,
        module: &ModuleKey,
        raw: &mut RawJointQuantum,
        adapter: &JournalAdapter,
        producers: &crate::attach::SessionDrainProducers,
        discovery: &crate::events::DiscoveryDomain,
        q: &crate::attach::CollectedFinishQ,
        reserve: impl FnOnce(usize) -> Result<ResourceLease, SemanticResourceRefusal>,
    ) -> Result<PreparedSemanticAdmission, AdmissionPreparationError> {
        raw.validate_refresh(adapter, producers).map_err(|_| {
            AdmissionPreparationError::unavailable(
                AdmissionUnavailableSite::CollectedRefreshInvalid,
            )
        })?;
        raw.validate_collected_q(producers, discovery, q)
            .map_err(|_| {
                AdmissionPreparationError::unavailable(AdmissionUnavailableSite::CollectedQInvalid)
            })?;
        let (_, effective) = self.refresh_candidate_with_custody_inner(
            pin,
            slot,
            Some((raw, adapter, producers)),
            Some(q),
        )?;
        self.prepare_refreshed_caller_admission(effective, slot, module, reserve)
    }

    fn prepare_refreshed_caller_admission(
        &mut self,
        effective: Arc<PidPin>,
        slot: u32,
        module: &ModuleKey,
        reserve: impl FnOnce(usize) -> Result<ResourceLease, SemanticResourceRefusal>,
    ) -> Result<PreparedSemanticAdmission, AdmissionPreparationError> {
        #[cfg(test)]
        let receipt = if let Some(test) = self.test_io.as_mut() {
            test.take_refresh_receipt(&effective, slot)
        } else {
            self.live
                .as_mut()
                .and_then(|live| live.stashed_refresh.take_for_admission(&effective, slot))
        };
        #[cfg(not(test))]
        let receipt = self
            .live
            .as_mut()
            .and_then(|live| live.stashed_refresh.take_for_admission(&effective, slot));
        let receipt = receipt.ok_or(AdmissionPreparationError::unavailable(
            AdmissionUnavailableSite::NoReceipt,
        ))?;

        let mut validation = TickReport::default();
        let result = (|| {
            // Preserve the owned refresh's existing preflight/refusal order.
            // Subject errors land in the provider result (the OwnerRefused
            // surface names them at consume); only scan/receipt failures
            // fail preparation itself.
            let subject = self.current_provider_subject(&receipt, &effective, slot, module)?;
            let (_, provider) = self
                .validate_current_provider_subject(&receipt, Ok(subject), &mut validation, reserve)
                .map_err(|_| {
                    SemanticRefusal::ProviderInstanceUnproven(UnprovenSite::AdmissionValidation)
                })?;
            provider
        })();
        // Validation may consume invalidations even on refusal. Keep them
        // beside the original receipt, never copy that receipt into two paths.
        self.stash_admission_evidence(Vec::new(), validation.into_outcomes());
        Ok(PreparedSemanticAdmission {
            receipt,
            provider: result,
        })
    }

    fn current_provider_subject<'a>(
        &mut self,
        receipt: &'a CurrentPartitionReceipt,
        effective: &Arc<PidPin>,
        slot: u32,
        module: &'a ModuleKey,
    ) -> Result<CurrentProviderSubject<'a>, SemanticRefusal> {
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            test.validate_attachment(&self.subset)?;
        } else {
            let live = self.live.as_ref().ok_or(SemanticRefusal::Unavailable)?;
            live.session
                .validate_semantic_set(&live.attached)
                .map_err(|_| SemanticRefusal::Attachment(AttachmentSite::AdmissionRevalidate))?;
        }
        #[cfg(not(test))]
        {
            let live = self.live.as_ref().ok_or(SemanticRefusal::Unavailable)?;
            live.session
                .validate_semantic_set(&live.attached)
                .map_err(|_| SemanticRefusal::Attachment(AttachmentSite::AdmissionRevalidate))?;
        }
        let endpoint = receipt.endpoint();
        if receipt.domain() != self.domain
            || !Arc::ptr_eq(receipt.original_pin(), effective)
            || !self.subset.proves_provider_module(endpoint.object, module)
            || !receipt
                .watched()
                .same_object_as(self.subset.pins(), endpoint.object)
            || receipt.watched().check_unchanged() != Ok(true)
            || !self
                .subset
                .required()
                .get(&endpoint.object)
                .is_some_and(|required| required.contains(&slot))
            || !self.subset.plan().slots.iter().any(|actual| {
                actual.index == slot
                    && actual.object == endpoint.object
                    && actual.file_offset == endpoint.offset
            })
        {
            return Err(SemanticRefusal::ProviderInstanceUnproven(
                UnprovenSite::AdmissionSubject,
            ));
        }
        Ok(CurrentProviderSubject { receipt, module })
    }

    fn validate_current_provider_subject(
        &mut self,
        receipt: &CurrentPartitionReceipt,
        subject: Result<CurrentProviderSubject<'_>, SemanticRefusal>,
        report: &mut TickReport,
        reserve: impl FnOnce(usize) -> Result<ResourceLease, SemanticResourceRefusal>,
    ) -> Result<
        (
            LaneCoverage,
            Result<SemanticProviderTarget, SemanticRefusal>,
        ),
        CurrentReceiptRefusal,
    > {
        // Exactly the normal conversion's actual owner validation. Its
        // negatives remain in the caller's SAME report, even on refusal.
        let coverage = self.validate_current(receipt, report)?;
        let provider = subject.and_then(|subject| {
            let bytes =
                SemanticProviderTarget::copy_charge(subject.module, subject.receipt.watched())
                    .ok_or(SemanticRefusal::ProviderStorage)?;
            let storage = reserve(bytes).map_err(|_| SemanticRefusal::ProviderStorage)?;
            Ok(SemanticProviderTarget {
                module: subject.module.clone(),
                endpoint: subject.receipt.endpoint(),
                _retained: subject.receipt.watched().share(),
                _storage: storage,
            })
        });
        Ok((coverage, provider))
    }

    /// Validate this original Current once for conversion and, when a
    /// physical-context label exists, for provider admission. This path never
    /// takes/stashes a receipt or queries a replacement New.
    pub(crate) fn validate_current_for_provider(
        &mut self,
        receipt: &CurrentPartitionReceipt,
        module: Option<&ModuleKey>,
        report: &mut TickReport,
        reserve: impl FnOnce(usize) -> Result<ResourceLease, SemanticResourceRefusal>,
    ) -> Result<
        (
            LaneCoverage,
            Result<SemanticProviderTarget, SemanticRefusal>,
        ),
        CurrentReceiptRefusal,
    > {
        let subject = match module {
            Some(module) => self.current_provider_subject(
                receipt,
                receipt.original_pin(),
                receipt.attachment_slot(),
                module,
            ),
            None => Err(SemanticRefusal::ProviderInstanceUnproven(
                UnprovenSite::AdmissionNoModule,
            )),
        };
        self.validate_current_provider_subject(receipt, subject, report, reserve)
    }

    pub(crate) fn deliver_admission_receipt(&mut self, receipt: CurrentPartitionReceipt) {
        self.stash_admission_evidence(vec![receipt], Vec::new());
    }

    fn stash_admission_evidence(
        &mut self,
        receipts: Vec<CurrentPartitionReceipt>,
        outcomes: Vec<TickOutcome>,
    ) {
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            test.stash_admission_evidence(receipts, outcomes);
            return;
        }
        if let Some(live) = self.live.as_mut() {
            let shed = live.stashed_refresh.push_all(receipts, outcomes);
            live.scan_refusals = live.scan_refusals.saturating_add(shed);
        }
    }

    pub(crate) fn validate_collected_preparation(
        &self,
        raw: &RawJointQuantum,
    ) -> Result<(), SemanticRefusal> {
        #[cfg(test)]
        if let Some(test) = self.test_io.as_ref() {
            return test.validate_collected_preparation(raw);
        }
        let live = self.live.as_ref().ok_or(SemanticRefusal::Unavailable)?;
        if live.finished {
            return Err(SemanticRefusal::Unavailable);
        }
        live.capture
            .validate_collected_preparation(raw)
            .map_err(|_| SemanticRefusal::Unavailable)
    }

    /// Extend only the original collected quantum through this lane's real
    /// physical-cut path. The shell cannot manufacture a collected report.
    /// At its close (success or refusal) the latched cause, if any, is
    /// synced into the shell stop cell.
    pub(crate) fn apply_physical_gaps_collected(
        &mut self,
        gaps: Vec<PhysicalSemanticGap>,
        raw: &mut RawJointQuantum,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        let outcome = self.apply_physical_gaps_collected_driving(gaps, raw);
        self.sync_coverage_cell();
        outcome
    }

    /// Collected-cut body: drives H0; the wrapper syncs the shell
    /// stop cell at its close.
    fn apply_physical_gaps_collected_driving(
        &mut self,
        gaps: Vec<PhysicalSemanticGap>,
        raw: &mut RawJointQuantum,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        self.validate_collected_preparation(raw)?;
        #[cfg(test)]
        let gaps = {
            let mut gaps = gaps;
            if let Some(test) = self.test_io.as_mut() {
                return test
                    .physical_gaps_collected(self.domain, &mut gaps, raw)
                    .unwrap_or(Err(SemanticRefusal::Unavailable));
            }
            gaps
        };
        let live = self.live.as_mut().ok_or(SemanticRefusal::Unavailable)?;
        if live.finished {
            return Err(SemanticRefusal::Unavailable);
        }
        let report = live
            .capture
            .apply_physical_gaps_collected(&mut live.session, gaps, raw)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        live.continuity_cuts = live.capture.continuity_cuts();
        let negatives = report
            .outcomes()
            .iter()
            .filter_map(|outcome| match outcome {
                TickOutcome::Invalidation(invalidation)
                    if matches!(invalidation.scope(), InvalidationScope::FaultEra) =>
                {
                    invalidation.position()
                }
                _ => None,
            })
            .max()
            .map(|ordinal| vec![LaneNegative::CutBarrier { ordinal }])
            .unwrap_or_default();
        SemanticBatch::from_tick_report(self.domain, report, negatives, now_ns())
    }

    /// Apply this lane's real physical-cut path. At its close
    /// (success or refusal) the latched cause, if any, is synced
    /// into the shell stop cell.
    pub(crate) fn apply_physical_gaps(
        &mut self,
        gaps: Vec<PhysicalSemanticGap>,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        let outcome = self.apply_physical_gaps_driving(gaps);
        self.sync_coverage_cell();
        outcome
    }

    /// Cut body: drives H0; the wrapper syncs the shell stop cell
    /// at its close.
    fn apply_physical_gaps_driving(
        &mut self,
        gaps: Vec<PhysicalSemanticGap>,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        #[cfg(test)]
        let gaps = {
            let mut gaps = gaps;
            if let Some(test) = self.test_io.as_mut()
                && let Some(batch) = test.physical_gaps(self.domain, &mut gaps)
            {
                return batch;
            }
            gaps
        };
        if let Some(live) = self.live.as_mut() {
            let domain = self.domain;
            if live.finished {
                return Err(SemanticRefusal::Unavailable);
            }
            let report = live
                .capture
                .apply_physical_gaps(&mut live.session, gaps)
                .map_err(|_| SemanticRefusal::Unavailable)?;
            live.continuity_cuts = live.capture.continuity_cuts();
            // The cut's barrier is H0-timeline evidence: the maximum
            // fault-era position this publication allocated, after all
            // issued records. The finalizer carries it into the queued
            // ordinary quantum.
            let barrier = report
                .outcomes()
                .iter()
                .filter_map(|outcome| match outcome {
                    TickOutcome::Invalidation(invalidation)
                        if matches!(invalidation.scope(), InvalidationScope::FaultEra) =>
                    {
                        invalidation.position()
                    }
                    _ => None,
                })
                .max();
            let negatives = barrier
                .map(|ordinal| vec![LaneNegative::CutBarrier { ordinal }])
                .unwrap_or_default();
            return SemanticBatch::from_tick_report(domain, report, negatives, now_ns());
        }
        self.apply_physical_gaps_shell(gaps)
    }

    /// The shell cut: records adjudication for tests without a Session.
    /// Production without a live lane refuses, and the finalizer treats
    /// the refusal as a cut failure, preserving broad Inventory.
    fn apply_physical_gaps_shell(
        &mut self,
        gaps: Vec<PhysicalSemanticGap>,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        #[cfg(not(test))]
        {
            let _ = gaps;
            Err(SemanticRefusal::Unavailable)
        }
        #[cfg(test)]
        {
            if self.fail_next_cut {
                self.fail_next_cut = false;
                self.recorded_gaps.extend(gaps);
                return Err(SemanticRefusal::Unavailable);
            }
            self.recorded_gaps.extend(gaps);
            let mut negatives = Vec::new();
            if let Some(ordinal) = self.scripted_barrier.take() {
                negatives.push(LaneNegative::CutBarrier { ordinal });
            }
            Ok(SemanticBatch::scripted(self.domain, negatives, 0))
        }
    }

    /// The actual-owner receipt validator: the live lane re-proves
    /// custody, attachment, epoch and partition against the Session's
    /// retained binding/router state through H0. The shell has no
    /// Session to re-prove through and refuses. In tests with
    /// substituted H0 I/O, the same H0 validation runs through it.
    /// At its close (success or refusal) the latched cause, if any,
    /// is synced into the shell stop cell.
    pub(crate) fn validate_current(
        &mut self,
        receipt: &CurrentPartitionReceipt,
        report: &mut TickReport,
    ) -> Result<LaneCoverage, CurrentReceiptRefusal> {
        let outcome = self.validate_current_driving(receipt, report);
        self.sync_coverage_cell();
        outcome
    }

    /// Receipt-validation body: drives H0; the wrapper syncs the
    /// shell stop cell at its close.
    fn validate_current_driving(
        &mut self,
        receipt: &CurrentPartitionReceipt,
        report: &mut TickReport,
    ) -> Result<LaneCoverage, CurrentReceiptRefusal> {
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            test.validate_current(receipt, report)?;
            return Ok(LaneCoverage::from_validated_receipt(receipt));
        }
        let Some(live) = self.live.as_mut() else {
            return Err(CurrentReceiptRefusal::Custody);
        };
        live.capture
            .validate_current(&mut live.session, receipt, report)?;
        Ok(LaneCoverage::from_validated_receipt(receipt))
    }

    /// Gaps the shell consumed, in order. Tests assert adjudication
    /// reached the lane; the gaps stay opaque.
    #[cfg(test)]
    pub(crate) fn recorded_gaps(&self) -> &[PhysicalSemanticGap] {
        &self.recorded_gaps
    }

    /// Script the next cut's barrier ordinal (test H0-timeline evidence).
    #[cfg(test)]
    pub(crate) fn script_cut_barrier(&mut self, ordinal: u64) {
        self.scripted_barrier = Some(ordinal);
    }

    /// Fail the next cut (test cut-failure handling).
    #[cfg(test)]
    pub(crate) fn fail_cut_once(&mut self) {
        self.fail_next_cut = true;
    }

    /// Drain recorded gaps (test isolation between publications).
    #[cfg(test)]
    pub(crate) fn take_recorded_gaps(&mut self) -> Vec<PhysicalSemanticGap> {
        std::mem::take(&mut self.recorded_gaps)
    }

    /// Record the conversion barrier the finalizer carried into this
    /// batch's queued calls (finalizer side only).
    #[cfg(test)]
    pub(crate) fn note_conversion_barrier(&mut self, barrier: Option<u64>) {
        self.last_conversion_barrier = barrier;
    }

    /// Drain the last conversion barrier (test isolation).
    #[cfg(test)]
    pub(crate) fn take_last_conversion_barrier(&mut self) -> Option<u64> {
        self.last_conversion_barrier.take()
    }
}

/// Bounded terminal drain quanta per owned cursor (H0's fair terminal
/// poll bound) and records per quantum (one H0 collection quantum).
pub(crate) const TERMINAL_DRAIN_QUANTA: usize = 16;
pub(crate) const TERMINAL_DRAIN_QUANTUM: usize = 1024;

/// Keep the complete original envelope on any unproved terminal result. This
/// is process-exit retention, never a fabricated native settlement receipt.
fn release_terminal_owner<T>(owner: T, result: anyhow::Result<()>) -> anyhow::Result<()> {
    if result.is_ok() {
        drop(owner);
    } else {
        std::mem::forget(owner);
    }
    result
}

/// Bound on terminal batches staged ahead of commit: one
/// [`TERMINAL_DRAIN_QUANTA`] window each for the quiesce wait and the
/// post-Q drain, plus one spare. The terminal Finish batch bypasses the
/// stage: it commits separately after H0 stops.
#[cfg(test)]
pub(crate) const TERMINAL_STAGED_BATCH_CAP: usize = 2 * TERMINAL_DRAIN_QUANTA + 1;

/// Tests-only bounded terminal staging: the scripted stop tests feed
/// `on_batch` here to pin bound/order/Finish-last behavior. Production
/// commits every drained batch promptly during the drain instead of
/// staging through the wait, so drained receipts never expire ahead
/// of validation; the quiesce wait is time-budgeted, not
/// batch-budgeted, so a noisy producer can deliver an unbounded number
/// of batches before Q, and beyond [`TERMINAL_STAGED_BATCH_CAP`] the
/// oldest staged batch sheds (counted) so staging stays bounded.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct TerminalBatchStage {
    staged: std::collections::VecDeque<SemanticBatch>,
    shed: usize,
}

#[cfg(test)]
impl TerminalBatchStage {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn push(&mut self, batch: SemanticBatch) {
        if self.staged.len() >= TERMINAL_STAGED_BATCH_CAP {
            self.staged.pop_front();
            self.shed += 1;
        }
        self.staged.push_back(batch);
    }

    /// Batches currently staged, at most [`TERMINAL_STAGED_BATCH_CAP`].
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.staged.len()
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.staged.is_empty()
    }

    /// Oldest batches shed beyond the cap: the caller discloses this
    /// count through the audited gap path.
    pub(crate) fn shed(&self) -> usize {
        self.shed
    }

    pub(crate) fn into_batches(self) -> impl Iterator<Item = SemanticBatch> {
        self.staged.into_iter()
    }
}

/// One bounded cursor drain's outcome: records consumed (routed calls
/// come back as batches through `on_batch`; the remainder counts as
/// unrouted), whether the producer moved past Q, whether work remains,
/// and whether the read itself failed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct LaneDrainOutcome {
    pub records: u64,
    pub post_q: bool,
    pub backlog: bool,
    pub failed: bool,
}

/// The userspace terminal surface the stop orchestration drives, so
/// ordinary tests run the same code against a scripted fake. The live
/// implementation owns the lane's Session and H0 driver; every method
/// below touches only that lane's own cursors, never Inventory-domain
/// authority and never another consumer.
pub(crate) trait SemanticStopIo {
    /// Gate the producer immediately (idempotent).
    fn request_stop(&self);
    fn quiescent(&self) -> bool;
    /// One bounded audited H0 quantum plus servicing of the lane's own
    /// DISCOVERY cursor (serviced, never staged anywhere). `None` is a
    /// quiet tick; `Err` counts a quiesce refusal and the wait continues.
    fn service_quantum(&mut self) -> Result<Option<SemanticBatch>, SemanticRefusal>;
    /// Current (consumer, producer) for the owned EVENTS and DISCOVERY
    /// cursors, in that order. `None` is an unreadable ring.
    fn positions(&mut self) -> Option<[(usize, usize); 2]>;
    /// Bounded EVENTS remainder drain to `stop`: records H0 never
    /// routed count as unrouted; post-Q movement is reported, never
    /// silently consumed.
    fn drain_events_to(&mut self, stop: usize, quantum: usize) -> LaneDrainOutcome;
    /// Bounded DISCOVERY drain to `stop`: cursor servicing only, the
    /// records feed no authority.
    fn drain_discovery_to(&mut self, stop: usize, quantum: usize) -> LaneDrainOutcome;
    /// H0 `stop()` exactly once: terminal negatives and the semantic
    /// Finish batch. Called only after every drained batch was consumed
    /// and published, so no eligible call sits behind Stopped.
    fn finish_h0(&mut self) -> SemanticBatch;
    /// Actual successful continuity-cut advances (count only). Only the
    /// tests-only composed stop reads it; production summaries read the
    /// live capture directly.
    #[cfg(test)]
    fn continuity_cuts(&self) -> u64;
}

/// The terminal sequence's outcome. `q` holds the proven producer
/// positions; `final_drain` is true only when quiescence was proven,
/// both owned cursors drained exactly to Q, no post-Q writer appeared
/// and no semantic loss was declared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SemanticStopSummary {
    pub quiesced: bool,
    pub waited: Duration,
    pub q: Option<TerminalQuiescence>,
    pub drain_batches: usize,
    pub quiesce_refusals: u64,
    pub post_q_events: bool,
    pub post_q_discovery: bool,
    pub unrouted_returns: u64,
    pub continuity_cuts: u64,
    pub semantic_loss: bool,
    pub final_drain: bool,
}

/// The terminal drain phases over any [`SemanticStopIo`]: gate
/// immediately, run bounded audited H0 work while waiting up to
/// `budget` for Q, capture both producer positions at proven Q and drain
/// the same owned cursors to those positions in bounded quanta. H0 keeps
/// running: every drained batch reaches `on_batch` (the caller finalizes,
/// consumes and publishes each) before any Finish batch is produced, so
/// the caller commits drained batches before stopping H0. On unproven Q
/// or a read failure, positive history is preserved, semantic loss is
/// declared, and only one explicitly bounded poll drains each cursor.
///
/// Tests-only: scripted stop tests drive the phases through fakes.
/// Production drains through
/// [`AttestedSemanticLane::run_semantic_drain_committing`], which
/// mirrors these phases while committing every batch promptly.
#[cfg(test)]
pub(crate) fn run_semantic_drain(
    io: &mut impl SemanticStopIo,
    budget: Duration,
    quanta: usize,
    quantum: usize,
    mut now: impl FnMut() -> Instant,
    mut on_batch: impl FnMut(SemanticBatch),
) -> SemanticStopSummary {
    io.request_stop();
    let start = now();
    let mut summary = SemanticStopSummary {
        quiesced: false,
        waited: Duration::ZERO,
        q: None,
        drain_batches: 0,
        quiesce_refusals: 0,
        post_q_events: false,
        post_q_discovery: false,
        unrouted_returns: 0,
        continuity_cuts: io.continuity_cuts(),
        semantic_loss: false,
        final_drain: false,
    };
    summary.quiesced = loop {
        if io.quiescent() {
            break true;
        }
        if now().saturating_duration_since(start) >= budget {
            break false;
        }
        match io.service_quantum() {
            Ok(Some(batch)) => {
                summary.drain_batches += 1;
                on_batch(batch);
            }
            Ok(None) => {}
            Err(_) => summary.quiesce_refusals += 1,
        }
    };
    summary.waited = now().saturating_duration_since(start);
    // At proven Q, capture both producer positions and drain the same
    // owned cursors to those positions in bounded quanta. H0 ticks
    // route what they can (each batch finalizes before Finish); the
    // remainder drain counts what H0 never routed and detects post-Q
    // writers. Never another consumer, never past Q.
    if summary.quiesced {
        match io.positions() {
            Some(current) => {
                let q = TerminalQuiescence {
                    events_q: current[0].1,
                    discovery_q: current[1].1,
                };
                summary.q = Some(q);
                let mut reached = current[0].0 >= q.events_q && current[1].0 >= q.discovery_q;
                for _ in 0..quanta {
                    if reached {
                        break;
                    }
                    match io.service_quantum() {
                        Ok(Some(batch)) => {
                            summary.drain_batches += 1;
                            on_batch(batch);
                        }
                        Ok(None) => {}
                        Err(_) => summary.quiesce_refusals += 1,
                    }
                    match io.positions() {
                        Some(current) => {
                            reached = current[0].0 >= q.events_q && current[1].0 >= q.discovery_q;
                        }
                        None => {
                            summary.semantic_loss = true;
                            break;
                        }
                    }
                }
                if !summary.semantic_loss {
                    let events = io.drain_events_to(q.events_q, quantum);
                    let discovery = io.drain_discovery_to(q.discovery_q, quantum);
                    summary.post_q_events = events.post_q;
                    summary.post_q_discovery = discovery.post_q;
                    summary.unrouted_returns =
                        summary.unrouted_returns.saturating_add(events.records);
                    if events.failed || discovery.failed {
                        summary.semantic_loss = true;
                    } else if reached
                        && !events.backlog
                        && !discovery.backlog
                        && !events.post_q
                        && !discovery.post_q
                    {
                        summary.final_drain = true;
                    }
                }
            }
            None => summary.semantic_loss = true,
        }
    }
    if !summary.quiesced || summary.semantic_loss {
        // Unproven Q or a read failure: preserve positive history,
        // declare semantic loss, and drain only one explicitly bounded
        // poll per cursor under the existing terminal bound.
        summary.semantic_loss = true;
        if let Some(current) = io.positions() {
            let events = io.drain_events_to(current[0].1, quantum);
            let _ = io.drain_discovery_to(current[1].1, quantum);
            summary.unrouted_returns = summary.unrouted_returns.saturating_add(events.records);
        }
    }
    summary
}

/// Tests-only composed stop over any [`SemanticStopIo`]:
/// [`run_semantic_drain`] delivers every drained batch to `on_batch`,
/// then H0 stops once and its terminal batch finalizes separately.
/// Production commits between the split drain/finish phases instead.
#[cfg(test)]
pub(crate) fn run_semantic_stop(
    io: &mut impl SemanticStopIo,
    budget: Duration,
    quanta: usize,
    quantum: usize,
    now: impl FnMut() -> Instant,
    mut on_batch: impl FnMut(SemanticBatch),
) -> SemanticStopSummary {
    let mut summary = run_semantic_drain(io, budget, quanta, quantum, now, &mut on_batch);
    // After all drained batches are consumed and published, H0 stops
    // once: unresolved joins expire and the terminal negatives plus
    // semantic Finish finalize separately, never ahead of drained calls.
    on_batch(io.finish_h0());
    summary.continuity_cuts = io.continuity_cuts();
    summary
}

/// The terminal stash drain: quiet refresh evidence stashed since
/// the last tick merges into terminal quanta (a stop before the next
/// tick must not strand it), with receipt/outcome merge shed
/// disclosed through the lane's refusal counter. Disclosure shed
/// rides the report's carried counter to the ledger instead.
struct LiveStashDrain<'a> {
    stash: &'a mut RefreshReceiptStash,
    shed: &'a mut u64,
}

/// The live [`SemanticStopIo`]: the lane's own Session and H0 driver.
/// DISCOVERY servicing and remainder drains touch only this lane's
/// cursors; nothing here stages Inventory-domain authority.
struct LiveStopIo<'a> {
    session: &'a mut Session,
    capture: &'a mut SemanticCapture,
    pins: Vec<Arc<PidPin>>,
    domain: NativeDomainId,
    stash: Option<LiveStashDrain<'a>>,
    collected: &'a mut u64,
}

impl SemanticStopIo for LiveStopIo<'_> {
    fn request_stop(&self) {
        self.session.stop_gate().request_stop();
    }

    fn quiescent(&self) -> bool {
        self.session.stop_gate().quiescent()
    }

    fn service_quantum(&mut self) -> Result<Option<SemanticBatch>, SemanticRefusal> {
        // H0 services this lane's bounded DISCOVERY and EVENTS prefixes through
        // the same retained readers during both live and terminal collection.
        let mut report = self
            .capture
            .tick(&mut *self.session, &self.pins)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        *self.collected = self.collected.saturating_add(report.collected_calls as u64);
        // Quiet evidence stashed since the last tick joins this
        // terminal quantum behind its own: a stop before the next tick
        // still registers it. The merge runs before the emptiness
        // check, so stashed-only evidence still produces a batch.
        if let Some(drain) = self.stash.as_mut() {
            let shed = merge_stash_into_report(drain.stash, &mut report);
            *drain.shed = drain.shed.saturating_add(shed);
        }
        if report.is_quiet() {
            return Ok(None);
        }
        SemanticBatch::from_tick_report(self.domain, report, Vec::new(), now_ns()).map(Some)
    }

    fn positions(&mut self) -> Option<[(usize, usize); 2]> {
        let events = self.session.event_drain_positions().ok()?;
        let discovery = self.session.discovery_positions().ok()?;
        Some([
            (events.consumer, events.producer),
            (discovery.consumer, discovery.producer),
        ])
    }

    fn drain_events_to(&mut self, stop: usize, quantum: usize) -> LaneDrainOutcome {
        let mut records = 0;
        let drained = (|| -> anyhow::Result<(bool, bool)> {
            let (drain, table) = self.session.event_drain_with_object_table()?;
            // The stop-time drain counts through the same gate as live
            // collection: only the attested allowlisted lane decodes
            // 608-byte records (bare decode stays 368-only, so the plain
            // stop poll would strand them as malformed here).
            match table {
                Some(table) => crate::events::poll_object_records_to_position(
                    drain,
                    stop,
                    Some(quantum),
                    table,
                    |_| {
                        records += 1;
                        std::ops::ControlFlow::Continue(())
                    },
                ),
                None => crate::events::poll_records_to_position(drain, stop, Some(quantum), |_| {
                    records += 1;
                    std::ops::ControlFlow::Continue(())
                }),
            }
        })();
        match drained {
            Ok((post_q, backlog)) => LaneDrainOutcome {
                records,
                post_q,
                backlog,
                failed: false,
            },
            Err(_) => LaneDrainOutcome {
                records,
                post_q: false,
                backlog: true,
                failed: true,
            },
        }
    }

    fn drain_discovery_to(&mut self, stop: usize, quantum: usize) -> LaneDrainOutcome {
        match self.session.collect_discovery_to_position(stop, quantum) {
            Ok((records, _, post_q, backlog)) => LaneDrainOutcome {
                records: records.len() as u64,
                post_q,
                backlog,
                failed: false,
            },
            Err(_) => LaneDrainOutcome {
                records: 0,
                post_q: false,
                backlog: true,
                failed: true,
            },
        }
    }

    fn finish_h0(&mut self) -> SemanticBatch {
        let report = self.capture.stop();
        *self.collected = self.collected.saturating_add(report.collected_calls as u64);
        SemanticBatch::from_tick_report(self.domain, report, Vec::new(), now_ns())
            .expect("H0 stop batches respect lane bounds")
    }

    #[cfg(test)]
    fn continuity_cuts(&self) -> u64 {
        self.capture.continuity_cuts()
    }
}

/// One terminal stop-io over the live lane's parts, built per quantum
/// so the lane borrows release for the commit between quanta.
fn terminal_io_for<'a>(
    live: &'a mut LiveLane,
    domain: NativeDomainId,
    pins: &[Arc<PidPin>],
) -> LiveStopIo<'a> {
    LiveStopIo {
        session: &mut live.session,
        capture: &mut live.capture,
        pins: pins.to_vec(),
        domain,
        stash: Some(LiveStashDrain {
            stash: &mut live.stashed_refresh,
            shed: &mut live.scan_refusals,
        }),
        collected: &mut live.collected_calls,
    }
}

/// The production terminal-drain backend: servicing, committing and
/// cursor operations behind one interface, so the drain phases below
/// run identically over the live lane and (in tests) substituted H0
/// I/O. Only I/O is substituted; the phases and every commit are the
/// shared production path.
pub(crate) trait CommittingDrainBackend {
    /// Gate the producer immediately (idempotent).
    fn request_stop(&mut self);
    fn quiescent(&mut self) -> bool;
    /// Whether stashed evidence awaits a quantum: a stop before the
    /// next tick must not strand it, so the drain flushes one quantum
    /// first when this holds.
    fn has_pending_evidence(&mut self) -> bool;
    /// Service one bounded audited H0 quantum and commit its batch
    /// promptly through the running lane. `Ok(true)` is a committed
    /// batch, `Ok(false)` a quiet tick, `Err` a quiesce refusal (the
    /// wait continues).
    fn service_and_commit(&mut self) -> Result<bool, SemanticRefusal>;
    /// Current (consumer, producer) for the owned EVENTS and DISCOVERY
    /// cursors, in that order. `None` is an unreadable ring.
    fn positions(&mut self) -> Option<[(usize, usize); 2]>;
    /// Bounded EVENTS remainder drain to `stop`: records H0 never
    /// routed count as unrouted; post-Q movement is reported, never
    /// silently consumed.
    fn drain_events_to(&mut self, stop: usize, quantum: usize) -> LaneDrainOutcome;
    /// Bounded DISCOVERY drain to `stop`: cursor servicing only, the
    /// records feed no authority.
    fn drain_discovery_to(&mut self, stop: usize, quantum: usize) -> LaneDrainOutcome;
}

/// The production terminal drain phases over any
/// [`CommittingDrainBackend`]: gate immediately, run bounded audited
/// H0 work while waiting up to `budget` for Q, capture both producer
/// positions at proven Q and drain the same owned cursors to those
/// positions in bounded quanta. Every serviced batch commits
/// promptly — through the running lane, before the next quantum —
/// instead of buffering through the wait: a drained receipt
/// otherwise expires (2s pending window) inside a long quiescence
/// wait (5s budget) before validation. On unproven Q or a read
/// failure, positive history is preserved, semantic loss is declared,
/// and only one explicitly bounded poll drains each cursor.
pub(crate) fn run_committing_drain(
    backend: &mut impl CommittingDrainBackend,
    budget: Duration,
    quanta: usize,
    quantum: usize,
    mut now: impl FnMut() -> Instant,
) -> SemanticStopSummary {
    let mut summary = SemanticStopSummary {
        quiesced: false,
        waited: Duration::ZERO,
        q: None,
        drain_batches: 0,
        quiesce_refusals: 0,
        post_q_events: false,
        post_q_discovery: false,
        unrouted_returns: 0,
        continuity_cuts: 0,
        semantic_loss: false,
        final_drain: false,
    };
    backend.request_stop();
    // A stop before the next tick must not strand stashed quiet
    // evidence: flush it through one terminal quantum first, since
    // the quiesce wait below may service nothing on immediate Q.
    if backend.has_pending_evidence() {
        match backend.service_and_commit() {
            Ok(true) => summary.drain_batches += 1,
            Ok(false) => {}
            Err(_) => summary.quiesce_refusals += 1,
        }
    }
    let start = now();
    summary.quiesced = loop {
        if backend.quiescent() {
            break true;
        }
        if now().saturating_duration_since(start) >= budget {
            break false;
        }
        match backend.service_and_commit() {
            Ok(true) => summary.drain_batches += 1,
            Ok(false) => {}
            Err(_) => summary.quiesce_refusals += 1,
        }
    };
    summary.waited = now().saturating_duration_since(start);
    if summary.quiesced {
        match backend.positions() {
            Some(current) => {
                let q = TerminalQuiescence {
                    events_q: current[0].1,
                    discovery_q: current[1].1,
                };
                summary.q = Some(q);
                let mut reached = current[0].0 >= q.events_q && current[1].0 >= q.discovery_q;
                for _ in 0..quanta {
                    if reached {
                        break;
                    }
                    match backend.service_and_commit() {
                        Ok(true) => summary.drain_batches += 1,
                        Ok(false) => {}
                        Err(_) => summary.quiesce_refusals += 1,
                    }
                    match backend.positions() {
                        Some(current) => {
                            reached = current[0].0 >= q.events_q && current[1].0 >= q.discovery_q;
                        }
                        None => {
                            summary.semantic_loss = true;
                            break;
                        }
                    }
                }
                if !summary.semantic_loss {
                    let events = backend.drain_events_to(q.events_q, quantum);
                    let discovery = backend.drain_discovery_to(q.discovery_q, quantum);
                    summary.post_q_events = events.post_q;
                    summary.post_q_discovery = discovery.post_q;
                    summary.unrouted_returns =
                        summary.unrouted_returns.saturating_add(events.records);
                    if events.failed || discovery.failed {
                        summary.semantic_loss = true;
                    } else if reached
                        && !events.backlog
                        && !discovery.backlog
                        && !events.post_q
                        && !discovery.post_q
                    {
                        summary.final_drain = true;
                    }
                }
            }
            None => summary.semantic_loss = true,
        }
    }
    if !summary.quiesced || summary.semantic_loss {
        // Unproven Q or a read failure: preserve positive history,
        // declare semantic loss, and drain only one explicitly bounded
        // poll per cursor under the existing terminal bound.
        summary.semantic_loss = true;
        if let Some(current) = backend.positions() {
            let events = backend.drain_events_to(current[0].1, quantum);
            let _ = backend.drain_discovery_to(current[1].1, quantum);
            summary.unrouted_returns = summary.unrouted_returns.saturating_add(events.records);
        }
    }
    if summary.post_q_events {
        eprintln!(
            "p11scope: terminal semantic EVENTS drain: post-quiescence record past the Q \
             positions (ungated writer)"
        );
    }
    if summary.post_q_discovery {
        eprintln!(
            "p11scope: terminal semantic DISCOVERY drain: post-quiescence record past the Q \
             positions (ungated writer)"
        );
    }
    summary
}

/// The live lane the committing drain wrapper checked: liveness
/// cannot lapse mid-drain, since nothing here unsets it.
fn expect_live_drain_lane(lane: &mut AttestedSemanticLane) -> &mut LiveLane {
    lane.live
        .as_mut()
        .expect("committing drain needs a live lane")
}

/// The live [`CommittingDrainBackend`]: the lane's own Session and H0
/// driver plus the committing coordinator. Servicing borrows the lane
/// per quantum and releases for the commit between quanta, so each
/// batch commits through the lane's validation authority; holding
/// one stop-io borrow across the whole drain cannot commit mid-drain.
struct LiveCommittingDrain<'a> {
    lane: &'a mut AttestedSemanticLane,
    coordinator: &'a mut InventoryCoordinator<OsProcessSource>,
    pins: &'a [Arc<PidPin>],
}

impl CommittingDrainBackend for LiveCommittingDrain<'_> {
    fn request_stop(&mut self) {
        let domain = self.lane.domain;
        let pins = self.pins;
        let live = expect_live_drain_lane(self.lane);
        terminal_io_for(&mut *live, domain, pins).request_stop();
        live.gated = true;
    }

    fn quiescent(&mut self) -> bool {
        let domain = self.lane.domain;
        let pins = self.pins;
        let live = expect_live_drain_lane(self.lane);
        terminal_io_for(&mut *live, domain, pins).quiescent()
    }

    fn has_pending_evidence(&mut self) -> bool {
        !expect_live_drain_lane(self.lane).stashed_refresh.is_empty()
    }

    fn service_and_commit(&mut self) -> Result<bool, SemanticRefusal> {
        self.lane
            .service_terminal_quantum_committing(&mut *self.coordinator, self.pins)
    }

    fn positions(&mut self) -> Option<[(usize, usize); 2]> {
        let domain = self.lane.domain;
        let pins = self.pins;
        let live = expect_live_drain_lane(self.lane);
        terminal_io_for(&mut *live, domain, pins).positions()
    }

    fn drain_events_to(&mut self, stop: usize, quantum: usize) -> LaneDrainOutcome {
        let domain = self.lane.domain;
        let pins = self.pins;
        let live = expect_live_drain_lane(self.lane);
        terminal_io_for(&mut *live, domain, pins).drain_events_to(stop, quantum)
    }

    fn drain_discovery_to(&mut self, stop: usize, quantum: usize) -> LaneDrainOutcome {
        let domain = self.lane.domain;
        let pins = self.pins;
        let live = expect_live_drain_lane(self.lane);
        terminal_io_for(&mut *live, domain, pins).drain_discovery_to(stop, quantum)
    }
}

/// Tests-only [`CommittingDrainBackend`] over substituted H0 I/O: the
/// lane services real quanta and commits through the production path.
/// Quiescence and cursor positions are scripted per test through the
/// installed I/O; servicing advances them.
#[cfg(test)]
struct TestCommittingDrain<'a> {
    lane: &'a mut AttestedSemanticLane,
    coordinator: &'a mut InventoryCoordinator<OsProcessSource>,
}

#[cfg(test)]
impl TestCommittingDrain<'_> {
    fn test_io(&mut self) -> &mut dyn LaneTestIo {
        self.lane
            .test_io
            .as_mut()
            .expect("test drain needs substituted H0 I/O")
            .as_mut()
    }
}

thread_local! {
    /// While a caller collects start-refusal lines (the deferred scan
    /// seal retries every pass and prints each distinct line once,
    /// through the display when it is open), they queue here instead
    /// of going to stderr. At most three per start (journal, sizes-off
    /// retry, ordinary), drained by the collecting caller.
    static START_REFUSED_COLLECT: std::cell::RefCell<Option<Vec<String>>> =
        const { std::cell::RefCell::new(None) };
}

/// Print one start-refusal line, or queue it for the caller collecting
/// them (see [`collect_start_refused_lines`]).
pub(crate) fn emit_start_refused_line(line: String) {
    let unqueued = START_REFUSED_COLLECT.with(|collect| match collect.borrow_mut().as_mut() {
        Some(lines) => {
            lines.push(line);
            None
        }
        None => Some(line),
    });
    if let Some(line) = unqueued {
        let _ = crate::sink::try_stderr_line(&line);
    }
}

/// Run `start` with its start-refusal lines collected instead of
/// printed; returns its value and the lines in order. The previous
/// collection state is restored even if `start` unwinds.
pub(crate) fn collect_start_refused_lines<T>(start: impl FnOnce() -> T) -> (T, Vec<String>) {
    struct Restore(Option<Option<Vec<String>>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            if let Some(previous) = self.0.take() {
                START_REFUSED_COLLECT.with(|collect| *collect.borrow_mut() = previous);
            }
        }
    }
    let mut restore = Restore(Some(
        START_REFUSED_COLLECT.with(|collect| collect.replace(Some(Vec::new()))),
    ));
    let value = start();
    let previous = restore.0.take().unwrap_or_default();
    let lines = START_REFUSED_COLLECT
        .with(|collect| collect.replace(previous))
        .unwrap_or_default();
    (value, lines)
}

/// The stderr line for a refused attested start, printed once per
/// refused start with its control characters escaped (the stage cause
/// can carry a provider path). Only a journal start is key tracking;
/// an ordinary semantic lane (no `--key-operations`) names itself as
/// such.
pub(crate) fn start_refused_line(
    key_tracking: bool,
    refusal: &SemanticRefusal,
    error: &dyn std::fmt::Display,
) -> String {
    let stage = if key_tracking {
        "key tracking"
    } else {
        "semantic lane"
    };
    crate::render::escape_controls(&format!(
        "p11scope: {stage} start refused ({refusal}): {error}"
    ))
    .into_owned()
}

#[cfg(test)]
mod start_refused_line_tests {
    use super::*;

    /// Collected lines queue in order and never reach stderr; the
    /// collection ends with the call (a nested collection keeps its
    /// own lines, the outer one resumes afterwards).
    #[test]
    fn collected_start_refusal_lines_queue_in_order() {
        let ((), outer) = collect_start_refused_lines(|| {
            emit_start_refused_line("a".into());
            let ((), inner) = collect_start_refused_lines(|| emit_start_refused_line("b".into()));
            assert_eq!(inner, vec!["b".to_string()]);
            emit_start_refused_line("c".into());
        });
        assert_eq!(outer, vec!["a".to_string(), "c".to_string()]);
        START_REFUSED_COLLECT.with(|collect| assert!(collect.borrow().is_none(), "ended"));
        let unwound = std::panic::catch_unwind(|| {
            collect_start_refused_lines(|| panic!("start unwinds"));
        });
        assert!(unwound.is_err());
        START_REFUSED_COLLECT.with(|collect| {
            assert!(collect.borrow().is_none(), "restored after an unwind");
        });
    }

    /// `start_live` routes its refusal line through the collector, never
    /// straight to stderr (the driver prints it once, via the display).
    #[test]
    fn start_live_emits_its_refusal_line_through_the_collector() {
        let source = crate::test_support::split_sources::read("src/inventory/semantics.rs");
        let start = source
            .find("    pub(crate) fn start_live(")
            .expect("start_live is defined");
        let body = &source[start..];
        let body = &body[..body.find("\n    }\n").expect("start_live ends")];
        assert_eq!(
            body.matches("emit_start_refused_line(start_refused_line(")
                .count(),
            1
        );
        assert!(!body.contains("try_stderr_line"), "no direct stderr print");
    }

    /// Exact wording per lane: a journal start is key tracking; the
    /// ordinary lane never claims key tracking.
    #[test]
    fn start_refused_line_names_the_lane_that_refused() {
        let refusal =
            SemanticRefusal::Attachment(crate::inventory_semantics::AttachmentSite::SessionFactory);
        let error = crate::attach::StartAttestedError::SessionFactory(anyhow::Error::new(
            crate::attach::PinnedProviderChanged,
        ));
        assert_eq!(
            start_refused_line(true, &refusal, &error),
            "p11scope: key tracking start refused (semantic_attachment_refused:session_factory): \
             session factory refused: a pinned provider object changed before attach; refusing \
             to observe changed bytes"
        );
        assert_eq!(
            start_refused_line(false, &refusal, &error),
            "p11scope: semantic lane start refused (semantic_attachment_refused:session_factory): \
             session factory refused: a pinned provider object changed before attach; refusing \
             to observe changed bytes"
        );
        // A cause carrying a control character (a provider path with an
        // escape sequence) is printed escaped, never raw.
        let hostile = crate::attach::StartAttestedError::ObjectDecode(anyhow::anyhow!(
            "/tmp/evil\u{1b}[2J.so: unreadable"
        ));
        let line = start_refused_line(true, &refusal, &hostile);
        assert!(!line.contains('\u{1b}'), "{line:?}");
        assert_eq!(
            line,
            crate::render::escape_controls(
                "p11scope: key tracking start refused \
                 (semantic_attachment_refused:session_factory): object decode refused: \
                 /tmp/evil\u{1b}[2J.so: unreadable"
            )
        );
    }
}

#[cfg(test)]
impl CommittingDrainBackend for TestCommittingDrain<'_> {
    fn request_stop(&mut self) {
        self.lane.request_semantic_stop();
    }

    fn quiescent(&mut self) -> bool {
        self.test_io().quiescent()
    }

    fn has_pending_evidence(&mut self) -> bool {
        self.test_io().has_pending_evidence()
    }

    fn service_and_commit(&mut self) -> Result<bool, SemanticRefusal> {
        // Targets resolve through the substituted I/O; pins stay empty.
        self.lane
            .service_terminal_quantum_committing(&mut *self.coordinator, &[])
    }

    fn positions(&mut self) -> Option<[(usize, usize); 2]> {
        self.test_io().positions()
    }

    fn drain_events_to(&mut self, stop: usize, quantum: usize) -> LaneDrainOutcome {
        self.test_io().drain_events_to(stop, quantum)
    }

    fn drain_discovery_to(&mut self, stop: usize, quantum: usize) -> LaneDrainOutcome {
        self.test_io().drain_discovery_to(stop, quantum)
    }
}

impl AttestedSemanticLane {
    /// Gate the Detailed producer immediately on stop request. New
    /// regular ticks refuse from here; only the terminal sequence runs
    /// bounded audited H0 work. One producer's stop never certifies the
    /// other: Inventory's own terminal path is independent.
    pub(crate) fn request_semantic_stop(&mut self) {
        #[cfg(test)]
        if self.test_io.is_some() {
            self.test_gated = true;
            return;
        }
        let Some(live) = self.live.as_mut() else {
            return;
        };
        live.session.stop_gate().request_stop();
        live.gated = true;
        self.stop_state = StopState::StopRequested;
    }

    /// Tests-only composed terminal sequence over the live lane: drain
    /// first (every drained batch reaches `on_batch`), then stop H0 once
    /// and deliver its Finish batch to `on_batch` last. Production
    /// commits between the split phases instead. A shell lane (failed
    /// startup) finishes nothing and reports no drain: positive history
    /// elsewhere is untouched.
    #[cfg(test)]
    pub(crate) fn run_semantic_stop(
        &mut self,
        pins: &[Arc<PidPin>],
        now: impl FnMut() -> Instant,
        mut on_batch: impl FnMut(SemanticBatch),
    ) -> SemanticStopSummary {
        let mut summary = self.run_semantic_drain(pins, now, &mut on_batch);
        if let Some(finish) = self.finish_semantic_stop() {
            on_batch(finish);
            if let Some(live) = self.live.as_ref() {
                summary.continuity_cuts = live.continuity_cuts;
            }
        }
        summary
    }

    /// The terminal drain phases over the live lane: gate (if not
    /// already), wait up to [`STOP_QUIESCE_BUDGET`] with bounded audited
    /// H0 work and drain owned cursors to Q. H0 keeps running: the caller
    /// commits every drained batch before finishing H0, so no eligible
    /// drained call sits behind Stopped. A shell lane (failed startup)
    /// drains nothing and reports no drain.
    ///
    /// Tests-only (used by the composed test stop): production drains
    /// through [`run_semantic_drain_committing`](Self::run_semantic_drain_committing).
    #[cfg(test)]
    pub(crate) fn run_semantic_drain(
        &mut self,
        pins: &[Arc<PidPin>],
        now: impl FnMut() -> Instant,
        on_batch: impl FnMut(SemanticBatch),
    ) -> SemanticStopSummary {
        let Some(live) = self.live.as_mut() else {
            return SemanticStopSummary {
                quiesced: false,
                waited: Duration::ZERO,
                q: None,
                drain_batches: 0,
                quiesce_refusals: 0,
                post_q_events: false,
                post_q_discovery: false,
                unrouted_returns: 0,
                continuity_cuts: 0,
                semantic_loss: false,
                final_drain: false,
            };
        };
        live.session.stop_gate().request_stop();
        live.gated = true;
        let domain = self.domain;
        let live = &mut **live;
        let mut io = LiveStopIo {
            session: &mut live.session,
            capture: &mut live.capture,
            pins: pins.to_vec(),
            domain,
            stash: Some(LiveStashDrain {
                stash: &mut live.stashed_refresh,
                shed: &mut live.scan_refusals,
            }),
            collected: &mut live.collected_calls,
        };
        let summary = run_semantic_drain(
            &mut io,
            STOP_QUIESCE_BUDGET,
            TERMINAL_DRAIN_QUANTA,
            TERMINAL_DRAIN_QUANTUM,
            now,
            on_batch,
        );
        live.unrouted_returns = live
            .unrouted_returns
            .saturating_add(summary.unrouted_returns);
        live.drained_batches = live
            .drained_batches
            .saturating_add(summary.drain_batches as u64);
        live.semantic_loss = summary.semantic_loss;
        live.continuity_cuts = summary.continuity_cuts;
        self.stop_state = if summary.quiesced {
            StopState::Quiesced { at: Instant::now() }
        } else {
            StopState::QuiescenceUnproven {
                waited: summary.waited,
            }
        };
        self.final_drain = summary.final_drain;
        if summary.post_q_events {
            eprintln!(
                "p11scope: terminal semantic EVENTS drain: post-quiescence record past the Q \
                 positions (ungated writer)"
            );
        }
        if summary.post_q_discovery {
            eprintln!(
                "p11scope: terminal semantic DISCOVERY drain: post-quiescence record past the Q \
                 positions (ungated writer)"
            );
        }
        summary
    }

    /// The production terminal drain over the live lane: the shared
    /// [`run_committing_drain`] phases, so every serviced batch commits
    /// immediately — through the running lane, before the next
    /// quantum — instead of buffering through the wait. A shell lane
    /// (failed startup) drains nothing and reports no drain. In tests
    /// with substituted H0 I/O, the same phases run through it.
    pub(crate) fn run_semantic_drain_committing(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        pins: &[Arc<PidPin>],
        now: impl FnMut() -> Instant,
    ) -> SemanticStopSummary {
        #[cfg(test)]
        if self.test_io.is_some() {
            let mut backend = TestCommittingDrain {
                lane: &mut *self,
                coordinator,
            };
            return run_committing_drain(
                &mut backend,
                STOP_QUIESCE_BUDGET,
                TERMINAL_DRAIN_QUANTA,
                TERMINAL_DRAIN_QUANTUM,
                now,
            );
        }
        if self.live.is_none() {
            return SemanticStopSummary {
                quiesced: false,
                waited: Duration::ZERO,
                q: None,
                drain_batches: 0,
                quiesce_refusals: 0,
                post_q_events: false,
                post_q_discovery: false,
                unrouted_returns: 0,
                continuity_cuts: 0,
                semantic_loss: false,
                final_drain: false,
            };
        }
        let mut backend = LiveCommittingDrain {
            lane: &mut *self,
            coordinator,
            pins,
        };
        let mut summary = run_committing_drain(
            &mut backend,
            STOP_QUIESCE_BUDGET,
            TERMINAL_DRAIN_QUANTA,
            TERMINAL_DRAIN_QUANTUM,
            now,
        );
        let drained = if let Some(live) = self.live.as_mut() {
            live.unrouted_returns = live
                .unrouted_returns
                .saturating_add(summary.unrouted_returns);
            live.drained_batches = live
                .drained_batches
                .saturating_add(summary.drain_batches as u64);
            live.semantic_loss = summary.semantic_loss;
            // Commits during the drain advance cuts through the lane,
            // so the end value reads the capture fresh.
            live.continuity_cuts = live.capture.continuity_cuts();
            summary.continuity_cuts = live.continuity_cuts;
            true
        } else {
            false
        };
        if drained {
            self.stop_state = if summary.quiesced {
                StopState::Quiesced { at: Instant::now() }
            } else {
                StopState::QuiescenceUnproven {
                    waited: summary.waited,
                }
            };
            self.final_drain = summary.final_drain;
        }
        summary
    }

    /// Service one terminal quantum and commit its batch immediately
    /// through the running lane. `Ok(true)` is a committed batch,
    /// `Ok(false)` a quiet tick, `Err` a quiesce refusal (the wait
    /// continues). In tests with substituted H0 I/O, the same
    /// service-plus-commit runs through it, past the stop gate like
    /// the live drain. At its close (success or refusal) the
    /// latched cause, if any, is synced into the shell stop cell.
    pub(crate) fn service_terminal_quantum_committing(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        pins: &[Arc<PidPin>],
    ) -> Result<bool, SemanticRefusal> {
        let outcome = self.service_terminal_quantum_committing_driving(coordinator, pins);
        self.sync_coverage_cell();
        outcome
    }

    /// Terminal-quantum body: drives H0; the wrapper syncs the
    /// shell stop cell at its close.
    fn service_terminal_quantum_committing_driving(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        pins: &[Arc<PidPin>],
    ) -> Result<bool, SemanticRefusal> {
        #[cfg(test)]
        if self.test_io.is_some() {
            let domain = self.domain;
            let batch = self
                .test_io
                .as_mut()
                .expect("substituted H0 I/O checked above")
                .tick(domain)?;
            if batch.is_empty() {
                return Ok(false);
            }
            Self::commit_drained_batch(coordinator, self, batch);
            return Ok(true);
        }
        let domain = self.domain;
        let batch = {
            let Some(live) = self.live.as_mut() else {
                return Err(SemanticRefusal::Unavailable);
            };
            terminal_io_for(live, domain, pins).service_quantum()?
        };
        match batch {
            Some(batch) => {
                Self::commit_drained_batch(coordinator, self, batch);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Commit one drained batch beside the lane's stop: stage, then
    /// finalize through the running lane's validation authority. A
    /// terminal failure records a gap instead of losing Inventory's
    /// stop.
    pub(crate) fn commit_drained_batch(
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        lane: &mut AttestedSemanticLane,
        batch: SemanticBatch,
    ) {
        coordinator.stage_semantic_batch(batch);
        if let Err(error) = coordinator.commit_batch_with_semantics(false, Some(lane)) {
            coordinator.note_scope_gap(
                "semantic terminal commit failed".into(),
                format!("{error:#}"),
            );
        }
    }

    /// Stop H0 once and return its terminal Finish batch, after every
    /// drained batch was consumed and published. Unresolved joins expire;
    /// the terminal negatives plus semantic Finish finalize separately,
    /// never ahead of drained calls. Sets the lane finished. A shell lane
    /// (failed startup) has nothing to finish: `None`. In tests with
    /// substituted H0 I/O, the same H0 stop runs through it.
    pub(crate) fn finish_semantic_stop(&mut self) -> Option<SemanticBatch> {
        if self.collected_finish_requested {
            return None; // Its real Stop report/publication belongs to the retained machine.
        }
        let domain = self.domain;
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            let batch = test.finish(domain);
            self.test_finished = true;
            return Some(batch);
        }
        let live = self.live.as_mut()?;
        let live = &mut **live;
        // Finish touches only the capture: the stop batch constructor
        // stays shared with the drain's stop io. The stash already
        // drained through the terminal quanta, never behind Stopped.
        let mut io = LiveStopIo {
            session: &mut live.session,
            capture: &mut live.capture,
            pins: Vec::new(),
            domain,
            stash: None,
            collected: &mut live.collected_calls,
        };
        let batch = io.finish_h0();
        live.finished = true;
        live.continuity_cuts = live.capture.continuity_cuts();
        Some(batch)
    }

    /// The sanitized lane summary: counts only, never instance
    /// API-entry totals. The summary grants no semantic permission.
    pub(crate) fn semantic_summary(&self) -> SemanticCaptureSummary {
        let admitted_endpoints: u64 = self
            .subset
            .required()
            .values()
            .map(|slots| slots.len() as u64)
            .sum();
        let stop_quiescence = match self.stop_state {
            StopState::Quiesced { .. } => SemanticStopQuiescence::Quiesced,
            StopState::QuiescenceUnproven { .. } => SemanticStopQuiescence::Unproven,
            StopState::Running | StopState::StopRequested => SemanticStopQuiescence::NotRequested,
        };
        let Some(live) = self.live.as_ref() else {
            return SemanticCaptureSummary {
                status: if self.startup_failed {
                    SemanticCaptureStatus::Unavailable
                } else {
                    SemanticCaptureStatus::Disabled
                },
                admitted_endpoints: 0,
                refused_endpoints: 0,
                continuity_cuts: 0,
                unrouted_returns: 0,
                events_lost: self.events_ring_loss,
                length_insert_failures: self.length_stash_loss_disclosed().0,
                length_stash_mismatches: self.length_stash_loss_disclosed().1,
                stop_quiescence,
                final_drain: self.is_finished().then_some(self.final_drain),
            };
        };
        SemanticCaptureSummary {
            status: live_capture_status(
                live.finished,
                live.scan_refusals,
                live.semantic_loss,
                self.events_ring_loss,
            ),
            admitted_endpoints,
            refused_endpoints: live.scan_refusals,
            continuity_cuts: live.continuity_cuts,
            unrouted_returns: live.unrouted_returns,
            events_lost: self.events_ring_loss,
            length_insert_failures: self.length_stash_loss_disclosed().0,
            length_stash_mismatches: self.length_stash_loss_disclosed().1,
            stop_quiescence,
            final_drain: live.finished.then_some(self.final_drain),
        }
    }
}

/// A live lane's capture status from its loss signals: stopped
/// once finished, else partial with any refused endpoint, declared
/// loss, or disclosed ring loss, else active.
pub(crate) fn live_capture_status(
    finished: bool,
    scan_refusals: u64,
    semantic_loss: bool,
    events_ring_loss: u64,
) -> SemanticCaptureStatus {
    if finished {
        SemanticCaptureStatus::Stopped
    } else if scan_refusals > 0 || semantic_loss || events_ring_loss > 0 {
        SemanticCaptureStatus::Partial
    } else {
        SemanticCaptureStatus::Active
    }
}

/// `observation.semantic_capture.status`: the lane's sanitized state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum SemanticCaptureStatus {
    #[default]
    Disabled,
    Active,
    Partial,
    Unavailable,
    Stopped,
}

impl SemanticCaptureStatus {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Active => "active",
            Self::Partial => "partial",
            Self::Unavailable => "unavailable",
            Self::Stopped => "stopped",
        }
    }
}

/// `observation.semantic_capture.stop_quiescence`: the stop-gate outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum SemanticStopQuiescence {
    #[default]
    NotRequested,
    Quiesced,
    Unproven,
}

impl SemanticStopQuiescence {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::NotRequested => "not_requested",
            Self::Quiesced => "quiesced",
            Self::Unproven => "unproven",
        }
    }
}

/// The sanitized `observation.semantic_capture` summary: counts only,
/// never instance API-entry totals. Per-provider/edge gaps stay
/// authoritative for availability; this summary grants no permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct SemanticCaptureSummary {
    pub status: SemanticCaptureStatus,
    pub admitted_endpoints: u64,
    pub refused_endpoints: u64,
    pub continuity_cuts: u64,
    pub unrouted_returns: u64,
    pub events_lost: u64,
    pub length_insert_failures: u64,
    pub length_stash_mismatches: u64,
    pub stop_quiescence: SemanticStopQuiescence,
    pub final_drain: Option<bool>,
}

impl SemanticCaptureSummary {
    /// The exact `observation.semantic_capture` shape: `{status,
    /// admitted_endpoints, refused_endpoints, continuity_cuts,
    /// unrouted_returns, events_lost, length_insert_failures,
    /// length_stash_mismatches, stop_quiescence, final_drain}`.
    /// `final_drain` is null before stop, then a boolean.
    pub(crate) fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "status": self.status.label(),
            "admitted_endpoints": self.admitted_endpoints,
            "refused_endpoints": self.refused_endpoints,
            "continuity_cuts": self.continuity_cuts,
            "unrouted_returns": self.unrouted_returns,
            "events_lost": self.events_lost,
            "length_insert_failures": self.length_insert_failures,
            "length_stash_mismatches": self.length_stash_mismatches,
            "stop_quiescence": self.stop_quiescence.label(),
            "final_drain": self.final_drain,
        })
    }
}

#[cfg(test)]
mod refresh_stash_tests {
    use super::*;
    use crate::attach::image_query::CompleteEpochs;
    use crate::discovery::identity::PinnedObjectId;
    use crate::discovery::identity::RetainedInventoryTarget;
    use crate::discovery::identity::test_fixture;

    fn stashed_receipt(
        domain: NativeDomainId,
        cookie: u64,
        watched: &RetainedInventoryTarget,
    ) -> CurrentPartitionReceipt {
        CurrentPartitionReceipt::scripted(
            domain,
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 1,
            },
            Arc::new(PidPin::test_proc_only(4321)),
            Endpoint {
                object: PinnedObjectId(0),
                file_slot: 0,
                offset: 0x1200,
            },
            0,
            watched.share(),
            CompleteEpochs {
                local: 0,
                global: 0,
                fault: 0,
                sticky: 0,
                record_flags: 0,
            },
            0,
            Instant::now() + Duration::from_secs(60),
            Vec::new(),
        )
    }

    #[test]
    fn refresh_stash_bounds_sheds_oldest_and_drains_in_order() {
        let domain = NativeDomainId::mint();
        let pins = test_fixture::real_scan_pin(
            &std::env::current_exe().unwrap(),
            None,
            1,
            "held-test-image",
        );
        let watched = pins.retain_inventory_target(PinnedObjectId(0)).unwrap();
        let mut stash = RefreshReceiptStash::new();
        assert!(stash.take().is_empty());
        let receipts: Vec<_> = (0..MAX_STASHED_REFRESH_RECEIPTS as u64 + 2)
            .map(|cookie| stashed_receipt(domain, cookie, &watched))
            .collect();
        assert_eq!(stash.push_all(receipts, Vec::new()), 2);
        assert_eq!(stash.shed(), 2);
        let drained = stash.take();
        assert_eq!(drained.len(), MAX_STASHED_REFRESH_RECEIPTS);
        assert_eq!(
            drained[0].image().task_cookie,
            2,
            "beyond the cap the oldest receipts shed"
        );
        assert!(stash.take().is_empty(), "take drains the stash");
    }
}

#[cfg(test)]
mod terminal_drain_tests {
    //! Drained batches reach `on_batch` before H0 stops: a legitimately
    //! drained last return still completes under ordinary adjudication,
    //! never behind Stopped.
    use super::*;
    use crate::discovery::identity::PinnedObjectId;
    use crate::discovery::instances::{
        CallFacts, EntryIp, EpochReading, InstanceId, InstanceRouter, MapRange, Route,
        RouterLimits, StableObservation,
    };
    use crate::semantic_capture::RoutedCall;
    use p11scope_ebpf_common::instance::STAMP_VALID;
    use p11scope_ebpf_common::{Event, InstanceStamp};

    #[test]
    fn owner_terminal_unproved_result_retains_the_complete_owner() {
        struct Owner(Arc<std::sync::atomic::AtomicUsize>);
        impl Drop for Owner {
            fn drop(&mut self) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let drops = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        release_terminal_owner(Box::new(Owner(Arc::clone(&drops))), Ok(())).unwrap();
        assert_eq!(drops.load(std::sync::atomic::Ordering::SeqCst), 1);
        let original = Arc::downgrade(&drops);
        let error = release_terminal_owner(
            Box::new(Owner(Arc::clone(&drops))),
            Err(crate::attach::CleanupInterrupted.into()),
        )
        .unwrap_err();
        assert!(error.is::<crate::attach::CleanupInterrupted>());
        assert_eq!(drops.load(std::sync::atomic::Ordering::SeqCst), 1);
        drop(drops);
        assert!(
            original.upgrade().is_some(),
            "the original complete owner remains retained for exit"
        );
    }

    fn router_ids(domain: NativeDomainId, count: usize) -> Vec<InstanceId> {
        let mut router = InstanceRouter::new(domain, RouterLimits::default());
        let ranges = (0..count)
            .map(|n| {
                let base = 0x7000_0000 + n as u64 * 0x10000;
                MapRange::new(base, base + 0x3000, 0, true)
            })
            .collect();
        router.observe_legacy(StableObservation {
            file_slot: 0,
            reading: EpochReading {
                cookie: 71,
                local: 1,
                global: 0,
                fault: 0,
                record_flags: 0,
                sticky: 0,
            },
            ranges,
            fence: 0,
        });
        (0..count)
            .map(|n| {
                let stamp = InstanceStamp {
                    epoch: 1,
                    file_slot_plus1: 1,
                    flags: STAMP_VALID,
                    ..InstanceStamp::default()
                };
                match router.route(CallFacts {
                    token: n as u64 + 1,
                    domain,
                    image: ImageIdentity {
                        task_cookie: 71,
                        exec_id: 0,
                    },
                    entry: stamp,
                    ret: stamp,
                    ip: EntryIp::new(0x7000_0000 + n as u64 * 0x10000 + 0x1000),
                    attached_offset: Some(0x1000),
                }) {
                    Route::Joined(id) => id,
                    other => panic!("fixture must route a real instance: {other:?}"),
                }
            })
            .collect()
    }

    /// One drained batch script: an empty quantum or a real Joined last
    /// return with a timeline token.
    enum BatchScript {
        Empty,
        LastReturn,
    }

    struct OrderIo {
        domain: NativeDomainId,
        quiesce_after: usize,
        services: usize,
        positions: [(usize, usize); 2],
        scripts: Vec<BatchScript>,
        finish_calls: usize,
    }

    impl OrderIo {
        fn new(domain: NativeDomainId) -> Self {
            Self {
                domain,
                quiesce_after: 0,
                services: 0,
                positions: [(0, 0), (0, 0)],
                scripts: Vec::new(),
                finish_calls: 0,
            }
        }

        fn batch(&self, marker: u64, script: &BatchScript) -> SemanticBatch {
            match script {
                BatchScript::Empty => SemanticBatch::scripted(self.domain, Vec::new(), marker),
                BatchScript::LastReturn => {
                    let r0 = router_ids(self.domain, 1)[0];
                    let stamp = InstanceStamp {
                        epoch: 1,
                        file_slot_plus1: 1,
                        flags: STAMP_VALID,
                        ..InstanceStamp::default()
                    };
                    let routed = RoutedCall::scripted(
                        self.domain,
                        crate::events::DecodedEventRecord {
                            joint_resource: None,
                            base: crate::semantic_capture::event_record_with_routing(
                                Event {
                                    slot: 0,
                                    image: ImageIdentity {
                                        task_cookie: 71,
                                        exec_id: 0,
                                    },
                                    ..Default::default()
                                },
                                stamp,
                                0x2200,
                            ),
                            object: None,
                        },
                        Route::Joined(r0),
                        Some(Endpoint {
                            object: PinnedObjectId(0),
                            file_slot: 0,
                            offset: 0x1200,
                        }),
                        Some(7),
                    );
                    SemanticBatch::from_tick_report(
                        self.domain,
                        TickReport::scripted(vec![TickOutcome::Call(routed)], Vec::new()),
                        Vec::new(),
                        marker,
                    )
                    .unwrap()
                }
            }
        }
    }

    impl SemanticStopIo for OrderIo {
        fn request_stop(&self) {}

        fn quiescent(&self) -> bool {
            self.services >= self.quiesce_after
        }

        fn service_quantum(&mut self) -> Result<Option<SemanticBatch>, SemanticRefusal> {
            self.services += 1;
            if self.scripts.is_empty() {
                return Ok(None);
            }
            let marker = self.services as u64;
            let script = self.scripts.remove(0);
            Ok(Some(self.batch(marker, &script)))
        }

        fn positions(&mut self) -> Option<[(usize, usize); 2]> {
            Some(self.positions)
        }

        fn drain_events_to(&mut self, _stop: usize, _quantum: usize) -> LaneDrainOutcome {
            LaneDrainOutcome::default()
        }

        fn drain_discovery_to(&mut self, _stop: usize, _quantum: usize) -> LaneDrainOutcome {
            LaneDrainOutcome::default()
        }

        fn finish_h0(&mut self) -> SemanticBatch {
            self.finish_calls += 1;
            SemanticBatch::scripted(self.domain, Vec::new(), u64::MAX)
        }

        fn continuity_cuts(&self) -> u64 {
            0
        }
    }

    fn test_clock(ticks: Vec<Duration>) -> impl FnMut() -> Instant {
        let start = Instant::now();
        let mut at = 0;
        move || {
            let step = ticks
                .get(at)
                .copied()
                .unwrap_or(Duration::from_secs(3600 * 24 * 365));
            at += 1;
            start + step
        }
    }

    #[test]
    fn stop_orders_drained_last_return_before_finish() {
        let domain = NativeDomainId::mint();
        let mut io = OrderIo::new(domain);
        io.quiesce_after = 2;
        io.scripts = vec![BatchScript::LastReturn, BatchScript::Empty];
        let mut markers = Vec::new();
        let mut joined_tokens = Vec::new();
        let summary = run_semantic_stop(
            &mut io,
            Duration::from_secs(5),
            16,
            1024,
            test_clock(vec![Duration::ZERO; 4]),
            |batch| {
                markers.push(batch.observed_ns());
                let (outcomes, _, _) = batch.into_parts();
                for outcome in outcomes {
                    if let TickOutcome::Call(call) = outcome {
                        joined_tokens.push(call.token());
                    }
                }
            },
        );
        assert_eq!(markers, vec![1, 2, u64::MAX]);
        assert_eq!(io.finish_calls, 1, "H0 stops exactly once, last");
        assert_eq!(
            joined_tokens,
            vec![Some(7)],
            "the drained last return arrives before the Finish batch"
        );
        assert!(summary.final_drain);
    }

    #[test]
    fn drain_phases_deliver_batches_without_finishing_h0() {
        let domain = NativeDomainId::mint();
        let mut io = OrderIo::new(domain);
        io.quiesce_after = 2;
        io.scripts = vec![BatchScript::LastReturn, BatchScript::Empty];
        let mut markers = Vec::new();
        let summary = run_semantic_drain(
            &mut io,
            Duration::from_secs(5),
            16,
            1024,
            test_clock(vec![Duration::ZERO; 4]),
            |batch| markers.push(batch.observed_ns()),
        );
        assert_eq!(markers, vec![1, 2]);
        assert_eq!(io.finish_calls, 0, "drain phases never stop H0");
        assert!(summary.quiesced);
        assert!(summary.final_drain);
    }
}

#[cfg(test)]
mod joint_terminal_tests {
    use super::*;
    use crate::attach::ProducerDetachProgress;
    use crate::discovery::caller_registry::RegistryLimits;
    use crate::discovery::hooks::HookRegistry;
    use crate::discovery::identity::{PinnedObjectId, PinnedObjects};
    use p11scope_ebpf_common::SlotSemantics;
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;
    use std::rc::Rc;

    /// Scripted owned-detach progress for lanes without a live Session.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum DetachScript {
        Pending,
        Complete,
        Unproved,
    }

    /// Scripted stash floor proving calls still route to this stub:
    /// a lane without substituted I/O answers `None`.
    const STUB_STASH_FLOOR: u64 = 77;

    /// Shared stub state: the lane owns the stub, the test owns this.
    struct WoundDownState {
        detach: DetachScript,
        failures: Vec<String>,
        detach_polls: usize,
        begin_calls: usize,
        finish_calls: usize,
    }

    /// Drop spy: proves the lane retains (or releases) its substituted I/O.
    struct DropWatch(Rc<Cell<bool>>);

    impl Drop for DropWatch {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }

    /// Substituted terminal I/O beneath the wound-down path: scripted
    /// detach progress with kept failures, an H0 stop batch, and call
    /// counts. Every other method is inert.
    struct WoundDownStub {
        state: Rc<RefCell<WoundDownState>>,
        _watch: DropWatch,
    }

    impl LaneTestIo for WoundDownStub {
        fn stash_pending_floor(&self) -> Option<u64> {
            Some(STUB_STASH_FLOOR)
        }

        fn begin_terminal_cleanup(&mut self) -> anyhow::Result<()> {
            self.state.borrow_mut().begin_calls += 1;
            Ok(())
        }

        fn poll_terminal_detach(
            &mut self,
            _out: &mut dyn std::io::Write,
        ) -> anyhow::Result<ProducerDetachProgress> {
            let mut state = self.state.borrow_mut();
            state.detach_polls += 1;
            match state.detach {
                DetachScript::Pending => Ok(ProducerDetachProgress::Pending),
                DetachScript::Complete => Ok(ProducerDetachProgress::Complete),
                DetachScript::Unproved => {
                    anyhow::bail!("terminal detach unproved: {}", state.failures.join("; "))
                }
            }
        }

        fn validate_current(
            &mut self,
            _receipt: &CurrentPartitionReceipt,
            _report: &mut TickReport,
        ) -> Result<(), CurrentReceiptRefusal> {
            Err(CurrentReceiptRefusal::Stopped)
        }

        fn tick(&mut self, _domain: NativeDomainId) -> Result<SemanticBatch, SemanticRefusal> {
            Err(SemanticRefusal::Unavailable)
        }

        fn refresh(
            &mut self,
            _pin: Arc<PidPin>,
            _slot: u32,
        ) -> Result<(Vec<ImageIdentity>, Arc<PidPin>), SemanticRefusal> {
            Err(SemanticRefusal::Unavailable)
        }

        fn has_pending_evidence(&self) -> bool {
            false
        }

        fn finish(&mut self, domain: NativeDomainId) -> SemanticBatch {
            self.state.borrow_mut().finish_calls += 1;
            SemanticBatch::scripted(domain, Vec::new(), 0)
        }

        fn quiescent(&mut self) -> bool {
            true
        }

        fn positions(&mut self) -> Option<[(usize, usize); 2]> {
            None
        }

        fn drain_events_to(&mut self, _stop: usize, _quantum: usize) -> LaneDrainOutcome {
            LaneDrainOutcome {
                records: 0,
                post_q: false,
                backlog: false,
                failed: false,
            }
        }

        fn drain_discovery_to(&mut self, _stop: usize, _quantum: usize) -> LaneDrainOutcome {
            LaneDrainOutcome {
                records: 0,
                post_q: false,
                backlog: false,
                failed: false,
            }
        }
    }

    /// One scripted slot forms a shell lane: no Session, maps or cursor.
    fn shell_lane_for_test() -> AttestedSemanticLane {
        let slot = crate::plan::Slot {
            index: 0,
            descriptor_index: 0,
            object: PinnedObjectId(7),
            object_path: "joint-terminal-test".into(),
            file_offset: 0x1000,
            names: vec!["C_Sign".into()],
            aliased: false,
            semantics: SlotSemantics::COUNT_ONLY,
            semantic_authorized: false,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: Vec::new(),
        };
        let plan = crate::plan::AttachPlan::from_slots(vec![slot]);
        let subset = AttestedSubset::scripted(plan, PinnedObjects::empty(), BTreeMap::new());
        AttestedSemanticLane::start(
            subset,
            &Scope::Pid(std::process::id()),
            BackendSelection::Auto,
        )
        .expect("one scripted slot forms a shell lane")
    }

    fn coordinator_for_test() -> InventoryCoordinator<OsProcessSource> {
        InventoryCoordinator::new(
            Scope::Pid(std::process::id()),
            HookRegistry::builtin(),
            Vec::new(),
            vec![],
            OsProcessSource,
            RegistryLimits::default_limits(),
        )
        .expect("a test coordinator builds")
    }

    fn io_lane_for_test(
        detach: DetachScript,
    ) -> (
        AttestedSemanticLane,
        Rc<RefCell<WoundDownState>>,
        Rc<Cell<bool>>,
    ) {
        let mut lane = shell_lane_for_test();
        let state = Rc::new(RefCell::new(WoundDownState {
            detach,
            failures: Vec::new(),
            detach_polls: 0,
            begin_calls: 0,
            finish_calls: 0,
        }));
        let dropped = Rc::new(Cell::new(false));
        lane.install_test_io(Box::new(WoundDownStub {
            state: Rc::clone(&state),
            _watch: DropWatch(Rc::clone(&dropped)),
        }));
        (lane, state, dropped)
    }

    #[test]
    fn joint_lane_without_machine_has_no_machine_or_frame() {
        let lane = shell_lane_for_test();
        assert!(!lane.has_joint_machine());
        assert!(!lane.has_joint_frame());
    }

    #[test]
    fn joint_lane_test_frame_seam_reports_first() {
        let mut lane = shell_lane_for_test();
        assert!(!lane.has_joint_frame());
        lane.set_test_joint_frame(true);
        assert!(lane.has_joint_frame());
        // The seam wins even over a finished lane: it is checked first.
        lane.test_finished = true;
        assert!(lane.has_joint_frame());
        lane.set_test_joint_frame(false);
        assert!(!lane.has_joint_frame());
    }

    /// Discovery-service spy beneath the linked pump: counts owner-seam
    /// services; every other method is inert.
    struct DiscoverySpy {
        calls: Rc<Cell<usize>>,
    }

    impl LaneTestIo for DiscoverySpy {
        fn service_live_discovery(&mut self) {
            self.calls.set(self.calls.get() + 1);
        }

        fn validate_current(
            &mut self,
            _receipt: &CurrentPartitionReceipt,
            _report: &mut TickReport,
        ) -> Result<(), CurrentReceiptRefusal> {
            Err(CurrentReceiptRefusal::Stopped)
        }

        fn tick(&mut self, _domain: NativeDomainId) -> Result<SemanticBatch, SemanticRefusal> {
            Err(SemanticRefusal::Unavailable)
        }

        fn refresh(
            &mut self,
            _pin: Arc<PidPin>,
            _slot: u32,
        ) -> Result<(Vec<ImageIdentity>, Arc<PidPin>), SemanticRefusal> {
            Err(SemanticRefusal::Unavailable)
        }

        fn has_pending_evidence(&self) -> bool {
            false
        }

        fn finish(&mut self, domain: NativeDomainId) -> SemanticBatch {
            SemanticBatch::scripted(domain, Vec::new(), 0)
        }

        fn quiescent(&mut self) -> bool {
            true
        }

        fn positions(&mut self) -> Option<[(usize, usize); 2]> {
            None
        }

        fn drain_events_to(&mut self, _stop: usize, _quantum: usize) -> LaneDrainOutcome {
            LaneDrainOutcome {
                records: 0,
                post_q: false,
                backlog: false,
                failed: false,
            }
        }

        fn drain_discovery_to(&mut self, _stop: usize, _quantum: usize) -> LaneDrainOutcome {
            LaneDrainOutcome {
                records: 0,
                post_q: false,
                backlog: false,
                failed: false,
            }
        }
    }

    /// A substituted linked Joint lane with a discovery spy: the pump's
    /// test half. Each arm below flips one input from this healthy base.
    fn linked_pump_lane_for_test() -> (AttestedSemanticLane, Rc<Cell<usize>>) {
        let mut lane = shell_lane_for_test();
        let calls = Rc::new(Cell::new(0));
        lane.install_test_io(Box::new(DiscoverySpy {
            calls: Rc::clone(&calls),
        }));
        lane.set_test_joint_machine(true);
        lane.set_test_joint_linked(true);
        (lane, calls)
    }

    fn pump_budget_for_test() -> (usize, std::time::Instant) {
        (
            8,
            std::time::Instant::now() + std::time::Duration::from_secs(10),
        )
    }

    #[test]
    fn linked_pump_services_substituted_owner_seam() {
        // Positive: linked + machine + test I/O forwards to the owner
        // seam once and reports zero drained records (the test arm
        // counts, it never drains). Kills a missing test-arm forward.
        let (mut lane, calls) = linked_pump_lane_for_test();
        let (work, deadline) = pump_budget_for_test();
        assert_eq!(lane.service_linked_live_discovery(work, deadline), Ok(0));
        assert_eq!(calls.get(), 1, "the pump forwards to the owner seam");
    }

    #[test]
    fn linked_pump_skips_unlinked_and_machineless_lanes() {
        // Linked-only: the same lane unlinked never touches the seam.
        // Kills a pump without the linked gate and the guard-relax
        // variant (the classic lane service must not gain Joint lanes).
        let (mut lane, calls) = linked_pump_lane_for_test();
        lane.set_test_joint_linked(false);
        let (work, deadline) = pump_budget_for_test();
        assert_eq!(lane.service_linked_live_discovery(work, deadline), Ok(0));
        assert_eq!(calls.get(), 0);
        // Machine-required: linked but machineless never touches it.
        let (mut lane, calls) = linked_pump_lane_for_test();
        lane.set_test_joint_machine(false);
        assert_eq!(lane.service_linked_live_discovery(work, deadline), Ok(0));
        assert_eq!(calls.get(), 0);
    }

    #[test]
    fn linked_pump_skips_terminal_and_gated_lanes() {
        // Terminal skips: finished, exit-retained and gated lanes
        // answer Ok(0) without touching the seam.
        let (work, deadline) = pump_budget_for_test();
        let (mut lane, calls) = linked_pump_lane_for_test();
        lane.test_finished = true;
        assert_eq!(lane.service_linked_live_discovery(work, deadline), Ok(0));
        assert_eq!(calls.get(), 0);
        let (mut lane, calls) = linked_pump_lane_for_test();
        lane.exit_retained = true;
        assert_eq!(lane.service_linked_live_discovery(work, deadline), Ok(0));
        assert_eq!(calls.get(), 0);
        let (mut lane, calls) = linked_pump_lane_for_test();
        lane.test_gated = true;
        assert_eq!(lane.service_linked_live_discovery(work, deadline), Ok(0));
        assert_eq!(calls.get(), 0);
    }

    #[test]
    fn linked_pump_skips_empty_and_expired_budgets() {
        // Budget discipline: no work or an expired deadline never
        // touches the seam. Kills an unbounded-seam variant.
        let (mut lane, calls) = linked_pump_lane_for_test();
        let (_, deadline) = pump_budget_for_test();
        assert_eq!(lane.service_linked_live_discovery(0, deadline), Ok(0));
        assert_eq!(calls.get(), 0);
        let (mut lane, calls) = linked_pump_lane_for_test();
        let expired = std::time::Instant::now() - std::time::Duration::from_secs(1);
        assert_eq!(lane.service_linked_live_discovery(8, expired), Ok(0));
        assert_eq!(calls.get(), 0);
    }

    #[test]
    fn live_start_refuses_unattested_before_any_factory_work() {
        // The conversion-envelope guard runs before the attested
        // factory with or without a journal request: no BPF access,
        // no bypass under the flag.
        use crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset;
        for journal in [
            None,
            Some(&crate::attach::journal::JournalSpec { key_sizes: false }),
        ] {
            let attach = AttestedSubset::scripted(
                crate::plan::AttachPlan::from_slots(vec![]),
                PinnedObjects::empty(),
                BTreeMap::new(),
            );
            let convert = AttestedSubset::scripted(
                crate::plan::AttachPlan::from_slots(vec![]),
                PinnedObjects::empty(),
                BTreeMap::new(),
            );
            assert!(
                matches!(
                    AttestedSemanticLane::start_live(
                        attach,
                        convert,
                        &crate::attach::Scope::Pid(std::process::id()),
                        crate::attach::BackendSelection::Auto,
                        journal,
                    ),
                    Err(SemanticRefusal::Unattested)
                ),
                "journal={}: an empty conversion envelope refuses first",
                journal.is_some()
            );
        }
    }

    #[test]
    fn live_pump_arm_calls_the_capture_and_maps_faults() {
        // The live arm needs privilege, so this pins its wiring: the
        // arm calls the shared live-discovery service on the real
        // session, maps a transport fault to Unavailable, and never
        // assigns the machine (a fault must not latch). Kills the
        // neutered-live mutant, which drops the capture call.
        let production = crate::test_support::split_sources::read("src/inventory/semantics.rs")
            .split_once("mod joint_terminal_tests")
            .unwrap()
            .0;
        let arm = production
            .split_once("fn service_linked_live_discovery(")
            .unwrap()
            .1
            .split_once("\n    }\n")
            .unwrap()
            .0;
        assert!(
            arm.contains(".service_live_discovery_until(&mut live.session, work, deadline)"),
            "the live arm pumps through the shared service: {arm}"
        );
        assert!(
            arm.contains("SemanticRefusal::Unavailable"),
            "a live transport fault refuses: {arm}"
        );
        assert!(
            !arm.contains("live_joint_machine = "),
            "a live fault never latches the machine: {arm}"
        );
    }

    #[test]
    fn wound_down_before_finished_refuses() {
        let mut coordinator = coordinator_for_test();
        let mut lane = shell_lane_for_test();
        assert_eq!(
            lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
            Err(SemanticRefusal::Unavailable)
        );
        // Substituted I/O does not waive the gate, and the detach is
        // never polled before Finish.
        let (mut lane, shared, _) = io_lane_for_test(DetachScript::Complete);
        assert_eq!(
            lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
            Err(SemanticRefusal::Unavailable)
        );
        assert_eq!(shared.borrow().detach_polls, 0);
        // An exit-retained lane refuses before any other gate, still
        // without touching the detach — even unfinished.
        lane.exit_retained = true;
        assert_eq!(
            lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
            Err(SemanticRefusal::Unavailable)
        );
        assert_eq!(shared.borrow().detach_polls, 0);
    }

    #[test]
    fn wound_down_pending_detach_returns_false() {
        let mut coordinator = coordinator_for_test();
        let (mut lane, shared, _) = io_lane_for_test(DetachScript::Pending);
        lane.test_finished = true;
        assert_eq!(
            lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
            Ok(false)
        );
        assert_eq!(shared.borrow().detach_polls, 1);
        assert_eq!(
            lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
            Ok(false)
        );
        assert_eq!(shared.borrow().detach_polls, 2);
    }

    #[test]
    fn wound_down_complete_detach_reports_drained_true() {
        let mut coordinator = coordinator_for_test();
        let (mut lane, shared, _) = io_lane_for_test(DetachScript::Complete);
        lane.test_finished = true;
        assert_eq!(
            lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
            Ok(true)
        );
        assert_eq!(
            lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
            Ok(true)
        );
        assert_eq!(shared.borrow().detach_polls, 2);
        // A finished shell lane has nothing to detach; the shared
        // retired-file chain is already empty.
        let mut lane = shell_lane_for_test();
        lane.test_finished = true;
        assert_eq!(
            lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
            Ok(true)
        );
    }

    #[test]
    fn wound_down_unproved_detach_errors_and_keeps_first_failure() {
        let mut coordinator = coordinator_for_test();
        let (mut lane, shared, _) = io_lane_for_test(DetachScript::Unproved);
        lane.test_finished = true;
        shared.borrow_mut().failures = vec![
            "joined producer cleanup did not prove complete settlement".into(),
            "a later poll failure".into(),
        ];
        assert_eq!(
            lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
            Err(SemanticRefusal::Unavailable)
        );
        assert_eq!(
            shared.borrow().failures,
            vec![
                "joined producer cleanup did not prove complete settlement".to_string(),
                "a later poll failure".to_string(),
            ],
            "the first error is kept, nothing consumed or overwritten"
        );
        assert_eq!(
            lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
            Err(SemanticRefusal::Unavailable)
        );
        assert_eq!(shared.borrow().detach_polls, 2);
    }

    #[test]
    fn take_before_wound_down_refuses() {
        let mut lane = shell_lane_for_test();
        assert!(lane.take_joined_session().unwrap().is_none());
        // A finished frameless lane without a recorded wound-down
        // refuses: the poll-before-take order is enforced in-API.
        lane.test_finished = true;
        assert!(matches!(
            lane.take_joined_session(),
            Err(SemanticRefusal::Unavailable)
        ));
        // A retained frame blocks the take even when finished.
        lane.set_test_joint_frame(true);
        assert!(lane.take_joined_session().unwrap().is_none());
        lane.set_test_joint_frame(false);
        // Substituted lanes never ran a native session, but the
        // recorded wound-down is still required first.
        let (mut lane, _, _) = io_lane_for_test(DetachScript::Complete);
        lane.test_finished = true;
        assert!(matches!(
            lane.take_joined_session(),
            Err(SemanticRefusal::Unavailable)
        ));
    }

    #[test]
    fn take_after_recorded_wound_down_hands_off_finished_and_frame() {
        // Production takes the live Session here, so a later
        // `is_finished` reads false and no frame is retained. The
        // substituted take mirrors that handoff: no native session
        // ran, but finished and the frame go with it.
        let mut coordinator = coordinator_for_test();
        let (mut lane, _, _) = io_lane_for_test(DetachScript::Complete);
        lane.test_finished = true;
        lane.set_test_joint_frame(true);
        lane.set_test_joint_machine(true);
        assert_eq!(
            lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
            Ok(true)
        );
        lane.set_test_joint_frame(false);
        assert!(lane.take_joined_session().unwrap().is_none());
        assert!(
            !lane.is_finished(),
            "the handoff takes finished with the session, like production"
        );
        assert!(
            !lane.has_joint_frame(),
            "the handoff takes the retained frame too"
        );
        assert!(
            !lane.has_joint_machine(),
            "the handoff takes the machine answer with the session"
        );
        // A second take stays not-ready, never a refusal: nothing is
        // left to hand off, exactly like a taken live lane.
        assert!(lane.take_joined_session().unwrap().is_none());
    }

    #[test]
    fn take_after_abandon_refuses() {
        let mut coordinator = coordinator_for_test();
        let mut lane = shell_lane_for_test();
        lane.note_joint_finish_failure(SemanticRefusal::ProviderStorage);
        lane.abandon_finish_for_exit(&mut coordinator, "native ownership uncertain")
            .expect("disposition-required admits abandon");
        assert!(matches!(
            lane.take_joined_session(),
            Err(SemanticRefusal::Unavailable)
        ));
        assert!(matches!(
            lane.take_joined_session(),
            Err(SemanticRefusal::Unavailable)
        ));
    }

    #[test]
    fn abandon_when_not_admitted_refuses() {
        let mut coordinator = coordinator_for_test();
        let mut lane = shell_lane_for_test();
        assert!(matches!(
            lane.abandon_finish_for_exit(&mut coordinator, "native ownership uncertain"),
            Err(SemanticRefusal::Unavailable)
        ));
        assert!(!lane.is_finished());
        assert!(!lane.exit_retained);
        assert!(coordinator.registry().gaps().is_empty());
        // A refused abandon drops nothing: the substituted I/O stays
        // installed and answers afterwards.
        let (mut lane, shared, dropped) = io_lane_for_test(DetachScript::Pending);
        assert!(matches!(
            lane.abandon_finish_for_exit(&mut coordinator, "native ownership uncertain"),
            Err(SemanticRefusal::Unavailable)
        ));
        assert!(!dropped.get());
        assert_eq!(shared.borrow().finish_calls, 0);
        assert_eq!(lane.stash_pending_floor(), Some(STUB_STASH_FLOOR));
        assert!(!dropped.get());
    }

    #[test]
    fn abandon_on_disposition_builds_terminal_batch_and_retains() {
        let mut coordinator = coordinator_for_test();
        let (mut lane, shared, dropped) = io_lane_for_test(DetachScript::Pending);
        lane.note_joint_finish_failure(SemanticRefusal::ProviderStorage);
        let domain = lane.domain();
        let batch = lane
            .abandon_finish_for_exit(&mut coordinator, "native ownership uncertain")
            .expect("disposition-required admits abandon");
        assert!(lane.is_finished());
        assert!(lane.exit_retained);
        assert_eq!(shared.borrow().finish_calls, 1);
        assert_eq!(batch.domain(), domain);
        assert!(batch.is_empty());
        // Scope gaps stage until publication; commit, then read back.
        coordinator
            .commit_batch(false)
            .expect("a fresh coordinator commits");
        let gaps = coordinator.registry().gaps();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].subject, "joint finish abandoned for exit");
        assert_eq!(gaps[0].reason, "native ownership uncertain");
        // Nothing is dropped and no detach begins: the substituted I/O
        // stays installed, unpolled, and answers afterwards.
        assert!(!dropped.get());
        assert_eq!(shared.borrow().detach_polls, 0);
        assert_eq!(shared.borrow().begin_calls, 0);
        assert!(lane.is_live());
        assert_eq!(lane.stash_pending_floor(), Some(STUB_STASH_FLOOR));
        assert!(!dropped.get());
        drop(lane);
        assert!(
            dropped.get(),
            "the drop watch fires: retention was real, not a dead spy"
        );
    }

    #[test]
    fn abandon_then_poll_and_take_refuse_forever() {
        let mut coordinator = coordinator_for_test();
        let (mut lane, shared, _) = io_lane_for_test(DetachScript::Complete);
        lane.note_joint_finish_failure(SemanticRefusal::ProviderStorage);
        lane.abandon_finish_for_exit(&mut coordinator, "native ownership uncertain")
            .expect("disposition-required admits abandon");
        for _ in 0..2 {
            assert_eq!(
                lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
                Err(SemanticRefusal::Unavailable)
            );
            assert!(matches!(
                lane.take_joined_session(),
                Err(SemanticRefusal::Unavailable)
            ));
        }
        assert_eq!(
            shared.borrow().detach_polls,
            0,
            "refused polls never touch the detach"
        );
    }

    #[test]
    fn abandon_on_joint_shell_lane_runs_once_and_records() {
        // The Joint path's abandon without substituted I/O (the live
        // `None` arm): a Joint-marked shell lane with a latched
        // disposition abandons once — terminal batch, finished,
        // exit-retained, one gap — and the second call refuses per
        // the contract ("A second call refuses: the first abandon
        // already exit-retained the lane.").
        let mut coordinator = coordinator_for_test();
        let mut lane = shell_lane_for_test();
        lane.set_test_joint_frame(true);
        lane.set_test_joint_machine(true);
        assert!(lane.has_joint_frame(), "the seam marks a Joint lane");
        lane.note_joint_finish_failure(SemanticRefusal::ProviderStorage);
        let domain = lane.domain();
        let batch = lane
            .abandon_finish_for_exit(&mut coordinator, "native ownership uncertain")
            .expect("disposition-required admits abandon on the Joint path");
        assert!(lane.is_finished(), "the abandon finishes the lane");
        assert!(lane.exit_retained, "the lane stays exit-retained");
        assert_eq!(batch.domain(), domain, "the batch names the lane");
        assert!(batch.is_empty(), "an empty finish abandons empty");
        // Scope gaps stage until publication; commit, then read back.
        coordinator
            .commit_batch(false)
            .expect("a fresh coordinator commits");
        let gaps = coordinator.registry().gaps();
        assert_eq!(gaps.len(), 1, "one abandon, one gap");
        assert_eq!(gaps[0].subject, "joint finish abandoned for exit");
        assert_eq!(gaps[0].reason, "native ownership uncertain");
        assert!(
            matches!(
                lane.abandon_finish_for_exit(&mut coordinator, "native ownership uncertain"),
                Err(SemanticRefusal::Unavailable)
            ),
            "a second abandon refuses: the first already exit-retained the lane"
        );
        coordinator
            .commit_batch(false)
            .expect("a fresh coordinator commits");
        assert_eq!(
            coordinator.registry().gaps().len(),
            1,
            "the refused abandon records nothing more"
        );
        assert!(
            matches!(
                lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
                Err(SemanticRefusal::Unavailable)
            ),
            "the retained lane refuses the wound-down"
        );
        assert!(
            matches!(
                lane.take_joined_session(),
                Err(SemanticRefusal::Unavailable)
            ),
            "the retained lane refuses the take"
        );
    }
}

#[cfg(test)]
mod bootstraps_line_tests {
    use super::*;

    /// The seal-bootstrap line reports retained takes that
    /// succeeded across drift beside the failure arms.
    #[test]
    fn joint_bootstraps_line_reports_take_drift_tolerated() {
        let counts = crate::semantics_objects::journal::SealBootstrapCounts::default();
        // Arity follows the additive cadence-sweep field; both
        // assertions below are untouched.
        let line = joint_bootstraps_line(&counts, 7, Default::default());
        assert!(
            line.contains("take_drift_tolerated=7"),
            "tolerated takes ride the bootstrap line: {line}"
        );
        let idle = joint_bootstraps_line(&counts, 0, Default::default());
        assert!(
            idle.contains("take_drift_tolerated=0"),
            "zero stays explicit: {idle}"
        );
    }

    /// The seal-bootstrap line reports take-refresh keys
    /// re-scanned by cadence sweeps beside the failure arms.
    #[test]
    fn joint_bootstraps_line_reports_take_refresh_scans() {
        let counts = crate::semantics_objects::journal::SealBootstrapCounts::default();
        let refresh = crate::semantic_capture::TakeRefreshCounts {
            scans: 3,
            yields: 4,
            dropped: 5,
            deferred: 6,
            restarts: 7,
        };
        let line = joint_bootstraps_line(&counts, 0, refresh);
        assert!(
            line.contains("take_refresh_scans=3"),
            "swept keys ride the bootstrap line: {line}"
        );
        for named in [
            "take_refresh_yields=4",
            "take_refresh_dropped=5",
            "take_refresh_deferred=6",
            "take_refresh_restarts=7",
        ] {
            assert!(
                line.contains(named),
                "cadence gaps ride the bootstrap line by name: {line}"
            );
        }
        let idle = joint_bootstraps_line(&counts, 0, Default::default());
        assert!(
            idle.contains("take_refresh_scans=0"),
            "zero stays explicit: {idle}"
        );
    }
}
