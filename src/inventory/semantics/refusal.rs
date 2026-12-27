//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/semantics.rs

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
    #[cfg_attr(not(test), expect(dead_code, reason = "only the tests build it"))]
    FreezeDomain,
    /// An eligibility query fell outside the frozen binding.
    #[cfg_attr(not(test), expect(dead_code, reason = "only the tests build it"))]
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
    #[cfg_attr(not(test), expect(dead_code, reason = "only the tests build it"))]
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
    #[cfg_attr(not(test), expect(dead_code, reason = "only the tests build it"))]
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
    pub(super) refusal: SemanticRefusal,
    pub(super) site: Option<AdmissionUnavailableSite>,
}

impl AdmissionPreparationError {
    /// Total constructor: every production prepare leg is `Unavailable`;
    /// only the test seam passes other refusals through.
    #[cfg(test)]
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
    #[cfg(test)]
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
