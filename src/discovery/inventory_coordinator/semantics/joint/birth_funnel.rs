//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/semantics/joint.rs

use super::*;

/// Whether a refusal reason names capacity-class pressure: the
/// `Capacity` token plus the lowercase `capacity` spellings
/// (`semantic_resource_capacity`, `joint_birth_association_capacity`)
/// and `Storage` (the registration/install Storage arm, the same
/// transient family as `Registration(Capacity)`). Exhaustion
/// spellings (`KeysExhausted`, `ClaimsExhausted`) stay `other`:
/// exhaustion vocabulary is future work (spark F2), not this fix.
pub(super) fn is_capacity_cause(cause: &str) -> bool {
    cause.contains("Capacity") || cause.contains("capacity") || cause.contains("Storage")
}

/// One deferred birth re-offer: the (image, file) re-offer key plus
/// whether it stems from transient resource/capacity/storage
/// pressure (fix2: pressure re-offers never mint or retire a
/// uses-quorum successor; only stuck-proof re-offers may).
pub(super) struct DeferredBirth {
    pub(super) image: p11scope_ebpf_common::ImageIdentity,
    pub(super) file: u32,
    pub(super) transient_pressure: bool,
}

/// Diagnostic-only birth funnel: every sighting offer dropped at a
/// gate that names no per-birth gap, by gate, plus the retained-birth
/// reservation arms and re-offer outcomes beside their gaps. Offers
/// formed minus births installed must equal [`Self::total_silent_drops`]
/// plus terminal birth-gap recordings plus pending re-offers (deferred
/// gaps are transient delay notices, counted through their re-offer);
/// anything else is silent loss. Saturating; instrumentation only,
/// never authority.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct JointBirthFunnel {
    /// Unlinked-lane births barred with the one lane disclosure.
    pub(crate) unlinked: u64,
    /// Batch-wide preparation refusals, by gate.
    pub(crate) prepare_owner: u64,
    pub(crate) prepare_cursor: u64,
    pub(crate) prepare_entry: u64,
    pub(crate) prepare_capacity_count: u64,
    pub(crate) prepare_capacity_bytes: u64,
    pub(crate) prepare_duplicate: u64,
    /// Prepared births disposed to S1, by disposing cause.
    pub(crate) skip_no_grant: u64,
    pub(crate) skip_empty: u64,
    pub(crate) abandoned_prepared: u64,
    pub(crate) storage_refused: u64,
    pub(crate) s1_finalize: u64,
    /// Collected batches dropped before preparation, by gate.
    pub(crate) dropped_ended_domain: u64,
    pub(crate) dropped_foreign_session: u64,
    pub(crate) dropped_backpressure: u64,
    pub(crate) dropped_no_lane: u64,
    pub(crate) dropped_abandoned: u64,
    /// Prepared batches finished with undecided, unaccounted births.
    /// Always zero: any nonzero is a funnel bug, never production loss.
    pub(crate) undecided_at_finish: u64,
    /// Retained-birth reservation arms, beside their Resource gaps.
    pub(crate) resource: BirthReserveArms,
    /// Deferred re-offer outcomes, beside their gaps.
    pub(crate) reoffer_armed: u64,
    pub(crate) reoffer_exhausted: u64,
    pub(crate) reoffer_declined: u64,
    /// Re-offers past the attempt cap (TTL-exhausted): stale proof or
    /// persistent pressure, stopped with a fresh typed row each.
    pub(crate) reoffer_ttl_exhausted: u64,
    /// Re-offers too costly to fit a Births pass, landed final beside
    /// their named gap.
    pub(crate) reoffer_oversized: u64,
    /// Birth-retry arms left unarmed at the router's retry cap,
    /// disclosed beside one deferred gap row whose repeats count them.
    pub(crate) retry_unarmed_at_cap: u64,
    /// Of those, reseed re-arm rows the tail walked but could not arm
    /// (the tail's own shortfall: rows walked minus rows armed).
    pub(crate) rearm_unarmed: u64,
}

impl JointBirthFunnel {
    /// Silent drops: every bucket whose offers carry no per-birth
    /// gap. The reservation arms and re-offer outcomes ride beside
    /// their gaps and stay out of the equation.
    pub(crate) fn total_silent_drops(&self) -> u64 {
        self.unlinked
            .saturating_add(self.prepare_owner)
            .saturating_add(self.prepare_cursor)
            .saturating_add(self.prepare_entry)
            .saturating_add(self.prepare_capacity_count)
            .saturating_add(self.prepare_capacity_bytes)
            .saturating_add(self.prepare_duplicate)
            .saturating_add(self.skip_no_grant)
            .saturating_add(self.skip_empty)
            .saturating_add(self.abandoned_prepared)
            .saturating_add(self.storage_refused)
            .saturating_add(self.s1_finalize)
            .saturating_add(self.dropped_ended_domain)
            .saturating_add(self.dropped_foreign_session)
            .saturating_add(self.dropped_backpressure)
            .saturating_add(self.dropped_no_lane)
            .saturating_add(self.dropped_abandoned)
            .saturating_add(self.undecided_at_finish)
    }
}

/// Diagnostic-only retained-birth reservation arms: ledger
/// exhaustion (no room for the receipt's bytes) vs table growth (no
/// room for the next witness capacity). Beside the Resource gap.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct BirthReserveArms {
    pub(crate) ledger: u64,
    pub(crate) table: u64,
}

/// Why one prepared batch's births disposed to S1 without a birth
/// decision: the machine skipped births (no grantable admission, or
/// an empty disposition), the hold abandoned the batch, retention
/// storage refused, or the S1 finalizer drained the batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BirthDisposeCause {
    SkippedNoGrant,
    SkippedEmpty,
    Abandoned,
    StorageRefused,
    S1Finalize,
}

/// Count one prepared batch's birth-bearing receipts at a batch-wide
/// refusal into its funnel bucket, marking the batch accounted so the
/// hold's abandon recounts nothing.
pub(super) fn note_prepare_birth_drop(batch: &mut PreparedSemanticBatch, bucket: &mut u64) {
    let drops = crate::semantic_capture::count_birth_receipts(batch.current_receipts());
    batch.birth_funnel_accounted = true;
    *bucket = bucket.saturating_add(drops);
}

/// A birth-bearing receipt with no admission entry refuses
/// `NoAdmission`; sighting retries additionally defer for re-offer
/// (a fresh instance re-attempts the birth; the re-offer path is
/// bounded per key) instead of silently stranding the wait.
pub(super) fn retry_without_admission_deferral(
    birth_retry: bool,
    image: p11scope_ebpf_common::ImageIdentity,
    file_slot: u32,
) -> Option<DeferredBirth> {
    // A receipt-asked retry without admission: stuck proof, not
    // capacity pressure (may mint past a dead key).
    birth_retry.then_some(DeferredBirth {
        image,
        file: file_slot,
        transient_pressure: false,
    })
}

/// Why one observed New candidate retained S1. Keep the paid association
/// finite; format the disclosure only after registration ownership ends.
#[derive(Clone, Copy)]
pub(super) enum BirthRefusal {
    NoAdmission,
    Claim(Option<AttestationRefusal>),
    Unbound,
    AdmissionMismatch,
    Resource,
    Registration(crate::discovery::caller_registry::instance_input::JointReceiptInstallRefusal),
    Candidate,
    Native(crate::attach::BirthObservationRefusal),
    OriginalMismatch,
    Install(crate::discovery::caller_registry::instance_input::JointReceiptInstallRefusal),
    SegmentUnresumable,
    /// A segment-doomed birth while the adapter withholds its
    /// successor: the previous successor died without a validated
    /// birth, so the next one waits its backoff.
    SuccessorBackoff,
    StuckBarred,
    SessionUnhealthy,
    /// The binding's first call in the batch is its dead
    /// predecessor's (it ran before the batch's quarantine-end proof).
    PredecessorFirst,
}

impl BirthRefusal {
    /// Only capacity-class refusals that installed no grant and
    /// consumed no birth witness are transient: the registration
    /// reservation and the retained-birth slot both refuse before
    /// the original New moves into native observation, so a
    /// re-offered birth is the first one that can reach the seal.
    pub(super) fn transient(self) -> bool {
        use crate::discovery::caller_registry::instance_input::JointReceiptInstallRefusal as R;
        matches!(
            self,
            Self::Resource | Self::Registration(R::Capacity | R::Storage)
        )
    }

    pub(super) fn deferred_reason(self) -> String {
        match self {
            Self::Resource => "joint_birth_deferred_resource_capacity".into(),
            Self::Registration(refusal) => {
                format!("joint_birth_deferred_registration_{refusal:?}")
            }
            Self::Native(reason) => format!("joint_birth_deferred_native_{reason:?}"),
            _ => self.reason(),
        }
    }

    pub(super) fn reason(self) -> String {
        match self {
            Self::NoAdmission => "joint_birth_no_admission".into(),
            Self::Claim(Some(refusal)) => format!("joint_birth_claim_{refusal:?}"),
            Self::Claim(None) => "joint_birth_claim_missing".into(),
            Self::Unbound => "joint_birth_unbound".into(),
            Self::AdmissionMismatch => "joint_birth_admission_mismatch".into(),
            Self::Resource => "semantic_resource_capacity".into(),
            Self::Registration(refusal) => format!("joint_birth_registration_{refusal:?}"),
            Self::Candidate => "joint_birth_candidate_missing".into(),
            Self::Native(reason) => format!("joint_birth_native_{reason:?}"),
            Self::OriginalMismatch => "joint_birth_original_mismatch".into(),
            Self::Install(refusal) => format!("joint_birth_install_{refusal:?}"),
            Self::SegmentUnresumable => "joint_birth_install_segment_unresumable".into(),
            Self::SuccessorBackoff => "joint_birth_install_successor_backoff".into(),
            // Same strings as the post-install arm refusals they
            // mirror: early or late, the gap names one blocker.
            Self::StuckBarred => "joint_birth_reseed_stuck_barred".into(),
            Self::SessionUnhealthy => "joint_birth_reseed_session_unhealthy".into(),
            Self::PredecessorFirst => "joint_birth_predecessor_first".into(),
        }
    }
}

pub(super) fn disclose_s1_birth_refusal(
    registry: &mut CallerRegistry,
    caller: Option<CallerId>,
    pid: Option<u32>,
    reason: String,
) {
    registry.record_gap(RegistryGap {
        caller,
        module: None,
        pid,
        subject: crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT.into(),
        reason,
        budget: None,
        units: None,
    });
}

/// A transiently refused birth disclosed as a delay, not a
/// permanent refusal: if the re-offered birth later installs,
/// this counted row is the exact record of the late start.
pub(super) fn disclose_s1_birth_deferred(
    registry: &mut CallerRegistry,
    caller: Option<CallerId>,
    pid: Option<u32>,
    reason: String,
) {
    registry.record_gap(RegistryGap {
        caller,
        module: None,
        pid,
        subject: crate::inventory_present::JOINT_BIRTH_DEFERRED_SUBJECT.into(),
        reason,
        budget: None,
        units: None,
    });
}

#[cfg_attr(not(test), allow(dead_code))] // Staged ports; no Joint lane uses them yet.
impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Diagnostic-only birth funnel for the stop disclosure.
    pub(crate) fn joint_birth_funnel(&self) -> &JointBirthFunnel {
        &self.joint_births.joint_birth_funnel
    }

    /// Diagnostic-only installed births for the stop disclosure.
    pub(crate) fn joint_births_installed(&self) -> u64 {
        self.joint_births.joint_births_installed
    }
}
