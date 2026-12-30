//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Sealed H2 consumer inputs. H3 must consume runtime proofs here; these
//! reference builders never exist in a production build.

use super::{
    BudgetRefusal, CallLoss, CallerId, CallerRegistry, MappingState, ModuleId, ModuleKey, Mutation,
    RegistryGap,
};
use crate::attach::capture::NativeDomainId;
use crate::discovery::engine::inventory_coordinator::semantics::{
    SemanticCallerBinding, module_key_names_object,
};
use crate::discovery::instances::{InstanceId, Route};
use crate::inventory_semantics::{AttestedSubset, LaneCoverage, LaneNegative};
use crate::semantic_capture::{Endpoint, InvalidationScope, RoutedCall};
use crate::semantics_edge::resources::{
    OWNED_ALLOCATION_PADDING, ResourceLease, SemanticResourceReserver,
};
use crate::semantics_edge::{EdgeSemantics, EffectOrigin, NoSink, SemanticCall};
use crate::semantics_key_use::{FeedMode, JointStaging, KeyUseTee, StagingRefusal};
use crate::semantics_objects::journal::joint_driver::{CollectedCallOrigin, JointResourceOrigin};
use p11scope_ebpf_common::object_wire::ValidatedObjectCall;
use p11scope_ebpf_common::{Event, ImageIdentity, SlotSemantics};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::hash::{BuildHasher, Hash, Hasher};

pub(crate) use self::admission_entry::*;
pub(crate) use self::admitted_types::*;
pub(crate) use self::evidence_tail::*;
pub(crate) use self::instance_retirement::*;
pub(crate) use self::instance_state::*;
pub(crate) use self::joint_feeds::{RESEED_DRAIN_PER_PASS, TICK_DRAIN_PER_PASS};
pub(crate) use self::joint_grant_storage::*;
pub(crate) use self::joint_grants::*;
pub(crate) use self::joint_registration::{ReseedCursor, ReseedWork};
use super::{ModuleLifecycle, now_ns};

owned_state! {
    /// Key-use totals reduced from delivered calls.
    pub(crate) struct JointReduceState {
        /// Capture-wide key-use reducer (guarded H9 path): once Joint
        /// accounting starts, S1Only siblings and later terminals keep
        /// contributing facts for the rest of the capture.
        joint_keyuse: crate::semantics_key_use::KeyUseReducer,
        /// Prospective-association fallback ledger (N1c): ledger-less
        /// publications charge their key-use opens here; ledger-bearing
        /// publications use the supplied shared owner. Each association
        /// returns its ticket to the owner which minted it.
        assoc_fallback: crate::semantics_objects::journal::StagingLedger,
        /// Last H8 projection retained at seal/failure delivery: capture
        /// commits from it; `None` names `bootstrap_unavailable`.
        key_projection: Option<crate::semantics_objects::ObjectProjection>,
        /// Joint calls reduced S1Only-direct for lack of H8 staging
        /// (no ledger supplied, or the shared ledger refused): S1
        /// preserved, Joint evidence absent for those calls.
        joint_direct_fallback: u64,
        /// Calls shed unrouted that hold up no key history: of a caller
        /// other than every bound one, or of one whose key history is
        /// refused. Counted as not attributed beside the key-operation rows.
        foreign_unrouted_calls: u64,
    }
}

impl JointReduceState {
    pub(crate) fn new(assoc_fallback: crate::semantics_objects::journal::StagingLedger) -> Self {
        Self {
            joint_keyuse: crate::semantics_key_use::KeyUseReducer::new(),
            assoc_fallback,
            key_projection: None,
            joint_direct_fallback: 0,
            foreign_unrouted_calls: 0,
        }
    }

    /// Calls shed unrouted that hold up no key history.
    pub(crate) fn note_foreign_unrouted_calls(&mut self, count: u64) {
        self.foreign_unrouted_calls = self.foreign_unrouted_calls.saturating_add(count);
    }

    pub(crate) fn foreign_unrouted_calls(&self) -> u64 {
        self.foreign_unrouted_calls
    }

    /// The run asked for key sizes, or did not.
    pub(crate) fn request_key_sizes(&mut self, requested: bool) {
        self.joint_keyuse.set_key_sizes(requested);
    }

    /// Key sizes were asked for, but the programs that read them failed.
    pub(crate) fn key_sizes_unavailable(&mut self) {
        self.joint_keyuse.set_key_sizes_unavailable();
    }
}

owned_state! {
    /// Grants for joint delivery, and the reseeds they still owe.
    pub(crate) struct JointGrants {
        /// Installed Joint feed receipts by instance key (guarded H9
        /// path): consumed once at registration; empty in production
        /// (no live grants), so every feed stays S1Only. Bounded by the
        /// instance limit.
        joint_grants: std::collections::HashMap<InstanceKey, PendingJointGrant>,
        /// Keys of origin-carrying grants (a subset of `joint_grants`,
        /// batch-bounded: origins enter only beside their staged row
        /// and leave at the same publish's validation). Validation and
        /// the registration plan walk this set instead of the map.
        origin_grant_keys: std::collections::HashSet<InstanceKey>,
        /// Validation epoch: incremented once per grant validation;
        /// a grant's application mark counts only when its epoch is
        /// current (stale marks read as absent without a clear walk).
        validate_epoch: u64,
        /// Pending grants by (image cookie, image exec, router) (D3):
        /// the re-offer eviction probe blocks on any mid-flight birth
        /// for the image+routers, so it probes these counts instead of
        /// scanning `joint_grants`. Maintained with the map at every
        /// insert, remove and validate-retain (which rebuilds).
        grant_by_image_router: std::collections::HashMap<(u64, u64, crate::discovery::instances::InstanceId), usize>,
        joint_grant_allocation: JointGrantTableAllocation,
        // The map and copied-key wrappers drop before retained bucket storage.
        joint_grant_storage: Option<crate::semantics_edge::resources::ResourceLease>,
        /// Images whose Joint feeds a fenced void just ended, queued for
        /// one reseed birth each: the Joint machine drains this to re-arm
        /// their router retries, so the next continued observation offers
        /// a fresh birth at/above the fence. Take-failure fallbacks
        /// queue here too (see `joint_take_reseed_spent`). Bounded;
        /// beyond the cap the feed stays S1Only with its deferred gap
        /// (no silent recovery).
        /// Each entry is a work item: the image plus its resume cursor,
        /// so the Births tail processes a bounded slice per pass and a
        /// partly processed image resumes at the front.
        joint_reseed_queue: std::collections::VecDeque<ReseedWork>,
        /// Membership mirror of the reseed queue, keyed by
        /// (task_cookie, exec_id) with the number of queued work items
        /// for that image: the queue keeps pop order while duplicate
        /// checks probe here instead of scanning the queue.
        joint_reseed_queued: std::collections::HashMap<(u64, u64), u32>,
        /// Feeds awaiting a reseed birth ([`reseed_eligible`] or
        /// [`reseed_doomed_awaiting`]), in kindling order. Maintained
        /// by [`sync_reseed_membership`] at every segment/staging
        /// transition plus a refresh on each tick-drain visit; each
        /// Births pass pops at most 64 entries, re-verifies the arms,
        /// queues one image per surviving feed, and re-queues the
        /// survivor (like the old scan, still-awaiting feeds re-offer
        /// every pass until a birth applies). FIFO order is fair
        /// round-robin: every entry reaches the front. Stale entries
        /// (retired feeds, applied births, closed arms) drop at
        /// pop-verify. `reseed_queued` dedupes membership. Replaces
        /// the per-pass registry reseed scan.
        ///
        /// [`reseed_eligible`]: crate::semantics_key_use::JointStaging::reseed_eligible
        /// [`reseed_doomed_awaiting`]: crate::semantics_key_use::JointStaging::reseed_doomed_awaiting
        /// [`sync_reseed_membership`]: CallerRegistry::sync_reseed_membership
        reseed_queue: std::collections::VecDeque<RegistryInstanceId>,
        reseed_queued: std::collections::HashSet<RegistryInstanceId>,
    }
}

impl JointGrants {
    pub(crate) fn new() -> Self {
        Self {
            joint_grants: std::collections::HashMap::new(),
            origin_grant_keys: std::collections::HashSet::new(),
            validate_epoch: 0,
            grant_by_image_router: std::collections::HashMap::new(),
            joint_grant_allocation: JointGrantTableAllocation::for_entries(0)
                .expect("empty grant table has no allocation"),
            joint_grant_storage: None,
            joint_reseed_queue: std::collections::VecDeque::new(),
            joint_reseed_queued: std::collections::HashMap::new(),
            reseed_queue: std::collections::VecDeque::new(),
            reseed_queued: std::collections::HashSet::new(),
        }
    }
}

pub(crate) const MAX_REGISTRY_INSTANCES: usize = 4096;
pub(crate) const MAX_INSTANCE_NEGATIVE_SCOPES: usize = 4096;

mod admission_entry;
mod admitted_types;
mod evidence_tail;
mod input_accessors;
mod instance_apply;
mod instance_fold;
mod instance_invalidate;
mod instance_retirement;
mod instance_state;
mod joint_delivery;
mod joint_feeds;
pub(crate) use self::joint_feeds::JointFeedState;
mod joint_grant_storage;
mod joint_grants;
mod joint_reduce;
mod joint_registration;
mod joint_reselect;
mod joint_staging;
mod staged_disposal;
pub(crate) use self::staged_disposal::StagedDisposalState;

#[cfg(test)]
impl JointRegistrationWindow {
    /// Tests-only empty window for cursor/guard twins that never
    /// consult registrations (peek, stage, claim cursors).
    pub(crate) fn scripted_empty() -> Self {
        Self { start: 0, end: 0 }
    }
}

#[cfg(test)]
fn moved_key_bytes(key: &InstanceKey) -> Option<usize> {
    let capacity = match &key.module {
        ModuleKey::Physical { sha256, .. } => sha256.as_ref().map_or(0, String::capacity),
        ModuleKey::Unidentified { path } => path.capacity(),
    };
    capacity.checked_add(if capacity == 0 {
        0
    } else {
        OWNED_ALLOCATION_PADDING
    })
}

#[cfg(test)]
mod joint_grant_storage_tests;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum InstanceReason {
    NoCalls,
    InstanceUnproven,
    ProviderInstanceUnproven,
    CallerUnbound,
    Unauthorized,
    AmbiguousDescriptor,
    CountOnly,
    SemanticLoss,
    BeforeSemanticBoundary,
    OutOfOrderReturn,
    InstanceRetired,
    ImageRetired,
    TaskRetired,
    CaptureStopped,
    InstanceCapacity,
    SemanticStateCapacity,
    AuthorityExhausted,
    NegativeStateCapacity,
    SemanticResourceCapacity,
}

impl InstanceReason {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::NoCalls => "no_calls",
            Self::InstanceUnproven => "instance_unproven",
            Self::ProviderInstanceUnproven => "provider_instance_unproven",
            Self::CallerUnbound => "caller_unbound",
            Self::Unauthorized => "unauthorized",
            Self::AmbiguousDescriptor => "ambiguous_descriptor",
            Self::CountOnly => "count_only",
            Self::SemanticLoss => "semantic_loss",
            Self::BeforeSemanticBoundary => "before_semantic_boundary",
            Self::OutOfOrderReturn => "out_of_order_return",
            Self::InstanceRetired => "instance_retired",
            Self::ImageRetired => "image_retired",
            Self::TaskRetired => "task_retired",
            Self::CaptureStopped => "capture_stopped",
            Self::InstanceCapacity => "instance_capacity",
            Self::SemanticStateCapacity => "semantic_state_capacity",
            Self::AuthorityExhausted => "authority_exhausted",
            Self::NegativeStateCapacity => "negative_state_capacity",
            Self::SemanticResourceCapacity => "semantic_resource_capacity",
        }
    }
}

/// Clone: the H8 finalizer retains the namespace's first admitted call
/// as the seal grant's association proof (D9); the staged registry
/// mutation consumes the original. Same quantum, same genuine
/// admission; the seal only reads its binding.
#[derive(Clone)]
pub(crate) struct AdmittedInstanceCall {
    key: InstanceKey,
    caller: CallerId,
    position: SemanticPosition,
    facts: SemanticCall,
    permission: ReductionPermission,
    journal_invocation: Option<JournalInvocationIdentity>,
    /// Slice D: the private validated object tail, bound to the attested
    /// slot descriptor at admission and dropped on mismatch. H9 consumes
    /// it; no public object projection exists here.
    object: Option<ValidatedObjectCall>,
    /// Opaque bookkeeping carried from the same original END. It is never
    /// consulted to decide admission, coverage or semantic attribution.
    joint_resource: Option<JointResourceOrigin>,
    collected_origin: Option<crate::semantics_objects::journal::joint_driver::CollectedCallOrigin>,
    /// Why this admission could not be certified against its retained
    /// journal original and reduces as plain S1 (its observed return is
    /// kept) with a counted gap, never stopping the lane.
    plain_s1: Option<PlainS1Cause>,
    /// Why this call will have no key details, once that is known. The
    /// first cause stays; the call is counted under it when it is applied.
    details_lost: Option<CallLoss>,
    /// Its mechanism number was withheld; counted when it is applied.
    mechanism_hidden: bool,
}

enum InstanceScope {
    Domain(NativeDomainId),
    Image(NativeDomainId, ImageIdentity),
    Module(NativeDomainId, ImageIdentity, ModuleKey),
    Exact(InstanceKey),
}

impl CallerRegistry {
    /// Borrow one original frame result and its private work cursor. A
    /// registry ID or caller-supplied settled vector cannot construct this view.
    pub(crate) fn deliver_joint_seal(
        &mut self,
        id: RegistryInstanceId,
        batch: &mut crate::semantics_objects::journal::SealBatchDelivery<'_>,
        model: &crate::semantics_objects::ObjectSemantics,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        remaining: &mut usize,
    ) -> crate::semantics_key_use::SealBatchProgress {
        use crate::semantics_key_use::SealBatchProgress;
        let Some(record) = self.instance_state.semantics.get_mut(&id) else {
            return SealBatchProgress::Held;
        };
        if !record.feed.accepts_seal(batch.seal()) {
            return SealBatchProgress::Held;
        }
        let was_joint = record.feed.mode() == FeedMode::Joint;
        let caller = record.caller;
        // An instance whose calls were all counted without details has no
        // reducer and nothing staged, but its journal history still ends
        // here. Holding it would block the commit of every process.
        let mut unused;
        let reducer = match record.semantics.as_mut() {
            Some(reducer) => reducer,
            None if record.feed.staged_len() == 0 => {
                unused = EdgeSemantics::default();
                &mut unused
            }
            None => return SealBatchProgress::Held,
        };
        let mut outer = NoSink;
        let (outcome, refused) = record.feed.apply_seal_batch(
            batch,
            model,
            ledger,
            reducer,
            &mut self.joint_reduce.joint_keyuse,
            id,
            &mut outer,
            Some(&mut self.joint_reduce.assoc_fallback),
            remaining,
        );
        let unproved = record.feed.take_unproved();
        self.instance_state.semantic_refused =
            self.instance_state.semantic_refused.saturating_add(refused);
        if unproved != 0 {
            self.count_lost_staged_calls(id, unproved, CallLoss::ProofFailed);
        }
        // Seals consume heads and failures close segments — even a
        // Held batch may have made partial progress — so refresh
        // both Births queues however the delivery lands.
        self.note_feed_changed(id);
        // Project once for the original completed consumer, rather than
        // rebuilding the whole model projection for each budget-one effect.
        if matches!(
            outcome,
            SealBatchProgress::Complete { .. } | SealBatchProgress::Ended { .. }
        ) {
            self.after_joint_delivery(id, was_joint, model);
        }
        if matches!(outcome, SealBatchProgress::Ended { .. }) {
            use crate::semantics_objects::journal::JournalGap;
            self.record_gap(joint_ended_gap(
                caller,
                joint_seal_reason(JournalGap::ClaimUnmatched, "fallback"),
            ));
        }
        outcome
    }

    /// Legacy algorithm input only. The production dispatcher below requires
    /// the real frame's move-only bounded view and actual terminal steps.
    #[cfg(test)]
    pub(crate) fn deliver_joint_algorithm_seal_for_test(
        &mut self,
        id: RegistryInstanceId,
        seal: &crate::semantics_objects::journal::SealSuccess,
        model: &crate::semantics_objects::ObjectSemantics,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) -> crate::semantics_key_use::SealApplyOutcome {
        use crate::semantics_key_use::SealApplyOutcome;
        let Some(record) = self.instance_state.semantics.get_mut(&id) else {
            return SealApplyOutcome::Held;
        };
        if !record.feed.accepts_seal(seal) {
            return SealApplyOutcome::Held;
        }
        let was_joint = record.feed.mode() == FeedMode::Joint;
        let Some(reducer) = record.semantics.as_mut() else {
            return SealApplyOutcome::Held;
        };
        let mut outer = NoSink;
        let (outcome, refused) = record.feed.apply_seal(
            seal,
            model,
            ledger,
            reducer,
            &mut self.joint_reduce.joint_keyuse,
            id,
            &mut outer,
            Some(&mut self.joint_reduce.assoc_fallback),
        );
        self.instance_state.semantic_refused =
            self.instance_state.semantic_refused.saturating_add(refused);
        self.note_feed_changed(id);
        self.after_joint_delivery(id, was_joint, model);
        outcome
    }

    /// Deliver one H8 seal failure (guarded H9 path): loss disposal
    /// or proof-only fallback through the shared reducer, then the
    /// H8 projection is retained for capture. Same holds as seals.
    #[cfg(test)]
    pub(crate) fn deliver_joint_algorithm_failure_for_test(
        &mut self,
        id: RegistryInstanceId,
        failure: &crate::semantics_objects::journal::SealFailure,
        finalizer: &mut impl crate::semantics_objects::journal::H3EvidenceSource,
        model: &crate::semantics_objects::ObjectSemantics,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) -> crate::semantics_key_use::FailureApplyOutcome {
        use crate::semantics_key_use::FailureApplyOutcome;
        let Some(record) = self.instance_state.semantics.get_mut(&id) else {
            return FailureApplyOutcome::Ignored;
        };
        if !record.feed.accepts_failure(failure) {
            return FailureApplyOutcome::Ignored;
        }
        let was_joint = record.feed.mode() == FeedMode::Joint;
        let Some(reducer) = record.semantics.as_mut() else {
            return FailureApplyOutcome::Ignored;
        };
        let mut outer = NoSink;
        let (outcome, refused) = record.feed.apply_algorithm_failure_for_test(
            failure,
            finalizer,
            model,
            ledger,
            reducer,
            &mut self.joint_reduce.joint_keyuse,
            id,
            &mut outer,
            Some(&mut self.joint_reduce.assoc_fallback),
        );
        self.instance_state.semantic_refused =
            self.instance_state.semantic_refused.saturating_add(refused);
        self.note_feed_changed(id);
        self.after_joint_delivery(id, was_joint, model);
        // Test-only mirror of the production reseed queue: a fenced
        // void ending this feed queues one reseed birth for its
        // image, and an unfenced take-failure ending queues one
        // bounded take reseed.
        if was_joint
            && matches!(
                outcome,
                crate::semantics_key_use::FailureApplyOutcome::Degraded { .. }
                    | crate::semantics_key_use::FailureApplyOutcome::FellBack { .. }
            )
        {
            if failure.fence.is_some() {
                let image = self.instance_state.records[&id].key.image;
                if self.grants.joint_reseed_queue.len() < crate::discovery::instances::MAX_PENDING {
                    self.push_joint_reseed(image);
                }
            } else {
                let key = self.instance_state.records[&id].key.clone();
                self.maybe_queue_take_reseed(&key, key.image, failure.take_failed, false);
            }
        }
        outcome
    }
    /// Post-delivery bookkeeping: decrement the current Joint count
    /// for feeds leaving that mode, and retain delivered Joint evidence
    /// as the H8 projection for capture.
    fn after_joint_delivery(
        &mut self,
        id: RegistryInstanceId,
        was_joint: bool,
        model: &crate::semantics_objects::ObjectSemantics,
    ) {
        let now_joint = self
            .instance_state
            .semantics
            .get(&id)
            .expect("delivered record retained")
            .feed
            .mode()
            == FeedMode::Joint;
        if was_joint && !now_joint {
            self.joint_feed.feed_closed();
        }
        if was_joint {
            self.joint_reduce.key_projection = Some(model.project());
        }
    }

    /// Capture the guarded H9 section: commit from retained Joint
    /// evidence, or unavailable exactly as before without it. Without a
    /// linked journal the reason is `journal_unavailable` (OD33/R-50);
    /// `bootstrap_unavailable` keeps its 0.6.0 meaning (linked, no
    /// birth yet). Status stays unavailable either way.
    pub(crate) fn joint_observations(
        &self,
        revision: u64,
    ) -> crate::key_operation_projection::ObjectObservations {
        let linked = self.journal_linked();
        #[cfg(test)]
        self.note_instance_visits(self.instance_state.semantics.len());
        let stagings: Vec<&JointStaging> = self
            .instance_state
            .semantics
            .values()
            .map(|record| &record.feed)
            .collect();
        // Calls refused before application for an unproven or
        // unbound caller never reach a feed: count them as not
        // attributed, beside the rows of every proven caller.
        #[cfg(test)]
        self.note_instance_visits(self.instance_state.instance_calls_refused.len());
        let refused = self
            .instance_state
            .instance_calls_refused
            .values()
            .fold(0u64, |total, count| total.saturating_add(*count))
            .saturating_add(self.instance_state.folded_instance_calls_refused)
            .saturating_add(self.joint_reduce.foreign_unrouted_calls());
        let Some(projection) = self.joint_reduce.key_projection.as_ref() else {
            let mut observations = crate::key_operation_projection::ObjectObservations::unavailable(
                revision,
                if linked {
                    "bootstrap_unavailable"
                } else {
                    "journal_unavailable"
                },
            );
            // Linked, but no feed ever reached Joint (no birth
            // landed): the key calls the feeds and the refusal path
            // did see still count under their named reasons, and
            // the section is partial, never a silent unavailable
            // (observer-first Chromium on fedora).
            if linked {
                for row in crate::key_operation_projection::producer::unattributed(&stagings) {
                    observations.add_unattributed(row.reason, row.count);
                }
                for (reason, count) in self.instance_state.folded_joint.rows() {
                    observations.add_unattributed(reason, count);
                }
                self.settle_start_words(&mut observations);
                observations.add_unattributed("foreign_or_unproven_caller", refused);
                if !observations.unattributed.is_empty() {
                    // Same reason precedence as the producer: a
                    // counted loss or fallback names itself.
                    observations.status = crate::key_operation_projection::ObsStatus::Partial;
                    // Semantic loss before any delivery disposes staged
                    // history while the feed stays Joint: the disposed
                    // count since the last clean resume is itself the
                    // loss (same precedence as the producer). Folded
                    // feeds lend their final authority the same way.
                    if stagings.iter().any(|staging| {
                        staging.degraded_loss()
                            || staging.watchdog_tripped()
                            || staging.history_disposed_since_resume() > 0
                    }) || self.instance_state.folded_joint.lost
                    {
                        observations.reason = "authority_lost";
                    } else if stagings.iter().any(|staging| staging.fell_back())
                        || self.instance_state.folded_joint.fallback
                    {
                        observations.reason = "proof_refused_fallback";
                    }
                    self.name_running_call(&mut observations);
                }
            }
            return observations;
        };
        // The linkage derives from the latched flag, never a
        // literal: one commit entry for both worlds, carrying the
        // folded departed-feed evidence beside the live census.
        let mut observations =
            crate::key_operation_projection::producer::commit_with_journal_linked(
                revision,
                &stagings,
                projection,
                &self.joint_reduce.joint_keyuse,
                &self.instance_state.folded_joint,
                linked,
            );
        self.settle_start_words(&mut observations);
        observations.add_unattributed("foreign_or_unproven_caller", refused);
        self.name_running_call(&mut observations);
        observations
    }

    /// Calls lost their key details because a call was running whenever they
    /// could have been proved: say that instead of the general words, but
    /// only if every program with a loss is waiting so. A program that is gone
    /// waits no more, and its loss keeps the general words.
    fn name_running_call(
        &self,
        observations: &mut crate::key_operation_projection::ObjectObservations,
    ) {
        let state = &self.instance_state;
        let general = ["authority_lost", "proof_refused_fallback"];
        let feeds = || state.semantics.values().map(|record| &record.feed);
        if general.contains(&observations.reason)
            && !state.folded_joint.lost
            && !state.folded_joint.fallback
            && feeds().any(|feed| feed.waits_for_running_call())
            && !feeds().any(|feed| {
                !feed.waits_for_running_call()
                    && (feed.degraded_loss()
                        || feed.watchdog_tripped()
                        || feed.history_disposed_since_resume() > 0
                        || feed.fell_back())
            })
        {
            observations.reason = "call_always_running";
        }
    }

    /// Give each call without key details the word its program's start
    /// allows (see [`super::capture_start`]).
    fn settle_start_words(
        &self,
        observations: &mut crate::key_operation_projection::ObjectObservations,
    ) {
        let records = self.instance_state.semantics.values();
        let live = records.map(|record| (record.caller, record.feed.pre_attach_direct()));
        let later = self.capture_start.not_in_key_tracking(live);
        observations.rename_unattributed("started_before_attach", "not_in_key_tracking", later);
    }
}

// ---- H3 Task 3 production conversion (evidence adapter) ----
//
// The sole positive factory consumes one unique opaque `RoutedCall` into
// one move-only envelope, without cloning it or re-minting from a
// borrowed record. The thin by-value move lands in `CallEvidence`; every
// authority decision below combines the coordinator's caller binding, the
// attested subset's descriptor proof and the lane's validated coverage.
// Ordinals are H0-timeline evidence, never caller-selected authority.

/// Owned decomposed call evidence: the thin by-value move out of a unique
/// `RoutedCall`. Production builds it only by consuming the call
/// (exactly-once); tests script equivalent evidence directly.
pub(crate) struct CallEvidence {
    domain: NativeDomainId,
    image: ImageIdentity,
    token: u64,
    router: InstanceId,
    endpoint: Option<Endpoint>,
    event: Event,
    /// Slice D: the private validated object tail moved out of the owned
    /// routed call. No raw-value Debug: the redacted `Debug` below stays.
    object: Option<ValidatedObjectCall>,
    joint_resource: Option<JointResourceOrigin>,
    collected_origin: Option<crate::semantics_objects::journal::joint_driver::CollectedCallOrigin>,
}

p11scope_ebpf_common::never_implements!(
    serde::Serialize: CallEvidence, AdmittedInstanceCall, crate::semantics_edge::SemanticCall
);

impl std::fmt::Debug for CallEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CallEvidence(<private>)")
    }
}

#[cfg(test)]
pub(crate) use reference::*;

#[cfg(test)]
mod reference;

#[cfg(test)]
mod object_tail_binding_tests;

/// OD33/R-50: with no journal producer linked (the default without
/// --key-operations), no live run installs a key-operation (Joint)
/// feed. An installed birth receipt on an unlinked attachment routes
/// to S1Only (the backstop), the lane discloses once, S1 mechanisms
/// and API returns stay exact, and `object_observations` reports
/// `unavailable` with `journal_unavailable`.
#[cfg(test)]
mod journal_unavailable_tests;

#[cfg(test)]
mod joint_ending_reason_tests;

#[cfg(test)]
mod pair_uniqueness_tests;

#[cfg(test)]
mod staged_disposal_gate_tests;
