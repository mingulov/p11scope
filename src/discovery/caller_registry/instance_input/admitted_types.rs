//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::*;

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct InstanceKey {
    pub(super) domain: NativeDomainId,
    pub(super) image: ImageIdentity,
    pub(super) router: InstanceId,
    pub(super) module: ModuleKey,
}

impl Hash for InstanceKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.domain.hash(state);
        self.image.task_cookie.hash(state);
        self.image.exec_id.hash(state);
        self.router.hash(state);
        self.module.hash(state);
    }
}

#[cfg(test)]
impl InstanceKey {
    /// Tests-only reference key (N1): production keys come only
    /// from admission.
    pub(crate) fn scripted(
        domain: NativeDomainId,
        image: ImageIdentity,
        router: InstanceId,
        module: ModuleKey,
    ) -> Self {
        Self {
            domain,
            image,
            router,
            module,
        }
    }
}

#[cfg(test)]
impl AdmittedInstance {
    /// Tests-only reference registration (N1): a current,
    /// boundary-free registration for feed-selection tests.
    pub(crate) fn scripted(key: InstanceKey, caller: CallerId) -> Self {
        Self {
            key,
            caller,
            observed_ns: 0,
            boundary: None,
        }
    }

    /// Tests-only stamped registration (N1): like [`Self::scripted`]
    /// but observed at `observed_ns`, for ordering pins.
    pub(crate) fn scripted_at(key: InstanceKey, caller: CallerId, observed_ns: u64) -> Self {
        Self {
            key,
            caller,
            observed_ns,
            boundary: None,
        }
    }
}

#[cfg(test)]
impl AdmittedInstanceCall {
    #[cfg(test)]
    pub(crate) fn instance_key_for_test(&self) -> InstanceKey {
        self.key.clone()
    }

    /// Tests-only reference call (N1): a current-continuity call at
    /// `ordinal` carrying `facts`, for guarded-path tests.
    pub(crate) fn scripted(
        key: InstanceKey,
        caller: CallerId,
        ordinal: u64,
        facts: SemanticCall,
    ) -> Self {
        let position = SemanticPosition {
            domain: key.domain,
            ordinal,
        };
        Self {
            key,
            caller,
            position,
            facts,
            permission: ReductionPermission::CurrentContinuity,
            journal_invocation: None,
            object: None,
            joint_resource: None,
            collected_origin: None,
            plain_s1: None,
            details_lost: None,
            mechanism_hidden: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_hidden_mechanism_for_test(mut self) -> Self {
        self.mechanism_hidden = true;
        self
    }

    /// Tests-only inconsistency: move the admission's H0 ordinal away
    /// from its collected-origin position, so predicates requiring the
    /// two to agree can be exercised.
    pub(crate) fn misalign_h0_ordinal_for_test(&mut self) {
        self.position.ordinal = self.position.ordinal.saturating_add(1);
    }
}

impl fmt::Debug for InstanceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InstanceKey(<private>)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct RegistryInstanceId(pub(super) u32);

/// Read-only target from an actual registered Joint feed. Only registry
/// iteration constructs it; copied numeric IDs cannot install a receipt.
#[derive(Clone, Copy)]
pub(crate) struct JointFeedTarget {
    pub(super) id: RegistryInstanceId,
    pub(super) caller: CallerId,
    pub(super) bootstrap: crate::semantics_objects::journal::BootstrapReceipt,
}
impl JointFeedTarget {
    pub(crate) fn id(&self) -> RegistryInstanceId {
        self.id
    }
    pub(crate) fn caller(&self) -> CallerId {
        self.caller
    }
    pub(crate) fn bootstrap(&self) -> &crate::semantics_objects::journal::BootstrapReceipt {
        &self.bootstrap
    }
}

impl RegistryInstanceId {
    /// The raw registry instance number (H9 key-row attribution).
    #[cfg(test)]
    pub(crate) const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    pub(crate) fn label(self) -> String {
        format!("i{}", self.0)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct SemanticPosition {
    pub(super) domain: NativeDomainId,
    pub(super) ordinal: u64,
}

impl fmt::Debug for SemanticPosition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SemanticPosition(<private>)")
    }
}

#[derive(Debug)]
pub(crate) struct AdmittedInstance {
    pub(super) key: InstanceKey,
    pub(super) caller: CallerId,
    pub(super) observed_ns: u64,
    pub(super) boundary: Option<SemanticPosition>,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum ReductionPermission {
    CurrentContinuity,
    HistoricalOnly(InstanceReason),
}

/// Original physical API invocation, retained privately before S1 drops
/// the raw thread and duration. It carries no continuity authority.
#[derive(Clone, Copy)]
pub(super) struct JournalInvocationIdentity {
    pid_tgid: u64,
    entry_ns: u64,
    return_ns: u64,
    slot: u32,
}

impl JournalInvocationIdentity {
    pub(super) fn from_event(event: &p11scope_ebpf_common::Event) -> Option<Self> {
        // The producer saturates its duration subtraction. Zero duration
        // cannot distinguish an actual zero interval from saturation.
        if event.duration_ns == 0 || event.pid_tgid as u32 == 0 || event.pid_tgid >> 32 == 0 {
            return None;
        }
        Some(Self {
            pid_tgid: event.pid_tgid,
            entry_ns: event.ts_ns.checked_sub(event.duration_ns)?,
            return_ns: event.ts_ns,
            slot: event.slot,
        })
    }
}

/// Why the claim step routed one observed admission to plain S1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PlainS1Cause {
    /// A void recorded wiping the exact H8 original before the claim.
    Voided,
    /// The exact H8 original is gone with no recorded void wipe (an
    /// image taint removed it, or the journal stopped).
    Unretained,
    /// The invocation is still retained, or the admission cannot name a
    /// consistent original (a replay, a duplicate, a tainted row or a
    /// foreign origin).
    Unclaimable,
    /// The call's own claim sits on a dead predecessor of its binding
    /// while a later incarnation is live: it executed before the
    /// binding's quarantine-end proof, so the successor never owns it.
    Predecessor,
    /// The call is the predecessor's, but the strict sole-claim
    /// retirement refused (its dead claim was pruned, or never singled
    /// it out): the exact original was released instead, so no
    /// successor seal waits on it.
    PredecessorOrphan,
}

impl PlainS1Cause {
    /// Stable gap reason for one call retained as plain S1.
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::Voided => "joint_void_stashed_claim_history_loss",
            Self::Unretained => "joint_unretained_claim_history_loss",
            Self::Unclaimable => "joint_unclaimable_claim_history_loss",
            Self::Predecessor => "joint_predecessor_claim_history_loss",
            Self::PredecessorOrphan => "joint_predecessor_orphan_claim_history_loss",
        }
    }
}

impl fmt::Debug for AdmittedInstanceCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Presence only: raw tail words never render.
        f.debug_struct("AdmittedInstanceCall")
            .field("key", &self.key)
            .field("caller", &self.caller)
            .field("position", &self.position)
            .field("facts", &self.facts)
            .field("permission", &self.permission)
            .field("object", &self.object.is_some())
            .finish()
    }
}

impl AdmittedInstanceCall {
    /// Borrow the provider identity already proved by this exact admission.
    pub(crate) fn provider_module(&self) -> &ModuleKey {
        &self.key.module
    }

    /// Nested allocations owned by the original admission, beyond its inline
    /// Vec entry. Shared pins/origins add no copied allocation here.
    pub(crate) fn owned_storage_bytes(&self) -> Option<usize> {
        let module = match &self.key.module {
            ModuleKey::Physical { sha256, .. } => sha256.as_ref().map_or(0, String::capacity),
            ModuleKey::Unidentified { path } => path.capacity(),
        };
        [module, self.facts.function.capacity()]
            .into_iter()
            .try_fold(0usize, |bytes, capacity| {
                bytes.checked_add(capacity)?.checked_add(if capacity == 0 {
                    0
                } else {
                    crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING
                })
            })
    }

    /// Journal domain binding (H8): the admitted call's exact native
    /// domain, image, router and caller for sealed incarnation minting.
    /// Only the journal child reads this; the values feed private model
    /// keys and never render.
    pub(crate) fn journal_binding(
        &self,
    ) -> (
        crate::attach::capture::NativeDomainId,
        p11scope_ebpf_common::ImageIdentity,
        crate::discovery::instances::InstanceId,
        crate::discovery::caller_registry::CallerId,
    ) {
        (
            self.key.domain,
            self.key.image,
            self.key.router,
            self.caller,
        )
    }

    /// H9 joint staging: the S1 payload this admission proved, for
    /// ordered replay after the seal settles its call. Only the H9
    /// feed child reads this; the payload is never modified.
    pub(crate) fn s1_facts(&self) -> &SemanticCall {
        &self.facts
    }

    /// H9 joint staging: the H0 ordinal positioning this admission,
    /// for replay-order and fallback-coverage checks. Only the H9
    /// feed child reads this.
    pub(crate) fn h0_ordinal(&self) -> u64 {
        self.position.ordinal
    }

    pub(crate) fn collected_origin(
        &self,
    ) -> Option<crate::semantics_objects::journal::joint_driver::CollectedCallOrigin> {
        self.collected_origin
    }

    pub(crate) fn joint_resource_origin(&self) -> Option<&JointResourceOrigin> {
        self.joint_resource.as_ref()
    }

    /// Whether this admission reduces as plain S1 because its retained
    /// H8 original could not be certified at the claim step.
    pub(crate) fn plain_s1(&self) -> bool {
        self.plain_s1.is_some()
    }

    /// Why this admission reduces as plain S1, when it does.
    pub(crate) fn plain_s1_cause(&self) -> Option<PlainS1Cause> {
        self.plain_s1
    }

    /// Route this uncertifiable admission to plain S1. Set by the claim
    /// step, or by the staging step for a predecessor-claimed original
    /// (whose own claim the adapter accounts first); no other path may
    /// clear a Joint evidence claim.
    pub(crate) fn retain_as_plain_s1(&mut self, cause: PlainS1Cause) {
        debug_assert!(
            self.plain_s1.is_none(),
            "one admission is retained as plain S1 once"
        );
        self.plain_s1 = Some(cause);
    }

    /// This call will have no key details, because of `why`. An earlier
    /// cause stays, so the call is counted once
    /// ([`CallerRegistry::count_lost_calls`]); one that was retained as
    /// plain S1 has a row of its own.
    pub(crate) fn lose_details(&mut self, why: CallLoss) {
        if self.plain_s1.is_none() {
            self.details_lost.get_or_insert(why);
        }
    }

    /// Journal per-call authority (H8): this admitted call's
    /// attribution shape for staged-BEGIN matching. `None` when the
    /// call cannot name its instance (unattributable) or names no
    /// catalog function: such admissions bind the key but authorize no
    /// staged call. Only the journal child reads this.
    pub(crate) fn journal_call_fingerprint(
        &self,
    ) -> Option<crate::semantics_objects::journal::CallFingerprint> {
        use crate::semantics_objects::journal::CallFingerprint;
        if !self.facts.attributable {
            return None;
        }
        let function = crate::kinds::function_id(&self.facts.function)?;
        let invocation = self.journal_invocation?;
        Some(CallFingerprint {
            image: (self.key.image.task_cookie, self.key.image.exec_id),
            function,
            pid_tgid: invocation.pid_tgid,
            entry_ns: invocation.entry_ns,
            slot: invocation.slot,
            session: self.facts.session,
            mechanism: self.facts.mechanism,
            capture: self.facts.capture,
            slot_id: self.facts.slot_id,
            flags: self.facts.flags,
            user_type: self.facts.user_type,
        })
    }
    pub(crate) fn journal_return_ns(&self) -> Option<u64> {
        self.journal_invocation
            .map(|invocation| invocation.return_ns)
    }
}
