//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::*;

impl fmt::Debug for InstanceScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InstanceScope(<private>)")
    }
}
impl InstanceScope {
    pub(super) fn domain(&self) -> NativeDomainId {
        match self {
            Self::Domain(d) | Self::Image(d, _) | Self::Module(d, _, _) => *d,
            Self::Exact(k) => k.domain,
        }
    }
}

#[derive(Debug)]
pub(crate) struct InstanceSemanticLoss {
    pub(super) scope: InstanceScope,
    pub(super) position: Option<SemanticPosition>,
    pub(super) reason: InstanceReason,
}

pub(super) enum RetirementScope {
    // Only the tests' reference feed retires a whole domain or image.
    #[cfg_attr(not(test), expect(dead_code, reason = "only the tests build it"))]
    Domain(NativeDomainId),
    // As above.
    #[cfg_attr(not(test), expect(dead_code, reason = "only the tests build it"))]
    Image(NativeDomainId, ImageIdentity),
    Exact(InstanceKey),
    Task(NativeDomainId, u64),
}

impl fmt::Debug for RetirementScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RetirementScope(<private>)")
    }
}
impl RetirementScope {
    pub(super) fn domain(&self) -> NativeDomainId {
        match self {
            Self::Domain(d) | Self::Image(d, _) | Self::Task(d, _) => *d,
            Self::Exact(k) => k.domain,
        }
    }
}

#[derive(Debug)]
pub(crate) struct InstanceRetirement {
    pub(super) scope: RetirementScope,
    pub(super) position: SemanticPosition,
    pub(super) reason: InstanceReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InstanceLifecycle {
    Observed,
    Uncertain,
    Retired,
}

impl InstanceLifecycle {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::Uncertain => "uncertain",
            Self::Retired => "retired",
        }
    }
}

#[derive(Debug)]
pub(crate) struct InstanceRecord {
    pub(crate) id: RegistryInstanceId,
    pub(super) key: InstanceKey,
    pub(crate) caller: CallerId,
    pub(crate) module: ModuleId,
    pub(crate) state: InstanceLifecycle,
    pub(crate) reason: Option<InstanceReason>,
    pub(crate) first_seen_ns: u64,
    pub(crate) last_seen_ns: u64,
}

impl InstanceRecord {
    /// Whether a new birth proof may start this instance's key history
    /// again. After a loss the record stays uncertain until the first call
    /// past the loss is applied; the proof is offered with that very call,
    /// so waiting for it would leave the call without its key.
    pub(super) fn may_be_proved_again(&self) -> bool {
        match self.state {
            InstanceLifecycle::Observed => true,
            InstanceLifecycle::Uncertain => self.reason == Some(InstanceReason::SemanticLoss),
            InstanceLifecycle::Retired => false,
        }
    }
}

#[derive(Debug)]
pub(crate) struct InstanceSemanticRecord {
    pub(crate) id: RegistryInstanceId,
    pub(crate) caller: CallerId,
    pub(crate) module: ModuleId,
    pub(crate) api_returns: Option<u64>,
    pub(crate) saturated: bool,
    pub(crate) historical_only_returns: u64,
    pub(super) boundary: Option<u64>,
    pub(super) last_reduced: Option<u64>,
    pub(crate) reasons: BTreeSet<InstanceReason>,
    pub(crate) lossy: bool,
    pub(crate) semantics: Option<EdgeSemantics>,
    pub(super) authority_exhausted: bool,
    /// The instance's H9 feed, selected at registration from an
    /// installed Joint receipt (S1Only without one). An untouched
    /// never-Joint feed (no call yet) may still select Joint once on a
    /// later birth's valid grant; every other feed keeps its mode.
    pub(crate) feed: JointStaging,
}

/// One instance row plus its semantic row, removed for the departed
/// fold (see [`CallerRegistry::take_instance_for_fold`]).
pub(crate) struct TakenInstance {
    pub(crate) record: InstanceRecord,
    pub(crate) semantic: Option<InstanceSemanticRecord>,
    pub(crate) settled_live: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub(super) enum NegativeKind {
    Domain,
    Task,
    Image,
    Module,
    Exact,
}

/// Index key for retained negatives: the scope fields a negative's
/// kind actually matches on, with every non-scope field zeroed
/// (mirrors construction: [`compact_negative`] and the Task builder
/// leave non-scope fields zero). Two records share a key exactly
/// when one query probes both; [`same_scope`] dedup keeps full
/// fields, so odd-filed records (tests only) share a key but keep
/// their rows — the index maps each key to ALL its positions.
///
/// [`compact_negative`]: crate::discovery::caller_registry::CallerRegistry::compact_negative
/// [`same_scope`]: NegativeRecord::same_scope
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct NegativeScope {
    domain: NativeDomainId,
    kind: NegativeKind,
    cookie: u64,
    exec: u64,
    router: u64,
    module: ModuleId,
}

impl NegativeScope {
    /// Scope key over raw parts: the probe for one kind, with
    /// non-scope fields zeroed exactly as construction zeroes
    /// them. Queries pass the queried parts; retained records
    /// pass their filed parts (see [`NegativeRecord::scope_key`]).
    pub(super) fn probe(
        kind: NegativeKind,
        domain: NativeDomainId,
        cookie: u64,
        exec: u64,
        router: u64,
        module: ModuleId,
    ) -> Self {
        let (cookie, exec, router, module) = match kind {
            NegativeKind::Domain => (0, 0, 0, ModuleId(0)),
            NegativeKind::Task => (cookie, 0, 0, ModuleId(0)),
            NegativeKind::Image => (cookie, exec, 0, ModuleId(0)),
            NegativeKind::Module => (cookie, exec, 0, module),
            NegativeKind::Exact => (cookie, exec, router, module),
        };
        Self {
            domain,
            kind,
            cookie,
            exec,
            router,
            module,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct NegativeRecord {
    pub(super) domain: NativeDomainId,
    pub(super) cookie: u64,
    pub(super) exec: u64,
    pub(super) router: u64,
    pub(super) module: ModuleId,
    pub(super) barrier: u64,
    pub(super) reasons: u32,
    pub(super) kind: NegativeKind,
    pub(super) retirement: Option<InstanceReason>,
    pub(super) authority_exhausted: bool,
}

impl fmt::Debug for NegativeRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NegativeRecord")
            .field("scope", &"<private>")
            .field("reason_count", &self.reasons.count_ones())
            .field(
                "permanent",
                &(self.retirement.is_some() || self.authority_exhausted),
            )
            .finish_non_exhaustive()
    }
}
impl NegativeRecord {
    pub(super) fn domain(domain: NativeDomainId) -> Self {
        Self {
            domain,
            cookie: 0,
            exec: 0,
            router: 0,
            module: ModuleId(0),
            barrier: 0,
            reasons: 0,
            kind: NegativeKind::Domain,
            retirement: None,
            authority_exhausted: false,
        }
    }
    pub(super) fn same_scope(&self, other: &Self) -> bool {
        self.domain == other.domain
            && self.kind == other.kind
            && self.cookie == other.cookie
            && self.exec == other.exec
            && self.router == other.router
            && self.module == other.module
    }

    /// This record's index key: its kind's scope parts with
    /// non-scope fields zeroed. Production builders file zeroed
    /// records, so each scope keys exactly its rows; odd-filed
    /// records (tests only) normalize onto their kind's scope
    /// and share its position list, keeping scan-identical query
    /// results (every filed field still matches what it matched).
    pub(super) fn scope_key(&self) -> NegativeScope {
        NegativeScope::probe(
            self.kind,
            self.domain,
            self.cookie,
            self.exec,
            self.router,
            self.module,
        )
    }
    pub(super) fn matches(&self, key: &InstanceKey, module: ModuleId) -> bool {
        self.matches_router_opt(key.domain, key.image, Some(key.router), module)
    }
    /// Negative scope match with an optional router: held keys match
    /// exactly, router included; a fresh key (None) shares
    /// domain/image/module scope with a globally-fresh router
    /// (router ids are never reused), so no Exact negative can name
    /// it. Single scope definition for the registration drain
    /// (Some) and the fresh-registration simulation (None).
    pub(super) fn matches_router_opt(
        &self,
        domain: NativeDomainId,
        image: ImageIdentity,
        router: Option<InstanceId>,
        module: ModuleId,
    ) -> bool {
        self.domain == domain
            && match self.kind {
                NegativeKind::Domain => true,
                NegativeKind::Task => self.cookie == image.task_cookie,
                NegativeKind::Image => {
                    self.cookie == image.task_cookie && self.exec == image.exec_id
                }
                NegativeKind::Module => {
                    self.cookie == image.task_cookie
                        && self.exec == image.exec_id
                        && self.module == module
                }
                NegativeKind::Exact => {
                    self.cookie == image.task_cookie
                        && self.exec == image.exec_id
                        && self.module == module
                        && router.is_some_and(|r| self.router == r.get())
                }
            }
    }
}

impl CallerRegistry {
    /// Negatives matching one query, in Vec-filing order. Probes
    /// the scoped index — Domain, Task, Image always; Module and
    /// Exact only when a module id is known (a module the drain
    /// has not created yet has an id no row can name: ids are
    /// never reused); Exact only when a router is known (a
    /// routerless query matches no Exact row) — then sorts the
    /// hit positions, so callers read exactly what the old full
    /// scan read: first-match cause, last-match permanent, and
    /// barrier/reasons accumulation all preserved, at five probes
    /// plus a tiny sort instead of a scan per guard evaluation.
    pub(super) fn negatives_matching(
        &self,
        domain: NativeDomainId,
        cookie: u64,
        exec: u64,
        router: Option<u64>,
        module: Option<ModuleId>,
    ) -> Vec<&NegativeRecord> {
        let mut positions: Vec<usize> = Vec::new();
        let mut probe = |kind: NegativeKind, router: u64, module: ModuleId| {
            let key = NegativeScope::probe(kind, domain, cookie, exec, router, module);
            if let Some(list) = self.instance_state.neg_by_scope.get(&key) {
                positions.extend(list.iter().copied());
            }
        };
        probe(NegativeKind::Domain, 0, ModuleId(0));
        probe(NegativeKind::Task, 0, ModuleId(0));
        probe(NegativeKind::Image, 0, ModuleId(0));
        if let Some(module) = module {
            probe(NegativeKind::Module, 0, module);
            if let Some(router) = router {
                probe(NegativeKind::Exact, router, module);
            }
        }
        positions.sort_unstable();
        positions
            .into_iter()
            .map(|pos| &self.instance_state.negatives[pos])
            .collect()
    }
}

impl InstanceReason {
    pub(super) const ALL: &'static [Self] = &[
        Self::NoCalls,
        Self::InstanceUnproven,
        Self::ProviderInstanceUnproven,
        Self::CallerUnbound,
        Self::Unauthorized,
        Self::AmbiguousDescriptor,
        Self::CountOnly,
        Self::SemanticLoss,
        Self::BeforeSemanticBoundary,
        Self::OutOfOrderReturn,
        Self::InstanceRetired,
        Self::ImageRetired,
        Self::TaskRetired,
        Self::CaptureStopped,
        Self::InstanceCapacity,
        Self::SemanticStateCapacity,
        Self::AuthorityExhausted,
        Self::NegativeStateCapacity,
        Self::SemanticResourceCapacity,
    ];
    pub(super) fn bit(self) -> u32 {
        1u32 << (self as u32)
    }
}
const _: () = assert!((InstanceReason::SemanticResourceCapacity as u32) < 32);

const _: () = assert!(std::mem::size_of::<NegativeRecord>() <= 64);
const _: () = assert!(!std::mem::needs_drop::<NegativeRecord>());

/// Candidate key form for the shared registration refusal
/// lattice: an actually staged key (negatives match exactly,
/// router included), or a hypothetical fresh key for a
/// domain/image scope whose router is globally fresh, so no Exact
/// negative can name it.
#[derive(Clone, Copy)]
pub(in crate::discovery::caller_registry) enum RegistrationKey<'a> {
    Held(&'a InstanceKey),
    Fresh {
        domain: NativeDomainId,
        image: ImageIdentity,
    },
}

/// A by-key-hit summary for the shared registration refusal
/// lattice: the held row's identity, caller, lifecycle and
/// retirement reason.
#[derive(Clone, Copy)]
pub(in crate::discovery::caller_registry) struct HeldRegistration {
    pub(super) id: RegistryInstanceId,
    pub(super) caller: CallerId,
    pub(super) lifecycle: InstanceLifecycle,
    pub(super) reason: Option<InstanceReason>,
}

/// One arm of the shared registration refusal lattice, with the
/// exact values its gap reports. Order below is drain order: the
/// lattice returns the first firing arm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::discovery::caller_registry) enum RegistrationRefusal {
    /// Unidentified module or zero task cookie.
    ProviderInstanceUnproven { module: Option<ModuleId> },
    /// Retired caller or unresolvable/unbound module edge.
    CallerUnbound { module: Option<ModuleId> },
    /// Boundary names a foreign domain.
    InstanceUnproven { module: Option<ModuleId> },
    /// Global negative-state exhaustion.
    NegativeStateCapacity { module: ModuleId },
    /// Global identity exhaustion already latched.
    IdentityExhausted { module: ModuleId },
    /// A retained permanent negative matches (last match wins).
    PermanentNegative {
        module: ModuleId,
        reason: InstanceReason,
    },
    /// A held row's caller differs.
    HeldCallerMismatch { module: ModuleId },
    /// A held row already retired.
    HeldRetired {
        module: ModuleId,
        reason: InstanceReason,
    },
    /// The record table is full.
    InstanceCapacity {
        module: ModuleId,
        limit: usize,
        requested: usize,
    },
    /// Minting would overflow the id space; the drain latches
    /// global identity exhaustion and invalidates all rows.
    NextIdOverflow { module: ModuleId },
}

/// Outcome of the shared registration refusal lattice: accept a
/// new key, update a held key, or refuse. The accumulated
/// boundary/reasons ride the accepting outcomes into the drain.
pub(in crate::discovery::caller_registry) enum RegistrationOutcome {
    Accept {
        module: ModuleId,
        boundary: Option<u64>,
        reasons: u32,
        next: u32,
    },
    Update {
        id: RegistryInstanceId,
        module: ModuleId,
        boundary: Option<u64>,
        reasons: u32,
    },
    Refuse(RegistrationRefusal),
}

/// Bounded capture-owned H9 evidence folded from departed feeds: the
/// finite unattributed counters and the final authority latches of
/// every feed the departed-caller fold removed. The live-feed census
/// (`joint_feeds`, the `stagings` array) drops the folded feed, but
/// its counts and its ended-segment authority survive here, so
/// proved rows keep their status and named loss counts are never
/// erased by a retirement. Fixed size: seven counters, four flags.
#[derive(Debug, Default)]
pub(crate) struct FoldedJointEvidence {
    pre_attach_direct: u64,
    history_disposed: u64,
    degraded_loss_direct: u64,
    watchdog_unsealed: u64,
    unsealable_direct: u64,
    fallback_replayed: u64,
    degraded_fallback_direct: u64,
    pub(super) lost: bool,
    pub(super) fallback: bool,
    joint_history: bool,
}

#[cfg(test)]
impl crate::discovery::caller_registry::CallerRegistry {
    /// A program that lost records and is gone.
    pub(crate) fn lose_a_departed_program_for_test(&mut self) {
        self.instance_state.folded_joint.lost = true;
    }
}

impl FoldedJointEvidence {
    /// Fold one departing feed's finite counters and final authority.
    /// Called after any retirement-time disposal, so counts disposed
    /// as part of the retirement are carried too.
    pub(super) fn fold_feed(&mut self, feed: &crate::semantics_key_use::JointStaging) {
        use crate::semantics_key_use::FeedMode;
        self.pre_attach_direct = self
            .pre_attach_direct
            .saturating_add(feed.pre_attach_direct());
        self.history_disposed = self
            .history_disposed
            .saturating_add(feed.history_disposed());
        self.degraded_loss_direct = self
            .degraded_loss_direct
            .saturating_add(feed.degraded_loss_direct());
        self.watchdog_unsealed = self
            .watchdog_unsealed
            .saturating_add(feed.watchdog_unsealed());
        self.unsealable_direct = self
            .unsealable_direct
            .saturating_add(feed.unsealable_direct());
        self.fallback_replayed = self
            .fallback_replayed
            .saturating_add(feed.fallback_replayed());
        self.degraded_fallback_direct = self
            .degraded_fallback_direct
            .saturating_add(feed.degraded_fallback_direct());
        self.lost = self.lost
            || feed.degraded_loss()
            || feed.watchdog_tripped()
            || feed.history_disposed_since_resume() > 0;
        self.fallback = self.fallback || feed.fell_back();
        self.joint_history = self.joint_history || feed.mode() == FeedMode::Joint;
    }

    /// The folded counters as named unattributed rows, in the frozen
    /// publication order, with the same reason mapping as the live
    /// feed projection. Zero reasons are omitted by the caller.
    pub(crate) fn rows(&self) -> [(&'static str, u64); 5] {
        [
            ("started_before_attach", self.pre_attach_direct),
            (
                "record_lost",
                self.history_disposed
                    .saturating_add(self.degraded_loss_direct),
            ),
            ("watchdog_no_progress", self.watchdog_unsealed),
            ("unmodelled_call_shape", self.unsealable_direct),
            (
                "proof_refused_fallback",
                self.fallback_replayed
                    .saturating_add(self.degraded_fallback_direct),
            ),
        ]
    }

    /// Whether any folded feed ended in real loss.
    pub(crate) fn lost(&self) -> bool {
        self.lost
    }

    /// Whether any folded feed ended in proof-only refusal.
    pub(crate) fn fell_back(&self) -> bool {
        self.fallback
    }

    /// Whether any folded feed was Joint: per-key tracking started
    /// and delivered there, so surviving rows are history, never a
    /// bootstrap that never started.
    pub(crate) fn joint_history(&self) -> bool {
        self.joint_history
    }
}
