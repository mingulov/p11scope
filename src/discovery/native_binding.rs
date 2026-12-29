//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Native caller binding (Task 6 C4, plan §3.3): conservative, exact or
//! nothing.
//!
//! A `CALLER_USE` witness row names a domain-tagged task cookie `C`, the
//! image's exec sequence `E`, the host tgid `T`, the attach object, and the
//! first association instant `t0`. The row binds to the caller adapter's
//! incarnation `X` only when every rule below holds; otherwise it stays an
//! [`UnboundReason`]-tagged unbound witness (module-level positive use with a
//! named gap), never merged by pid.
//!
//! 1. `X` was the live incarnation for `T` when the row was read, and a
//!    cookie query through `X`'s retained pidfd (live before and after the
//!    lookup) answered.
//! 2. That query answered `C` in the row's own domain. Cookies are lifetime
//!    tickets of one leader task inside one loaded object, never reused
//!    there; [`DomainCookie`] equality includes the domain, so equal ticket
//!    values from two domains never compare equal.
//! 3. `X.first_seen_ns <= t0`, or the row predates the admission inside
//!    a provably clean window (late binding): exec coverage was already
//!    active at `t0`, and no exec of `T` or lost lifecycle evidence is
//!    recorded at or after `t0`. Rules 3-5 compare BPF hook stamps with
//!    admission stamps, so a first live binding requires a comparable
//!    clock pair and otherwise fails closed as
//!    [`UnboundReason::ClocksIncomparable`]. The live cookie match
//!    (rules 1+2) plus
//!    the post-admission horizons (rule 4) then prove the row is this
//!    incarnation's image: the same task held the same image from the
//!    row to the sighting, so no pre-admission exec could have swapped
//!    it. Anything unprovable stays [`UnboundReason::BeforeAdmission`].
//! 4. No exec record for `T` was seen between `X`'s admission and `t0`, nor before the
//!    program that `X` names was read, and no
//!    lifecycle evidence was lost at or after the admission. The decision waits until
//!    both a complete lifecycle drain and a readable health read started
//!    after the row was read: an exec that preceded the row's insertion was
//!    submitted (or counted lost) before the row existed, so both horizons
//!    cover it. "After" is decided on the facade's CLOCK_MONOTONIC stamps
//!    (`WitnessBatch::rows_read_ns`, `DiscoveryBatch::started_ns`,
//!    `WitnessBatch::health_read_ns`), strictly, never on call order: a
//!    batch staged late or out of order covers only reads it followed. A
//!    drain that ended at a busy ring head (`head_pending`) covers nothing.
//!    A row sighted late (after its read, by a re-sight pass) waits for
//!    horizons past its query's completion instead: only a drain that
//!    started after the query could have delivered an exec the query's
//!    answer already reflects.
//!
//!    Exec records exist only from the domain's exec coverage start
//!    ([`ExecCoverage`], stamped after its roots attached). An incarnation
//!    admitted before that instant could have exec'd unrecorded in between,
//!    so it is eligible only after a scan pass that started at or after the
//!    coverage start revalidated it (same pin, start time and exe identity;
//!    [`NativeBinder::note_revalidation`]). Its rows wait for that pass and
//!    are [`UnboundReason::ExecCoverageGap`] when it fails, retired the
//!    incarnation, or never came. Named boundary: a re-exec of the same
//!    binary before the coverage start keeps every identity the pass
//!    compares, so it stays the same incarnation (as the scan lane already
//!    treats it); execs after the coverage start still split by exec ID.
//! 5. No later exec sequence than `E` was seen for `C`, and `X` is bound to
//!    no other image. (Earlier sequences under `C` are earlier images of the
//!    same task; they cannot be `X`'s image once rules 3 and 4 hold.)
//!
//! A row with no live answer (no live incarnation held `T` when it was
//! read, or the pin died during the query) may still bind through the
//! retained scan-time identity, and only then: exactly one retained
//! incarnation held `T` when the row was read, with a proven start time
//! and exe identity; `t0` falls inside its monotonic lifetime (admitted
//! at or before `t0`, and strictly before the observed exit when
//! retired); and no exec, recorded PID reuse, lost lifecycle evidence,
//! or competing image is recorded at or after its admission. The
//! fallback runs under PID scope only: the kernel binds PID-scope entry
//! probes to the original task, so a row recorded while the original
//! task lived is still its use even if the pid is reused later. The
//! holder count is
//! evaluated once, when the row is read: a second holder admitted fresh
//! after the noticed exit (no reuse recorded) does not void the
//! binding, while a reuse recorded at or after the admission voids it
//! (the turnover window is ambiguous). The exec, reuse, loss, coverage,
//! and competing-image checks run at decision time under the same
//! horizons; anything else keeps its [`UnboundReason::NoLiveCaller`] or
//! [`UnboundReason::CallerExited`] gap, never a merge by pid.
//!
//! Every domain is settled on its own: lifecycle quanta carry the domain
//! the facade drained them from, and `finish` names one domain.
//!
//! A binding is exact for the image `(D, C, E)` and is cached: later rows of
//! that image bind to the same incarnation even after it retired (a row read
//! after exit is still use).
//!
//! A row whose cookie query through `X`'s pidfd answers `C` while `X` is
//! bound to `(C, E')` with `E > E'`, or to another cookie of the same domain,
//! proves `X`'s image ended (a leader exec advances `E` under one ticket; a
//! nonleader exec replaces the leader task under the held pidfd). That is an
//! [`ExecTransition`]: the coordinator retires `X` and mints its successor.
//! The proving row itself is unbound until its successor is admitted.
//!
//! Every row that is decided without a program is decided once more when its
//! process has a caller that it was not compared with (`binder_ask_again`).
//!
//! What this does not claim: the `ImageGuard` `Exact` contract. The
//! specifically approved inventory-owner guard may check an independently
//! supplied expected binding through a fresh observation; cached binder
//! state is never currency evidence, so the mapping lane stays
//! scan-pinned until packet 2 wires preparation.

use crate::attach::capture::{
    BindingObservation, CallerImageObservation, CookieQuery, DiscoveryBatch, DomainCookie,
    ExecCoverage, InventoryCapture, NativeDomainId, RetiredCapture, RetiringCapture, WitnessBatch,
    WitnessRow,
};
use crate::discovery::caller_registry::{CallerAdapter, CallerId, CallerLifecycle, ProcessSource};
use crate::process::PidPin;
use p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::Arc;

mod metadata;
pub(crate) use metadata::{BinderMetadataImage, BinderMetadataKey};

mod binder_absorb;
mod binder_ask_again;
mod binder_coverage;
mod binder_current;
mod binder_decide;
mod binder_resight;
mod binder_retention;
mod binder_test_stage;
mod census;
mod domain;
mod lookup;
mod native_identity;
use self::binder_ask_again::{Unanswered, UnansweredRows};
pub(crate) use self::census::*;
pub(crate) use self::domain::*;
pub(crate) use self::lookup::*;
pub(crate) use self::native_identity::*;

/// Expected native image identity for one owner: the domain-tagged ticket
/// plus the full exec sequence the binder settled for one caller. This is
/// the image to check, never evidence the process still runs it: only a
/// fresh observation through the retained pin can prove currency. Equality
/// only; there is no numeric accessor, tuple conversion, `Deref`, `Display`,
/// serde form, `Default`, ordering, or production conversion from wire
/// identity.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct BoundImage {
    ticket: DomainCookie,
    full_exec_id: u64,
}

impl std::fmt::Debug for BoundImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BoundImage(<expected>)")
    }
}

impl BoundImage {
    /// The settled binder association only: the production factory below.
    fn from_settled(ticket: DomainCookie, full_exec_id: u64) -> Self {
        Self {
            ticket,
            full_exec_id,
        }
    }

    /// A scripted expected image for owner/guard tests (never a host read).
    /// Zero is unavailable, never an expected image; exec zero is valid.
    #[cfg(test)]
    pub(crate) fn scripted(domain: NativeDomainId, ticket: u64, full_exec_id: u64) -> Option<Self> {
        (ticket != 0).then(|| Self::from_settled(DomainCookie::new(domain, ticket), full_exec_id))
    }

    /// Whether this expected image belongs to `domain`: an equality
    /// coordinate, never a number.
    pub(crate) fn belongs_to(&self, domain: NativeDomainId) -> bool {
        self.ticket.domain() == domain
    }

    /// Compare a fresh observation of `original` against this expected
    /// image, passing the private fields through without returning them.
    pub(crate) fn compare_observation(
        &self,
        original: &Arc<PidPin>,
        observation: &CallerImageObservation,
    ) -> BindingObservation {
        observation.compare_binding(original, self.ticket, self.full_exec_id)
    }
}

/// The binder: per-domain state, decisions and transitions for the
/// coordinator to stage, and the census.
pub(crate) struct NativeBinder {
    limits: BinderLimits,
    domains: Vec<DomainState>,
    domain_indices: HashMap<NativeDomainId, usize>,
    decided: Vec<Decision>,
    transitions: Vec<ExecTransition>,
    census: BindingCensus,
    /// Latest recorded PID-reuse instant per tgid: reconcile retired the
    /// tracked generation while the pid named a live process. A host
    /// fact, shared by every domain like the census.
    reuse_ns: HashMap<u32, u64>,
    /// When a tgid was first observed gone, so the departed-record grace
    /// runs from the exit observation rather than from old evidence
    /// timestamps (a process older than the grace still gets its grace).
    gone_since: HashMap<u32, u64>,
    /// Whether BPF hook stamps and admission stamps share a clock. The
    /// coordinator syncs this on every staged batch and immediately
    /// when the clocks go incomparable; fail-closed false until
    /// synced. While false the retained-identity fallback stays off
    /// (its exec/loss orderings are meaningless).
    exit_clocks_comparable: bool,
    /// Qualified only on the explicit metadata opt-in, never an image grant.
    metadata_clock_qualified: bool,
    #[cfg(test)]
    current_binding_clock: Option<fn() -> Option<u64>>,
    /// Pending rows examined by retired-caller releases (test count).
    #[cfg(test)]
    release_pending_visits: u64,
    /// Cookie sequences examined by retired-caller releases (test count).
    #[cfg(test)]
    release_cookie_visits: u64,
    /// Cookie sequences cleared by caller folds (test count).
    #[cfg(test)]
    fold_sequence_visits: u64,
    /// Scripted re-sight completion stamps (tests only): production
    /// stamps the pass with the monotonic clock after its queries.
    #[cfg(test)]
    resight_clock: Option<fn() -> Option<u64>>,
}

impl NativeBinder {
    pub(crate) fn new(limits: BinderLimits) -> Self {
        Self {
            limits,
            domains: Vec::new(),
            domain_indices: HashMap::new(),
            decided: Vec::new(),
            transitions: Vec::new(),
            census: BindingCensus::default(),
            reuse_ns: HashMap::new(),
            gone_since: HashMap::new(),
            exit_clocks_comparable: false,
            metadata_clock_qualified: false,
            #[cfg(test)]
            current_binding_clock: None,
            #[cfg(test)]
            release_pending_visits: 0,
            #[cfg(test)]
            release_cookie_visits: 0,
            #[cfg(test)]
            fold_sequence_visits: 0,
            #[cfg(test)]
            resight_clock: crate::clock::posed::scene_clock(),
        }
    }

    /// Sync whether BPF hook stamps and admission stamps share a clock
    /// (the coordinator calls this on every staged batch and immediately
    /// when the clocks go incomparable, before any absorption or decision,
    /// so a decision always sees the current value — including a row read
    /// while comparable and decided after the clocks went incomparable,
    /// and a revalidation that runs before the next batch).
    pub(crate) fn set_exit_clocks_comparable(&mut self, comparable: bool) {
        self.exit_clocks_comparable = comparable;
    }

    /// One recorded PID reuse: reconcile retired the tracked generation
    /// of `tgid` at `at_ns` while the pid named a live process. The
    /// retained-identity fallback voids any holder admitted at or before
    /// it (the turnover window is ambiguous); the live path never
    /// consults this (a held pin proves its generation).
    pub(crate) fn note_pid_reuse(&mut self, tgid: u32, at_ns: u64) {
        let latest = self.reuse_ns.entry(tgid).or_insert(at_ns);
        *latest = (*latest).max(at_ns);
    }

    /// Test seam: recorded reuses held (the retained fallback consults
    /// this; production forwards PID-scope turnovers only).
    #[cfg(test)]
    pub(crate) fn reuse_len_for_test(&self) -> usize {
        self.reuse_ns.len()
    }

    /// Test seam: re-sight attempts still owed, across domains.
    #[cfg(test)]
    pub(crate) fn owed_len_for_test(&self) -> usize {
        self.domains.iter().map(|state| state.owed.len()).sum()
    }

    pub(crate) fn census(&self) -> &BindingCensus {
        &self.census
    }

    /// Every row still waiting for its decision, across domains (read
    /// order within a domain). The presentation overlay matches these
    /// against watched edges; a row's ambiguity is its presence here, not
    /// its sighting, so only the row is exposed.
    pub(crate) fn pending_rows(&self) -> impl Iterator<Item = &WitnessRow> + '_ {
        self.domains
            .iter()
            .flat_map(|state| state.pending.iter().map(|pending| &pending.row))
    }

    /// A stamped row still waits: its read finished with a usable clock,
    /// so its horizons may still arrive and it may still decide. An
    /// unstamped row (`rows_read_ns` failed) never decides before the
    /// finish flush, so it never stalls the proven-clean instant.
    pub(crate) fn has_stamped_pending(&self) -> bool {
        self.domains.iter().any(|state| {
            state
                .pending
                .iter()
                .any(|pending| pending.read_ns.is_some())
        })
    }

    /// Decisions made since the last take, in decision order.
    pub(crate) fn take_decisions(&mut self) -> Vec<Decision> {
        std::mem::take(&mut self.decided)
    }

    /// Image transitions proven since the last take.
    pub(crate) fn take_transitions(&mut self) -> Vec<ExecTransition> {
        std::mem::take(&mut self.transitions)
    }

    /// Whether the caller holds a bound image in this domain. The
    /// coordinator's exec-hook path mints only for callers that hold
    /// none: a held image means the row-proven transition path owns this
    /// caller, so the hook path stays out. Read-only: it changes no rule.
    pub(crate) fn holds_image(&self, domain: NativeDomainId, caller: CallerId) -> bool {
        self.domain_indices
            .get(&domain)
            .is_some_and(|index| self.domains[*index].callers.contains_key(&caller))
    }
}

#[cfg(test)]
#[path = "native_binding_tests.rs"]
mod tests;
