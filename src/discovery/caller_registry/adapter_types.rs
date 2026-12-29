//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry.rs

use super::*;

impl<Pin> std::ops::Deref for SharedCallerPin<Pin> {
    type Target = Pin;
    fn deref(&self) -> &Pin {
        &self.pin
    }
}

impl<Pin> SharedCallerPin<Pin> {
    pub(super) fn new<Source: ProcessSource<Pin = Pin>>(
        mut pin: Pin,
        source: &Source,
        reserve: &SemanticResourceReserver,
    ) -> Result<Self, SemanticResourceRefusal> {
        // Cover inline tracked/prepared overlap as well as both heap Arcs.
        let charge = CustodyCharge::reserve::<Pin>(reserve, 2 * std::mem::size_of::<Self>())?;
        source.install_shared_custody_charge(&mut pin, &charge);
        Ok(Self {
            pin: Arc::new(pin),
            charge,
        })
    }

    pub(super) fn share(&self) -> Self {
        Self {
            pin: Arc::clone(&self.pin),
            charge: Arc::clone(&self.charge),
        }
    }
}

pub(super) struct TrackedCaller<Pin> {
    pub(super) record: CallerRecord,
    pub(super) pin: Option<SharedCallerPin<Pin>>,
    /// The hook time of a leader exit that is not settled yet.
    pub(super) leader_exit_pending: Option<std::num::NonZeroU64>,
    /// Set when the leader thread provably lived at `record.admitted_ns` (see
    /// [`CallerAdapter::leader_alive_ns`]): how long after that instant the
    /// program file was read for the last time, `u32::MAX` when not known.
    pub(super) named_after_ns: Option<u32>,
    /// The start of the first later pass that found the pin and the image
    /// unchanged: every read of the admission ended before it.
    pub(super) rechecked_ns: Option<std::num::NonZeroU64>,
    /// The program change that began this image, when a record shows it.
    pub(super) image_began_ns: Option<std::num::NonZeroU64>,
}

/// Tracks caller incarnations: admission, exit/exec/reuse retirement with
/// retained evidence. The live incarnation per pid is unique; history is
/// never rewritten and IDs are never reused.
pub(crate) struct CallerAdapter<Source: ProcessSource> {
    pub(super) source: Source,
    pub(super) custody_reserver: SemanticResourceReserver,
    pub(super) next_id: u32,
    pub(super) incarnations: BTreeMap<u32, u32>,
    pub(super) callers: BTreeMap<CallerId, TrackedCaller<Source::Pin>>,
    pub(super) live_by_pid: BTreeMap<u32, CallerId>,
    pub(super) max_callers: usize,
    pub(super) admit_refused: u64,
    pub(super) scoped_retire_cursor: Option<u32>,
    /// A per-incarnation detection-clock read failed (F7a): the
    /// coordinator takes the gap fallback explicitly. Sticky until
    /// taken.
    pub(super) detection_clock_failed: bool,
    /// (pid, at_ns) retired for PID reuse since the last take: the pin
    /// died while the pid named a live process. The coordinator
    /// forwards these to the binder, whose retained-identity fallback
    /// voids holders admitted at or before them.
    pub(super) pid_reuses: Vec<(u32, u64)>,
    /// Retained incarnations with a leader-alive proof, by pid: the
    /// bounded lookup for kernel leader-exit stamps (never a walk of
    /// every caller). Entries leave with their record.
    pub(super) proven_by_pid: BTreeMap<u32, Vec<CallerId>>,
}

/// Why one admission attempt failed: an honest pin failure, or a budget
/// refusal carrying the resource, limit, and requested occupancy.
pub(crate) struct AdmitFailure {
    pub(crate) reason: String,
    pub(crate) budget: Option<BudgetRefusal>,
}

impl AdmitFailure {
    pub(super) fn custody_storage(refusal: SemanticResourceRefusal) -> Self {
        Self {
            reason: "original process custody storage refused before allocation".into(),
            budget: Some(BudgetRefusal {
                resource: "semantic_bytes",
                limit: refusal.limit_bytes,
                requested: refusal.requested_bytes,
            }),
        }
    }
}

/// A fresh source pin and identity reads, still without an admitted ID.
/// Only a borrowed cgroup transaction permit can commit it.
pub(crate) struct PreparedScopedCaller<Pin> {
    pub(super) pid: u32,
    pub(super) pin: SharedCallerPin<Pin>,
    pub(super) generation: crate::inspect_system::MemberGeneration,
    pub(super) existing: Option<CallerId>,
}

impl<Pin> PreparedScopedCaller<Pin> {
    pub(crate) fn existing(&self) -> Option<CallerId> {
        self.existing
    }
    pub(crate) fn generation(&self) -> &crate::inspect_system::MemberGeneration {
        &self.generation
    }
}

/// Permit-backed proof of current cgroup membership for one staged
/// owner candidate: the final-sampled member's pid and generation,
/// validated against the borrowed admission permit. Constructible
/// only through `validate`, lifetime-bound to the permit borrow so it
/// cannot span transactions, move-only (no `Clone`, `Default`, or
/// serialization). The permit check re-reads custody liveness —
/// refuses on mismatch, supplies no replacement identity. The job
/// fence rides the transaction outcome gate beside this proof, never
/// inside it: a permit proves its member, not the whole transaction.
pub(crate) struct ScopedOwnerProof<'a> {
    pid: u32,
    generation: crate::inspect_system::MemberGeneration,
    _permit: std::marker::PhantomData<&'a ()>,
}

impl<'a> ScopedOwnerProof<'a> {
    /// Validate staged (pid, generation) against the borrowed
    /// final-sample permit: pid and generation match, custody live,
    /// work finish polled. Anything else is `None`.
    pub(crate) fn validate(
        pid: u32,
        generation: &crate::inspect_system::MemberGeneration,
        permit: &'a crate::inspect_system::inventory_cgroup::CgroupAdmissionPermit<'_>,
    ) -> Option<Self> {
        if pid != permit.pid()
            || *generation != *permit.generation()
            || !permit.check()
            || !permit.finish_check()
        {
            return None;
        }
        Some(Self {
            pid,
            generation: generation.clone(),
            _permit: std::marker::PhantomData,
        })
    }

    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    pub(crate) fn generation(&self) -> &crate::inspect_system::MemberGeneration {
        &self.generation
    }
}

/// Whether a scoped mint observes exec for this generation: true only
/// when the generation carries an exe identity. The `CallerRecord`
/// contract requires false when the exe was unreadable at admission;
/// production gates (the pin-insert `is_some` check, `original_matches`,
/// and the prepare/commit generation equality) currently admit only
/// `Some` here, so this reads true on every live path today. The seam
/// pins the counterfactual against future gate changes.
pub(super) fn scoped_mint_exec_observed(
    generation: &crate::inspect_system::MemberGeneration,
) -> bool {
    generation.exe.is_some()
}
