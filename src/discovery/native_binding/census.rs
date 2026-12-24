//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/native_binding.rs
//!
//! Unbound reasons, decisions, transitions, census and limits.

use super::*;

/// Why one witness row stays unbound. The order is the census order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum UnboundReason {
    /// No live incarnation held the row's tgid when it was read (the
    /// process exited before the poll, or was never admitted).
    NoLiveCaller,
    /// The pinned process exited before or during the cookie query.
    CallerExited,
    /// The cookie query could not be made (no such domain, a lookup error).
    CookieUnavailable,
    /// The pinned process holds another ticket or none: a reused pid, a
    /// nonleader exec, or another process under that pid number.
    CookieMismatch,
    /// The row was recorded before the incarnation was admitted.
    BeforeAdmission,
    /// An exec of the tgid was seen at or after the incarnation's admission.
    ExecAfterAdmission,
    /// Lifecycle evidence (an exec record) may have been lost at or after
    /// the incarnation's admission.
    LifecycleLoss,
    /// BPF hook stamps and admission stamps may not share a clock, so the
    /// cross-clock ordering a first live binding needs cannot be proven.
    ClocksIncomparable,
    /// Several images of one ticket compete for the incarnation.
    ExecAmbiguous,
    /// The row proved its incarnation's image ended; the successor was
    /// admitted after the row.
    ExecTransition,
    /// The incarnation was admitted before the domain's exec coverage began
    /// and no scan pass after it revalidated the incarnation (it exec'd,
    /// retired, or the pass never came).
    ExecCoverageGap,
    /// The row's lifecycle or health horizon never arrived (capture ended).
    EvidenceIncomplete,
    /// A binder table bound was reached.
    Capacity,
}

impl UnboundReason {
    /// Stable machine code (JSON census and module `unbound_use`).
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::NoLiveCaller => "no_live_caller",
            Self::CallerExited => "caller_exited",
            Self::CookieUnavailable => "cookie_unavailable",
            Self::CookieMismatch => "cookie_mismatch",
            Self::BeforeAdmission => "before_admission",
            Self::ExecAfterAdmission => "exec_after_admission",
            Self::LifecycleLoss => "lifecycle_loss",
            Self::ClocksIncomparable => "clocks_incomparable",
            Self::ExecAmbiguous => "exec_ambiguous",
            Self::ExecTransition => "exec_transition",
            Self::ExecCoverageGap => "exec_coverage_gap",
            Self::EvidenceIncomplete => "evidence_incomplete",
            Self::Capacity => "capacity",
        }
    }

    /// Human wording for gaps.
    pub(crate) const fn text(self) -> &'static str {
        match self {
            Self::NoLiveCaller => "no live caller incarnation held the tgid when the row was read",
            Self::CallerExited => "the pinned caller exited before its cookie could be queried",
            Self::CookieUnavailable => "the native cookie query was unavailable",
            Self::CookieMismatch => {
                "the pinned caller holds another task cookie (pid reuse or nonleader exec)"
            }
            Self::BeforeAdmission => "the row predates the caller incarnation's admission",
            Self::ExecAfterAdmission => "an exec of the tgid was seen after the admission",
            Self::LifecycleLoss => "lifecycle evidence was lost after the admission",
            Self::ClocksIncomparable => {
                "BPF hook stamps and admission stamps may not share a clock"
            }
            Self::ExecAmbiguous => "several images of one task cookie compete",
            Self::ExecTransition => "the row proved an exec; its successor was admitted later",
            Self::ExecCoverageGap => {
                "the caller predates exec coverage and no later scan revalidated it"
            }
            Self::EvidenceIncomplete => "the lifecycle or health horizon after the read never came",
            Self::Capacity => "a native binder table bound was reached",
        }
    }
}

/// One row's verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Binding {
    Bound(CallerId),
    Unbound(UnboundReason),
}

/// One decided witness row.
#[derive(Debug, Clone)]
pub(crate) struct Decision {
    pub row: WitnessRow,
    pub binding: Binding,
}

/// Proof that one incarnation's image ended, seen natively: under the
/// incarnation's held pidfd its bound ticket answered a later exec sequence,
/// or the leader task changed. Only the binder constructs it (private
/// fields), so `ExecProof` built from it can only come from here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExecTransition {
    pub(super) caller: CallerId,
    pub(super) pid: u32,
    pub(super) old: Option<(DomainCookie, u64)>,
    pub(super) new: Option<(DomainCookie, u64)>,
}

impl ExecTransition {
    /// The incarnation whose image ended.
    pub(crate) fn caller(&self) -> CallerId {
        self.caller
    }

    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    /// The ended image (ticket, exec sequence), when the binder held it.
    /// `None` when the predecessor was never held: the exec hook proved
    /// the end, but no bound row ever proved which image ended.
    #[cfg_attr(not(test), allow(dead_code))] // ExecProof carries it.
    pub(crate) fn old(&self) -> Option<(DomainCookie, u64)> {
        self.old
    }

    /// The image that replaced it, when a decided row proved it. `None`
    /// for a hook-minted handoff: the live guard proved a current image
    /// exists, but no row proved its ticket or exec sequence.
    #[cfg_attr(not(test), allow(dead_code))] // ExecProof carries it.
    pub(crate) fn new_image(&self) -> Option<(DomainCookie, u64)> {
        self.new
    }

    /// A transition the binder proves by a decided row against a held
    /// image: both images are known exactly.
    pub(super) fn row_proven(
        caller: CallerId,
        pid: u32,
        old: (DomainCookie, u64),
        new: (DomainCookie, u64),
    ) -> Self {
        Self {
            caller,
            pid,
            old: Some(old),
            new: Some(new),
        }
    }

    /// A transition the coordinator mints from an exec hook for a caller
    /// whose image the binder never held (the lost race): the hook proved
    /// the end and the live guard proved a current image, but neither
    /// image is exactly known. Only the binder constructs transitions;
    /// the coordinator calls this constructor for the hook path.
    pub(crate) fn unheld_predecessor(caller: CallerId, pid: u32) -> Self {
        Self {
            caller,
            pid,
            old: None,
            new: None,
        }
    }
}

/// The unbound-witness measurement (DR-05): every witness row the binder
/// saw, how it was decided, and what still waits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct BindingCensus {
    pub rows: u64,
    pub bound: u64,
    pub unbound: BTreeMap<UnboundReason, u64>,
    pub pending: u64,
    /// Rows that failed facade validation (never offered to the binder).
    pub integrity: u64,
}

impl BindingCensus {
    pub(crate) fn unbound_total(&self) -> u64 {
        self.unbound.values().sum()
    }
}

/// The binder's retained per-ever tables, for the `-v` memory line.
pub(crate) struct BinderRetentionRows {
    pub exec_ns: crate::memory_counters::CounterRow,
    pub cookies: crate::memory_counters::CounterRow,
}

/// Table bounds. Every bound reached is a counted `Capacity` verdict (or a
/// lifecycle loss for the exec table), never silent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BinderLimits {
    /// Rows waiting for their horizons, per domain.
    pub pending: usize,
    /// Distinct tickets, per domain.
    pub cookies: usize,
    /// Distinct tgids with a remembered exec instant, per domain.
    pub exec_tgids: usize,
}

/// The default bound: the caller-pair default `P` (a domain never holds
/// more distinct rows than its `CALLER_USE` capacity).
pub(crate) const DEFAULT_BINDER_LIMIT: usize = 65_536;

impl Default for BinderLimits {
    fn default() -> Self {
        Self {
            pending: DEFAULT_BINDER_LIMIT,
            cookies: DEFAULT_BINDER_LIMIT,
            exec_tgids: DEFAULT_BINDER_LIMIT,
        }
    }
}

/// Whether one witness batch's re-sight pass attempted every row still
/// owed an attempt: `Complete` when no owed row remains, `Incomplete`
/// when the pass allowance ran out first (the next batch resumes with
/// the rows this pass never reached).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResightOutcome {
    Complete,
    Incomplete,
}

/// Cookie queries charged to one witness batch's re-sight pass: one
/// query (pidfd liveness checks and a BPF map syscall) is one slow
/// unit under the INV-2 step contract. Rows whose query the allowance
/// never reached keep their owed attempt for the next batch.
pub(crate) const RESIGHT_QUERIES_PER_PASS: usize = 64;

/// Live-lookup visits charged to one witness batch's re-sight pass:
/// each owed row the pass pops costs one visit (an in-memory live
/// lookup, plus a query on a hit while the query allowance lasts),
/// so a pass never walks the whole pending queue even against the
/// full 65,536-row bound — 64 passes drain it worst case. Rows the
/// visit allowance never reached keep their owed attempt for the
/// next batch, in queue order.
pub(crate) const RESIGHT_VISITS_PER_PASS: usize = 1_024;

/// Holder inspections covered by one visit credit under INV-2: one
/// positive credit is one bounded step of at most 64 leaf units, so
/// a per-PID holder scan of `n` holders charges `n` units and one
/// staging's holder pool holds [`RESIGHT_VISITS_PER_PASS`] credits.
/// The 64/1,024 constants never move; the pool derives from them.
pub(crate) const HOLDER_SCAN_UNITS_PER_VISIT: u64 = scopekit_credit::STRIDE as u64;
