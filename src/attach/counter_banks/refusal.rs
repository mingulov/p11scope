//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/counter_banks.rs

use super::*;

/// The exact check behind a [`BankRefusal::Shape`]. One variant per refusal
/// origin, so diagnostics name the failing gate; the public refusal token
/// stays undifferentiated. Name-parameterized map funnels share the per-map
/// variants through a map-name mapper; every other site owns its variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BankShapeCause {
    AttachEndOverflow,
    AttachWithoutBanks,
    BankIndexOutsideGeometry,
    BanksMissingForView,
    BanksOuterShape,
    BindingGeometryChanged,
    CommitShape,
    ExtentBounds,
    FaultShape,
    GeometryDims,
    GeometryInvalid,
    HealthShape,
    InnerTemplateMissing,
    InnerTemplateShape,
    InsertCommitMissing,
    InsertCommitViewGrowth,
    InsertCommitViewLegacy,
    InsertInnerHeldVariant,
    InsertInnerOuterMissing,
    InsertInnerOuterView,
    InsertRouteMetaMissing,
    InsertRouteMetaViewGrowth,
    InsertRouteMetaViewLegacy,
    LegacyCommitConfig,
    LegacyRouteFields,
    MetaMapMissing,
    MetaShape,
    MetaViewGrowth,
    MetaViewLegacy,
    ObjectAmbiguous,
    ObjectUnknown,
    OuterNotHashOfMaps,
    PlanBudgetMismatch,
    PlanNotCounters,
    RemoveBankOuterMissing,
    RemoveBankOuterView,
    RemoveRouteMetaMissing,
    RemoveRouteMetaViewGrowth,
    RemoveRouteMetaViewLegacy,
    RoutingHeldVariant,
    RoutingRetainedBank,
    RvShape,
    SlotFileShape,
    SlotOutsideLimit,
    SnapshotGeometryChanged,
    StagedExtentMismatch,
    StagedGeometryChanged,
    StagedWithoutBanks,
    StartShape,
    StatsShape,
    TestArtifactUnknown,
    TestLegacyIndexInvalid,
    TestNonLegacyMask,
    TestReaderMetadataUnknown,
    TokenNotEmitted,
    UnknownMapShape,
    UnknownProfile,
    VerifyRetainedBank,
}

impl BankShapeCause {
    pub(crate) const ALL: [Self; 58] = [
        Self::AttachEndOverflow,
        Self::AttachWithoutBanks,
        Self::BankIndexOutsideGeometry,
        Self::BanksMissingForView,
        Self::BanksOuterShape,
        Self::BindingGeometryChanged,
        Self::CommitShape,
        Self::ExtentBounds,
        Self::FaultShape,
        Self::GeometryDims,
        Self::GeometryInvalid,
        Self::HealthShape,
        Self::InnerTemplateMissing,
        Self::InnerTemplateShape,
        Self::InsertCommitMissing,
        Self::InsertCommitViewGrowth,
        Self::InsertCommitViewLegacy,
        Self::InsertInnerHeldVariant,
        Self::InsertInnerOuterMissing,
        Self::InsertInnerOuterView,
        Self::InsertRouteMetaMissing,
        Self::InsertRouteMetaViewGrowth,
        Self::InsertRouteMetaViewLegacy,
        Self::LegacyCommitConfig,
        Self::LegacyRouteFields,
        Self::MetaMapMissing,
        Self::MetaShape,
        Self::MetaViewGrowth,
        Self::MetaViewLegacy,
        Self::ObjectAmbiguous,
        Self::ObjectUnknown,
        Self::OuterNotHashOfMaps,
        Self::PlanBudgetMismatch,
        Self::PlanNotCounters,
        Self::RemoveBankOuterMissing,
        Self::RemoveBankOuterView,
        Self::RemoveRouteMetaMissing,
        Self::RemoveRouteMetaViewGrowth,
        Self::RemoveRouteMetaViewLegacy,
        Self::RoutingHeldVariant,
        Self::RoutingRetainedBank,
        Self::RvShape,
        Self::SlotFileShape,
        Self::SlotOutsideLimit,
        Self::SnapshotGeometryChanged,
        Self::StagedExtentMismatch,
        Self::StagedGeometryChanged,
        Self::StagedWithoutBanks,
        Self::StartShape,
        Self::StatsShape,
        Self::TestArtifactUnknown,
        Self::TestLegacyIndexInvalid,
        Self::TestNonLegacyMask,
        Self::TestReaderMetadataUnknown,
        Self::TokenNotEmitted,
        Self::UnknownMapShape,
        Self::UnknownProfile,
        Self::VerifyRetainedBank,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BankRefusal {
    Shape(BankShapeCause),
    Topology,
    Allocated,
    Exhausted,
    Budget,
    /// A resource-exhaustion refusal that names what ran out: the resource,
    /// the needed total and the available budget, all finite. Only checks
    /// that compare a need against a limit use it; arithmetic-overflow and
    /// reserver refusals stay bare `Budget`.
    BudgetExhausted {
        resource: &'static str,
        needed: u64,
        available: u64,
    },
    Native,
    Ownership,
    Links,
    Commit,
    Quarantined,
}

/// Named refusal for a counter program the kernel verifier rejects
/// as too complex: shared by the start-path mapping and the doctor
/// load preflight so both name one token.
pub(super) const COUNTER_VERIFIER_BUDGET_REFUSAL: &str = "counter-mode-unavailable-on-kernel: the kernel verifier rejected a counter program as too complex (E2BIG)";

/// Finite refusal for a counter-object preflight load failure: only a
/// genuine program-load E2BIG becomes the old-kernel token; any other
/// failure names its errno class (or a static fallback when no errno is
/// present) so callers treat it as unproven instead of refused. The loader
/// error itself is never rendered: its Display can carry the verifier log.
pub(super) fn counter_load_refusal(error: &anyhow::Error) -> String {
    // The token needs a genuine BPF_PROG_LOAD E2BIG, as
    // `map_counter_verifier_budget_refusal` checks: a map-create E2BIG or a
    // bare io E2BIG is unproven and keeps its own error.
    let budget = error.chain().any(|cause| {
        cause
            .downcast_ref::<aya::programs::ProgramError>()
            .is_some_and(|program| {
                matches!(
                    program,
                    aya::programs::ProgramError::LoadError { io_error, .. }
                    if crate::attach::is_verifier_budget_errno(io_error.raw_os_error())
                )
            })
    });
    if budget {
        return COUNTER_VERIFIER_BUDGET_REFUSAL.to_string();
    }
    let io_error = error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .last();
    match io_error {
        Some(io) => format!("counter object load failed ({io})"),
        None => "counter object load failed before the verifier ran".to_string(),
    }
}

/// Doctor load preflight for one counter object: runs the production
/// preparation for the mode (spec envelope, kernel gates, object load,
/// program loads) and releases it without attaching anything, so the
/// doctor counter line reports the kernel verifier's real verdict.
/// Named counter refusals from the gates are real verdicts; only the
/// verifier's own E2BIG from the load proves a load refusal, and any
/// other failure is unproven. Map creation alone would prove nothing:
/// aya loads programs explicitly after the object loads.
pub(crate) fn counter_object_preflight(mode: CounterMode) -> Result<(), String> {
    // A doctor-owned pool funds preparation exactly like the capture
    // pool; the pool charges without allocating.
    let pool = SemanticResourcePool::with_limit(1024 * 1024 * 1024);
    let cpus = aya::util::nr_cpus()
        .map_err(|(_, error)| format!("counter object load failed ({error})"))?;
    let spec = CounterSpec::for_production(mode, cpus, pool.reserver())
        .map_err(|refusal| format!("counter object load failed ({refusal:?})"))?;
    // System-like backend selection (the primary counter path), the
    // same functional probe production uses.
    let backend = crate::attach::select_session_backend(
        crate::attach::BackendSelection::Auto,
        false,
        crate::attach::multi_functional_probe,
        crate::attach::kernel_multi_pid_filter,
    )
    .map_err(|error| counter_load_refusal(&error))?
    .backend;
    let prepared = spec.prepare(backend).map_err(|error| {
        let text = format!("{error:#}");
        if text.starts_with("counter-mode-") || text.starts_with("counter-memory-limit") {
            text.lines().next().unwrap_or(&text).to_string()
        } else {
            counter_load_refusal(&error)
        }
    })?;
    let scope = Scope::Pid(std::process::id());
    crate::attach::Session::prepare_inner_unlinked_with_object(
        &scope,
        CapturePolicy::Counter(mode),
        None,
        None,
        None,
        backend,
        None,
        Some(prepared),
        None,
        false,
        // Counter objects carry no count-only switch.
        false,
        // Counter objects keep their own fixed STATS: no resize.
        None,
    )
    .map(|_| ())
    .map_err(|error| counter_load_refusal(&error))
}

/// Whether the error chain already carries a named `counter-mode-*`
/// refusal (the old-kernel token, the build token, or a mapped
/// verifier-budget refusal). Any chain link counts: intermediate
/// context may wrap the token without renaming it.
pub(super) fn is_counter_mode_refusal(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.to_string().starts_with("counter-mode-"))
}

/// Production counter-start error mapping for `start_on_backend`: a
/// verifier-budget E2BIG becomes the named old-kernel token, and any
/// `counter-mode-*` refusal returns without the generic environment
/// hint (the token already names the cause; a CAP_BPF/kernel-floor
/// hint would mislead a root user on a supported kernel). Every
/// other error keeps the generic hint through the shared wrapper.
pub(in crate::attach) fn map_counter_start_error(error: anyhow::Error) -> anyhow::Error {
    let mapped = map_counter_verifier_budget_refusal(error);
    if is_counter_mode_refusal(&mapped) {
        mapped
    } else {
        crate::attach::unsupported_environment_context(mapped)
    }
}

/// Maps a kernel verifier-budget rejection during counter preparation to
/// the named counter-mode refusal. Only a genuine BPF_PROG_LOAD E2BIG (the
/// program is too complex for this kernel's verifier) is rewritten, with a
/// finite reason that never embeds the raw verifier log; every other error
/// passes through unchanged. Detection downcasts to a genuine program-load
/// refusal, as `is_verifier_budget_refusal` does: any other E2BIG in the
/// chain (a map-create E2BIG, a bare io error) keeps its own error.
pub(super) fn map_counter_verifier_budget_refusal(error: anyhow::Error) -> anyhow::Error {
    let budget = error.chain().any(|cause| {
        cause
            .downcast_ref::<aya::programs::ProgramError>()
            .is_some_and(|program| {
                matches!(
                    program,
                    aya::programs::ProgramError::LoadError { io_error, .. }
                    if crate::attach::is_verifier_budget_errno(io_error.raw_os_error())
                )
            })
    });
    if budget {
        anyhow::anyhow!("{COUNTER_VERIFIER_BUDGET_REFUSAL}")
    } else {
        error
    }
}

/// Resource name for the counter endpoint ceiling `BudgetExhausted`
/// refusal: growth past the ceiling refuses with the requested and
/// ceiling counts. The Engine growth refusal text renders this resource
/// in plain words.
pub(crate) const COUNTER_ENDPOINT_CEILING_RESOURCE: &str = "counter endpoints";

/// Over-ceiling refusal for counter growth: when the candidate plan holds
/// more slots than the endpoint budget or the bank geometry allows, the
/// budget refuses with the requested and ceiling counts. Returns `None`
/// when the plan fits, so callers build extents only for in-budget plans.
/// The predicate matches validate_plan_detailed's budget arm (over iff
/// longer than the smaller of the budget and geometry limits); only the
/// refusal value carries the counts.
pub(super) fn counter_growth_ceiling_refusal(
    slots: usize,
    budget: crate::capacity::CounterBudget,
    geometry: BankGeometry,
) -> Option<BankRefusal> {
    let Ok(needed) = u64::try_from(slots) else {
        return Some(BankRefusal::Budget);
    };
    let ceiling = budget.endpoint_limit().min(u64::from(geometry.limit()));
    if needed > ceiling {
        Some(BankRefusal::BudgetExhausted {
            resource: COUNTER_ENDPOINT_CEILING_RESOURCE,
            needed,
            available: ceiling,
        })
    } else {
        None
    }
}

// ---- selected-detail toggle (A2.8, R5) ----

/// Why a selected-detail window refused to open against a broad counter
/// Session (parent contracts §2 toggle refusal row). Every refusal
/// precedes any child native work: a refused open attaches no links and
/// charges nothing, and broad keeps counting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DetailToggleRefusal {
    /// The broad Session carries no counter banks.
    BroadNotCounter,
    /// The broad Session is stopping or detached.
    BroadStopping,
    /// The child spec is not a Detailed child: no endpoints or more
    /// than [`MAX_SLOTS`].
    ChildShape,
    /// The selection is not a published broad row (out of range,
    /// pending, retired, or no longer naming its published key).
    NotPublished,
    /// The child names another kernel file than the broad retained
    /// provider, does not cover the selected endpoint, or names ids
    /// unresolvable in the given store.
    Foreign,
    /// Whether the child names the broad retained file could not be told.
    Unproven,
    /// The retained provider changed under the pin (broad or child side).
    Changed,
    /// Broad is quarantined (flag or poisoned locks).
    Quarantined,
    /// The child start charge was refused (bytes or FD headroom).
    Budget,
}

impl DetailToggleRefusal {
    /// Why a child object is not the retained one: the same file with other
    /// bytes, another file, or nobody knows.
    pub(super) fn of_another(sameness: Sameness) -> Self {
        match sameness {
            Sameness::Same => Self::Changed,
            Sameness::CannotTell => Self::Unproven,
            Sameness::Different => Self::Foreign,
        }
    }
}

/// How a closed window's broad identity drifted from its open mark. Close
/// always delivers the lineage; the drift names the first mismatch in
/// generation/indices/bank-ids/transaction order, if any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DetailToggleDrift {
    Generation {
        before: NonZeroU64,
        after: NonZeroU64,
    },
    Indices {
        before: Vec<u32>,
        after: Vec<u32>,
    },
    BankIds {
        bank: u32,
        before: Option<u32>,
        after: Option<u32>,
    },
    Transaction {
        before: Option<NonZeroU64>,
        after: Option<NonZeroU64>,
    },
}
