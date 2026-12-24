//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! 6.15 driver packet: CLI endpoint selection plus live
//! counter→detail promotion/demotion orchestration over the
//! handoff→gate adapter (WF §D2.3 ordering as amended R2-D2-A…E).
//!
//! Stage 0 ([`resolve_selection`]) is production-live in the metrics
//! driver: the `--select-endpoint` name resolves against the live
//! broad plan (exactly one slot, never first-match) and the scope
//! resolves to one live original (`--pid`/owned only). The
//! K0 window ([`open_k0_window`]/[`close_k0_window`]) details the
//! selection from the broad banks' own cells between a
//! selection-time read and the close read; an exec of the selected
//! caller voids it via the broad exec witness. Unresolvable
//! selections and voided windows record their named refusal and the
//! aggregate capture continues untouched.
//!
//! The [`PromotionDriver`] runs the full D2.3 ordering over the real
//! seams — adapter reserve, lifecycle start with the gated source,
//! poll (cancel/stop/disposal/install), reclaim and close — with the
//! window ledger and the additive report composer. Twins and root
//! controls drive it end to end; the production metrics path reaches
//! it once the host composition lands (STAGED below).

use super::counter_collector::{
    CounterCollector, CounterDeltas, CounterLimits, CounterObservation, CounterRead, ReadStage,
};
use super::counter_reader::ReaderShapeCause;
use super::selected_detail::{
    AcceptedBracket, BoundWindow, BroadBracketCollector, BroadSession, DetailCloseRefusal,
    DetailCloseReport, DetailWindowCustody, DetailWindowEvent, GatedActivationSource,
    PreparedChildReceipt, ReserveRefusal, SelectedDetailRefusal,
};
use crate::attach::Scope;
use crate::attach::counter_banks::{BankRefusal, CounterDetailWindow, DetailToggleRefusal};
use crate::attach::{LifecycleFacts, PidContinuityRefusal, Session, clock_origins_comparable};
use crate::discovery::engine::inventory_coordinator::semantics::PromotionInstallCapacity;
use crate::discovery::identity::PinnedObjects;
use crate::inventory_promotion::lifecycle::{
    LifecycleEvent, NativeActivationSource, PendingInstall, PreparationBundle, PreparationOutcome,
    SelectedLifecycleService, validate_subset_shape,
};
use crate::inventory_promotion::{
    PromotionEnd, PromotionOutcome, PromotionRefusal, PromotionRequest, PromotionStatusUpdate,
    RequestId,
};
use crate::plan::{AdmissionPolicy, AttachKey, AttachPlan, Slot};
use crate::process::PidPin;
use crate::semantics_edge::resources::{SemanticResourcePool, SemanticResourceReserver};
use p11scope_ebpf_common::{
    CounterMode, DISCOVERY_KIND_EXEC, DISCOVERY_KIND_LEADER_EXIT, DiscoveryRecord,
};
use std::sync::Arc;
mod k0;
mod promotion;
mod refusal_rows;
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use self::k0::{
    K0Close, K0Facts, K0Window, close_k0_production, k0_comparable_losses, k0_owned_clock_refusal,
    open_k0_production, with_selected_detail,
};
#[cfg_attr(not(test), allow(unused_imports))]
pub(super) use self::k0::{
    close_k0_window, close_k0_window_with_losses, close_k0_window_with_tail,
    close_k0_window_with_tail_and_losses, k0_read_again_when_torn, open_k0_window,
    open_k0_window_with_losses,
};
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use self::promotion::{DriverCloseError, DriverEvent, PromotionDriver};
use refusal_rows::{reserve_refused_row, start_refused_row};

/// One resolved CLI selection: the unique broad slot plus the pinned
/// live original the detail child would be prepared for. Resolution
/// proves the endpoint is published NOW (live plan) and the original
/// is live NOW (pidfd + start-time + liveness); it grants no
/// preparation authority by itself.
pub(crate) struct ResolvedSelection {
    pub(crate) slot: u32,
    pub(crate) physical: AttachKey,
    /// Every name resolving at this slot, sorted (the slot's group;
    /// detail covers the group when the slot is aliased).
    pub(crate) names: Vec<String>,
    pub(crate) original: Arc<PidPin>,
}

impl std::fmt::Debug for ResolvedSelection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedSelection")
            .field("slot", &self.slot)
            .field("physical", &self.physical)
            .field("names", &self.names)
            .field("original", &self.original.pid())
            .finish()
    }
}

/// Why the driver refused before/without touching the promotion
/// machinery. The lifecycle ([`PromotionRefusal`]) and adapter
/// ([`SelectedDetailRefusal`]) vocabularies pass through unwrapped;
/// the driver adds only its own selection/host words. The report
/// ledger records [`name`](Self::name) for every terminal refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelectedDriverRefusal {
    Promotion(PromotionRefusal),
    Detail(SelectedDetailRefusal),
    /// The CLI name matched zero broad slots.
    EndpointUnknown,
    // NOTE: the pre-K0 `bundle_unavailable` seam word is retired from
    // production; it stays in the schema vocabulary (schema JSON +
    // oracle) so reports written before K0 still validate.
}

impl SelectedDriverRefusal {
    /// Stable static words for the report ledger (ASCII, no escapes).
    /// The lifecycle vocabulary keeps its `promotion_` prefix so the
    /// two recorded vocabularies never collide; the adapter words
    /// pass through unchanged.
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::Promotion(reason) => match reason {
                PromotionRefusal::Disabled => "promotion_disabled",
                PromotionRefusal::Busy => "promotion_busy",
                PromotionRefusal::Duplicate => "promotion_duplicate",
                PromotionRefusal::AlreadyDetailed => "promotion_already_detailed",
                PromotionRefusal::Exhausted => "promotion_exhausted",
                PromotionRefusal::ForeignCapture => "promotion_foreign_capture",
                PromotionRefusal::StaleView => "promotion_stale_view",
                PromotionRefusal::UnknownCaller => "promotion_unknown_caller",
                PromotionRefusal::CallerRetired => "promotion_caller_retired",
                PromotionRefusal::CallerChanged => "promotion_caller_changed",
                PromotionRefusal::ProviderChanged => "promotion_provider_changed",
                PromotionRefusal::ProviderUnloaded => "promotion_provider_unloaded",
                PromotionRefusal::ManifestUnavailable => "promotion_manifest_unavailable",
                PromotionRefusal::EndpointAmbiguous => "promotion_endpoint_ambiguous",
                PromotionRefusal::EndpointDependency => "promotion_endpoint_dependency",
                PromotionRefusal::ScopeEnded => "promotion_scope_ended",
                PromotionRefusal::ScopeUnsupported => "promotion_scope_unsupported",
                PromotionRefusal::PreparationFailed => "promotion_preparation_failed",
                PromotionRefusal::ActivationFailed => "promotion_activation_failed",
                PromotionRefusal::Capacity => "promotion_capacity",
            },
            Self::Detail(detail) => detail.name(),
            Self::EndpointUnknown => "endpoint_unknown",
        }
    }
}

/// Resolve one `--select-endpoint` name against the live broad plan
/// and scope (driver stage 0, production-live):
/// - the plan must be a `Counters` broad (anything else is a driver
///   bug or a non-counter capture — refused, never adapted);
/// - the name must match exactly one slot's names (zero ⇒
///   [`EndpointUnknown`](SelectedDriverRefusal::EndpointUnknown),
///   two or more ⇒ [`PromotionRefusal::EndpointAmbiguous`], never
///   first-match; an aliased slot resolves as its whole group);
/// - the scope must resolve to one live original (`--pid` pins and
///   re-checks liveness; `--system`, and a `--cgroup` without an owned
///   child, cannot name one original ⇒
///   [`PromotionRefusal::ScopeUnsupported`]; a cgroup scope with an
///   owned child resolves to that child, whose pin carries the
///   window's continuity rules).
///
/// An empty name never resolves (fail-closed for programmatic
/// callers; the CLI already refuses it).
pub(crate) fn resolve_selection(
    spec: &str,
    broad_plan: &AttachPlan,
    scope: &Scope,
    owned: Option<u32>,
) -> Result<ResolvedSelection, SelectedDriverRefusal> {
    use SelectedDriverRefusal::{Detail, EndpointUnknown, Promotion};
    if !matches!(broad_plan.admission_policy(), AdmissionPolicy::Counters(_)) {
        return Err(Detail(SelectedDetailRefusal::BroadPlanTopology));
    }
    if spec.is_empty() {
        return Err(EndpointUnknown);
    }
    let mut matched: Option<&Slot> = None;
    for slot in &broad_plan.slots {
        if slot.names.iter().any(|name| name == spec) {
            if matched.is_some() {
                return Err(Promotion(PromotionRefusal::EndpointAmbiguous));
            }
            matched = Some(slot);
        }
    }
    let slot = matched.ok_or(EndpointUnknown)?;
    let pid = match scope {
        Scope::Pid(pid) => *pid,
        Scope::Cgroup { .. } => match owned.filter(|pid| *pid != 0) {
            Some(pid) => pid,
            None => return Err(Promotion(PromotionRefusal::ScopeUnsupported)),
        },
        Scope::System => {
            return Err(Promotion(PromotionRefusal::ScopeUnsupported));
        }
    };
    let pin = Arc::new(PidPin::open(pid).map_err(|_| Promotion(PromotionRefusal::UnknownCaller))?);
    pin.open_proc_dir()
        .map_err(|_| Promotion(PromotionRefusal::CallerRetired))?;
    Ok(ResolvedSelection {
        slot: slot.index,
        physical: AttachKey {
            object: slot.object,
            file_offset: slot.file_offset,
        },
        names: slot.names.clone(),
        original: pin,
    })
}

/// One selection record: the named endpoint plus either its resolved
/// slot or the named refusal. Both shapes publish; a refusal is a
/// record, never an absence.
pub(crate) struct SelectionRecord {
    pub(crate) endpoint: String,
    pub(crate) slot: Option<u32>,
    pub(crate) file_offset: Option<u64>,
    pub(crate) names: Vec<String>,
    /// The pin/PID stays private with the [`ResolvedSelection`] the
    /// stage returns to its caller: the public record never publishes
    /// process identity (allowlist-v1: profile and metrics do not
    /// publish raw PID/TID).
    pub(crate) refusal: Option<&'static str>,
}

/// The driver's window ledger: the selection record, the window and
/// driver event rows in tick order, and the close products (lineage,
/// aggregate bracket, staged detail rows) for the composer. Carries
/// no combined totals: aggregate intervals render only from broad
/// reads, detail only from the child's own stream, joined only
/// through lineage.
pub(crate) struct SelectionLedger {
    selection: Option<SelectionRecord>,
    events: Vec<serde_json::Value>,
    lineage: Option<serde_json::Value>,
    aggregate: Option<serde_json::Value>,
    detail: Option<serde_json::Value>,
    /// The selected slot's entered and returned counts in the opening reading,
    /// and whether the window was withheld as torn. For the K0 debug line
    /// only: neither is part of the report.
    opened: Option<(u64, u64)>,
    torn: bool,
}

impl SelectionLedger {
    pub(crate) fn new() -> Self {
        Self {
            selection: None,
            events: Vec::new(),
            lineage: None,
            aggregate: None,
            detail: None,
            opened: None,
            torn: false,
        }
    }

    fn note_opening_reading(&mut self, counts: Option<(u64, u64)>) {
        self.opened = counts;
    }

    fn note_torn_window(&mut self) {
        self.torn = true;
    }

    /// The non-wire K0 debug line for a closed window: the refusal word
    /// `broad_plan_topology` has several causes, and a slow observer can open
    /// the window after the target's first calls.
    pub(crate) fn k0_window_line(&self) -> String {
        let (entered, returned) = self.opened.unwrap_or_default();
        format!(
            "k0-window: opened={entered}/{returned} torn={}",
            u8::from(self.torn)
        )
    }

    fn record_selection(&mut self, endpoint: &str, resolved: &ResolvedSelection) {
        self.selection = Some(SelectionRecord {
            endpoint: endpoint.to_string(),
            slot: Some(resolved.slot),
            file_offset: Some(resolved.physical.file_offset),
            names: resolved.names.clone(),
            refusal: None,
        });
    }

    fn record_unresolved(&mut self, endpoint: &str, refusal: &'static str) {
        self.selection = Some(SelectionRecord {
            endpoint: endpoint.to_string(),
            slot: None,
            file_offset: None,
            names: Vec::new(),
            refusal: Some(refusal),
        });
    }

    fn mark_selection_refused(&mut self, refusal: &'static str) {
        if let Some(selection) = self.selection.as_mut() {
            selection.refusal = Some(refusal);
        }
    }

    #[cfg_attr(not(test), allow(dead_code))] // STAGED (6.15): called from the staged orchestration entries.
    fn record_event(&mut self, row: serde_json::Value) {
        self.events.push(row);
    }

    /// Record a delivered close: the lineage plus the aggregate
    /// bracket over the window's true interval. A close without an
    /// after receipt records lineage alone (no interval, never
    /// fabricated zeros).
    #[cfg_attr(not(test), allow(dead_code))] // STAGED (6.15): called from the staged orchestration entries.
    fn record_close(
        &mut self,
        report: &DetailCloseReport,
        request: &PromotionRequest,
        mode: CounterMode,
    ) {
        use super::selected_detail::{render_aggregate_bracket, render_lineage_row};
        if let Some(receipt) = request.endpoint() {
            let lineage = render_lineage_row(request, receipt.file_offset(), report);
            if let Some(inner) = lineage.get("selected_detail") {
                self.lineage = Some(inner.clone());
            }
        }
        if let Some(deltas) = report
            .after_receipt
            .as_ref()
            .and_then(|receipt| receipt.deltas())
        {
            self.aggregate = Some(render_aggregate_bracket(
                deltas,
                mode,
                report.seq_before,
                report.seq_after,
            ));
        }
    }

    /// Record a refused close: the explicit close-refused row plus the
    /// true close boundary's aggregate when the refusal carries one —
    /// never a fabricated lineage.
    #[cfg_attr(not(test), allow(dead_code))] // STAGED (6.15): called from the staged orchestration entries.
    fn record_close_refused(
        &mut self,
        refusal: &DetailCloseRefusal,
        request: &PromotionRequest,
        mode: CounterMode,
    ) {
        use super::selected_detail::{render_aggregate_bracket, render_close_refused_row};
        if let Some(receipt) = request.endpoint() {
            self.events.push(render_close_refused_row(
                request,
                receipt.file_offset(),
                refusal.refusal,
            ));
        }
        if let Some(deltas) = refusal
            .after_receipt
            .as_ref()
            .and_then(|receipt| receipt.deltas())
        {
            self.aggregate = Some(render_aggregate_bracket(
                deltas,
                mode,
                refusal.seq_before,
                refusal.seq_after,
            ));
        }
    }
}

impl Default for SelectionLedger {
    fn default() -> Self {
        Self::new()
    }
}

/// Production metrics selection stage (driver stage 0 in the capture
/// loop): resolve the CLI name and record the selection or its named
/// refusal. A resolution carries no refusal yet: the caller opens the
/// K0 window over it, and the close records the detail or its void.
/// Returns the resolution for the K0 open; the ledger is the durable
/// record either way. Aggregate capture is untouched on every path.
pub(crate) fn run_metrics_selection_stage(
    name: &str,
    broad_plan: &AttachPlan,
    scope: &Scope,
    owned: Option<u32>,
    ledger: &mut SelectionLedger,
) -> Option<ResolvedSelection> {
    match resolve_selection(name, broad_plan, scope, owned) {
        Ok(resolved) => {
            ledger.record_selection(name, &resolved);
            Some(resolved)
        }
        Err(refusal) => {
            ledger.record_unresolved(name, refusal.name());
            None
        }
    }
}

impl SelectionLedger {
    /// The recorded selection attempt for plain text: the endpoint
    /// plus its named refusal (`None` while the resolution is live),
    /// or `None` before any attempt. The JSON composer stays the
    /// durable record; this is the host's diagnostic handle only.
    pub(crate) fn selection_outcome(&self) -> Option<(&str, Option<&'static str>)> {
        self.selection
            .as_ref()
            .map(|record| (record.endpoint.as_str(), record.refusal))
    }

    /// The report's Selected line inputs: the endpoint plus the detail
    /// window's returned/error totals. `Some` only for a cleanly closed
    /// window — a recorded selection, no refusal, and a detail product
    /// whose rows parse as counters. Anything else (no attempt, a
    /// void, an unexpected shape) yields no line rather than a wrong
    /// one; refused and voided selections already spoke on stderr.
    pub(crate) fn closed_detail_totals(&self) -> Option<(&str, u64, u64)> {
        let selection = self.selection.as_ref()?;
        if selection.refusal.is_some() {
            return None;
        }
        let rows = self.detail.as_ref()?.get("rows")?.as_array()?;
        let mut returned = 0u64;
        let mut errors = 0u64;
        for row in rows {
            returned = returned.saturating_add(row.get("returned")?.as_u64()?);
            errors = errors.saturating_add(row.get("errors")?.as_u64()?);
        }
        Some((selection.endpoint.as_str(), returned, errors))
    }
}

/// One plain-text line for a `--select-endpoint` attempt that never
/// opened a detail window (unresolved name, or a failed K0 open):
/// endpoint, named reason, aggregate-only continuation, and the
/// remedy for the shape. `owned_run` distinguishes the run child
/// (whose provider usually loads after selection) from profile.
pub(crate) fn format_selection_refused_line(
    endpoint: &str,
    refusal: &str,
    owned_run: bool,
) -> String {
    let (short, remedy) = match refusal {
        "endpoint_unknown" if owned_run => (
            "matched no counter slot",
            " With run, the provider usually loads after start: \
             add --prearm-module <provider.so> so the name resolves.",
        ),
        "endpoint_unknown" => (
            "matched no counter slot",
            " The name must match exactly one broad slot; \
             use --module to narrow providers.",
        ),
        "promotion_endpoint_ambiguous" => (
            "matched more than one counter slot",
            " Use --module to narrow providers.",
        ),
        "promotion_scope_unsupported" => (
            "needs one process",
            " Selections detail one --pid process; --cgroup/--system cannot name one.",
        ),
        _ => ("detail window failed to open", ""),
    };
    format!(
        "p11scope: --select-endpoint {endpoint} {short} ({refusal}); \
         continuing aggregate-only.{remedy}"
    )
}

/// One plain-text line for a resolved `--select-endpoint` whose K0
/// detail voided at close: endpoint, the named void, and the
/// aggregate continuation. No remedy: the void is situational
/// (truncation, an unclean boundary, a changed caller), never a
/// flag the operator mis-set.
pub(crate) fn format_selection_withheld_line(endpoint: &str, refusal: &str) -> String {
    format!(
        "p11scope: --select-endpoint {endpoint} detail withheld ({refusal}); \
         aggregate counters continue."
    )
}

/// One report line for a `--select-endpoint` whose K0 detail closed
/// cleanly: endpoint, window totals, and the clean close. The endpoint
/// is operator input, so controls escape like any report field.
pub(crate) fn format_selection_closed_line(endpoint: &str, calls: u64, errors: u64) -> String {
    let call_noun = if calls == 1 { "call" } else { "calls" };
    let error_noun = if errors == 1 { "error" } else { "errors" };
    format!(
        "Selected {}: {calls} {call_noun}, {errors} {error_noun} (detail window closed cleanly)",
        crate::render::escape_controls(endpoint)
    )
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) mod k0_fixtures;
