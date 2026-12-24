//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/pass.rs

use super::*;

/// One pass's application after its collection, with the shared failure
/// policy: the collection may have run on a worker thread (C5.7); its
/// catalog, or its error, is applied here.
pub(in crate::inventory) fn apply_one_pass(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    collected: Result<crate::inspect_system::Catalog>,
    scope: InspectScope,
    guard: &mut UnavailableImageGuard,
    deadline: Option<Instant>,
    identity: &mut dyn NativeIdentity<PidPin>,
    now: u64,
) -> Result<(PassReport, Option<String>)> {
    // The run's deadline on the pass clock, read after the collection (it
    // may have taken a while on its worker): it bounds the owner scans.
    let pass_deadline = match deadline {
        Some(end) => {
            let remaining = end.saturating_duration_since(crate::clock::now());
            now_ns().saturating_add(remaining.as_nanos().min(u128::from(u64::MAX)) as u64)
        }
        None => u64::MAX,
    };
    let scope_context = match scope {
        InspectScope::Pid(pid) => format!("inventory --pid {pid}"),
        InspectScope::System => "inventory --system".to_string(),
    };
    match collected.map(|catalog| {
        coordinator.apply_catalog(catalog, guard, &mut *identity, pass_deadline, now)
    }) {
        Ok(report) => Ok((report, None)),
        Err(error) if coordinator.passes() == 0 => Err(error).with_context(|| scope_context),
        Err(error) => {
            // The error text can carry target-controlled strings (paths):
            // escaped once here for stderr and the dashboard log alike.
            let warning = format!(
                "p11scope: pass failed, continuing without its scan: {}",
                crate::render::escape_controls(&format!("{error:#}"))
            );
            let report =
                coordinator.observe_empty_pass(guard, identity, &format!("{error:#}"), now);
            Ok((report, Some(warning)))
        }
    }
}

/// Incremental stream position: gaps are push-only until the bound,
/// so an index plus the suppressed counter replays exactly the new
/// loss on every pass; edges keep one digest each (bounded by the edge
/// limit) so only changes are streamed (DR-C5-EDGE); instances keep one
/// tracked record each with separate dirty flags for the two instance
/// kinds under one shared per-pass quota.
pub(crate) struct StreamState {
    pub(in crate::inventory) gaps: GapEmitter,
    pub(in crate::inventory) metadata: crate::caller_metadata::consumer::MetadataEmitter,
    pub(in crate::inventory) edges: EdgeEmitter,
    pub(in crate::inventory) instances: InstanceEmitter,
    pub(in crate::inventory) key_operations: KeyOperationEmitter,
    pub(in crate::inventory) key_publisher: crate::key_operation_projection::ObservationPublisher,
    /// The last stream-window view a pass published: the prior every
    /// user-visible view reuses while a Joint publication pends. The
    /// run functions seed it with the opening capture; `None` only
    /// before seeding (and in harnesses that never publish).
    pub(in crate::inventory) last_stream_view: Option<Arc<Presentation>>,
    pub(in crate::inventory) emitted_suppressed: u64,
    /// Unbound witness rows per (module, reason) already counted on a
    /// pass marker.
    pub(in crate::inventory) emitted_unbound: BTreeMap<(ModuleId, &'static str), u64>,
    /// Periodic `totals` cadence (`--event-interval`); `None` ⇒ off.
    pub(crate) totals: Option<TotalsCadence>,
    /// Emitter queues still waiting after the last commit: the totals
    /// `deferred` section.
    pub(crate) last_deferred: DeferredCounts,
}

impl StreamState {
    pub(crate) fn new() -> Self {
        Self {
            gaps: GapEmitter::new(),
            metadata: crate::caller_metadata::consumer::MetadataEmitter::default(),
            edges: EdgeEmitter::new(),
            instances: InstanceEmitter::new(),
            key_operations: KeyOperationEmitter::new(),
            key_publisher: crate::key_operation_projection::ObservationPublisher::new(),
            last_stream_view: None,
            emitted_suppressed: 0,
            emitted_unbound: BTreeMap::new(),
            totals: None,
            last_deferred: DeferredCounts::default(),
        }
    }

    /// Install a pre-loaded key publisher (N11 stale-publication
    /// tests): the finish path publishes the current presentation
    /// into this publisher, which may retain an older selection.
    #[cfg(test)]
    pub(crate) fn reference_key_publisher(
        &mut self,
        publisher: crate::key_operation_projection::ObservationPublisher,
    ) {
        self.key_publisher = publisher;
    }
}

/// (module, reason) entries one pass marker lists before it sums the rest
/// as `unbound_rows_truncated`.
pub(in crate::inventory) const UNBOUND_ROWS_PER_PASS: usize = 256;

/// R-C51-2: the unbound witness rows staged since the previous pass
/// marker, per (module, reason) — the delta of the modules' cumulative
/// `unbound_use.reasons` — listed up to `limit` entries in (module,
/// reason) order, the rest summed as truncated. Rows never name a pid.
pub(in crate::inventory) fn unbound_rows_delta<'a>(
    state: &mut StreamState,
    modules: impl Iterator<Item = (ModuleId, &'a crate::discovery::caller_registry::UnboundUse)>,
    limit: usize,
) -> (Vec<serde_json::Value>, u64) {
    let mut listed = Vec::new();
    let mut truncated = 0u64;
    for (id, unbound) in modules {
        for (&reason, &count) in &unbound.reasons {
            let emitted = state.emitted_unbound.entry((id, reason)).or_default();
            let delta = count.saturating_sub(*emitted);
            *emitted = (*emitted).max(count);
            if delta == 0 {
                continue;
            }
            if listed.len() < limit {
                listed.push(serde_json::json!({
                    "module": id.label(),
                    "reason": reason,
                    "rows": delta,
                }));
            } else {
                truncated = truncated.saturating_add(delta);
            }
        }
    }
    (listed, truncated)
}

/// Adds this pass's unbound witness rows to a pass marker.
pub(in crate::inventory) fn add_unbound_rows(
    payload: &mut serde_json::Value,
    state: &mut StreamState,
    presentation: &Presentation,
) {
    let (rows, truncated) = unbound_rows_delta(
        state,
        presentation.modules.iter().filter_map(|module| {
            module
                .unbound_use
                .as_ref()
                .map(|unbound| (module.id, unbound))
        }),
        UNBOUND_ROWS_PER_PASS,
    );
    payload["unbound_rows"] = serde_json::Value::from(rows);
    payload["unbound_rows_truncated"] = serde_json::Value::from(truncated);
}

/// Append one committed pass to the event stream: caller turnover,
/// every new gap verbatim, then the pass marker with this pass's loss
/// accounting. A refused capture produces stream gaps identical in
/// meaning to snapshot gaps (same subject/reason/budget). Shared with
/// the loop-regression harness, which streams through the real emitters.
pub(crate) fn emit_pass_events(
    writer: &mut EventWriter,
    state: &mut StreamState,
    report: &PassReport,
    presentation: &Presentation,
    now_ns: u64,
) -> Result<(), String> {
    emit_commit(writer, state, report, presentation, false, now_ns)
}

/// The one commit emitter (C5.9's single gap emitter): caller events, the
/// fresh gaps through `state.gaps` (unflushed: the classic path's
/// `finish_output` flushes), the changed edges through `state.edges`
/// (capped per pass; `finish_output` sweeps the rest), then the pass
/// marker with its loss accounting, edge record counts and unbound row
/// counts; `final` marks the native stop's commit.
/// Append one `totals` event when the `--event-interval` cadence is
/// due at this pass (pass commits only: the stop commit's `ended`
/// and the final report already carry the final counts). Returns
/// whether a line was appended. Rides the existing pass tick — one
/// small append inside the pass's own commit batch — so there is no
/// new thread and stop never waits for it.
pub(in crate::inventory) fn emit_totals_if_due(
    writer: &mut EventWriter,
    state: &mut StreamState,
    report_pass: u64,
    presentation: &Presentation,
    now_ns: u64,
) -> Result<bool, String> {
    let due = state
        .totals
        .as_ref()
        .is_some_and(|cadence| cadence.due(now_ns));
    if !due {
        return Ok(false);
    }
    let payload = crate::inventory_events::totals_payload(
        report_pass,
        presentation,
        &state.last_deferred,
        writer,
    );
    writer.append("totals", payload, now_ns)?;
    if let Some(cadence) = state.totals.as_mut() {
        cadence.mark_emitted(now_ns);
    }
    Ok(true)
}

pub(in crate::inventory) fn emit_commit(
    writer: &mut EventWriter,
    state: &mut StreamState,
    report: &PassReport,
    presentation: &Presentation,
    stop: bool,
    now_ns: u64,
) -> Result<(), String> {
    // One bounded stdout wait for the whole commit (a no-op for
    // files, which flush per line).
    writer.begin_batch();
    let identities = IdentityIndex::new(presentation);
    for event in &report.events {
        writer.append(
            "caller_event",
            caller_event_payload(event, &identities),
            now_ns,
        )?;
    }
    let metadata_events = state.metadata.emit(writer, presentation, now_ns, false)?;
    // The presentation-synthesized bootstrap row is not a retained
    // recording: it vanishes once a real Joint-birth refusal lands, which
    // breaks the gap emitter's append-only index space (a vanished row
    // swallows the next real row and shifts every later index). Stream
    // retained rows only; the final flush carries a still-silent
    // synthesized row at its tail index.
    let filtered: Option<Vec<crate::inventory_present::GapView>> = presentation
        .gaps
        .iter()
        .any(crate::inventory_present::is_synthetic_bootstrap_gap)
        .then(|| {
            presentation
                .gaps
                .iter()
                .filter(|gap| !crate::inventory_present::is_synthetic_bootstrap_gap(gap))
                .cloned()
                .collect()
        });
    let fresh = state.gaps.emit(
        writer,
        filtered.as_deref().unwrap_or(&presentation.gaps),
        false,
        now_ns,
    )?;
    let edges = state.edges.emit(
        writer,
        &presentation.edges,
        &identities,
        presentation.budgets.edges_limit,
        now_ns,
    )?;
    let instances = state.instances.emit(
        writer,
        &presentation.instances,
        &presentation.semantic_edges,
        presentation.budgets.instances_limit,
        now_ns,
    )?;
    // H9 rows ride from the gated publication (stale-aware), never
    // straight from the fresh presentation: the stream must freeze
    // with a retained publication, not skip ahead of it.
    state
        .key_publisher
        .publish(presentation.object_observations.clone());
    let published = state
        .key_publisher
        .publication()
        .expect("the publisher retains a publication")
        .clone();
    let key_operations = state.key_operations.emit(writer, &published, now_ns)?;
    let suppressed_delta = presentation
        .gaps_suppressed
        .saturating_sub(state.emitted_suppressed);
    state.emitted_suppressed = presentation.gaps_suppressed;
    let mut payload = pass_payload(report, presentation, &published, fresh, suppressed_delta);
    payload["caller_metadata_events"] = metadata_events.into();
    payload["caller_metadata"] = presentation.caller_metadata.summary.json();
    payload["edge_events"] = edges.emitted.into();
    payload["edge_events_deferred"] = edges.deferred.into();
    payload["instance_events"] = instances.instance_emitted.into();
    payload["instance_events_deferred"] = instances.instance_deferred.into();
    payload["semantic_edge_events"] = instances.edge_emitted.into();
    payload["semantic_edge_events_deferred"] = instances.edge_deferred.into();
    payload["key_operation_events"] = key_operations.emitted.into();
    payload["key_operation_events_deferred"] = key_operations.deferred.into();
    add_unbound_rows(&mut payload, state, presentation);
    if stop {
        payload["final"] = serde_json::Value::Bool(true);
    }
    writer.append("pass_committed", payload, now_ns)?;
    // The queues still waiting after this commit: the totals
    // snapshot of this commit reports them as `deferred`.
    state.last_deferred = DeferredCounts {
        edge_events: edges.deferred as u64,
        instance_events: instances.instance_deferred as u64,
        semantic_edge_events: instances.edge_deferred as u64,
        key_operation_events: key_operations.deferred as u64,
    };
    if !stop {
        emit_totals_if_due(writer, state, report.pass, presentation, now_ns)?;
    }
    Ok(())
}

/// Append the native stop's commit to the event stream: the incarnation
/// events and fresh gaps its final staging produced, then one
/// `pass_committed` marked `final` (it commits after the last pass and
/// scans nothing), so the stream's gap accounting stays exact.
pub(crate) fn emit_stop_events(
    writer: &mut EventWriter,
    state: &mut StreamState,
    events: &[CallerEvent],
    passes: u64,
    presentation: &Presentation,
    now_ns: u64,
) -> Result<(), String> {
    let report = PassReport {
        pass: passes.saturating_sub(1),
        scanned: 0,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 0,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: events.to_vec(),
        timings: crate::timing::StageTimings::new(),
    };
    emit_commit(writer, state, &report, presentation, true, now_ns)
}

/// A native run's observation statement: the lane, its settlement (always
/// `unsettled`, ruling D3), how its retirement ended, and the lifecycle
/// feed's own account (C5.7). Absent in the scan lane, whose document is
/// unchanged.
pub(in crate::inventory) fn note_native_observation(
    document: &mut serde_json::Value,
    summary: &LaneSummary,
) {
    let observation = &mut document["observation"];
    observation["lane"] = "native".into();
    observation["settlement"] = crate::inventory_capture::SETTLEMENT.into();
    observation["retirement"] = summary.retirement.label().into();
    // C5.11: the attach mechanism, as the classic `attach_mechanisms`
    // spells it, the operator's selection, and any `auto` fallback reason.
    observation["attach"] = serde_json::json!({
        "selection": summary.backend.selection_label(),
        "mechanism": summary.backend.mechanism(),
        "fallback": summary.backend.fallback,
        "scope_filter": summary.backend.scope_filter.label(),
    });
    let lifecycle = &summary.lifecycle;
    observation["lifecycle"] = serde_json::json!({
        "records": lifecycle.records,
        "ring_loss": lifecycle.ring_loss,
        "malformed": lifecycle.malformed,
        "failed_quanta": lifecycle.failed_quanta,
        "recovery_rescans": lifecycle.recovery_rescans,
    });
}

/// A system run's identity statement (D3d): the resolved sweep proof
/// backend and its first finite fallback, or null. Absent under
/// `--pid`/`--cgroup`, whose implicit default loads nothing.
pub(in crate::inventory) fn note_identity_observation(
    document: &mut serde_json::Value,
    summary: &crate::inspect_system::IdentitySummary,
) {
    document["observation"]["identity"] = summary.json();
}
