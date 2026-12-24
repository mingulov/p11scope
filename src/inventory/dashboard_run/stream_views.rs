//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/dashboard_run.rs

use super::*;

/// What the interactive dashboard run is over.
pub(in crate::inventory) struct DashboardRun {
    pub(in crate::inventory) scope: InventoryRunScope,
    pub(in crate::inventory) engine_scope: Scope,
    pub(in crate::inventory) inventory_scope: Option<InventoryScope>,
    pub(in crate::inventory) cgroup: Option<CgroupDriverState>,
    pub(in crate::inventory) scope_label: String,
    pub(in crate::inventory) started_ns: u64,
    pub(in crate::inventory) max_scan_pids: Option<usize>,
    pub(in crate::inventory) duration: Option<Duration>,
    pub(in crate::inventory) json: bool,
    pub(in crate::inventory) attach_backend: crate::attach::BackendSelection,
    pub(in crate::inventory) event_interval: Option<Duration>,
}

/// The event stream's view of a pass: the classic cumulative window, on
/// both front ends. The stream must not depend on whether `--dashboard` was
/// given (C5.3 review M2): activity is window-dependent, and C5.4's
/// `edge_observed` records carry it.
pub(in crate::inventory) fn stream_presentation<S: ProcessSource>(
    coordinator: &InventoryCoordinator<S>,
    scope_label: &str,
    started_ns: u64,
    now_ns: u64,
) -> Presentation {
    Presentation::capture(
        coordinator,
        scope_label,
        started_ns,
        now_ns,
        coordinator.passes(),
    )
}

/// The dashboard's two views of a pass: the stream's
/// ([`stream_presentation`]) and the display's, whose activity reads
/// through the trailing [`DASHBOARD_ACTIVITY_WINDOW_NS`] (a growing window
/// would pin every historical entry as "recent" forever on screen).
pub(in crate::inventory) fn dashboard_pass_views<S: ProcessSource>(
    coordinator: &InventoryCoordinator<S>,
    scope_label: &str,
    started_ns: u64,
    now_ns: u64,
    semantic: crate::inventory_semantics::SemanticCaptureSummary,
) -> (Presentation, Presentation) {
    let mut display = Presentation::capture_dashboard(
        coordinator,
        scope_label,
        started_ns,
        now_ns,
        coordinator.passes(),
        now_ns,
        DASHBOARD_ACTIVITY_WINDOW_NS,
    );
    display.semantic_capture = semantic;
    let mut stream_view = stream_presentation(coordinator, scope_label, started_ns, now_ns);
    stream_view.semantic_capture = semantic;
    (stream_view, display)
}

/// One dashboard pass on the stream side: the pass's events go out from the
/// classic view ([`stream_presentation`]), never the display's trailing
/// window (C5.3 re-check R2: `edge_observed` carries activity), and only
/// then is the display view handed back for the screen.
#[allow(clippy::too_many_arguments)]
pub(in crate::inventory) fn dashboard_stream_pass<S: ProcessSource>(
    stream: &mut EventLogState,
    state: &mut StreamState,
    report: &PassReport,
    coordinator: &InventoryCoordinator<S>,
    scope_label: &str,
    started_ns: u64,
    now_ns: u64,
    semantic: crate::inventory_semantics::SemanticCaptureSummary,
) -> (Presentation, Option<String>) {
    state.last_stream_view = None;
    trim_pass_heap();
    let (stream_view, display_view) =
        dashboard_pass_views(coordinator, scope_label, started_ns, now_ns, semantic);
    let stream_view = Arc::new(stream_view);
    state.last_stream_view = Some(Arc::clone(&stream_view));
    let error = stream.attempt("pass publication", |writer| {
        emit_pass_events(writer, state, report, &stream_view, now_ns)
    });
    (display_view, error)
}

/// Whether a live read must wait: the Joint driver still owes a
/// publication, or the coordinator still holds an unfinished one
/// the driver already abandoned (a held lane owes nothing, but its
/// wedge still refuses a fresh capture). The stream and the
/// dashboard keep their prior bytes; the final reuses its prior
/// view — so a stuck publication degrades the report instead of
/// panicking past the stop.
pub(in crate::inventory) fn publication_pending_for_view(driver: &ClassicDriver<'_>) -> bool {
    driver.publication_pending() || driver.coordinator().publication_pending()
}

/// The stream view for one pass or stop publication: `None` while
/// a publication pends ([`publication_pending_for_view`]), so the
/// caller emits nothing and the stream keeps its prior bytes and
/// baselines (no commit, no key-operation, caller-event or baseline
/// mutation, no live registry read). Otherwise the fresh view,
/// retained as the prior for later pending views and the finals.
pub(in crate::inventory) fn stream_view_guarded(
    driver: &ClassicDriver<'_>,
    state: &mut StreamState,
    scope_label: &str,
    started_ns: u64,
    now_ns: u64,
) -> Option<Arc<Presentation>> {
    if publication_pending_for_view(driver) {
        return None;
    }
    // Release the previous view and its pass heap before allocating the
    // next, larger one: a retained prior at the top of the heap pins every
    // freed pass block below it, so malloc_trim cannot compact (the pass
    // heap then staircases up with each growing view).
    state.last_stream_view = None;
    trim_pass_heap();
    let mut presentation =
        stream_presentation(driver.coordinator(), scope_label, started_ns, now_ns);
    presentation.semantic_capture = driver.semantic_summary();
    let presentation = Arc::new(presentation);
    state.last_stream_view = Some(Arc::clone(&presentation));
    Some(presentation)
}

/// What one streaming-wrapper certification pass examined: the shared
/// stride units plus how far each scan reached. Tests trip the wired
/// stop source mid-pass and assert the reach freezes, the carry stays
/// intact, and the resume folds every row exactly once.
#[derive(Default)]
pub(crate) struct CertificationReport {
    /// Stride units counted before the pass stopped or completed.
    pub(crate) units: u64,
    /// Caller IDs copied from the emitted view.
    pub(crate) callers_copied: usize,
    /// The identity index completed (built only for exit candidates).
    pub(crate) identity_built: bool,
    /// Callers certified foldable when the carry stage began.
    pub(crate) certified: usize,
    /// The carry committed (replaced) this pass.
    pub(crate) committed: bool,
    /// Rows the fold retired after the commit.
    pub(crate) retired: u64,
}

/// Retire caller rows the last published pass presentation rendered and
/// whose process is proven ended. The presentation already owns the row's
/// facts; the coordinator only drops state that no later render can need.
/// The final view is captured after this, so every caller still present
/// there keeps its row. Reports how far certification reached, like the
/// explicit-query form below.
pub(in crate::inventory) fn retire_rendered_callers<Source: ProcessSource>(
    coordinator: &mut InventoryCoordinator<Source>,
    subset: Option<&crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset>,
    stream: &EventLogState,
    state: &mut StreamState,
    now_ns: u64,
) -> CertificationReport {
    // The certification below scans and hashes before the fold's own
    // entry gate runs, so it paces against the same live stop query:
    // a stopped pass certifies nothing and notes nothing.
    let stop = coordinator.stop_query();
    retire_rendered_callers_with_stop(coordinator, subset, stream, state, now_ns, stop.as_ref())
}

/// [`retire_rendered_callers`] with an explicit stop query, reporting
/// how far certification reached: tests trip the wired stop source
/// mid-pass through it. The plain entry builds the live query from
/// the wired sources itself.
pub(in crate::inventory) fn retire_rendered_callers_with_stop<Source: ProcessSource>(
    coordinator: &mut InventoryCoordinator<Source>,
    subset: Option<&crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset>,
    stream: &EventLogState,
    state: &mut StreamState,
    now_ns: u64,
    stop: &dyn Fn() -> bool,
) -> CertificationReport {
    let mut report = CertificationReport::default();
    if stop() {
        return report;
    }
    let Some(view) = state.last_stream_view.as_ref() else {
        return report;
    };
    // Every scan below counts through the one shared stride — the
    // caller-ID copy, the membership reads, the identity build with
    // its path-minimum scan, and the carry stage — so a stop abandons
    // the pass within one stride with the coordinator carry untouched.
    let mut stride = scopekit_credit::Stride::new();
    let mut ids: Vec<crate::discovery::caller_registry::CallerId> =
        Vec::with_capacity(view.callers.len());
    for caller in view.callers.iter() {
        if stride.unit(stop) {
            report.units = stride.used();
            return report;
        }
        ids.push(caller.id);
        report.callers_copied += 1;
    }
    // Fold only callers whose every edge and instance already
    // streamed (or every caller when no log runs): a
    // folded-never-streamed edge or instance would leave the stream
    // silently incomplete. Unstreamed callers wait for the FIFO to
    // serve them, then fold next pass. Exit candidates gate on the
    // exact terminal payload, never on a once-carried digest alone:
    // a stale carried record with a queued exit revision must keep
    // its row until the queued revision lands (the post-fold forget
    // drops the digest and any queued update together). A stop
    // mid-certification abandons the pass: the carry keeps only
    // fully certified rows, and still-eligible rows re-note next
    // pass.
    let foldable: Vec<crate::discovery::caller_registry::CallerId> = if stream.emits() {
        // One per-caller instance index per call, not one scan per
        // candidate: the registry holds instances in one map.
        let mut instances_by_caller: BTreeMap<
            crate::discovery::caller_registry::CallerId,
            Vec<crate::discovery::caller_registry::instance_input::RegistryInstanceId>,
        > = BTreeMap::new();
        for record in coordinator.registry().instances() {
            instances_by_caller
                .entry(record.caller)
                .or_default()
                .push(record.id);
            if stride.unit(stop) {
                report.units = stride.used();
                return report;
            }
        }
        // The emitted view's identity index, built once and only when
        // an exit candidate exists: only proven-ended callers pay for
        // exact payload comparisons.
        let mut identities: Option<IdentityIndex<'_>> = None;
        let mut foldable = Vec::new();
        for id in ids {
            if stride.unit(stop) {
                report.units = stride.used();
                return report;
            }
            let candidate = coordinator.adapter().record(id).is_some_and(|record| {
                record.retired
                    && matches!(
                        record.lifecycle,
                        crate::discovery::caller_registry::CallerLifecycle::Exited
                            | crate::discovery::caller_registry::CallerLifecycle::ExecRetired
                    )
            });
            if !candidate {
                // Live rows cannot fold this pass; keep the
                // current once-streamed noting so the set still
                // reflects the view. Each membership read counts:
                // an uncounted `all` would scan whole tables past a
                // stop.
                let mut streamed = true;
                for edge in coordinator.registry().edges_of(id) {
                    if stride.unit(stop) {
                        report.units = stride.used();
                        return report;
                    }
                    if !state.edges.has_record(id, edge.module) {
                        streamed = false;
                        break;
                    }
                }
                if streamed && let Some(members) = instances_by_caller.get(&id) {
                    for instance in members {
                        if stride.unit(stop) {
                            report.units = stride.used();
                            return report;
                        }
                        if !state.instances.has_record(*instance) {
                            streamed = false;
                            break;
                        }
                    }
                }
                if streamed {
                    foldable.push(id);
                }
                continue;
            }
            if identities.is_none() {
                // Two statements: the pacing closure borrows the
                // counter, so it must drop before the abort reads it.
                let built = IdentityIndex::new_counted(view, || stride.unit(stop));
                let Some(built) = built else {
                    report.units = stride.used();
                    return report;
                };
                report.identity_built = true;
                identities = Some(built);
            }
            let index = identities.as_ref().expect("built above");
            let mut edges_terminal = true;
            for edge in coordinator.registry().edges_of(id) {
                if stride.unit(stop) {
                    report.units = stride.used();
                    return report;
                }
                let terminal = view
                    .edges
                    .binary_search_by_key(&(edge.caller, edge.module), |row| {
                        (row.caller, row.module)
                    })
                    .ok()
                    .is_some_and(|at| {
                        state.edges.terminal_published(
                            edge.caller,
                            edge.module,
                            &view.edges[at],
                            index,
                        )
                    });
                if !terminal {
                    edges_terminal = false;
                    break;
                }
            }
            let mut instances_terminal = true;
            if let Some(members) = instances_by_caller.get(&id) {
                for instance in members {
                    if stride.unit(stop) {
                        report.units = stride.used();
                        return report;
                    }
                    let (Some(in_at), Some(edge_at)) = (
                        view.instances
                            .binary_search_by_key(instance, |row| row.id)
                            .ok(),
                        view.semantic_edges
                            .binary_search_by_key(instance, |row| row.instance)
                            .ok(),
                    ) else {
                        instances_terminal = false;
                        break;
                    };
                    if !state.instances.terminal_published(
                        *instance,
                        &view.instances[in_at],
                        &view.semantic_edges[edge_at],
                    ) {
                        instances_terminal = false;
                        break;
                    }
                }
            }
            if edges_terminal && instances_terminal {
                foldable.push(id);
            }
        }
        report.units = stride.used();
        foldable
    } else {
        ids
    };
    // The carry from a credit-deferred pass must not authorize a
    // fold this pass excludes: a caller whose terminal payload changed
    // while its revision waits in the FIFO keeps its row (and its
    // queued update) until the revision lands. Still-eligible rows are
    // re-noted every pass, so a deferred row never strands. The new
    // carry stages locally through the shared stride — an abort
    // discards it with the coordinator carry untouched — and commits
    // wholesale: retain-then-note equalled the certified set exactly,
    // so the assignment changes nothing but the pacing.
    report.certified = foldable.len();
    let mut certified: BTreeSet<crate::discovery::caller_registry::CallerId> = BTreeSet::new();
    for id in foldable.iter() {
        if stride.unit(stop) {
            report.units = stride.used();
            return report;
        }
        certified.insert(*id);
    }
    report.units = stride.used();
    coordinator.set_rendered_callers(certified);
    report.committed = true;
    // The fold paces its planning strides against the live stop
    // query (the local flag plus the operator counter, when wired),
    // so a stop delivered mid-fold aborts within one stride.
    let receipt = coordinator.retire_rendered_callers(now_ns, subset);
    report.retired = receipt.retired;
    // Folded rows left the snapshot: drop their stream digests so the
    // emitters stay bounded by live rows.
    for (caller, module) in receipt.folded_edges {
        state.edges.forget(caller, module);
    }
    for instance in receipt.folded_instances {
        state.instances.forget(instance);
    }
    report
}

/// The dashboard pass views: `None` while a publication pends
/// ([`publication_pending_for_view`]), so the caller skips both the
/// stream emit and the display offer and both keep their prior view.
/// Otherwise the display view with its stream error, as
/// [`dashboard_stream_pass`].
pub(in crate::inventory) fn dashboard_pass_guarded(
    driver: &ClassicDriver<'_>,
    stream: &mut EventLogState,
    state: &mut StreamState,
    report: &PassReport,
    scope_label: &str,
    started_ns: u64,
    now_ns: u64,
) -> Option<(Presentation, Option<String>)> {
    if publication_pending_for_view(driver) {
        return None;
    }
    Some(dashboard_stream_pass(
        stream,
        state,
        report,
        driver.coordinator(),
        scope_label,
        started_ns,
        now_ns,
        driver.semantic_summary(),
    ))
}

/// The final report view shared by the classic and dashboard
/// finals: the prior stream view while a publication pends
/// ([`publication_pending_for_view`], with the current lane-side
/// summary, which is not a registry read), so the report reuses the
/// last completed observation instead of a partial live read.
/// Pending without a prior (only before the opening seed, which the
/// run functions always install) falls back to a fresh capture: the
/// stop must still write its report.
pub(in crate::inventory) fn final_view_guarded(
    driver: &ClassicDriver<'_>,
    state: &StreamState,
    scope_label: &str,
    started_ns: u64,
    ended_ns: u64,
) -> Presentation {
    if publication_pending_for_view(driver)
        && let Some(prior) = state.last_stream_view.as_ref()
    {
        let mut view = (**prior).clone();
        view.semantic_capture = driver.semantic_summary();
        // Terminal pre-arm rows are a pure coordinator read, not a
        // registry publication: the hook already ended the watches, so
        // the pending final shows them terminal, like every fresh final.
        view.prearm = driver.coordinator().prearm_rows();
        return view;
    }
    let mut presentation = Presentation::capture(
        driver.coordinator(),
        scope_label,
        started_ns,
        ended_ns,
        driver.coordinator().passes(),
    );
    presentation.semantic_capture = driver.semantic_summary();
    presentation
}
