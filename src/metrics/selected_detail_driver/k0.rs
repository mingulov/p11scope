//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/metrics/selected_detail_driver.rs

use super::*;

/// One exec-witness snapshot for a K0 window bound: the broad tap's
/// facts, `None` when the session carries no PID witness, `Err` when
/// the witness failed. Production snapshots come from
/// `Session::pid_lifecycle_facts`; twins script them.
pub(crate) type K0Facts = Result<Option<LifecycleFacts>, PidContinuityRefusal>;

/// The open K0 window: the resolved selection, the detail collector
/// holding the selection-time read as its baseline, the
/// selection-time witness facts, the selection-time discovery losses,
/// the selection read's monotonic start stamp (lifecycle strictly
/// before it is outside the window), and the collector limits (reused for the close
/// read so both bounds share one budget).
pub(crate) struct K0Window {
    resolved: ResolvedSelection,
    collector: CounterCollector,
    before: LifecycleFacts,
    before_losses: [u64; 2],
    selection_stamp: Option<u64>,
    limits: CounterLimits,
}

impl K0Window {
    /// Selection-time comparable losses, for the K0 debug line (T-2).
    pub(crate) fn before_losses(&self) -> [u64; 2] {
        self.before_losses
    }
}

/// Whether a reading's rows disagree with themselves. Every counted return adds
/// one return-value count and the values are read first, so a call that returns
/// between the two passes leaves them apart (as a full value table does).
fn k0_read_torn(read: &CounterRead) -> bool {
    read.view().rows.is_ok_and(|rows| {
        rows.iter().any(|row| {
            let row = row.view();
            let values: u128 = row.rv_counts.values().map(|&count| u128::from(count)).sum();
            values != u128::from(row.returned)
        })
    })
}

/// Takes the closing reading once more when it comes out torn. The close body
/// still refuses when the second one is torn too.
pub(in crate::metrics) fn k0_read_again_when_torn(
    mut read: impl FnMut() -> Result<CounterRead, ReadStage>,
) -> Result<CounterRead, ReadStage> {
    let first = read();
    if first.as_ref().is_ok_and(k0_read_torn) {
        // Free the first reading's charge before the second one reserves.
        drop(first);
        return read();
    }
    first
}

/// Map a failed K0 read to its ledger word: quarantine and pool
/// pressure name themselves, a missing binding names the broad, and
/// every other stage maps to the topology catch-all (the existing
/// `read_stage_refusal` precedent, with pool pressure named precisely
/// instead of folded into the catch-all).
fn k0_read_refusal(stage: ReadStage) -> SelectedDriverRefusal {
    match stage {
        ReadStage::Shape(ReaderShapeCause::BindingAbsent) => SelectedDriverRefusal::Detail(
            SelectedDetailRefusal::Gate(DetailToggleRefusal::BroadNotCounter),
        ),
        ReadStage::BankQuarantined => SelectedDriverRefusal::Detail(SelectedDetailRefusal::Gate(
            DetailToggleRefusal::Quarantined,
        )),
        ReadStage::Budget => {
            SelectedDriverRefusal::Detail(SelectedDetailRefusal::Gate(DetailToggleRefusal::Budget))
        }
        _ => SelectedDriverRefusal::Detail(SelectedDetailRefusal::BroadPlanTopology),
    }
}

/// Open the K0 window over an already-recorded resolution: validate
/// the selection-time witness facts, then observe the selection-time
/// broad read through a dedicated collector (`Initial` installs the
/// baseline). A failed read or unprovable witness records its mapped
/// refusal and opens nothing; aggregate capture is untouched.
/// Metrics-internal like the reads it observes: production enters
/// through [`open_k0_production`].
#[cfg_attr(not(test), allow(dead_code))] // Zero-loss open for twins; production opens with its losses.
pub(in crate::metrics) fn open_k0_window(
    resolved: ResolvedSelection,
    limits: CounterLimits,
    reserve: SemanticResourceReserver,
    before: Result<CounterRead, ReadStage>,
    before_facts: K0Facts,
    ledger: &mut SelectionLedger,
) -> Option<K0Window> {
    open_k0_window_with_losses(
        resolved,
        limits,
        reserve,
        before,
        before_facts,
        [0, 0],
        ledger,
    )
}

/// Open the K0 window with explicit selection-time discovery losses:
/// twins script growth, production passes the live snapshot.
pub(in crate::metrics) fn open_k0_window_with_losses(
    resolved: ResolvedSelection,
    limits: CounterLimits,
    reserve: SemanticResourceReserver,
    before: Result<CounterRead, ReadStage>,
    before_facts: K0Facts,
    before_losses: [u64; 2],
    ledger: &mut SelectionLedger,
) -> Option<K0Window> {
    let before_witness = match before_facts {
        Ok(Some(facts)) => facts,
        _ => {
            ledger.mark_selection_refused(
                SelectedDriverRefusal::Detail(SelectedDetailRefusal::BroadPlanTopology).name(),
            );
            return None;
        }
    };
    // The selection read's monotonic start stamp: lifecycle strictly
    // before it is outside the window. The read stamps `started` before
    // any bank access and `finished` after the last one (its bounds
    // encompass the component reads, not an atomic snapshot), so a
    // lifecycle record inside the read, or tied with its start, could
    // fall between the selected slot's read and the read's end and
    // stays inside the window.
    let selection_stamp = match &before {
        Ok(read) => read.view().window.map(|window| window.started_ns),
        Err(_) => None,
    };
    if let Ok(read) = &before
        && let Ok(rows) = read.view().rows
    {
        ledger.note_opening_reading(
            rows.iter()
                .map(|row| row.view())
                .find_map(|row| (row.slot == resolved.slot).then_some((row.entered, row.returned))),
        );
    }
    let mut collector = CounterCollector::new(limits, reserve);
    match collector.observe(before) {
        CounterObservation::Initial => {}
        CounterObservation::ReadFailed(stage) => {
            ledger.mark_selection_refused(k0_read_refusal(stage).name());
            return None;
        }
        // A first observation never advances (no baseline exists
        // yet) and never changes generation (none is installed);
        // both arms refuse closed if the collector ever says so.
        CounterObservation::Unavailable(_)
        | CounterObservation::GenerationChanged { .. }
        | CounterObservation::Advanced { .. } => {
            ledger.mark_selection_refused(
                SelectedDriverRefusal::Detail(SelectedDetailRefusal::BroadPlanTopology).name(),
            );
            return None;
        }
    }
    Some(K0Window {
        resolved,
        collector,
        before: before_witness,
        before_losses,
        selection_stamp,
        limits,
    })
}

/// Close the K0 window: close-boundary, slot-retirement,
/// exec-witness, and loss checks in contract order, then the close
/// read through the collector and the aggregate/detail render. Any
/// void records its named refusal; `lineage`, `aggregate` and
/// `detail` stay absent and the main report's aggregate alone
/// carries the capture. Metrics-internal like the reads it observes:
/// production enters through [`close_k0_production`].
#[cfg_attr(not(test), allow(dead_code))] // No-tail close for twins; production closes with its tail.
pub(in crate::metrics) fn close_k0_window(
    window: K0Window,
    close_plan: &AttachPlan,
    after: Result<CounterRead, ReadStage>,
    after_facts: K0Facts,
    clean_close: bool,
    ledger: &mut SelectionLedger,
) {
    close_k0_window_with_tail_and_losses(
        window,
        close_plan,
        after,
        after_facts,
        clean_close,
        &[],
        0,
        [0, 0],
        ledger,
    );
}

/// Close the K0 window with explicit close-time discovery losses:
/// twins script growth, production passes the live snapshot.
#[cfg_attr(not(test), allow(dead_code))] // No-tail loss close for twins; production closes with its tail.
pub(in crate::metrics) fn close_k0_window_with_losses(
    window: K0Window,
    close_plan: &AttachPlan,
    after: Result<CounterRead, ReadStage>,
    after_facts: K0Facts,
    clean_close: bool,
    after_losses: [u64; 2],
    ledger: &mut SelectionLedger,
) {
    close_k0_window_with_tail_and_losses(
        window,
        close_plan,
        after,
        after_facts,
        clean_close,
        &[],
        0,
        after_losses,
        ledger,
    );
}

/// Scan the shutdown-tail discovery records for a lifecycle hit on
/// the selected caller: an EXEC or a tap fault (malformed tail).
/// PID-matched like the tap: other PIDs never hit. Records stamped
/// strictly before the selection read's start are outside the window
/// and are ignored (a tie stays inside); a zero timestamp never is
/// (clock fault, fail closed). An
/// in-window EXEC voids as caller-changed whatever its case (a
/// faulting case fails closed the same way). A leader exit never
/// voids: the counter bank's probes are bound to the original task in
/// the kernel, so a later process reusing the PID cannot add counts
/// and the exit ends the window cleanly; a zero-timestamp exit still
/// fails closed as caller-changed like the tap's fault. A malformed
/// tail fails closed as caller-changed.
fn scan_k0_tail(
    pid: u32,
    records: &[DiscoveryRecord],
    malformed: u64,
    selection_stamp: Option<u64>,
) -> Option<SelectedDriverRefusal> {
    use SelectedDriverRefusal::Promotion;
    if malformed > 0 {
        return Some(Promotion(PromotionRefusal::CallerChanged));
    }
    for record in records {
        if (record.pid_tgid >> 32) as u32 != pid {
            continue;
        }
        if record.hook_ts_ns != 0
            && let Some(stamp) = selection_stamp
            && record.hook_ts_ns < stamp
        {
            continue;
        }
        match record.kind {
            DISCOVERY_KIND_EXEC => {
                return Some(Promotion(PromotionRefusal::CallerChanged));
            }
            DISCOVERY_KIND_LEADER_EXIT if record.hook_ts_ns == 0 => {
                return Some(Promotion(PromotionRefusal::CallerChanged));
            }
            _ => {}
        }
    }
    None
}

/// Close the K0 window with its shutdown-tail records: the shared
/// close body plus a PID-matched scan of the discovery records that
/// were staged during quiescence and drained in the terminal drain —
/// the tail the pre-quiescence witness snapshot cannot see. A tail
/// EXEC or fault voids as caller-changed in the witness step's
/// contract position (after retirement, before loss); a tail exit ends
/// cleanly. Twins stage the tail directly; production collects it from
/// the terminal drains.
#[cfg_attr(not(test), allow(dead_code))] // Zero-loss tail close for twins; production closes with its losses.
#[allow(clippy::too_many_arguments)] // One close over all retained inputs; twins drive it directly.
pub(in crate::metrics) fn close_k0_window_with_tail(
    window: K0Window,
    close_plan: &AttachPlan,
    after: Result<CounterRead, ReadStage>,
    after_facts: K0Facts,
    clean_close: bool,
    tail_records: &[DiscoveryRecord],
    tail_malformed: u64,
    ledger: &mut SelectionLedger,
) {
    close_k0_window_with_tail_and_losses(
        window,
        close_plan,
        after,
        after_facts,
        clean_close,
        tail_records,
        tail_malformed,
        [0, 0],
        ledger,
    );
}

/// Close the K0 window with tail plus explicit close-time discovery
/// losses: twins script growth, production passes the live snapshot.
#[allow(clippy::too_many_arguments)] // One close over all retained inputs; twins drive it directly.
pub(in crate::metrics) fn close_k0_window_with_tail_and_losses(
    window: K0Window,
    close_plan: &AttachPlan,
    after: Result<CounterRead, ReadStage>,
    after_facts: K0Facts,
    clean_close: bool,
    tail_records: &[DiscoveryRecord],
    tail_malformed: u64,
    after_losses: [u64; 2],
    ledger: &mut SelectionLedger,
) {
    use super::super::selected_detail::{render_aggregate_bracket, render_detail_rows};
    use SelectedDriverRefusal::{Detail, Promotion};
    let K0Window {
        resolved,
        mut collector,
        before,
        before_losses,
        selection_stamp,
        limits: _,
    } = window;
    // Discovery loss inside the window voids the detail: a missed
    // lifecycle record fails closed like the witness it would have fed.
    // Truncation (including a terminal drain stopped at its allowance)
    // voids as broad-stopping with the unclean boundary; ring loss voids
    // as caller-changed with the exec witness.
    let [ring_grew, truncated_grew] = [0, 1].map(|kind| after_losses[kind] > before_losses[kind]);
    if !clean_close || truncated_grew {
        ledger.mark_selection_refused(
            Detail(SelectedDetailRefusal::Gate(
                DetailToggleRefusal::BroadStopping,
            ))
            .name(),
        );
        return;
    }
    let published = close_plan.slots.iter().any(|slot| {
        slot.index == resolved.slot
            && slot.object == resolved.physical.object
            && slot.file_offset == resolved.physical.file_offset
    });
    if !published {
        ledger.mark_selection_refused(
            Detail(SelectedDetailRefusal::Gate(
                DetailToggleRefusal::NotPublished,
            ))
            .name(),
        );
        return;
    }
    let after_witness = match after_facts {
        Ok(Some(facts)) => facts,
        _ => {
            ledger.mark_selection_refused(Promotion(PromotionRefusal::CallerChanged).name());
            return;
        }
    };
    if ring_grew {
        ledger.mark_selection_refused(Promotion(PromotionRefusal::CallerChanged).name());
        return;
    }
    if after_witness.fault_serial != before.fault_serial {
        ledger.mark_selection_refused(Promotion(PromotionRefusal::CallerChanged).name());
        return;
    }
    // An exec stamped strictly before the selection read's start is
    // outside the window (the owned child's own startup exec); a tie,
    // an exec inside the read and any later exec void. A zero
    // timestamp never is outside (fail closed).
    if after_witness.exec_since(&before, selection_stamp) {
        ledger.mark_selection_refused(Promotion(PromotionRefusal::CallerChanged).name());
        return;
    }
    if let Some(refusal) = scan_k0_tail(
        resolved.original.pid(),
        tail_records,
        tail_malformed,
        selection_stamp,
    ) {
        ledger.mark_selection_refused(refusal.name());
        return;
    }
    // A leader exit never voids: the counter bank's probes are bound
    // to the original task, so the exit ends the window cleanly and a
    // later PID reuse cannot add counts. Any later exec still voids
    // above; greatest_break growth is ignored.
    //
    // A damaged owner state in the kernel stops every hook: neither an
    // exec nor a call is recorded from then on, and no loss is counted.
    // Kernel evidence that was not read cannot rule that out.
    if let Ok(read) = &after {
        let kernel = read.view().kernel;
        if kernel.control.halted() || kernel.unknown_cells != 0 {
            ledger.mark_selection_refused(Promotion(PromotionRefusal::CallerChanged).name());
            return;
        }
    }
    let mut deltas = match collector.observe(after) {
        CounterObservation::Advanced { deltas, .. } => deltas,
        CounterObservation::ReadFailed(stage) => {
            ledger.mark_selection_refused(k0_read_refusal(stage).name());
            return;
        }
        CounterObservation::Unavailable(_)
        | CounterObservation::GenerationChanged { .. }
        | CounterObservation::Initial => {
            ledger.mark_selection_refused(Detail(SelectedDetailRefusal::BroadPlanTopology).name());
            return;
        }
    };
    // Torn-read guard: each bracketing read takes the return-value map
    // first and the slot stats after, so a window overlapping live
    // calls can pair one read's stats with the other's return-value
    // counts. Bank returns run native `p11_bank_complete`/`_timed`,
    // which count the return before its return value, and a full
    // return-value table does not void the read (its counts are a
    // lower bound), so a windowed row whose `rv_counts` sum differs
    // from its `returned` delta is torn in either direction: refuse
    // the detail as a topology mismatch rather than render rows that
    // disagree with the main report.
    if deltas.iter().any(|delta| {
        delta
            .rv_counts
            .values()
            .map(|&count| u128::from(count))
            .sum::<u128>()
            != u128::from(delta.returned)
    }) {
        ledger.note_torn_window();
        ledger.mark_selection_refused(Detail(SelectedDetailRefusal::BroadPlanTopology).name());
        return;
    }
    let current = collector
        .current()
        .expect("an advanced K0 collector holds its close read");
    let view = current.view();
    ledger.aggregate = Some(render_aggregate_bracket(&deltas, view.mode, 1, 2));
    deltas.retain_slot(resolved.slot);
    ledger.detail = Some(render_detail_rows(
        &deltas,
        view.mode,
        view.generation.get(),
    ));
}

/// One production K0 read off the broad banks: the binding comes only
/// from actual preparation, and a missing binding or a quarantined
/// broad maps to its own stage. Charges the caller's reserver — the
/// Engine's counter pool in production — exactly like a broad tick
/// read; no new pool, object, or reservation.
fn k0_broad_read(
    session: &Session,
    plan: &AttachPlan,
    pins: &PinnedObjects,
    limits: CounterLimits,
    reserve: &SemanticResourceReserver,
) -> Result<CounterRead, ReadStage> {
    let binding = session
        .counter_reader_binding()
        .map_err(|refusal| match refusal {
            BankRefusal::Quarantined => ReadStage::BankQuarantined,
            _ => ReadStage::BankRouting,
        })?;
    match binding {
        Some(binding) => {
            super::super::counter_reader::read_bound(binding, plan, pins, limits, reserve)
        }
        None => Err(ReadStage::Shape(ReaderShapeCause::BindingAbsent)),
    }
}

/// K0-comparable discovery losses: lost ring records, and the live
/// truncation total minus the exit-ended loader scans and rejects,
/// which prove their process exited and are not discovery loss. State
/// and read failures are not here: only the hooks on the calls that
/// return function tables count them, and a missed table alone hides
/// neither an exec nor a call of the selected function. A failure that
/// also stopped the hooks is seen by the close in the kernel evidence.
/// The report still carries them. Production snapshots both ends
/// of the window through this (contract §5 step 1 voids on growth of
/// real loss only), so a short `run` child that exits before its
/// provider load is processed leaves exit-only growth that renders
/// instead of voiding.
pub(crate) fn k0_comparable_losses(facts: &crate::render::CaptureFacts) -> [u64; 2] {
    let [ring, _state, _read, truncated] = facts.discovery_losses();
    [
        ring,
        truncated.saturating_sub(facts.exit_ended_truncations()),
    ]
}

/// Production K0 open inside `capture_profile`: the selection-time
/// broad read plus the shared open body. Plain budget numbers cross
/// the metrics boundary (the limits type stays metrics-internal).
#[allow(clippy::too_many_arguments)] // One production open over all retained inputs; twins drive the core directly.
pub(crate) fn open_k0_production(
    resolved: ResolvedSelection,
    rows: usize,
    rv_keys: usize,
    reserve: SemanticResourceReserver,
    session: &Session,
    plan: &AttachPlan,
    pins: &PinnedObjects,
    before_facts: K0Facts,
    before_losses: [u64; 2],
    owned: bool,
    ledger: &mut SelectionLedger,
) -> Option<K0Window> {
    let comparable = clock_origins_comparable();
    if let Some(refusal) = k0_owned_clock_refusal(owned, comparable) {
        // Name the clock cause on stderr: the report carries the
        // refusal word, the operator gets the reason. Bounded
        // transport, like every capture diagnostic.
        let _ = crate::sink::try_stderr_line(&format!(
            "p11scope: owned --select-endpoint detail refused as {}: {}",
            refusal.name(),
            crate::attach::clock_origins_incomparable_reason()
                .unwrap_or("the kernel and userspace monotonic clocks cannot be compared"),
        ));
        ledger.mark_selection_refused(refusal.name());
        return None;
    }
    let limits = CounterLimits { rows, rv_keys };
    let before = k0_broad_read(session, plan, pins, limits, &reserve);
    let mut window = open_k0_window_with_losses(
        resolved,
        limits,
        reserve,
        before,
        before_facts,
        before_losses,
        ledger,
    )?;
    // The selection stamp bounds lifecycle by kernel-vs-userspace
    // monotonic comparison; without comparable clock origins the bound
    // is unprovable, so no observation is ignored (a `--pid` target's
    // window still opens; owned `run` refused above).
    if !comparable {
        window.selection_stamp = None;
    }
    Some(window)
}

/// K0-3 fallback: owned `run` needs the selection stamp to ignore the
/// child's own startup exec, which always precedes the window. Without
/// comparable kernel and userspace monotonic clock origins (a time
/// namespace offset, or a kernel without the timens files) the stamp is
/// unprovable and that exec would void every window as caller-changed,
/// so the selection refuses up front by name instead: the scope cannot
/// carry a detail here. A `--pid` target needs no stamp (it predates
/// the window), so its window opens without one.
pub(crate) fn k0_owned_clock_refusal(
    owned: bool,
    comparable: bool,
) -> Option<SelectedDriverRefusal> {
    (owned && !comparable).then_some(SelectedDriverRefusal::Promotion(
        PromotionRefusal::ScopeUnsupported,
    ))
}

/// Everything `run_terminal` needs to close an opened K0 window: the
/// window, the close witness facts snapshotted before quiescence, the
/// shutdown-tail discovery records drained after that snapshot, and
/// whether the close boundary is proven clean.
pub(crate) struct K0Close {
    pub(crate) window: K0Window,
    pub(crate) facts: K0Facts,
    pub(crate) clean: bool,
    pub(crate) tail_records: Vec<DiscoveryRecord>,
    pub(crate) tail_malformed: u64,
}

/// Production K0 close inside `run_terminal`: the close read off the
/// broad banks, then the shared close body with the tail. The close
/// read runs even when the boundary is unclean; the close body
/// discards it before observing and voids as broad-stopping.
pub(crate) fn close_k0_production(
    close: K0Close,
    session: &Session,
    plan: &AttachPlan,
    pins: &PinnedObjects,
    after_losses: [u64; 2],
    ledger: &mut SelectionLedger,
) {
    let K0Close {
        window,
        facts,
        clean,
        tail_records,
        tail_malformed,
    } = close;
    let after = k0_read_again_when_torn(|| {
        k0_broad_read(
            session,
            plan,
            pins,
            window.limits,
            window.collector.reserver(),
        )
    });
    close_k0_window_with_tail_and_losses(
        window,
        plan,
        after,
        facts,
        clean,
        &tail_records,
        tail_malformed,
        after_losses,
        ledger,
    );
}

/// Compose the additive `selected_detail` evidence object (M2
/// additive-first: this one object, no existing key touched):
/// `selection` (resolved slot or named refusal), `events` (window
/// and driver rows in tick order), `lineage` + `aggregate` (the
/// close products, absent without a close), `detail` (staged for
/// the counter-child future; absent until detail deltas record).
pub(crate) fn with_selected_detail(
    mut document: serde_json::Value,
    ledger: &SelectionLedger,
) -> serde_json::Value {
    let mut section = serde_json::Map::new();
    if let Some(selection) = ledger.selection.as_ref() {
        let mut record = serde_json::Map::new();
        record.insert(
            "endpoint".into(),
            serde_json::Value::String(selection.endpoint.clone()),
        );
        if let Some(slot) = selection.slot {
            record.insert("slot".into(), serde_json::json!(slot));
        }
        if let Some(offset) = selection.file_offset {
            record.insert("file_offset".into(), serde_json::json!(offset));
        }
        if !selection.names.is_empty() {
            record.insert("names".into(), serde_json::json!(selection.names));
        }
        if let Some(refusal) = selection.refusal {
            record.insert("refusal".into(), serde_json::json!(refusal));
        }
        section.insert("selection".into(), serde_json::Value::Object(record));
    }
    section.insert(
        "events".into(),
        serde_json::Value::Array(ledger.events.clone()),
    );
    for (key, fragment) in [
        ("lineage", &ledger.lineage),
        ("aggregate", &ledger.aggregate),
        ("detail", &ledger.detail),
    ] {
        if let Some(fragment) = fragment {
            section.insert(key.into(), fragment.clone());
        }
    }
    document["evidence"]
        .as_object_mut()
        .expect("capture renderer emits an evidence object")
        .insert("selected_detail".into(), serde_json::Value::Object(section));
    document
}
