
// --- K0 (broad-cells detail) twins ---
//
// The K0 window opens over a resolved selection with the
// selection-time broad read as its baseline, and closes with the
// close read: the detail is the selected slot's own broad cells
// over the window. Twins drive the same open/close bodies
// production runs, with scripted reads through the genuine fold
// and witness facts through the genuine tap.

use crate::attach::PidLifecycleTap;
use p11scope_ebpf_common::{
    DISCOVERY_EXEC_TASK_REPLACED, DISCOVERY_KIND_EXEC, DISCOVERY_KIND_LEADER_EXIT,
    DiscoveryRecord,
};

/// One K0 selection through the production stage: resolve
/// genuinely against the live plan and record the attempt.
fn k0_exec_record(pid: u32, ts: u64) -> DiscoveryRecord {
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.hook_ts_ns = ts;
    record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
    record.kind = DISCOVERY_KIND_EXEC;
    record.case_id = DISCOVERY_EXEC_TASK_REPLACED;
    record
}

fn k0_exit_record(pid: u32, ts: u64) -> DiscoveryRecord {
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.hook_ts_ns = ts;
    record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
    record.kind = DISCOVERY_KIND_LEADER_EXIT;
    record
}

/// Witness facts through the genuine tap: open a read, apply the
/// scripted records, snapshot. A failed read-open fails loudly so
/// an exotic clock never silently rewords a twin.
fn k0_facts_after(pid: u32, apply: impl FnOnce(&PidLifecycleTap)) -> LifecycleFacts {
    let tap = PidLifecycleTap::test_for(pid, crate::events::DiscoveryDomain::test_standin(7));
    assert!(
        tap.begin_read(Some(100)).is_some(),
        "the K0 twin read opens"
    );
    apply(&tap);
    tap.test_facts().expect("the K0 twin tap stays readable")
}

/// The saturated twins must script return values consistent
/// with `returned` (the `rv {0: returned}` production shape):
/// with no return values the torn-read guard would fire on
/// their window and mask a broken saturation latch.
fn assert_k0_read_rv_consistent(read: &CounterRead) {
    for row in read.view().rows.expect("scripted rows") {
        let view = row.view();
        let sum: u64 = view.rv_counts.values().sum();
        assert_eq!(
            sum, view.returned,
            "saturated twin scripts consistent return values"
        );
    }
}

/// A scripted read with explicit producer health and consistent
/// return values (`rv {0: returned}` on every row), through the
/// genuine fold and pack (mirrors `scripted_read_consistent`,
/// which is always healthy).
fn k0_scripted_read(
    pool: &SemanticResourcePool,
    plan: &AttachPlan,
    generation: NonZeroU64,
    mode: CounterMode,
    counts: &[(u64, u64, u64)],
    window: Option<ReadWindow>,
    health: CounterHealth,
) -> CounterRead {
    assert_eq!(
        counts.len(),
        plan.slots.len(),
        "one explicit sample per plan slot"
    );
    let limits = CounterLimits {
        rows: plan.slots.len(),
        rv_keys: plan.slots.len(),
    };
    let mut rows = Vec::with_capacity(plan.slots.len());
    let held: Vec<CountStats> = counts
        .iter()
        .map(|&(entered, returned, errors)| CountStats {
            entered,
            returned,
            errors,
        })
        .collect();
    for (slot, index) in plan.slots.iter().zip(0..) {
        let cells = vec![CounterCell::Counts(&held[index])];
        let slot_rvs = [(
            RvKey {
                slot: slot.index,
                _pad: 0,
                rv: 0,
            },
            counts[index].1,
        )];
        rows.push(
            CounterRow::fold(slot, mode, cells, slot_rvs, limits, 0)
                .expect("explicit cells fold"),
        );
    }
    let reservation = ReadReservation::reserve(rows.len(), rows.len(), &pool.reserver())
        .expect("read reserves");
    CounterRead::new(
        generation,
        mode,
        window,
        Ok(rows),
        health,
        KernelEvidence::default(),
        reservation,
    )
    .expect("scripted read packs")
}

#[test]
fn k0_detail_equals_broad_slot_delta_over_window() {
    // Healthy K0 (counts): the detail is the selected slot's own
    // broad cells between the selection-time read and the close
    // read — (15, 12, 1) here — while other slots carry their own
    // (10, 10, 0). No refusal records on success.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let mut ledger = SelectionLedger::new();
    let resolved = k0_stage(&scene, "C_Toggle0002", &mut ledger)
        .expect("live name resolves for the K0 window");
    assert_eq!(resolved.slot, 2);
    let generation = NonZeroU64::new(BROAD_GENERATION).unwrap();
    let before = scripted_read_consistent(
        &scene.pool,
        &scene.plan,
        generation,
        CounterMode::Counts,
        &[(100, 100, 0), (100, 100, 0), (100, 100, 0), (100, 100, 0)],
        window_of(10, 20),
    );
    let window = open_k0_window(
        resolved,
        limits_consistent(&scene.plan),
        scene.pool.reserver(),
        Ok(before),
        k0_clean(),
        &mut ledger,
    )
    .expect("a healthy selection-time read opens the window");
    let after = scripted_read_consistent(
        &scene.pool,
        &scene.plan,
        generation,
        CounterMode::Counts,
        &[(110, 110, 0), (110, 110, 0), (115, 112, 1), (110, 110, 0)],
        window_of(20, 30),
    );
    close_k0_window(
        window,
        &scene.plan,
        Ok(after),
        k0_clean(),
        true,
        &mut ledger,
    );
    let record = ledger.selection.as_ref().expect("selection records");
    assert_eq!(record.refusal, None, "success records no refusal");
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
    let section = &composed["evidence"]["selected_detail"];
    let detail = section.get("detail").expect("detail renders");
    assert_eq!(detail["scope"], serde_json::json!("detail"));
    assert_eq!(detail["mode"], serde_json::json!("counts"));
    assert_eq!(
        detail["detail_generation"],
        serde_json::json!(BROAD_GENERATION),
        "K0 detail names the broad banks it comes from"
    );
    let rows = detail["rows"].as_array().expect("detail rows");
    assert_eq!(rows.len(), 1, "detail carries only the selected slot");
    assert_eq!(rows[0]["slot"], serde_json::json!(2));
    assert_eq!(rows[0]["entered"], serde_json::json!(15));
    assert_eq!(rows[0]["returned"], serde_json::json!(12));
    assert_eq!(rows[0]["errors"], serde_json::json!(1));
    assert!(
        rows[0].get("total_ns").is_none(),
        "counts rows carry no time"
    );
    let aggregate = section.get("aggregate").expect("aggregate renders");
    assert_eq!(aggregate["seq_before"], serde_json::json!(1));
    assert_eq!(aggregate["seq_after"], serde_json::json!(2));
    let aggregate_rows = aggregate["rows"].as_array().expect("aggregate rows");
    assert_eq!(aggregate_rows.len(), 4, "aggregate stays scope-wide");
    assert_eq!(aggregate_rows[2]["entered"], serde_json::json!(15));
    assert_eq!(aggregate_rows[0]["entered"], serde_json::json!(10));
    assert!(section.get("lineage").is_none(), "K0 joins no lineage");
}
