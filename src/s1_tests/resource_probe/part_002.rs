
#[test]
fn native_semantic_resource_population_limits() {
    assert_eq!(crate::inventory_semantics::TERMINAL_STAGED_BATCH_CAP, 33);
    assert_eq!(crate::inventory_events::INSTANCE_EVENTS_PER_PASS, 4_096);
    assert_eq!(
        crate::discovery::caller_registry::instance_input::MAX_REGISTRY_INSTANCES,
        4_096
    );
}

#[test]
fn native_semantic_resource_batch_n_and_n_plus_one() {
    use crate::inventory_semantics::{
        LaneCollectionRefusal, LaneNegative, MAX_LANE_NEGATIVES, SemanticBatch,
        TERMINAL_STAGED_BATCH_CAP, TerminalBatchStage,
    };
    use crate::semantic_capture::TickReport;

    // Sparse: one empty batch. No heap for empty vectors.
    let domain = NativeDomainId::mint();
    let (sparse, sparse_peak, sparse_stage) = measure_classified("sparse_batch", || {
        SemanticBatch::scripted(domain, Vec::new(), 100)
    });
    assert!(!sparse_peak.incomplete);
    assert_eq!(sparse.into_parts().2.len(), 0);
    // Saturated negatives N=64: mixed variants, both fit the same 16-byte slot.
    // The vector is built inside the armed closure so its heap counts.
    let (saturated, saturated_peak, saturated_stage) =
        measure_classified("saturated_64_negatives", || {
            let negatives: Vec<LaneNegative> = (0..MAX_LANE_NEGATIVES as u64)
                .map(|ordinal| {
                    if ordinal % 2 == 0 {
                        LaneNegative::CutBarrier { ordinal }
                    } else {
                        LaneNegative::CollectionRefused {
                            reason: if ordinal % 4 == 1 {
                                LaneCollectionRefusal::Backpressure
                            } else {
                                LaneCollectionRefusal::CollectionFailed
                            },
                        }
                    }
                })
                .collect();
            assert_eq!(negatives.len(), 64);
            SemanticBatch::scripted(domain, negatives, 200)
        });
    assert!(!saturated_peak.incomplete);
    assert_eq!(saturated.into_parts().2.len(), MAX_LANE_NEGATIVES);
    // N+1=65 negatives refuses; the batch is never constructed.
    let over: Vec<LaneNegative> = (0..65)
        .map(|ordinal| LaneNegative::CutBarrier { ordinal })
        .collect();
    assert!(
        matches!(
            SemanticBatch::from_tick_report(domain, TickReport::default(), over, 300),
            Err(crate::inventory_semantics::SemanticRefusal::Unavailable)
        ),
        "65 negatives must refuse"
    );
    // Terminal staging N=33 batches, then N+1 sheds exactly one.
    let (mut stage, stage_peak, empty_stage) = measure_classified("terminal_33_empty", || {
        let mut stage = TerminalBatchStage::new();
        for marker in 0..TERMINAL_STAGED_BATCH_CAP as u64 {
            stage.push(SemanticBatch::scripted(domain, Vec::new(), marker));
        }
        stage
    });
    assert!(!stage_peak.incomplete);
    assert_eq!(stage.len(), TERMINAL_STAGED_BATCH_CAP);
    assert_eq!(stage.shed(), 0);
    stage.push(SemanticBatch::scripted(domain, Vec::new(), 1_000));
    assert_eq!(stage.len(), TERMINAL_STAGED_BATCH_CAP);
    assert_eq!(stage.shed(), 1);
    // Churn: 100 batches through the bounded stage; length stays capped.
    let (churned, churn_peak, churn_stage) = measure_classified("terminal_churn_100", || {
        let mut stage = TerminalBatchStage::new();
        for marker in 0..100 {
            stage.push(SemanticBatch::scripted(domain, Vec::new(), marker));
        }
        stage
    });
    assert!(!churn_peak.incomplete);
    assert_eq!(churned.len(), TERMINAL_STAGED_BATCH_CAP);
    assert_eq!(churned.shed(), 100 - TERMINAL_STAGED_BATCH_CAP);
    // Saturated terminal: 33 batches each carrying 64 negatives.
    let (full_stage, full_peak, full_classified) =
        measure_classified("terminal_33_saturated", || {
            let mut stage = TerminalBatchStage::new();
            for batch in 0..TERMINAL_STAGED_BATCH_CAP as u64 {
                let negatives: Vec<LaneNegative> = (0..MAX_LANE_NEGATIVES as u64)
                    .map(|ordinal| LaneNegative::CutBarrier {
                        ordinal: batch * 1_000 + ordinal,
                    })
                    .collect();
                stage.push(SemanticBatch::scripted(domain, negatives, batch));
            }
            stage
        });
    assert!(!full_peak.incomplete);
    assert_eq!(full_stage.len(), TERMINAL_STAGED_BATCH_CAP);
    // Computed (not heap-measured) worst cases from pinned sizes: outcomes
    // and receipts have no test-usable constructor, so saturated vectors are
    // arithmetic, not allocations. Defensive bound 4096 each; reachable per
    // tick is at most 1024 records and 4 scans via TickLimits.
    let defensive_batch_heap = 4_096 * size_of::<crate::semantic_capture::TickOutcome>()
        + 4_096 * size_of::<crate::semantic_capture::CurrentPartitionReceipt>()
        + MAX_LANE_NEGATIVES * size_of::<LaneNegative>();
    let reachable_batch_heap = 1_024 * size_of::<crate::semantic_capture::TickOutcome>()
        + 4 * size_of::<crate::semantic_capture::CurrentPartitionReceipt>()
        + MAX_LANE_NEGATIVES * size_of::<LaneNegative>();
    let row = serde_json::json!({
        "test": "batch_n_and_n_plus_one",
        "populations": {"negatives_n": 64, "negatives_n_plus_one": 65,
            "terminal_n": TERMINAL_STAGED_BATCH_CAP, "terminal_n_plus_one": TERMINAL_STAGED_BATCH_CAP + 1,
            "churn_batches": 100},
        "measured_peaks": {
            "sparse_batch": {"live_bytes": sparse_peak.live_bytes, "peak_bytes": sparse_peak.peak_bytes,
                "classification": sparse_stage["classification"]},
            "saturated_64_negatives": {"live_bytes": saturated_peak.live_bytes, "peak_bytes": saturated_peak.peak_bytes,
                "classification": saturated_stage["classification"]},
            "terminal_33_empty": {"live_bytes": stage_peak.live_bytes, "peak_bytes": stage_peak.peak_bytes,
                "classification": empty_stage["classification"]},
            "terminal_churn_100": {"live_bytes": churn_peak.live_bytes, "peak_bytes": churn_peak.peak_bytes,
                "classification": churn_stage["classification"]},
            "terminal_33_saturated": {"live_bytes": full_peak.live_bytes, "peak_bytes": full_peak.peak_bytes,
                "classification": full_classified["classification"]},
        },
        "computed_heap": {"defensive_4096_batch_bytes": defensive_batch_heap,
            "reachable_tick_batch_bytes": reachable_batch_heap,
            "defensive_terminal_33_bytes": defensive_batch_heap * TERMINAL_STAGED_BATCH_CAP,
            "reachable_terminal_33_bytes": reachable_batch_heap * TERMINAL_STAGED_BATCH_CAP},
    });
    println!("S1_RESOURCE_ROW {row}");
    std::hint::black_box((full_stage, churned));
}

/// Classification ground rules, pinned where a violation would silently
/// inflate every stage label: a shared borrow (`Arc::clone`) requests
/// nothing, a physical copy charges exactly its owned bytes with no
/// transient, and an in-place sort requests nothing.
#[test]
fn native_semantic_resource_borrow_copy_and_sort_classification() {
    use crate::inventory_semantics::{LaneNegative, MAX_LANE_NEGATIVES};

    let negatives: Vec<LaneNegative> = (0..MAX_LANE_NEGATIVES as u64)
        .map(|ordinal| LaneNegative::CutBarrier { ordinal })
        .collect();
    let shared = std::sync::Arc::new(negatives);
    let (borrowed, borrow_peak, _, borrow_requested) =
        crate::test_alloc::counted_peak_during(|| std::sync::Arc::clone(&shared));
    assert!(!borrow_peak.incomplete);
    assert_eq!((borrow_peak.live_bytes, borrow_peak.peak_bytes), (0, 0));
    assert_eq!(borrow_requested, 0, "a shared borrow requests nothing");
    std::hint::black_box(borrowed);
    let (copied, copy_peak, _, copy_requested) =
        crate::test_alloc::counted_peak_during(|| (*shared).clone());
    assert!(!copy_peak.incomplete);
    let owned = MAX_LANE_NEGATIVES * size_of::<LaneNegative>();
    assert_eq!((copy_peak.live_bytes, copy_peak.peak_bytes), (owned, owned));
    assert_eq!(copy_peak.peak_bytes - copy_peak.live_bytes, 0);
    assert_eq!(
        copy_requested, owned,
        "a physical copy charges its bytes once"
    );
    // In-place sorts (presentation capture, negative ledgers) run inside
    // measured stages and request nothing of their own.
    let mut order: Vec<u64> = (0..1024).rev().collect();
    let (_, sort_peak, _, sort_requested) =
        crate::test_alloc::counted_peak_during(|| order.sort_unstable());
    assert!(!sort_peak.incomplete);
    assert_eq!((sort_peak.live_bytes, sort_peak.peak_bytes), (0, 0));
    assert_eq!(sort_requested, 0);
    assert!(order.windows(2).all(|pair| pair[0] <= pair[1]));
    std::hint::black_box((shared, copied));
}
