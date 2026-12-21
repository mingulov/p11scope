
#[test]
fn native_semantic_resource_final_types_pinned() {
    // Collect every static layout mismatch before failing, so one accepted
    // custody change cannot hide later drift behind the first assertion.
    let mut mismatches: Vec<(&str, usize, usize)> = Vec::new();
    macro_rules! pin {
        ($ty:ty, $expected:expr $(,)?) => {{
            let actual = size_of::<$ty>();
            let expected = $expected;
            if actual != expected {
                mismatches.push((stringify!($ty), actual, expected));
            }
        }};
    }
    // Final H3 Task5 types, pinned like Edge360/Pending144. Compiler and
    // target ABI are guarded by resources.rs; these pins catch layout drift
    // before SYSTEM activation. Measured on Rust 1.98.1 x86-64 Linux.
    // SemanticBatch carries the H3 disposition inputs C5 requires
    // (awaiting/shed floors plus exhaustion: +40 B over the 88 B base).
    // B17 W2 adds the ruled disclosure quadrant beside it: one drained
    // disclosures Vec (24 B) plus the two capture-monotonic router
    // count snapshots (2 x 8 B), +40 B over 128 B = 168 B. +8 B
    // (take-drain shed: one carried u32 plus alignment) = 176 B.
    // Same justified shape as the previous +40; the terminal stage
    // still sheds at TERMINAL_STAGED_BATCH_CAP (33), so staged
    // inline worst case is 33 x 176 B = 5,808 B.
    pin!(crate::inventory_semantics::SemanticBatch, 176);
    pin!(crate::inventory_semantics::LaneNegative, 16);
    pin!(crate::inventory_semantics::LaneCollectionRefusal, 1);
    pin!(crate::inventory_semantics::LaneCoverage, 64);
    pin!(crate::inventory_semantics::TerminalBatchStage, 40);
    // H7 slice D: TickOutcome::Call and RoutedCall carry the decoded
    // envelope with its optional 240 B validated object tail inline
    // (+248 each, measured 680 on Rust 1.98.1 x86-64 Linux); the
    // same-wire joint custody series adds the 72 B resource-only
    // `joint_resource` lineage to the envelope (97b4fb38), measured
    // 752. Actual-H0 custody (0b50b3e1) adds the inline optional origin:
    // raw allocation identity, wire index and issued H0 ordinal (24 B +
    // 8 B Option tag). It moves through admission without an allocation.
    // Raw collection/prepared retention and the batch bounds below use
    // size_of of their actual entries, so this does not require a larger
    // population cap or a new fixed pool charge.
    use crate::semantics_objects::journal::joint_driver::CollectedCallOrigin;
    pin!(CollectedCallOrigin, 24);
    pin!(Option<CollectedCallOrigin>, 32);
    // The H8 OpenEntry retains that opaque original across H3 continuation.
    // Task4 adds an optional exact S1Only subject: JournalDomainKey is40 B
    // (four u64s, one u32 and padding), and its Option is48 B. The per-open
    // ledger charge uses the complete size_of::<OpenEntry>(), including
    // padding; population and pool caps stay fixed.
    // v0.8.0 keymeta Task 2 grows the validated END by the 16-byte length
    // trailer (632 to 648, spec section 8.3); the retained END grows with it.
    let open_bytes = crate::semantics_objects::journal::JournalAdapter::open_entry_size_for_test();
    if open_bytes != 1160 + 48 + 16 {
        mismatches.push(("journal::OpenEntry", open_bytes, 1160 + 48 + 16));
    }
    pin!(
        crate::semantic_capture::TickOutcome,
        752 + size_of::<Option<CollectedCallOrigin>>()
    );
    // TickReport carries the H0 disposition watermarks C5 requires
    // (allocated floor, awaiting/shed floors, exhaustion: +48 B).
    // cd44b5f7 adds the no-progress guard's pending_scans counter (+8 B).
    // cc63de8a publishes the B17 reload disclosure through the report
    // (+40 B: one drained disclosures Vec plus two u64 router totals).
    // The held-admission requeue counts evaluated-but-unqueued keys by
    // named reason (+40 B: five u64 skip slots); the per-tick report is
    // the only channel that names them without new output fields.
    // Take-drain shed rides the same channel (+8 B: one carried u32
    // plus alignment); the byte budgets derive from size_of, so the
    // reservation adapts.
    pin!(crate::semantic_capture::TickReport, 256);
    pin!(
        crate::semantic_capture::RoutedCall,
        752 + size_of::<Option<CollectedCallOrigin>>()
    );
    // H6 retains the calibrated watched file. Actual-H0 birth (0b50b3e1)
    // adds one optional capture/cursor-cut/raw-allocation tuple, all inline.
    // Prepared retention charges the actual receipt capacity plus the watched
    // file's copied path/hash/build-id buffers and ID capacity separately.
    type RetainedBirth = Option<(
        u64,
        crate::semantics_objects::journal::JournalBirthCut,
        crate::semantics_objects::journal::joint_driver::RawQuantumIdentity,
    )>;
    pin!(crate::semantics_objects::journal::JournalBirthCut, 40);
    pin!(RetainedBirth, 64);
    // +32 over 424: the retained target carries the entry's probed maps
    // key (pre-6.8 overlay split rendering). +40 over 520 (packet 6.13):
    // the entry carries the per-object change-bracket cells
    // (`last_ok_ns`/`detected_ns`, +32) and the pre-arm raw-source marker
    // (+8; `changed` packs into the bool tail). +8 (F12 fs-identity):
    // the entry carries the held fd's own `st_dev` (`fd_dev`) so
    // snapshot twins on one mount separate. Re-audited with the joint
    // machine reservation: the worst-case transaction still binds (the
    // N/N+1 population and the 1,024-partition full-spread transaction
    // pass at 568 bytes on this candidate).
    // +8 (handle table): the entry's filed handle carries its table
    // row id (`TableHandle`), so the watched target grows one u64.
    // +16 (function starts): the entry carries the proven function-entry
    // offsets (`Entry.function_starts`, an `Arc<[u64]>` fat pointer), the
    // strict bind's target-safety witness for uncorroborated entries.
    // The N/N+1 populations still bind (their tests pass at 592).
    pin!(
        crate::semantic_capture::CurrentPartitionReceipt,
        528 + size_of::<RetainedBirth>()
    );
    pin!(crate::semantic_capture::Invalidation, 72);
    pin!(crate::semantic_capture::InvalidationScope, 48);
    pin!(crate::semantic_capture::OtherRecord, 392);
    pin!(crate::semantic_capture::Endpoint, 16);
    pin!(crate::inventory_events::InstanceEmitter, 184);
    pin!(crate::inventory_events::InstanceEmission, 32);
    pin!(crate::inventory_events::InstanceSweep, 16);
    pin!(crate::inventory_present::InstanceView, 48);
    pin!(crate::inventory_present::InstanceSemanticView, 272);
    // H9 (T4): +224 B for the one immutable operation/key projection
    // (`object_observations`): revision, status, six row vectors and
    // budgets. One snapshot per pass; heap rows stay empty while the
    // publication is unavailable (production today). DR04 opt-in caller
    // context adds the 120 B shared `caller_metadata` frame (bedcbbf6),
    // measured 1168. D1 c93a0084 adds the optional shared renderer index:
    // one niche-filled Arc pointer inline, bounded offset rows allocated
    // separately by its explicit heap envelope (no semantic authority/pool).
    // +8 (cf644635f): the inline `semantic_capture` summary carries the
    // additive `events_lost` ring-loss count (one u64; the summary grows
    // 40 -> 48), measured 1184.
    // +40: the optional staged reload-disclosure view (two u64 counts
    // plus the identities vector), measured 1224.
    // +24 (joint partial): the `unattributed` counter Vec in
    // ObjectObservations, measured 1240 below.
    pin!(crate::inventory_present::PresentationRenderIndex, 8);
    pin!(
        Option<crate::discovery::engine::inventory_coordinator::JointAuditSubjectDiagnosis>,
        40
    );
    // +16 (length-stash loss publication): the inline
    // `semantic_capture` summary carries the two additive length-stash
    // counters (two u64; the summary grows 48 -> 64).
    pin!(crate::inventory_semantics::SemanticCaptureSummary, 64);
    // Task 7 provider/token/mechanism projection: two row Vecs
    // (tokens, mechanisms) plus the ten u64 section gaps
    // (2 x 24 + 10 x 8 = 128 B, niche-filled inline).
    pin!(crate::inventory_provider_info::ProviderObservations, 128);
    pin!(
        Option<crate::inventory_provider_info::ProviderObservations>,
        128
    );
    // +24 (c9e1dd977): one inline Vec of pre-arm interval rows, one row
    // per `--prearm-module` input; the pin was never re-measured for it.
    // v0.6.0 `--exclude-module`: two more inline Vecs (excluded files,
    // unmatched inputs), +48.
    // B17 leg 2: the staged reload disclosure `Option` adds 40 B inline,
    // 1176 -> 1216.
    // v0.7.0 `--forwarding-module`: one more inline Vec (unmatched
    // inputs), +24; operator-bounded (one short string per CLI input),
    // rendered once beside `unmatched_excludes`.
    // +48 (round 6 slice 1 + Part C, repinned in round 7): the run-wide
    // unidentified-caller publication — image counters, identity-refusal
    // counters, and the host-pid Vec plus its dropped count. Round 7 adds
    // no inline byte here (its executable data sits behind the pid Vec).
    // +24 (dda9f25d9): one more inline Vec (`unmatched_modules`,
    // unmatched `--module` inputs); operator-bounded like the other
    // unmatched lists. The pin predates the field, so it measured 1392
    // against a 1416 struct until this repin.
    // +48 (v0.8.0 departed-retention publication): five inline budget
    // scalars — late retired-caller refusals and the exact pair
    // row/base plus pair/EXEC overflow counters — with padding.
    // +48 (folded-counters publication): six more inline BudgetView
    // u64s — retired-with-calls, folded edges plus entries, folded
    // mechanism and identity overflow, folded instances. The
    // folded-claims bool packs with the pre-existing bool, adding
    // nothing; the per-module departed aggregate sits behind a Vec.
    // +80 (provider-observations publication): the optional
    // top-level `provider_observations` — two row Vecs (tokens,
    // mechanisms) plus the four u64 section gaps, niche-filled
    // inline (2 x 24 + 4 x 8). The per-module
    // `modules[].provider_info` rides the modules Vec and adds no
    // inline byte here.
    // +32 (Task 7 run-wide bounds): four more u64 section gaps —
    // run-wide token/mechanism refusals and departed-caller folds
    // (2 x 24 + 8 x 8 = 112).
    // +8 (Task 7 hazard refusal gap) +8 (unavailable-fact gap):
    // two more u64 section gaps — downgraded info endpoints, then
    // valid records with unreadable facts (2 x 24 + 10 x 8 = 128).
    // +16 (length-stash loss publication): the inline
    // `semantic_capture` summary grows 48 -> 64 (two u64 counters).
    // +16 (run-wide unbound fold): the retained pid Vec becomes the
    // bounded exe-group Vec (24 B for 24 B) plus the two folded
    // overflow counters (2 x 8 B).
    // +24 (oldest-pid carrier past the group bound): the global
    // oldest-five Vec the concise callers line renders from (1 x 24 B).
    pin!(
        crate::inventory_present::Presentation,
        1400 + size_of::<crate::inventory_present::PresentationRenderIndex>()
            + 6 * size_of::<Vec<u8>>()
            + 2 * size_of::<u64>()
            // +8 (folded-key memory overflow publication): one more
            // inline BudgetView u64 beside the other
            // departed-retention counters.
            + size_of::<u64>()
            // a2 re-arm rate: joint_audit_subjects
            + size_of::<
                Option<
                    crate::discovery::engine::inventory_coordinator::JointAuditSubjectDiagnosis,
                >,
            >()
            // provider/token/mechanism projection: provider_observations
            + size_of::<Option<crate::inventory_provider_info::ProviderObservations>>()
            // v0.7.2 typed non-loss rows: notes + notes_suppressed
            + size_of::<Vec<crate::inventory_present::NoteView>>()
            + size_of::<u64>()
            // fix4 typed pending-aggregate loss: pending_aggregate_loss
            + size_of::<u64>()
    );
    // Supporting payload: RoutedCall carries one EventRecord.
    pin!(p11scope_ebpf_common::EventRecord, 368);
    assert!(
        mismatches.is_empty(),
        "static layout drift (type, actual, expected): {mismatches:?}"
    );
    // Existing bounds the N/N+1 populations use.
    assert_eq!(crate::discovery::instances::MAX_INSTANCES, 4_096);
    assert_eq!(crate::inventory_semantics::MAX_LANE_NEGATIVES, 64);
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

#[test]
fn native_semantic_resource_final_probe_child() {
    let Ok(profile) = std::env::var("P11SCOPE_S1_RESOURCE_PROFILE") else {
        return;
    };
    let (kind, population) = profile.rsplit_once(':').unwrap();
    let population = population.parse::<usize>().unwrap();
    assert!(population > 0 && population <= MAX_REGISTRY_INSTANCES);
    assert!(matches!(kind, "emitter" | "churn" | "combined"));
    // Build the saturated instance population like the registry probe:
    // one caller, one module, N registered instances each with a sparse
    // completed reducer (Init + Op), committed in 1024-call quanta.
    let (mut h, caller, _) = single_edge();
    let mut info = crate::discovery::inventory_workload::scale_module_info(1, 1);
    info.key = ModuleKey::physical(8, 1, 100_001, Some("a".repeat(64)), &info.path);
    let module = info.key.clone();
    h.coordinator_mut()
        .registry_mut()
        .note_mapping(caller, 9000, info, 1);
    let domain = NativeDomainId::mint();
    let router = instance_router_ids(domain, 1)[0];
    h.coordinator_mut()
        .registry_mut()
        .observe_entries(caller, &module, 17, 1);
    h.commit();
    let keys: Vec<_> = (0..population)
        .map(|index| {
            instance::key(
                domain,
                ImageIdentity {
                    task_cookie: 1000 + index as u64,
                    exec_id: 0,
                },
                router,
                module.clone(),
            )
        })
        .collect();
    for key in &keys {
        instance_register(&mut h, key, caller, 100);
    }
    h.commit();
    assert_eq!(h.coordinator().registry().instances().count(), population);
    for quantum in keys.chunks(512) {
        for key in quantum {
            instance_feed(
                &mut h,
                key,
                caller,
                domain,
                1,
                init("C_SignInit", 1, RSA_PSS, 101),
            );
            instance_feed(&mut h, key, caller, domain, 2, op("C_Sign", 1, 102));
        }
        h.commit();
    }
    assert_eq!(
        h.coordinator().registry().instance_semantic_occupied(),
        population
    );
    let charged = h.coordinator().registry().semantic_resource_snapshot();
    // Large stages use the unbounded `measure` pattern (requested sums plus
    // heap deltas), not the 8192-block peak tracker which overflows on the
    // 4096-instance JSON tree. Small terminal staging keeps exact live/peak.
    let (presentation, presentation_stage) = measure("immutable_presentation", || {
        Presentation::capture(h.coordinator(), "final-probe", 0, 105, 1)
    });
    assert_eq!(presentation.instances.len(), population);
    assert_eq!(presentation.semantic_edges.len(), population);
    let limit = presentation.budgets.instances_limit;
    assert_eq!(limit, MAX_REGISTRY_INSTANCES);
    // Emitter: one pass under the shared 4096-row quota.
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let path = dir.path().join("final-emitter.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 30, 5).unwrap();
    let mut emitter = crate::inventory_events::InstanceEmitter::new();
    let (emission, emit_stage) = measure("emitter_first_pass", || {
        emitter
            .emit(
                &mut writer,
                &presentation.instances,
                &presentation.semantic_edges,
                limit,
                105,
            )
            .unwrap()
    });
    assert_eq!(emitter.tracked(), population);
    let total_rows = population * 2;
    let emitted = emission.instance_emitted + emission.edge_emitted;
    let deferred = emission.instance_deferred + emission.edge_deferred;
    assert_eq!(emitted + deferred, total_rows);
    if total_rows <= crate::inventory_events::INSTANCE_EVENTS_PER_PASS {
        assert_eq!(deferred, 0, "sparse fits the quota");
        assert_eq!(emitted, total_rows);
    } else {
        // Saturated N/N+1: quota 4096 serves the first 4096 rows (all
        // instances), the 4097th row (first edge) waits.
        assert_eq!(emitted, crate::inventory_events::INSTANCE_EVENTS_PER_PASS);
        assert_eq!(emission.instance_emitted, population);
        assert_eq!(emission.edge_emitted, 0);
        assert_eq!(deferred, total_rows - emitted);
    }
    let mut emit_stage = emit_stage;
    emit_stage["emitted"] = serde_json::json!(emitted);
    emit_stage["deferred"] = serde_json::json!(deferred);
    emit_stage["tracked"] = serde_json::json!(emitter.tracked());
    let mut stages = vec![presentation_stage, emit_stage];
    for stage in &mut stages {
        classify_large_stage(stage);
    }
    // Churn: two more passes with fresh calls; tracking stays bounded.
    // Each round's fresh presentation is its own measured generation (in a
    // separate array, so the pool-cover indices over `stages` below stay
    // put): old+new presentations are both classified, never conflated.
    let mut presentation_generations = Vec::new();
    if kind == "churn" || kind == "combined" {
        for round in 0..2 {
            for quantum in keys.chunks(512) {
                for key in quantum {
                    instance_feed(
                        &mut h,
                        key,
                        caller,
                        domain,
                        3 + round * 2,
                        init("C_EncryptInit", 2, AES_GCM, 110 + round * 10),
                    );
                    instance_feed(
                        &mut h,
                        key,
                        caller,
                        domain,
                        4 + round * 2,
                        op("C_Encrypt", 2, 111 + round * 10),
                    );
                }
                h.commit();
            }
            let (presentation, mut generation_stage) =
                measure(&format!("churn_presentation_{round}"), || {
                    Presentation::capture(
                        h.coordinator(),
                        "final-probe",
                        0,
                        120 + round * 10,
                        2 + round,
                    )
                });
            classify_large_stage(&mut generation_stage);
            presentation_generations.push(generation_stage);
            let (_, mut pass_stage) = measure(&format!("emitter_churn_pass_{round}"), || {
                emitter
                    .emit(
                        &mut writer,
                        &presentation.instances,
                        &presentation.semantic_edges,
                        limit,
                        120 + round * 10,
                    )
                    .unwrap()
            });
            assert_eq!(emitter.tracked(), population);
            pass_stage["tracked"] = serde_json::json!(emitter.tracked());
            classify_large_stage(&mut pass_stage);
            stages.push(pass_stage);
            std::hint::black_box(presentation);
        }
    }
    // Combined: presentation + JSON value + serialized buffer over the
    // saturated population, plus the terminal batch envelope.
    let mut combined_peaks = serde_json::json!({});
    if kind == "combined" {
        let (document, mut document_stage) = measure("json_value_from_same_presentation", || {
            crate::inventory::render_json_from_presentation(&presentation)
        });
        assert_eq!(document["instances"].as_array().unwrap().len(), population);
        classify_large_stage(&mut document_stage);
        let (serialized, mut serialize_stage) = measure("serialized_json_buffer", || {
            serde_json::to_vec(&document).unwrap()
        });
        classify_large_stage(&mut serialize_stage);
        let (terminal, terminal_peak, terminal_stage) =
            measure_classified("terminal_33_saturated", || {
                use crate::inventory_semantics::{
                    LaneNegative, SemanticBatch, TERMINAL_STAGED_BATCH_CAP, TerminalBatchStage,
                };
                let mut stage = TerminalBatchStage::new();
                for batch in 0..TERMINAL_STAGED_BATCH_CAP as u64 {
                    let negatives: Vec<LaneNegative> = (0..64)
                        .map(|ordinal| LaneNegative::CutBarrier {
                            ordinal: batch * 1_000 + ordinal,
                        })
                        .collect();
                    stage.push(SemanticBatch::scripted(domain, negatives, batch));
                }
                stage
            });
        assert!(!terminal_peak.incomplete);
        assert_eq!(
            terminal.len(),
            crate::inventory_semantics::TERMINAL_STAGED_BATCH_CAP
        );
        // Final reducer charges after churn (new mechanisms), for the verdict.
        let final_charged = h.coordinator().registry().semantic_resource_snapshot();
        combined_peaks = serde_json::json!({
            "json_requested_bytes": document_stage["requested_allocation_bytes"],
            "json_heap_delta_bytes": document_stage["delta"]["glibc_heap_used_delta_bytes"],
            "serialized_requested_bytes": serialize_stage["requested_allocation_bytes"],
            "serialized_heap_delta_bytes": serialize_stage["delta"]["glibc_heap_used_delta_bytes"],
            "serialized_bytes": serialized.len(),
            "terminal_live_bytes": terminal_peak.live_bytes,
            "terminal_peak_bytes": terminal_peak.peak_bytes,
            "final_reducer_charged_bytes": final_charged.charged_bytes,
        });
        stages.push(document_stage);
        stages.push(serialize_stage);
        stages.push(serde_json::json!({"stage": "terminal_33_saturated",
            "live_bytes": terminal_peak.live_bytes, "peak_bytes": terminal_peak.peak_bytes,
            "classification": terminal_stage["classification"]}));
        // Pool-cover verdict: sparse-saturated reducer charges plus measured
        // heap deltas (retained) and requested sums (conservative) vs 64 MiB.
        // JSON/presentation/emit are all over the sparse population (one
        // mechanism per reducer); churn only proves emitter boundedness and
        // its final charges are recorded separately. The verdict is recorded,
        // not asserted; the numeric decision stays with root.
        let pool = crate::semantics_edge::resources::SEMANTIC_RESOURCE_LIMIT;
        let heap_delta = |stage: &serde_json::Value| -> usize {
            stage["delta"]["glibc_heap_used_delta_bytes"]
                .as_i64()
                .unwrap()
                .max(0) as usize
        };
        let retained_sum = charged.charged_bytes
            + heap_delta(&stages[0])
            + heap_delta(&stages[1])
            + heap_delta(&stages[4])
            + heap_delta(&stages[5])
            + terminal_peak.live_bytes;
        let requested_sum = charged.charged_bytes
            + stages[0]["requested_allocation_bytes"].as_u64().unwrap() as usize
            + stages[1]["requested_allocation_bytes"].as_u64().unwrap() as usize
            + stages[4]["requested_allocation_bytes"].as_u64().unwrap() as usize
            + stages[5]["requested_allocation_bytes"].as_u64().unwrap() as usize
            + terminal_peak.peak_bytes;
        combined_peaks["pool_cover"] = serde_json::json!({
            "pool_bytes": pool, "sparse_reducer_charged_bytes": charged.charged_bytes,
            "retained_sum_bytes": retained_sum,
            "retained_covers": retained_sum <= pool,
            "requested_sum_bytes": requested_sum, "requested_covers": requested_sum <= pool,
        });
        std::hint::black_box((document, serialized, terminal));
    }
    let memory = Memory::read();
    let row = serde_json::json!({
        "profile": profile, "instances": population,
        "reducer_charged_bytes": charged.charged_bytes,
        "reducer_limit_bytes": charged.limit_bytes,
        "stages": stages, "presentation_generations": presentation_generations,
        "combined": combined_peaks,
        "after_measurement": memory.json(),
        "actual_type_sizes": {
            "SemanticBatch": size_of::<crate::inventory_semantics::SemanticBatch>(),
            "TickOutcome": size_of::<crate::semantic_capture::TickOutcome>(),
            "CurrentPartitionReceipt": size_of::<crate::semantic_capture::CurrentPartitionReceipt>(),
            "LaneNegative": size_of::<crate::inventory_semantics::LaneNegative>(),
            "TerminalBatchStage": size_of::<crate::inventory_semantics::TerminalBatchStage>(),
            "InstanceEmitter": size_of::<crate::inventory_events::InstanceEmitter>(),
            "InstanceView": size_of::<crate::inventory_present::InstanceView>(),
            "InstanceSemanticView": size_of::<crate::inventory_present::InstanceSemanticView>(),
            "Presentation": size_of::<crate::inventory_present::Presentation>(),
        },
    });
    println!("\nS1_RESOURCE_ROW {row}");
    std::hint::black_box((h, keys, presentation, emitter));
}

#[test]
#[ignore = "explicit controller-granted host measurement; spawns bounded children"]
fn native_semantic_resource_final_probe() {
    for profile in ["emitter:1", "emitter:4096", "churn:4096", "combined:4096"] {
        let row = run_child(
            "s1_tests::resource_probe::native_semantic_resource_final_probe_child",
            profile,
        );
        println!("S1_RESOURCE_RESULT {row}");
    }
}
