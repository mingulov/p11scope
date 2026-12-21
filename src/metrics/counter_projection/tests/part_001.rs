
use super::{
    CaptureCollection, CaptureSnapshot, CounterCapture, CounterCaptureInputs, CounterFailure,
    LegacyReadFailure, stage_projection,
};
use crate::discovery::identity::{PinnedObjects, ReconciledModule};
use crate::discovery::scan::{ScannedEntry, ScannedModule, ScannedTable};
use crate::metrics::counter_collector::{
    CounterCell, CounterGaps, CounterHealth, CounterIssue, CounterLimits, CounterRead,
    CounterRow, ReadReservation, ReadStage, ReadWindow,
};
use crate::metrics::{KernelEvidence, LegacyReadGaps};
use crate::plan::{AdmissionPolicy, AttachPlan, UNKNOWN_FUNCTION_NAME};
use crate::process::{MountNamespaceId, ProcessViewId};
use crate::semantics_edge::resources::{SemanticResourcePool, SemanticResourceReserver};
use p11scope_ebpf_common::{
    CountStats, CounterMode, LATENCY_BUCKETS, RvKey, SlotStats, TimestampStats,
};
use sha2::{Digest as _, Sha256};
use std::io::Write as _;

const LIMITS: CounterLimits = CounterLimits {
    rows: 2,
    rv_keys: 4,
};
const HIGH_RV: u64 = 0x1_0000_0001;

fn fixture() -> (tempfile::NamedTempFile, AttachPlan, PinnedObjects) {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    let bytes = format!("owned counter projection {}", file.path().display()).into_bytes();
    file.write_all(&bytes).unwrap();
    let hash: String = Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    // Existing pin seam retains a real opened file/dev/inode. No native
    // execution is claimed for these controlled cumulative cells.
    let pins =
        crate::discovery::identity::test_fixture::real_scan_pin(file.path(), None, 1, &hash);
    let summary = pins.pinned().next().unwrap();
    let object = summary.id;
    let key = summary.key;
    let path = file.path().to_str().unwrap();
    let module = ReconciledModule {
        object,
        entry_objects: vec![vec![object]],
        forward_verified: vec![vec![false]],
        exports: Default::default(),
        getter_present: false,
        witness_fault: false,
        scanned: ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: ProcessViewId(0),
            mount_namespace: MountNamespaceId {
                device: 1,
                inode: 1,
            },
            key,
            path: path.into(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(p11scope_manifest::elf::ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![ScannedTable {
                version: (2, 40),
                walk: "full",
                entries: vec![ScannedEntry {
                    name: "C_Sign",
                    object: key,
                    object_path: path.into(),
                    file_offset: 0x10,
                }],
                null_entries: vec![],
                unpinned: vec![],
                address: 0x7000,
                file_offset: Some(0),
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            }],
            interfaces: vec![],
        },
    };
    let plan = crate::plan::build_from_sources_for_policy(
        &[module],
        &[],
        &pins,
        AdmissionPolicy::counters(crate::capacity::CounterBudget::new(2).unwrap()),
    );
    assert_eq!(plan.slots.len(), 1);
    (file, plan, pins)
}

fn read(
    plan: &AttachPlan,
    mode: CounterMode,
    generation: u64,
    returned: u64,
    reserve: &SemanticResourceReserver,
) -> CounterRead {
    read_with_health(
        plan,
        mode,
        generation,
        returned,
        CounterHealth::default(),
        KernelEvidence::default(),
        reserve,
    )
}

fn read_with_health(
    plan: &AttachPlan,
    mode: CounterMode,
    generation: u64,
    returned: u64,
    health: CounterHealth,
    kernel: KernelEvidence,
    reserve: &SemanticResourceReserver,
) -> CounterRead {
    let reservation = ReadReservation::reserve(1, 2, reserve).unwrap();
    let slot = &plan.slots[0];
    let rvs = [
        (
            RvKey {
                slot: slot.index,
                _pad: 0,
                rv: 0,
            },
            returned - 2,
        ),
        (
            RvKey {
                slot: slot.index,
                _pad: 0,
                rv: HIGH_RV,
            },
            2,
        ),
    ];
    let row = match mode {
        CounterMode::Counts => CounterRow::fold(
            slot,
            mode,
            [CounterCell::Counts(&CountStats {
                entered: returned + 1,
                returned,
                errors: 2,
            })],
            rvs,
            LIMITS,
            0,
        ),
        CounterMode::Timestamps => CounterRow::fold(
            slot,
            mode,
            [CounterCell::Timestamps(&TimestampStats {
                entered: returned + 1,
                returned,
                errors: 2,
                total_ns: returned * 100,
                max_ns: 100,
            })],
            rvs,
            LIMITS,
            0,
        ),
        CounterMode::Latency => {
            let mut buckets = [0; LATENCY_BUCKETS];
            buckets[p11scope_ebpf_common::bucket_of(100) as usize] = returned;
            CounterRow::fold(
                slot,
                mode,
                [CounterCell::Latency(&SlotStats {
                    entered: returned + 1,
                    returned,
                    errors: 2,
                    total_ns: returned * 100,
                    max_ns: 100,
                    buckets,
                })],
                rvs,
                LIMITS,
                0,
            )
        }
    }
    .unwrap();
    let rows = vec![row];
    CounterRead::new(
        std::num::NonZeroU64::new(generation).unwrap(),
        mode,
        ReadWindow::new(Some(10), Some(20)),
        Ok(rows),
        health,
        kernel,
        reservation,
    )
    .unwrap()
}

#[derive(Clone, Copy)]
pub(crate) enum ConsumerFault {
    ReadRvs,
    RowTopology,
    RowTopologySaturated,
    RowTopologyContended,
    RowTopologySaturatedContended,
    Saturated,
    Contended,
    KernelLoss,
    StartLoss,
    BankGaps,
    BankRouting,
    BankQuarantined,
    BankQuarantinedWithLoss,
    RvLowerBound,
}

/// The run-loop tests replace I/O only: every successful acquisition still
/// folds real typed cells and passes through the actual charged collector.
pub(crate) struct ConsumerFixture {
    _file: tempfile::NamedTempFile,
    plan: AttachPlan,
    pins: PinnedObjects,
    collection: CaptureCollection,
    native_reads: std::cell::Cell<usize>,
    legacy_reads: std::cell::Cell<usize>,
}

impl ConsumerFixture {
    pub(crate) fn ordinary_snapshot(profile: bool) -> CaptureSnapshot {
        let (_file, plan, pins) = fixture();
        CaptureCollection::new(None)
            .fresh_with(
                &plan,
                &pins,
                profile,
                Ok(None::<()>),
                |(), _, _, _, _| panic!("ordinary snapshot cannot acquire counters"),
                || {
                    Ok((
                        Vec::new(),
                        KernelEvidence::default(),
                        LegacyReadGaps::default(),
                    ))
                },
                std::num::NonZeroU64::new(1).unwrap(),
                || Ok(KernelEvidence::default()),
            )
            .unwrap()
    }

    pub(crate) fn new() -> Self {
        let (file, plan, pins) = fixture();
        let pool = SemanticResourcePool::reference_limit(32 * 1024 * 1024);
        Self {
            _file: file,
            plan,
            pins,
            collection: CaptureCollection::new(Some(CounterCaptureInputs::new(
                CounterMode::Counts,
                LIMITS.rows,
                LIMITS.rv_keys,
                pool.reserver(),
            ))),
            native_reads: std::cell::Cell::new(0),
            legacy_reads: std::cell::Cell::new(0),
        }
    }

    pub(crate) fn reads(&self) -> (usize, usize) {
        (self.native_reads.get(), self.legacy_reads.get())
    }

    pub(crate) fn fresh(
        &mut self,
        mode: CounterMode,
        generation: u64,
        returned: u64,
        fault: Option<ConsumerFault>,
    ) -> anyhow::Result<CaptureSnapshot> {
        self.snapshot(mode, generation, returned, fault, false)
    }

    pub(crate) fn terminal(
        &mut self,
        mode: CounterMode,
        generation: u64,
        returned: u64,
        fault: Option<ConsumerFault>,
    ) -> anyhow::Result<CaptureSnapshot> {
        self.snapshot(mode, generation, returned, fault, true)
    }

    fn snapshot(
        &mut self,
        mode: CounterMode,
        generation: u64,
        returned: u64,
        fault: Option<ConsumerFault>,
        terminal: bool,
    ) -> anyhow::Result<CaptureSnapshot> {
        let native_reads = &self.native_reads;
        let legacy_reads = &self.legacy_reads;
        let acquire = |(),
                       plan: &AttachPlan,
                       _: &PinnedObjects,
                       _,
                       reserve: &SemanticResourceReserver| {
            native_reads.set(native_reads.get() + 1);
            match fault {
                Some(ConsumerFault::ReadRvs) => Err(ReadStage::Rvs),
                Some(ConsumerFault::BankGaps) => {
                    let mut read = read_with_health(
                        plan,
                        mode,
                        generation,
                        returned,
                        CounterHealth::default(),
                        KernelEvidence::default(),
                        reserve,
                    );
                    read.set_gaps(CounterGaps {
                        failed_slots: 1,
                        health_failed: false,
                        kernel_failed: false,
                    });
                    Ok(read)
                }
                Some(ConsumerFault::RvLowerBound) => {
                    // The quiescent kernel pairing: the RV bit comes
                    // with its loss cell. The bit-only write window is
                    // pinned at the counter-reader acquisition seam.
                    let mut read = read_with_health(
                        plan,
                        mode,
                        generation,
                        returned,
                        CounterHealth::default(),
                        KernelEvidence {
                            rv_update_failures: 1,
                            ..KernelEvidence::default()
                        },
                        reserve,
                    );
                    read.set_rv_lower_bound(true);
                    Ok(read)
                }
                Some(ConsumerFault::BankRouting) => CounterRead::new(
                    std::num::NonZeroU64::new(generation).unwrap(),
                    mode,
                    ReadWindow::new(Some(30), Some(40)),
                    Err(CounterIssue::BankRouting),
                    CounterHealth::default(),
                    KernelEvidence::default(),
                    ReadReservation::reserve(0, 0, reserve).unwrap(),
                ),
                Some(ConsumerFault::BankQuarantined) => CounterRead::new(
                    std::num::NonZeroU64::new(generation).unwrap(),
                    mode,
                    ReadWindow::new(Some(30), Some(40)),
                    Err(CounterIssue::BankQuarantined),
                    CounterHealth::default(),
                    KernelEvidence::default(),
                    ReadReservation::reserve(0, 0, reserve).unwrap(),
                ),
                Some(ConsumerFault::BankQuarantinedWithLoss) => CounterRead::new(
                    std::num::NonZeroU64::new(generation).unwrap(),
                    mode,
                    ReadWindow::new(Some(30), Some(40)),
                    Err(CounterIssue::BankQuarantined),
                    CounterHealth::default(),
                    KernelEvidence {
                        ring_loss: 7,
                        start_insert_failures: 3,
                        ..KernelEvidence::default()
                    },
                    ReadReservation::reserve(0, 0, reserve).unwrap(),
                ),
                Some(
                    ConsumerFault::RowTopology
                    | ConsumerFault::RowTopologySaturated
                    | ConsumerFault::RowTopologyContended
                    | ConsumerFault::RowTopologySaturatedContended,
                ) => CounterRead::new(
                    std::num::NonZeroU64::new(generation).unwrap(),
                    mode,
                    ReadWindow::new(Some(30), Some(40)),
                    Err(CounterIssue::Topology),
                    CounterHealth {
                        saturated: matches!(
                            fault,
                            Some(
                                ConsumerFault::RowTopologySaturated
                                    | ConsumerFault::RowTopologySaturatedContended
                            )
                        ),
                        contended: matches!(
                            fault,
                            Some(
                                ConsumerFault::RowTopologyContended
                                    | ConsumerFault::RowTopologySaturatedContended
                            )
                        ),
                    },
                    KernelEvidence::default(),
                    ReadReservation::reserve(0, 0, reserve).unwrap(),
                ),
                _ => Ok(read_with_health(
                    plan,
                    mode,
                    generation,
                    returned,
                    CounterHealth {
                        saturated: matches!(fault, Some(ConsumerFault::Saturated)),
                        contended: matches!(fault, Some(ConsumerFault::Contended)),
                    },
                    if matches!(fault, Some(ConsumerFault::KernelLoss)) {
                        KernelEvidence {
                            ring_loss: 7,
                            start_insert_failures: 3,
                            ..Default::default()
                        }
                    } else if matches!(fault, Some(ConsumerFault::StartLoss)) {
                        KernelEvidence {
                            start_insert_failures: 3,
                            ..Default::default()
                        }
                    } else {
                        KernelEvidence::default()
                    },
                    reserve,
                )),
            }
        };
        let legacy = || {
            legacy_reads.set(legacy_reads.get() + 1);
            anyhow::bail!("counter consumer must not use the legacy reader")
        };
        if terminal {
            self.collection.terminal_with(
                &self.plan,
                &self.pins,
                false,
                Ok(Some(())),
                acquire,
                legacy,
                std::num::NonZeroU64::new(generation).unwrap(),
                || Ok(KernelEvidence::default()),
            )
        } else {
            self.collection.fresh_with(
                &self.plan,
                &self.pins,
                false,
                Ok(Some(())),
                acquire,
                legacy,
                std::num::NonZeroU64::new(generation).unwrap(),
                || Ok(KernelEvidence::default()),
            )
        }
    }

    pub(crate) fn delta(snapshot: &CaptureSnapshot) -> Option<u64> {
        snapshot.counter()?.deltas().map(|rows| rows[0].returned)
    }

    pub(crate) fn terminal_eligible(snapshot: &CaptureSnapshot) -> bool {
        snapshot.new_acquisition && snapshot.counter().is_some_and(|counter| counter.is_fresh())
    }
}

/// Two exec generations of one function fold to one aggregate row
/// in counter projections too, not just the legacy reader: same
/// names, file and offset sum their counters instead of printing
/// twice.
#[test]
fn projection_folds_duplicate_function_rows_across_generations() {
    let (_file, plan, pins) = fixture();
    let pool = SemanticResourcePool::reference_limit(32 * 1024 * 1024);
    let reserve = pool.reserver();
    let slot = &plan.slots[0];
    let row = |returned: u64| {
        CounterRow::fold(
            slot,
            CounterMode::Counts,
            [CounterCell::Counts(&CountStats {
                entered: returned + 1,
                returned,
                errors: 1,
            })],
            [(
                RvKey {
                    slot: slot.index,
                    _pad: 0,
                    rv: 0,
                },
                returned,
            )],
            LIMITS,
            0,
        )
        .unwrap()
    };
    let rows = vec![row(10), row(20)];
    let reservation = ReadReservation::reserve(2, 2, &reserve).unwrap();
    let read = CounterRead::new(
        std::num::NonZeroU64::new(1).unwrap(),
        CounterMode::Counts,
        ReadWindow::new(Some(10), Some(20)),
        Ok(rows),
        CounterHealth::default(),
        KernelEvidence::default(),
        reservation,
    )
    .unwrap();
    let (reports, _lease) = super::stage_projection(&plan, &pins, &read, &reserve).unwrap();
    assert_eq!(reports.len(), 1, "two generations fold to one row");
    assert_eq!(reports[0].calls, 30);
}

#[test]
fn consumer_selection_uses_prepared_presence_and_never_falls_back_on_refusal() {
    use crate::attach::counter_banks::{BankRefusal, BankShapeCause};
    let (_file, plan, pins) = fixture();
    for binding in [
        Err(BankRefusal::Quarantined),
        // Representative cause; this mock input is cause-agnostic by
        // design (any shape refusal must refuse without fallback).
        Err(BankRefusal::Shape(BankShapeCause::BindingGeometryChanged)),
        Ok(Some(())),
    ] {
        let mut collection = CaptureCollection::new(None);
        let result = collection.fresh_with(
            &plan,
            &pins,
            false,
            binding,
            |(), _, _, _, _| panic!("absent owner inputs must refuse before native reads"),
            || panic!("present or refused counters must not fall back to legacy"),
            std::num::NonZeroU64::new(1).unwrap(),
            || Ok(KernelEvidence::default()),
        );
        assert!(result.is_err());
    }
    let mut fixture = ConsumerFixture::new();
    fixture.fresh(CounterMode::Counts, 1, 5, None).unwrap();
    let stale = fixture
        .collection
        .fresh_with(
            &fixture.plan,
            &fixture.pins,
            false,
            Err::<Option<()>, _>(BankRefusal::Quarantined),
            |(), _, _, _, _| panic!("refused binding cannot read"),
            || panic!("refused binding cannot fall back"),
            std::num::NonZeroU64::new(1).unwrap(),
            || Ok(KernelEvidence::default()),
        )
        .unwrap();
    assert_eq!(stale.reports()[0].calls, 5);
    assert_eq!(
        stale.counter_collection().unwrap()["failure"],
        "bank_quarantined"
    );
    assert!(
        fixture
            .collection
            .fresh_with(
                &fixture.plan,
                &fixture.pins,
                false,
                Ok(None::<()>),
                |(), _, _, _, _| panic!("no binding cannot read counters"),
                || panic!("a counter capture cannot switch to legacy"),
                std::num::NonZeroU64::new(1).unwrap(),
                || Ok(KernelEvidence::default()),
            )
            .is_err()
    );
}

#[test]
fn consumer_ordinary_metrics_and_profile_preserve_legacy_health() {
    let (_file, plan, pins) = fixture();
    for profile in [false, true] {
        let mut collection = CaptureCollection::new(None);
        let snapshot = collection
            .fresh_with(
                &plan,
                &pins,
                profile,
                Ok(None::<()>),
                |(), _, _, _, _| panic!("ordinary Session must not use counter reader"),
                || {
                    Ok((
                        Vec::new(),
                        KernelEvidence {
                            ring_loss: 7,
                            unmatched_returns: 3,
                            ..Default::default()
                        },
                        LegacyReadGaps::default(),
                    ))
                },
                std::num::NonZeroU64::new(1).unwrap(),
                || Ok(KernelEvidence::default()),
            )
            .unwrap();
        assert!(snapshot.counter_collection().is_none());
        assert_eq!(
            snapshot.kernel_evidence().ring_loss,
            if profile { 7 } else { 0 }
        );
        assert_eq!(snapshot.kernel_evidence().unmatched_returns, 3);
    }
}

#[test]
fn legacy_gaps_publish_partial_with_named_reasons() {
    use crate::metrics::{LEGACY_UNKNOWN_OWNER, LEGACY_UNKNOWN_RING_LOSS};
    let (_file, plan, pins) = fixture();
    let mut collection = CaptureCollection::new(None);
    let snapshot = collection
        .fresh_with(
            &plan,
            &pins,
            true,
            Ok(None::<()>),
            |(), _, _, _, _| panic!("ordinary Session must not use counter reader"),
            || {
                Ok((
                    Vec::new(),
                    KernelEvidence {
                        unknown_cells: LEGACY_UNKNOWN_RING_LOSS | LEGACY_UNKNOWN_OWNER,
                        ..Default::default()
                    },
                    LegacyReadGaps {
                        slots: crate::metrics::LegacySlotGaps {
                            unread_stats: 2,
                            rv_failed: true,
                            unread_internal: 3,
                            internal_absent: false,
                        },
                        unknown_evidence: LEGACY_UNKNOWN_RING_LOSS | LEGACY_UNKNOWN_OWNER,
                    },
                ))
            },
            std::num::NonZeroU64::new(1).unwrap(),
            || Ok(KernelEvidence::default()),
        )
        .unwrap();
    assert!(snapshot.has_legacy_gap());
    assert!(!snapshot.has_counter_gap());
    assert!(snapshot.counter_collection().is_none());
    let gaps = snapshot.legacy_collection().unwrap();
    assert_eq!(gaps["unread_stats"], 2);
    assert_eq!(gaps["rv_failed"], true);
    assert_eq!(gaps["unread_internal"], 3, "produced collection carries it");
    assert_eq!(
        gaps["unknown_evidence"],
        serde_json::json!(["ring_loss", "owner"])
    );
    let mut evidence = crate::render::tests::evidence();
    evidence.verdict();
    assert_eq!(evidence.completeness, "COMPLETE");
    crate::render::apply_legacy_gaps(&mut evidence, &snapshot);
    assert_eq!(evidence.completeness, "PARTIAL");
    assert!(
        evidence
            .gap_classes
            .observation
            .causes
            .contains(&"legacy_collection"),
        "{:?}",
        evidence.gap_classes.observation.causes
    );
    let document =
        crate::render::with_legacy_snapshot(serde_json::json!({"evidence": {}}), &snapshot);
    assert_eq!(document["evidence"]["legacy_collection"], gaps);
    let collection = &document["evidence"]["legacy_collection"];
    assert_eq!(collection["unread_internal"], 3);
}

#[test]
fn legacy_exact_omits_gaps_and_stays_complete() {
    let (_file, plan, pins) = fixture();
    let mut collection = CaptureCollection::new(None);
    let snapshot = collection
        .fresh_with(
            &plan,
            &pins,
            true,
            Ok(None::<()>),
            |(), _, _, _, _| panic!("ordinary Session must not use counter reader"),
            || {
                Ok((
                    Vec::new(),
                    KernelEvidence::default(),
                    LegacyReadGaps::default(),
                ))
            },
            std::num::NonZeroU64::new(1).unwrap(),
            || Ok(KernelEvidence::default()),
        )
        .unwrap();
    assert!(!snapshot.has_legacy_gap());
    assert!(snapshot.legacy_collection().is_none());
    let mut evidence = crate::render::tests::evidence();
    evidence.verdict();
    crate::render::apply_legacy_gaps(&mut evidence, &snapshot);
    assert_eq!(evidence.completeness, "COMPLETE");
    assert!(
        !evidence
            .gap_classes
            .observation
            .causes
            .contains(&"legacy_collection"),
        "{:?}",
        evidence.gap_classes.observation.causes
    );
    let document =
        crate::render::with_legacy_snapshot(serde_json::json!({"evidence": {}}), &snapshot);
    assert!(document["evidence"].get("legacy_collection").is_none());
}

#[test]
fn counter_bank_gaps_publish_partial_with_named_counts() {
    use p11scope_ebpf_common::CounterMode;
    let mut fixture = ConsumerFixture::new();
    fixture.fresh(CounterMode::Counts, 1, 5, None).unwrap();
    let stale = fixture
        .fresh(CounterMode::Counts, 1, 9, Some(ConsumerFault::BankGaps))
        .expect("bank gaps must publish stale with named counts");
    assert_eq!(stale.reports()[0].calls, 5);
    assert!(stale.has_counter_gap());
    let gaps = stale.counter_collection().unwrap();
    assert_eq!(gaps["status"], "stale");
    assert_eq!(gaps["failure"], "topology");
    assert_eq!(gaps["bank_gaps"]["failed_slots"], 1);
    assert_eq!(gaps["bank_gaps"]["health_failed"], false);
    assert_eq!(gaps["bank_gaps"]["kernel_failed"], false);
    let mut evidence = crate::render::tests::evidence();
    evidence.verdict();
    crate::render::apply_counter_snapshot(&mut evidence, &stale);
    assert_eq!(evidence.completeness, "PARTIAL");
}

/// The mirror: exact retained rows stay exact when the failed attempt's
/// own read exhausted. The failure already forces PARTIAL; the flag
/// describes the rows, not the attempt.
#[test]
fn stale_collection_failure_keeps_the_rows_own_exactness() {
    use p11scope_ebpf_common::CounterMode;
    let (_file, plan, pins) = fixture();
    let pool = SemanticResourcePool::reference_limit(32 * 1024 * 1024);
    let mut capture = CounterCapture::new(CounterMode::Counts, LIMITS, pool.reserver());
    let exact = capture.fresh_with(
        &plan,
        &pins,
        |same_plan: &AttachPlan,
         same_pins: &PinnedObjects,
         _: CounterLimits,
         reserve: &SemanticResourceReserver| {
            assert!(std::ptr::eq(same_plan, &plan));
            assert!(std::ptr::eq(same_pins, &pins));
            Ok(read(same_plan, CounterMode::Counts, 1, 5, reserve))
        },
    );
    assert!(exact.is_fresh());
    assert!(!exact.rv_lower_bound());
    let stale = capture.fresh_with(
        &plan,
        &pins,
        |_: &AttachPlan,
         _: &PinnedObjects,
         _: CounterLimits,
         reserve: &SemanticResourceReserver| {
            let mut failed = CounterRead::new(
                std::num::NonZeroU64::new(1).unwrap(),
                CounterMode::Counts,
                ReadWindow::new(Some(30), Some(40)),
                Err(CounterIssue::Topology),
                CounterHealth::default(),
                KernelEvidence::default(),
                ReadReservation::reserve(0, 0, reserve).unwrap(),
            )
            .unwrap();
            failed.set_rv_lower_bound(true);
            Ok(failed)
        },
    );
    assert!(!stale.is_fresh());
    assert!(stale.has_data());
    assert_eq!(
        stale.failure(),
        Some(CounterFailure::Collection(CounterIssue::Topology))
    );
    assert!(
        !stale.rv_lower_bound(),
        "stale rows keep their own exactness, not the failed read's bound"
    );
    assert_eq!(stale.reports()[0].calls, 5);
    assert_eq!(stale.mode(), Some(CounterMode::Counts));
    assert_eq!(stale.generation(), Some(1));
    assert_eq!(stale.window(), ReadWindow::new(Some(10), Some(20)));
    assert_eq!(stale.health(), None);
    let presented = CaptureSnapshot::from_counter(stale).unwrap();
    assert_eq!(
        presented.counter_collection().unwrap(),
        serde_json::json!({
            "mode": "counts",
            "generation": 1,
            "read_window": {"started_ns": 10, "finished_ns": 20},
            "status": "stale",
            "health": null,
            "discontinuity": false,
            "failure": "topology",
        })
    );
    assert!(
        !presented
            .counter_summary()
            .expect("a stale snapshot has a summary")
            .contains("lower bound")
    );
}

/// A failed projection (here: the plan moved under the read) likewise
/// publishes the retained exact rows as exact.
#[test]
fn stale_projection_failure_keeps_the_rows_own_exactness() {
    use p11scope_ebpf_common::CounterMode;
    let (_file, plan, pins) = fixture();
    let pool = SemanticResourcePool::reference_limit(32 * 1024 * 1024);
    let mut capture = CounterCapture::new(CounterMode::Counts, LIMITS, pool.reserver());
    let exact = capture.fresh_with(
        &plan,
        &pins,
        |same_plan: &AttachPlan,
         _: &PinnedObjects,
         _: CounterLimits,
         reserve: &SemanticResourceReserver| {
            Ok(read(same_plan, CounterMode::Counts, 1, 5, reserve))
        },
    );
    assert!(exact.is_fresh());
    let mut moved = plan.clone();
    moved.slots[0].file_offset += 1;
    let stale = capture.fresh_with(
        &moved,
        &pins,
        |_: &AttachPlan,
         _: &PinnedObjects,
         _: CounterLimits,
         reserve: &SemanticResourceReserver| {
            let mut failed = read(&plan, CounterMode::Counts, 1, 9, reserve);
            failed.set_rv_lower_bound(true);
            Ok(failed)
        },
    );
    assert!(!stale.is_fresh());
    assert!(stale.has_data());
    assert_eq!(stale.failure(), Some(CounterFailure::Projection));
    assert!(
        !stale.rv_lower_bound(),
        "stale rows keep their own exactness, not the failed read's bound"
    );
    assert_eq!(stale.reports()[0].calls, 5);
    assert_eq!(stale.mode(), Some(CounterMode::Counts));
    assert_eq!(stale.generation(), Some(1));
}
