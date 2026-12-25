//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Per-item loss tests: fault table, health matrix, RV-pool live cells.

use super::*;
use p11scope_ebpf_common::{EVIDENCE_RV_UPDATE_FAILURES, EVIDENCE_START_INSERT_FAILURES};

impl crate::metrics::ConsumerFixture {
    /// Exercise the reader's actual zero placeholder and error flags.
    pub(in crate::metrics) fn quiet_read(
        plan: &AttachPlan,
        generation: NonZeroU64,
        limits: CounterLimits,
        reserve: &SemanticResourceReserver,
        fault: Option<crate::metrics::PrearmFault>,
    ) -> Result<CounterRead, ReadStage> {
        let mut source = Scripted::sample(CounterMode::Counts, false);
        source.stats = plan
            .slots
            .iter()
            .map(|slot| (slot.index, vec![SlotStats::ZERO; 2]))
            .collect();
        source.rvs.clear();
        use crate::metrics::PrearmFault;
        match fault {
            None => {}
            Some(PrearmFault::Stats) => source.fail = Some(ReadStage::Stats),
            Some(PrearmFault::Health) => source.fail = Some(ReadStage::Health),
            Some(PrearmFault::Kernel) => source.fail = Some(ReadStage::KernelEvidence),
            // The quiescent kernel pairing carries the bank RV fault bit
            // with the shared EVIDENCE `rv_update_failures` cell.
            Some(PrearmFault::Rvs) => {
                source.fault_bits = crate::attach::counter_banks::BANK_RV_FAULT;
                source.kernel = KernelEvidence {
                    rv_update_failures: 1,
                    ..KernelEvidence::default()
                };
            }
            Some(PrearmFault::Internal) => panic!("unexpected counter fault"),
        }
        acquire(&source, generation, plan, limits, reserve)
    }
}

#[test]
fn counter_kernel_read_failure_marks_every_cell_unknown() {
    let pool = test_pool();
    let kernel = KernelEvidence {
        nest_suppressed: 29,
        nest_untracked: 47,
        ..Default::default()
    };
    let read = |fail| {
        let mut source = Scripted::sample(CounterMode::Counts, false);
        source.kernel = kernel;
        source.fail = fail;
        acquire(
            &source,
            NonZeroU64::new(7).unwrap(),
            &plan(),
            LIMITS,
            &pool.reserver(),
        )
        .unwrap()
    };
    let failed = read(Some(ReadStage::KernelEvidence));
    let view = failed.view();
    assert_eq!(view.rows.unwrap().len(), 2);
    assert_eq!(
        view.gaps,
        CounterGaps {
            kernel_failed: true,
            ..Default::default()
        }
    );
    // Independent of the reader's mask: nine losses, three controls
    // and both nesting cells are unread on a failed acquisition.
    assert_eq!(
        view.kernel,
        KernelEvidence {
            unknown_cells: 0x3fff,
            ..Default::default()
        }
    );
    let exact = read(None);
    assert_eq!(exact.view().kernel, kernel);
    assert_eq!(exact.view().gaps, CounterGaps::default());
    assert_eq!(exact.view().rows.unwrap(), view.rows.unwrap());
}

/// Health and loss never corrupt the acquired rows: every
/// health/loss combination acquires `Ok` rows, and only the health
/// arms latch — a counted loss installs a baseline whatever the
/// health flags say.
#[test]
fn counter_health_loss_matrix_keeps_rows_through_acquire() {
    let healths = [
        CounterHealth::default(),
        CounterHealth {
            saturated: true,
            contended: false,
        },
        CounterHealth {
            saturated: false,
            contended: true,
        },
    ];
    let kernels = [
        KernelEvidence::default(),
        KernelEvidence {
            start_insert_failures: 1,
            ..KernelEvidence::default()
        },
        KernelEvidence {
            rv_update_failures: 1,
            ..KernelEvidence::default()
        },
    ];
    for health in healths {
        for kernel in &kernels {
            let pool = test_pool();
            let mut collector = CounterCollector::new(LIMITS, pool.reserver());
            let mut source = Scripted::sample(CounterMode::Counts, false);
            source.health = health;
            source.kernel = *kernel;
            let read = acquire(
                &source,
                NonZeroU64::new(7).unwrap(),
                &plan(),
                LIMITS,
                &pool.reserver(),
            )
            .unwrap();
            assert!(
                read.view().rows.is_ok(),
                "health {health:?} with kernel {kernel:?} must acquire rows"
            );
            let expected = if health.saturated {
                CounterObservation::Unavailable(CounterIssue::ProducerSaturated)
            } else if health.contended {
                CounterObservation::Unavailable(CounterIssue::Contended)
            } else {
                // A counted loss installs a baseline; the loss value
                // plays no part in the outcome.
                CounterObservation::Initial
            };
            assert_eq!(collector.observe(Ok(read)), expected);
        }
    }
}

/// The native twin of the health/loss matrix: the same 9
/// combinations through real BPF maps. Health and loss cells set
/// in the kernel maps never corrupt the acquired rows; only the
/// health arms latch.
#[test]
#[ignore = "requires an explicitly granted native map-only BPF lane; no attach/program load"]
fn counter_native_health_loss_matrix_keeps_rows_through_acquire() {
    let mut maps = native_maps(CounterMode::Counts);
    let set_health =
        |maps: &mut std::collections::BTreeMap<&'static str, Map>, index: u32, failed: bool| {
            PerCpuArray::<_, u64>::try_from(maps.get_mut("COUNTER_HEALTH").unwrap())
                .unwrap()
                .set(index, native_pair_values([u64::from(failed), 0], 0), 0)
                .unwrap();
        };
    let set_evidence =
        |maps: &mut std::collections::BTreeMap<&'static str, Map>, cell: u32, count: u64| {
            PerCpuArray::<_, u64>::try_from(maps.get_mut("EVIDENCE").unwrap())
                .unwrap()
                .set(cell, native_values(count, 0), 0)
                .unwrap();
        };
    for (name, health, issue) in [
        ("clean", None, None),
        (
            "saturated",
            Some(0u32),
            Some(CounterIssue::ProducerSaturated),
        ),
        ("contended", Some(1u32), Some(CounterIssue::Contended)),
    ] {
        for (kernel, cell) in [
            ("clean", None),
            ("start", Some(EVIDENCE_START_INSERT_FAILURES)),
            ("rv", Some(EVIDENCE_RV_UPDATE_FAILURES)),
        ] {
            if let Some(index) = health {
                set_health(&mut maps, index, true);
            }
            if let Some(cell) = cell {
                set_evidence(&mut maps, cell, 1);
            }
            let pool = test_pool();
            let source = NativeSource::new(
                |name| maps.get(name).map(ReadMap::from),
                CounterMode::Counts,
                0,
            )
            .unwrap();
            let read = acquire(
                &source,
                NonZeroU64::new(7).unwrap(),
                &plan(),
                LIMITS,
                &pool.reserver(),
            )
            .unwrap();
            assert!(
                read.view().rows.is_ok(),
                "native {name}/{kernel} must acquire rows"
            );
            let expected = match issue {
                Some(issue) => CounterObservation::Unavailable(issue),
                None => CounterObservation::Initial,
            };
            assert_eq!(
                CounterCollector::new(LIMITS, pool.reserver()).observe(Ok(read)),
                expected,
                "native {name}/{kernel}"
            );
            if let Some(index) = health {
                set_health(&mut maps, index, false);
            }
            if let Some(cell) = cell {
                set_evidence(&mut maps, cell, 0);
            }
        }
    }
}

/// Bank RV pool the growth object publishes: mirrors
/// `COUNTER_RV_KEY_POOL` and the `("RV_COUNTS", (5, 16, 8, 65536,
/// 0))` object shape the attach tests pin. RV_COUNTS is a
/// `PerCpuHash`: every CPU owns a 65,536-entry copy and a completion
/// inserts into the copy of the CPU it runs on. The growth fixture
/// pins its driver (and held thread) to one CPU, so exactly one copy
/// is in play here: sequential inserts land the first pool keys and
/// every later distinct key fails per item, on that one copy.
const GROWTH_RV_POOL: u64 = 65536;

/// Distinct (slot, return-value) bank keys the driver ledger claims:
/// every nonzero known-kind bucket plus every completed hot-range
/// value. Reuses `rv_counts`, so a miscounted ledger fails here
/// rather than in the kernel comparison.
fn growth_distinct_rv_keys(ledger: &GrowthLedger) -> u64 {
    (0..ledger.rows.len())
        .map(|index| ledger.rv_counts(index).len() as u64)
        .sum()
}

/// The RV keys a lossy read reports for one row: the full ledger
/// map while the pool still fits every distinct key, otherwise the
/// map minus the keys the full pool refused — the hot-range tail
/// and any later refused keys (the RELEASE key). Inserts are
/// sequential on the one pinned CPU copy and the pool never evicts,
/// so the landed hot keys are exactly the range head; every other
/// pair landed before the hot range ran (RUN/STEP kinds) or reuses
/// a landed key.
fn growth_reported_rv_counts(ledger: &GrowthLedger, index: usize) -> BTreeMap<u64, u64> {
    let full = ledger.rv_counts(index);
    let mut landed = match ledger.hot.filter(|hot| hot.index == index) {
        Some(hot) => {
            let distinct = growth_distinct_rv_keys(ledger);
            if distinct <= GROWTH_RV_POOL {
                full
            } else {
                // Pool slots hold landed keys only: a refused key
                // (the RELEASE key on another row) attempted a slot
                // it never took, so it must not shrink the hot head.
                let refused_elsewhere = ledger
                    .refused_keys
                    .iter()
                    .filter(|(refused_index, _)| *refused_index != hot.index)
                    .count() as u64;
                let nonhot = distinct - hot.completed - refused_elsewhere;
                assert!(nonhot < GROWTH_RV_POOL, "pre-hot keys fit the RV pool");
                let landed_hot = GROWTH_RV_POOL - nonhot;
                let head_end = hot.first.checked_add(landed_hot).unwrap();
                assert!(
                    head_end <= hot.first.checked_add(hot.completed).unwrap(),
                    "the landed head stays inside the hot range"
                );
                full.into_iter().filter(|(rv, _)| *rv < head_end).collect()
            }
        }
        None => full,
    };
    for (refused_index, rv) in &ledger.refused_keys {
        if *refused_index == index {
            landed.remove(rv);
        }
    }
    landed
}

#[test]
fn growth_rv_pool_accounting_derives_failures_from_ledger() {
    let mut ledger = GrowthLedger::empty();
    for index in 0..GROWTH_ENDPOINTS {
        ledger.call(index, GROWTH_RVS[index % 3]);
    }
    assert_eq!(growth_distinct_rv_keys(&ledger), 8192);
    assert_eq!(growth_reported_rv_counts(&ledger, 0).len(), 1);
    let first = 0x2_0000_0000u64;
    for rv in first..first + 65537 {
        ledger.call(GROWTH_ENDPOINTS - 1, rv);
    }
    ledger.hot = Some(GrowthHotRange {
        index: GROWTH_ENDPOINTS - 1,
        first,
        count: 65537,
        completed: 65537,
    });
    assert_eq!(growth_distinct_rv_keys(&ledger), 8192 + 65537);
    let reported = growth_reported_rv_counts(&ledger, GROWTH_ENDPOINTS - 1);
    assert_eq!(reported.len() as u64, GROWTH_RV_POOL - 8191);
    assert!(reported.contains_key(&first));
    assert!(!reported.contains_key(&(first + 65536)));
    assert!(reported.contains_key(&GROWTH_RVS[(GROWTH_ENDPOINTS - 1) % 3]));
    assert_eq!(growth_reported_rv_counts(&ledger, 0), ledger.rv_counts(0));
    // RELEASE stage: the new (0, 0x204) key attempts the full pool
    // and is refused. The failure count derives from attempted
    // distinct keys (one more), while row 0's reported map excludes
    // the refused key, and the hot head is unchanged because the
    // refused key never occupied a pool slot.
    ledger.call(0, 0x204);
    ledger.refused_keys.push((0, 0x204));
    assert_eq!(growth_distinct_rv_keys(&ledger), 8192 + 65537 + 1);
    assert_eq!(
        growth_distinct_rv_keys(&ledger) - GROWTH_RV_POOL,
        8194,
        "attempted distinct minus the pool derives both stages of failures"
    );
    let row0 = growth_reported_rv_counts(&ledger, 0);
    assert!(
        !row0.contains_key(&0x204),
        "refused RELEASE key never lands"
    );
    assert_eq!(row0.get(&GROWTH_RVS[0]), Some(&1));
    assert_eq!(
        growth_reported_rv_counts(&ledger, GROWTH_ENDPOINTS - 1),
        reported
    );
}

#[test]
fn bank_fault_issue_matches_the_fault_bit_table() {
    use crate::attach::counter_banks::{
        BANK_ROUTE_FAULT, BANK_RV_FAULT, BANK_SCOPE_FAULT, BANK_START_FAULT, BankReadStatus,
    };
    // The ABI bit values the table below pins by literal position.
    assert_eq!(
        (
            BANK_ROUTE_FAULT,
            BANK_START_FAULT,
            BANK_RV_FAULT,
            BANK_SCOPE_FAULT
        ),
        (1, 2, 4, 8)
    );
    // Literal nibble rule: only bit 0 fails on a healthy route; bits
    // 1-3 are the retired start bit, the RV lower bound and the
    // retired scope bit. Any higher bit is an ABI mismatch and fails.
    let healthy = |bits: u64| {
        if bits & 1 != 0 || bits & !0xF != 0 {
            Some(CounterIssue::BankRouting)
        } else {
            None
        }
    };
    for (name, status) in [
        ("healthy", BankReadStatus::Healthy),
        ("routing", BankReadStatus::Routing),
        ("quarantined", BankReadStatus::Quarantined),
    ] {
        for bits in 0..16u64 {
            let expected = match status {
                BankReadStatus::Healthy => healthy(bits),
                BankReadStatus::Routing => Some(CounterIssue::BankRouting),
                BankReadStatus::Quarantined => Some(CounterIssue::BankQuarantined),
            };
            assert_eq!(
                super::bank_fault_issue(status, bits),
                expected,
                "{name} bits {bits:#x}"
            );
        }
        for bits in [1u64 << 4, 1u64 << 63] {
            let expected = match status {
                BankReadStatus::Healthy => Some(CounterIssue::BankRouting),
                BankReadStatus::Routing => Some(CounterIssue::BankRouting),
                BankReadStatus::Quarantined => Some(CounterIssue::BankQuarantined),
            };
            assert_eq!(
                super::bank_fault_issue(status, bits),
                expected,
                "{name} bits {bits:#x}"
            );
        }
    }
}

#[test]
fn scripted_routing_delegates_nonzero_bits_to_the_fault_table() {
    use crate::attach::counter_banks::BANK_START_FAULT;
    // Same table through the scripted source: every nonzero bit
    // combination runs the production policy.
    for bits in 0..16u64 {
        let mut source = Scripted::sample(CounterMode::Counts, false);
        source.fault_bits = bits;
        let expected = if bits & 1 != 0 || bits & !0xF != 0 {
            Some(CounterIssue::BankRouting)
        } else {
            None
        };
        assert_eq!(
            source.routing().unwrap(),
            expected,
            "scripted bits {bits:#x}"
        );
    }
    for bits in [1u64 << 4, 1u64 << 63] {
        let mut source = Scripted::sample(CounterMode::Counts, false);
        source.fault_bits = bits;
        assert_eq!(
            source.routing().unwrap(),
            Some(CounterIssue::BankRouting),
            "scripted bits {bits:#x}"
        );
    }
    // The scripted override applies only with zero fault bits: a
    // nonzero retired bit overrules a scripted routing failure.
    let mut source = Scripted::sample(CounterMode::Counts, false);
    source.routing = Some(CounterIssue::BankRouting);
    assert_eq!(source.routing().unwrap(), Some(CounterIssue::BankRouting));
    source.fault_bits = BANK_START_FAULT;
    assert_eq!(
        source.routing().unwrap(),
        None,
        "a retired START bit keeps the rows despite the override"
    );
}

#[test]
fn counter_fatal_faults_route_bank_routing_with_rv_bit_only_exhaustion() {
    use crate::attach::counter_banks::{
        BANK_ROUTE_FAULT, BANK_RV_FAULT, BANK_SCOPE_FAULT, BANK_START_FAULT,
    };
    // Twin of the RV lower-bound cell: the route bit fails the read
    // with `BankRouting`, alone and with the RV bit set, while
    // `rv_exhausted` is true only when the RV bit is set.
    for rv in [0, BANK_RV_FAULT] {
        let (_dir, history, snapshot, pool) =
            crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
        assert_eq!(snapshot.original_indices(), [0, 2]);
        let mut source = Scripted::sample(CounterMode::Counts, false);
        let last_stats = source.stats.remove(&1).unwrap();
        source.stats.insert(2, last_stats);
        source.rvs.push((key(2, 0x1_0000_0204), [1, 0]));
        source.fault_bits = BANK_ROUTE_FAULT | rv;
        source.published = Some(snapshot);
        let limits = CounterLimits {
            rows: 3,
            rv_keys: 12,
        };
        let generation = NonZeroU64::new(41).unwrap();
        assert_eq!(
            source.rv_exhausted().unwrap(),
            rv != 0,
            "route fatal with rv bit {rv:#x} reports exhaustion only for the RV bit"
        );
        let read = acquire(&source, generation, &history, limits, &pool.reserver()).unwrap();
        assert!(
            matches!(read.view().rows, Err(CounterIssue::BankRouting)),
            "route fatal with rv bit {rv:#x} must fail routing: {:?}",
            read.view().rows.as_ref().map(|rows| rows.len())
        );
    }
    // The retired start/scope bits are ignored, alone and with the RV
    // bit set: the bank programs never set them (a START refusal or a
    // scope loss counts per-item evidence instead), so the reader
    // keeps the counts.
    for (name, retired) in [("start", BANK_START_FAULT), ("scope", BANK_SCOPE_FAULT)] {
        for rv in [0, BANK_RV_FAULT] {
            let (_dir, history, snapshot, pool) =
                crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
            assert_eq!(snapshot.original_indices(), [0, 2]);
            let mut source = Scripted::sample(CounterMode::Counts, false);
            let last_stats = source.stats.remove(&1).unwrap();
            source.stats.insert(2, last_stats);
            source.rvs.push((key(2, 0x1_0000_0204), [1, 0]));
            source.fault_bits = retired | rv;
            source.published = Some(snapshot);
            assert_eq!(
                source.routing().unwrap(),
                None,
                "retired {name} bit with rv bit {rv:#x} must not fail routing"
            );
            assert_eq!(
                source.rv_exhausted().unwrap(),
                rv != 0,
                "retired {name} bit with rv bit {rv:#x} reports exhaustion only for the RV bit"
            );
            let limits = CounterLimits {
                rows: 3,
                rv_keys: 12,
            };
            let generation = NonZeroU64::new(41).unwrap();
            let read = acquire(&source, generation, &history, limits, &pool.reserver()).unwrap();
            assert!(
                read.view().rows.is_ok(),
                "retired {name} bit with rv bit {rv:#x} must keep the rows: {:?}",
                read.view().rows.as_ref().map(|rows| rows.len())
            );
        }
    }
}

/// RV-exhaustion loss driver (design §6.1): full 8192-endpoint
/// staging, then one 65537-key hot range overfills the 65536-key
/// RV pool (one pinned-CPU copy: the fixture pins its driver, so
/// every completion lands in that copy). Expected failures derive
/// from the verified driver ledger, never from the read.
fn native_rv_exhaustion_keeps_counting(mode: CounterMode) {
    let backend = crate::attach::AttachBackend::Singles;
    let final_count = GROWTH_ENDPOINTS;
    let budget = growth_case_budget(backend, final_count);
    let case_deadline = std::time::Instant::now() + budget;
    let mut run =
        NativeGrowthRun::new_with_backend_and_mode(final_count, case_deadline, backend, mode);
    run.fixture.command("START");
    run.fixture.expect("HELD 0");
    run.expected.rows[0].entered += 1;
    let held = run.held_start();
    run.checkpoint_with_kernel(KernelEvidence::default(), false);
    run.step(511);
    run.grow(513);
    assert_native_growth_backend(&run.session, backend, true);
    assert_eq!(run.held_start(), held);
    run.checkpoint_with_kernel(KernelEvidence::default(), false);
    run.step(512);
    run.grow(GROWTH_ENDPOINTS);
    assert_native_growth_backend(&run.session, backend, true);
    assert_eq!(run.held_start(), held);
    run.checkpoint_with_kernel(KernelEvidence::default(), false);
    run.step(8191);
    assert_eq!(run.bank_ids().len(), 16);
    run.fixture.command(&format!("RUN 0 {final_count}"));
    run.fixture.expect(&format!("RAN 0 {final_count}"));
    for index in 0..final_count {
        run.expected.call(index, GROWTH_RVS[index % 3]);
    }
    run.checkpoint_with_kernel(KernelEvidence::default(), false);
    // One call per value over the pool boundary: the range head
    // lands, the tail fails per item, the view stays fresh. The
    // first value clears every known kind (the self-test pins the
    // 0x100000204 collision shape this avoids).
    let index = final_count - 1;
    let first = 0x2_0000_0000u64;
    run.fixture
        .command(&format!("HOT_RV {index} {first:016x} 65537"));
    run.fixture
        .expect(&format!("HOT_RV {index} {first:016x} 65537"));
    for rv in first..first + 65537 {
        run.expected.call(index, rv);
    }
    run.expected.hot = Some(GrowthHotRange {
        index,
        first,
        count: 65537,
        completed: 65537,
    });
    assert_eq!(run.held_start(), held);
    let distinct = growth_distinct_rv_keys(&run.expected);
    assert!(
        distinct > GROWTH_RV_POOL,
        "the hot range overfills the RV pool"
    );
    let exhausted = KernelEvidence {
        rv_update_failures: distinct - GROWTH_RV_POOL,
        ..KernelEvidence::default()
    };
    run.checkpoint_with_kernel(exhausted, true);
    // A later RUN reuses landed keys only: Advanced with exact deltas.
    run.fixture.command(&format!("RUN 0 {final_count}"));
    run.fixture.expect(&format!("RAN 0 {final_count}"));
    for index in 0..final_count {
        run.expected.call(index, GROWTH_RVS[index % 3]);
    }
    run.checkpoint_with_kernel(exhausted, true);
    // RELEASE attempts the one new (0, 0x204) key against the full
    // pool: exactly one more per-item failure, derived from the
    // release ledger rather than asserted as a constant. The key
    // never lands (`finish_with_kernel` records it refused), so row
    // 0's reported map excludes it while the failure count includes
    // its attempt.
    let mut released_ledger = run.expected.clone();
    released_ledger.rows[0].returned += 1;
    released_ledger.rows[0].rvs[1] += 1;
    let released_distinct = growth_distinct_rv_keys(&released_ledger);
    assert_eq!(released_distinct, distinct + 1);
    let released = KernelEvidence {
        rv_update_failures: released_distinct - GROWTH_RV_POOL,
        ..KernelEvidence::default()
    };
    run.finish_with_kernel(released, true);
}

#[test]
#[ignore = "requires prebuilt LP64 growth fixtures, selected format2 object, and separate FD/memory/native admission for RV-pool exhaustion after the qualified 8192 pilot"]
fn counter_bank_session_rv_exhaustion_keeps_counting_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::loss_tests::counter_bank_session_rv_exhaustion_keeps_counting_lp64",
        );
        return;
    }
    native_rv_exhaustion_keeps_counting(CounterMode::Counts);
}

#[test]
#[ignore = "requires prebuilt LP64 growth fixtures, selected format2 object, and separate FD/memory/native admission for RV-pool exhaustion after the qualified 8192 pilot"]
fn counter_bank_session_rv_exhaustion_keeps_counting_timestamps_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::loss_tests::counter_bank_session_rv_exhaustion_keeps_counting_timestamps_lp64",
        );
        return;
    }
    native_rv_exhaustion_keeps_counting(CounterMode::Timestamps);
}

impl NativeGrowthRun {
    /// Loss-aware checkpoint: the fixture ledger must still match
    /// the driver's expected ledger exactly; the kernel evidence
    /// and the RV bound must equal the loss the cell drove, typed
    /// value by typed value. Rows stay exact for what the kernel
    /// counted, and the observation stays accepted (Initial or
    /// Advanced): a counted loss never voids the view.
    fn checkpoint_with_kernel(
        &mut self,
        expected_kernel: KernelEvidence,
        expect_rv_lower_bound: bool,
    ) {
        let actual = self.fixture.ledger();
        assert_eq!(
            actual.hot, self.expected.hot,
            "independent hot-RV completion"
        );
        assert_eq!(
            actual.totals(),
            self.expected.totals(),
            "independent completion totals"
        );
        for (index, (actual, expected)) in actual.rows.iter().zip(&self.expected.rows).enumerate() {
            assert_eq!(actual, expected, "independent driver row {index}");
        }
        self.sample_with_kernel(expected_kernel, expect_rv_lower_bound);
    }

    /// Loss-aware sample: like `sample`, but the kernel evidence
    /// must equal the driven loss exactly (not default), the RV
    /// bound flag must match, and each row's reported RV keys must
    /// equal the ledger's landed set (the pool may have refused the
    /// hot-range tail per item). Deltas against the previous
    /// sample's landed sets must be exact as well.
    fn sample_with_kernel(&mut self, expected_kernel: KernelEvidence, expect_rv_lower_bound: bool) {
        let count = self.history.slots.len();
        assert!(
            self.expected.rows[count..]
                .iter()
                .all(|row| *row == GrowthLedgerRow::default())
        );
        // A routing failure returns Err here, so this unwrap pins
        // "no bank_routing": the loss under test is counted, not fatal.
        let read = read_banked(
            &self.session,
            &self.history,
            &self.pins,
            self.limits,
            &self.pool.reserver(),
        )
        .unwrap();
        {
            let view = read.view();
            assert_eq!(view.health, CounterHealth::default());
            assert_eq!(view.kernel, expected_kernel);
            assert_eq!(view.rv_lower_bound, expect_rv_lower_bound);
            let rows = view.rows.unwrap();
            assert_eq!(rows.len(), count);
            let mut totals = [0u64; 3];
            for (index, row) in rows.iter().enumerate() {
                let actual = row.view();
                let expected = self.expected.rows[index];
                assert_eq!(actual.slot as usize, index);
                assert_eq!(
                    actual.target,
                    AttachKey {
                        object: self.history.slots[index].object,
                        file_offset: self.history.slots[index].file_offset
                    }
                );
                assert_eq!(
                    (actual.entered, actual.returned, actual.errors),
                    (expected.entered, expected.returned, expected.errors),
                    "native cumulative row {index}"
                );
                assert_eq!(
                    *actual.rv_counts,
                    growth_reported_rv_counts(&self.expected, index),
                    "landed full64 native RV row {index}"
                );
                match self.mode {
                    CounterMode::Counts => {
                        assert_eq!((actual.total_ns, actual.max_ns), (0, 0));
                        assert!(actual.buckets.iter().all(|&value| value == 0));
                    }
                    CounterMode::Timestamps => {
                        assert!(
                            actual.total_ns >= actual.max_ns,
                            "native cumulative timing row {index}"
                        );
                        assert!(actual.buckets.iter().all(|&value| value == 0));
                    }
                    CounterMode::Latency => {
                        assert!(
                            actual.total_ns >= actual.max_ns,
                            "native cumulative timing row {index}"
                        );
                        assert_eq!(
                            actual.buckets.iter().sum::<u64>(),
                            actual.returned,
                            "each native completion lands in exactly one bucket, row {index}"
                        );
                    }
                }
                totals[0] += actual.entered;
                totals[1] += actual.returned;
                totals[2] += actual.errors;
            }
            assert_eq!(totals, self.expected.totals());
        }
        let observation = self.collector.observe(Ok(read));
        if let Some(previous) = &self.previous {
            let CounterObservation::Advanced { deltas, .. } = observation else {
                panic!("complete actual growth collection: {observation:?}");
            };
            assert_eq!(deltas.len(), count);
            for (index, delta) in deltas.iter().enumerate() {
                let before = previous.rows[index];
                let after = self.expected.rows[index];
                assert_eq!(delta.slot as usize, index);
                assert_eq!(
                    (delta.entered, delta.returned, delta.errors),
                    (
                        after.entered - before.entered,
                        after.returned - before.returned,
                        after.errors - before.errors
                    ),
                    "native delta row {index}"
                );
                let now_reported = growth_reported_rv_counts(&self.expected, index);
                let before_reported = growth_reported_rv_counts(previous, index);
                let expected_rvs: BTreeMap<_, _> = now_reported
                    .into_iter()
                    .filter_map(|(rv, now)| {
                        let difference = now - before_reported.get(&rv).copied().unwrap_or(0);
                        (difference != 0).then_some((rv, difference))
                    })
                    .collect();
                assert_eq!(
                    delta.rv_counts, expected_rvs,
                    "landed full64 delta row {index}"
                );
            }
        } else {
            assert_eq!(observation, CounterObservation::Initial);
        }
        self.previous = Some(self.expected.clone());
        eprintln!(
            "{}_GROWTH_CHECKPOINT published={count} totals={:?}",
            self.mode.name().to_uppercase(),
            self.expected.totals()
        );
    }

    /// Loss-aware finish: RELEASE, then the same close discipline
    /// as `finish` with every sample carrying the driven loss.
    fn finish_with_kernel(mut self, release_kernel: KernelEvidence, expect_rv_lower_bound: bool) {
        self.fixture.command("RELEASE");
        self.fixture.expect("RELEASED 0 0000000000000204");
        self.expected.rows[0].returned += 1;
        self.expected.rows[0].rvs[1] += 1;
        // The pool is full (pinned single CPU copy): the new
        // (0, 0x204) key is refused per item, so it counts one more
        // failure and never lands in row 0's reported map.
        self.expected.refused_keys.push((0, 0x204));
        self.checkpoint_with_kernel(release_kernel, expect_rv_lower_bound);
        let count = self.history.slots.len();
        assert!(
            self.expected.rows[..count]
                .iter()
                .all(|row| row.entered > 0 && row.returned > 0)
        );
        self.fixture.command("QUIT");
        self.fixture.expect(&format!("DONE {count}"));
        self.fixture.wait_after_done();
        self.sample_with_kernel(release_kernel, expect_rv_lower_bound);
        if self.mode.has_timing() {
            self.assert_held_timing();
        }
        self.session.stop_gate().request_stop();
        let case_deadline = self.case_deadline;
        let mut progress = Vec::new();
        self.session
                    .detach_producers_driven(
                        || std::time::Instant::now() >= case_deadline,
                        &mut progress,
                    )
                    .unwrap_or_else(|error| {
                        panic!(
                            "producer close failed or exceeded the original case deadline; cleanup unproved: {error:#}\ncleanup progress:\n{}",
                            String::from_utf8_lossy(&progress)
                        )
                    });
        assert!(self.session.producers_detached() && self.session.stop_gate().quiescent());
        let starts: aya::maps::HashMap<_, StartKey, CallStart> =
            aya::maps::HashMap::try_from(self.session.ebpf.map_for_test("START").unwrap()).unwrap();
        assert!(starts.keys().next().is_none());
        let owner = Array::<_, ThreadOwnerControl>::try_from(
            self.session.ebpf.map_for_test("OWNER_CTL").unwrap(),
        )
        .unwrap()
        .get(&0, 0)
        .unwrap();
        assert_eq!(
            (owner.outstanding, owner.poison, owner.abandoned_start),
            (0, 0, 0)
        );
        let banks = self.bank_ids().len();
        eprintln!(
            "{}_GROWTH_POPULATION allocated={count} published={count} exercised={count} banks={banks} ledger_completed={}",
            self.mode.name().to_uppercase(),
            self.expected.totals()[1]
        );
        drop(self.collector);
        drop(self.session);
        assert_eq!(
            self.pool.snapshot().charged_bytes,
            SEMANTIC_TRANSITION_SCRATCH
        );
        let started = self
            .case_deadline
            .checked_sub(self.case_budget)
            .expect("case deadline follows its budget");
        let elapsed = std::time::Instant::now().saturating_duration_since(started);
        assert!(
            std::time::Instant::now() < self.case_deadline,
            "native growth case exceeded its original {:?} budget after {elapsed:?}",
            self.case_budget
        );
    }
}
