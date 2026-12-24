
#[test]
fn banked_reader_preserves_physical_prefix_and_routing_health() {
    let (_dir, history, snapshot, pool) =
        crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
    let mut collector = CounterCollector::new(LIMITS, pool.reserver());
    let mut source = banked_scripted_sample(snapshot, false);
    assert_eq!(
        collector.observe(acquire(
            &source,
            NonZeroU64::new(5).unwrap(),
            &history,
            LIMITS,
            &pool.reserver()
        )),
        CounterObservation::Initial
    );
    source = banked_scripted_sample(source.published.take().unwrap(), true);
    match collector.observe(acquire(
        &source,
        NonZeroU64::new(5).unwrap(),
        &history,
        LIMITS,
        &pool.reserver(),
    )) {
        CounterObservation::Advanced { deltas, .. } => {
            assert_eq!((deltas[0].slot, deltas[1].slot), (0, 2));
            assert_eq!((deltas[0].entered, deltas[0].returned), (5, 4));
            assert_eq!(deltas[0].target.object, PinnedObjectId(0));
            assert_eq!(deltas[1].target.object, PinnedObjectId(1));
            assert_eq!(deltas[0].rv_counts.get(&HIGH_RV), Some(&1));
            assert_eq!(deltas[1].rv_counts.get(&0x1_0000_0204), Some(&1));
        }
        other => panic!("actual published physical rows must remain distinct: {other:?}"),
    }
    for issue in [CounterIssue::BankRouting, CounterIssue::BankQuarantined] {
        let (_dir, history, snapshot, pool) =
            crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
        let mut collector = CounterCollector::new(LIMITS, pool.reserver());
        let mut source = banked_scripted_sample(snapshot, false);
        assert_eq!(
            collector.observe(acquire(
                &source,
                NonZeroU64::new(6).unwrap(),
                &history,
                LIMITS,
                &pool.reserver()
            )),
            CounterObservation::Initial
        );
        source = banked_scripted_sample(source.published.take().unwrap(), true);
        source.routing = Some(issue);
        let read = acquire(
            &source,
            NonZeroU64::new(6).unwrap(),
            &history,
            LIMITS,
            &pool.reserver(),
        )
        .unwrap();
        assert_eq!(
            source.rv_reads.get(),
            0,
            "poisoned Some(snapshot) routing must not sample rows"
        );
        assert_eq!(
            source.accesses.get(),
            2,
            "banked routing still requires both health and kernel reads"
        );
        assert_eq!(
            collector.observe(Ok(read)),
            CounterObservation::Unavailable(issue)
        );
        let baseline = collector.current().unwrap().view();
        assert_eq!(
            baseline
                .rows
                .unwrap()
                .iter()
                .map(|row| (row.view().slot, row.view().returned))
                .collect::<Vec<_>>(),
            [(0, 5), (2, 1)]
        );
        source = banked_scripted_sample(source.published.take().unwrap(), true);
        assert_eq!(
            collector.observe(acquire(
                &source,
                NonZeroU64::new(6).unwrap(),
                &history,
                LIMITS,
                &pool.reserver()
            )),
            CounterObservation::Unavailable(issue),
            "same-owner clean banked reads cannot erase routing loss"
        );
    }
    for stage in [ReadStage::Health, ReadStage::KernelEvidence] {
        let (_dir, history, snapshot, pool) =
            crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
        let mut collector = CounterCollector::new(LIMITS, pool.reserver());
        let mut source = banked_scripted_sample(snapshot, false);
        assert_eq!(
            collector.observe(acquire(
                &source,
                NonZeroU64::new(7).unwrap(),
                &history,
                LIMITS,
                &pool.reserver()
            )),
            CounterObservation::Initial
        );
        source = banked_scripted_sample(source.published.take().unwrap(), true);
        source.routing = Some(CounterIssue::BankRouting);
        source.fail = Some(stage);
        let failed = acquire(
            &source,
            NonZeroU64::new(7).unwrap(),
            &history,
            LIMITS,
            &pool.reserver(),
        )
        .expect("routing with degraded evidence must not void the read");
        let view = failed.view();
        assert_eq!(view.rows.err(), Some(CounterIssue::BankRouting));
        match stage {
            ReadStage::Health => assert!(view.gaps.health_failed),
            ReadStage::KernelEvidence => assert!(view.gaps.kernel_failed),
            _ => unreachable!(),
        }
        assert_eq!(source.rv_reads.get(), 0);
        assert_eq!(source.accesses.get(), 2);
        assert_eq!(
            collector.observe(Ok(failed)),
            CounterObservation::Unavailable(CounterIssue::BankRouting)
        );
        assert_eq!(
            collector
                .current()
                .unwrap()
                .view()
                .rows
                .unwrap()
                .iter()
                .map(|row| (row.view().slot, row.view().returned))
                .collect::<Vec<_>>(),
            [(0, 5), (2, 1)]
        );
        source = banked_scripted_sample(source.published.take().unwrap(), true);
        // Routing refusals stay sticky: a later exact read cannot erase
        // the bank loss, while the complete baseline is preserved above.
        assert_eq!(
            collector.observe(acquire(
                &source,
                NonZeroU64::new(7).unwrap(),
                &history,
                LIMITS,
                &pool.reserver(),
            )),
            CounterObservation::Unavailable(CounterIssue::BankRouting)
        );
    }
    for saturated in [true, false] {
        let (_dir, history, snapshot, pool) =
            crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
        let mut collector = CounterCollector::new(LIMITS, pool.reserver());
        let mut source = banked_scripted_sample(snapshot, false);
        assert_eq!(
            collector.observe(acquire(
                &source,
                NonZeroU64::new(8).unwrap(),
                &history,
                LIMITS,
                &pool.reserver()
            )),
            CounterObservation::Initial
        );
        source = banked_scripted_sample(source.published.take().unwrap(), true);
        if saturated {
            source.health.saturated = true;
            assert_eq!(
                collector.observe(acquire(
                    &source,
                    NonZeroU64::new(8).unwrap(),
                    &history,
                    LIMITS,
                    &pool.reserver()
                )),
                CounterObservation::Unavailable(CounterIssue::ProducerSaturated)
            );
            assert_eq!(
                collector
                    .current()
                    .unwrap()
                    .view()
                    .rows
                    .unwrap()
                    .iter()
                    .map(|row| row.view().returned)
                    .collect::<Vec<_>>(),
                [5, 1]
            );
        } else {
            // A counted RV loss advances with exact deltas instead of
            // latching; the RV table reads as a lower bound.
            source.kernel.rv_update_failures = 1;
            match collector.observe(acquire(
                &source,
                NonZeroU64::new(8).unwrap(),
                &history,
                LIMITS,
                &pool.reserver(),
            )) {
                CounterObservation::Advanced { deltas, .. } => {
                    assert_eq!((deltas[0].slot, deltas[1].slot), (0, 2));
                    assert_eq!((deltas[0].entered, deltas[0].returned), (5, 4));
                    assert_eq!(deltas[0].rv_counts.get(&HIGH_RV), Some(&1));
                    assert_eq!(deltas[1].rv_counts.get(&0x1_0000_0204), Some(&1));
                }
                other => panic!("a counted loss must advance with exact deltas: {other:?}"),
            }
            assert_eq!(
                collector
                    .current()
                    .unwrap()
                    .view()
                    .kernel
                    .rv_update_failures,
                1,
                "the loss rides the accepted read"
            );
        }
    }
}

#[test]
fn counter_reader_failures_preserve_complete_baselines() {
    // Advancing on partial RV acquisition, or hiding native read
    // failures, breaks the hand-computed 5/4/1 continuation. Per-bank
    // STATS/health/evidence failures partition with named gaps instead
    // of voiding, preserving the complete baseline as stale.
    for stage in [
        ReadStage::Rvs,
        ReadStage::Stats,
        ReadStage::Health,
        ReadStage::KernelEvidence,
    ] {
        let pool = test_pool();
        let mut collector = CounterCollector::new(LIMITS, pool.reserver());
        let initial = acquire(
            &Scripted::sample(CounterMode::Latency, false),
            NonZeroU64::new(7).unwrap(),
            &plan(),
            LIMITS,
            &pool.reserver(),
        )
        .unwrap();
        assert_eq!(collector.observe(Ok(initial)), CounterObservation::Initial);
        let before = pool.snapshot().charged_bytes;
        let mut failed = Scripted::sample(CounterMode::Latency, true);
        failed.fail = Some(stage);
        let refusal = acquire(
            &failed,
            NonZeroU64::new(7).unwrap(),
            &plan(),
            LIMITS,
            &pool.reserver(),
        );
        if stage == ReadStage::Rvs {
            assert_eq!(refusal.err(), Some(stage));
        } else {
            let read = refusal.expect("per-bank gaps must not void the read");
            let view = read.view();
            match stage {
                ReadStage::Stats => assert_eq!(view.gaps.failed_slots, 2),
                ReadStage::Health => assert!(view.gaps.health_failed),
                ReadStage::KernelEvidence => assert!(view.gaps.kernel_failed),
                _ => unreachable!(),
            }
            assert_eq!(
                collector.observe(Ok(read)),
                CounterObservation::Unavailable(if stage == ReadStage::Stats {
                    CounterIssue::Topology
                } else {
                    CounterIssue::KernelEvidence
                }),
            );
        }
        assert_eq!(
            pool.snapshot().charged_bytes,
            before,
            "failed source storage leaked"
        );
        let later = acquire(
            &Scripted::sample(CounterMode::Latency, true),
            NonZeroU64::new(7).unwrap(),
            &plan(),
            LIMITS,
            &pool.reserver(),
        )
        .unwrap();
        match collector.observe(Ok(later)) {
            CounterObservation::Advanced { deltas, .. } => {
                assert_eq!(
                    (deltas[0].entered, deltas[0].returned, deltas[0].errors),
                    (5, 4, 1)
                );
                assert_eq!(
                    deltas[0].rv_counts,
                    BTreeMap::from([(0, 2), (HIGH_RV, 1), (u64::MAX, 1)])
                );
                assert_eq!((deltas[0].buckets[7], deltas[0].buckets[31]), (2, 2));
            }
            other => panic!("complete continuation must telescope: {other:?}"),
        }
    }
    // A refused envelope must precede even the first native value lookup.
    let pool = test_pool();
    pool.reference_set_limit(SEMANTIC_TRANSITION_SCRATCH + 1);
    let source = Scripted::sample(CounterMode::Counts, false);
    assert_eq!(
        acquire(
            &source,
            NonZeroU64::new(1).unwrap(),
            &plan(),
            LIMITS,
            &pool.reserver()
        )
        .err(),
        Some(ReadStage::Budget)
    );
    assert_eq!(source.accesses.get(), 0);
    assert_eq!(pool.snapshot().charged_bytes, SEMANTIC_TRANSITION_SCRATCH);
    let pool = test_pool();
    let mut huge = Scripted::sample(CounterMode::Counts, false);
    huge.cpus = usize::MAX;
    assert_eq!(
        acquire(
            &huge,
            NonZeroU64::new(1).unwrap(),
            &plan(),
            LIMITS,
            &pool.reserver()
        )
        .err(),
        Some(ReadStage::Budget)
    );
    assert_eq!(huge.accesses.get(), 0);
    assert_eq!(pool.snapshot().charged_bytes, SEMANTIC_TRANSITION_SCRATCH);

    for mutation in 0..5 {
        let pool = test_pool();
        let mut source = Scripted::sample(CounterMode::Counts, false);
        match mutation {
            0 => source.rvs[0].0._pad = 1,
            1 => source.rvs[0].0.slot = 3,
            2 => source.rvs.push(source.rvs[0]),
            3 => source.rvs = vec![source.rvs[0]; 13],
            4 => source.rvs[0].1 = [u64::MAX, 1],
            _ => unreachable!(),
        }
        let mut collector = CounterCollector::new(LIMITS, pool.reserver());
        let read = acquire(
            &source,
            NonZeroU64::new(1).unwrap(),
            &plan(),
            LIMITS,
            &pool.reserver(),
        )
        .unwrap();
        let expected = if mutation == 4 {
            CounterIssue::FoldOverflow(CounterField::Rv(0))
        } else if mutation == 3 {
            CounterIssue::Limits
        } else {
            CounterIssue::Topology
        };
        assert_eq!(
            collector.observe(Ok(read)),
            CounterObservation::Unavailable(expected)
        );
    }
}

#[test]
fn counter_reader_windows_preserve_sampled_component_semantics() {
    // Clamping entered, requiring RV-sum agreement, losing physical inode
    // identity, or treating a bad clock as zero duration breaks this.
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let pool = test_pool();
        let mut collector = CounterCollector::new(LIMITS, pool.reserver());
        let mut initial = Scripted::sample(mode, false);
        initial.rvs[0].1 = [1, 0]; // sampled RV sum deliberately differs from returned=5
        assert_eq!(
            collector.observe(acquire(
                &initial,
                NonZeroU64::new(7).unwrap(),
                &plan(),
                LIMITS,
                &pool.reserver()
            )),
            CounterObservation::Initial
        );
        let mut later = Scripted::sample(mode, true);
        later.clocks = [Some(60), Some(50)];
        match collector.observe(acquire(
            &later,
            NonZeroU64::new(7).unwrap(),
            &plan(),
            LIMITS,
            &pool.reserver(),
        )) {
            CounterObservation::Advanced {
                deltas,
                before,
                after,
            } => {
                assert_eq!((deltas[0].entered, deltas[0].returned), (5, 4));
                assert_eq!(
                    deltas[0].target,
                    AttachKey {
                        object: PinnedObjectId(1),
                        file_offset: 0x80
                    }
                );
                assert_eq!(
                    deltas[1].target,
                    AttachKey {
                        object: PinnedObjectId(2),
                        file_offset: 0x80
                    }
                );
                assert_eq!(
                    before,
                    Some(ReadWindow {
                        started_ns: 10,
                        finished_ns: 20
                    })
                );
                assert_eq!(after, None);
                assert_eq!(
                    (deltas[0].total_ns, deltas[0].max_ns),
                    if mode == CounterMode::Counts {
                        (0, 0)
                    } else {
                        (40, 25)
                    }
                );
                assert_eq!(
                    (deltas[0].buckets[7], deltas[0].buckets[31]),
                    if mode == CounterMode::Latency {
                        (2, 2)
                    } else {
                        (0, 0)
                    }
                );
            }
            other => panic!("component-wise live read must remain usable: {other:?}"),
        }
    }
    for (health, kernel, issue) in [
        (
            CounterHealth {
                saturated: true,
                contended: false,
            },
            KernelEvidence::default(),
            Some(CounterIssue::ProducerSaturated),
        ),
        (
            CounterHealth {
                saturated: false,
                contended: true,
            },
            KernelEvidence::default(),
            Some(CounterIssue::Contended),
        ),
        (
            CounterHealth::default(),
            KernelEvidence {
                start_insert_failures: 1,
                ..KernelEvidence::default()
            },
            None,
        ),
        (
            CounterHealth::default(),
            KernelEvidence {
                rv_update_failures: 1,
                ..KernelEvidence::default()
            },
            None,
        ),
    ] {
        let pool = test_pool();
        let mut collector = CounterCollector::new(LIMITS, pool.reserver());
        let mut source = Scripted::sample(CounterMode::Counts, false);
        source.health = health;
        source.kernel = kernel;
        let first = collector.observe(acquire(
            &source,
            NonZeroU64::new(7).unwrap(),
            &plan(),
            LIMITS,
            &pool.reserver(),
        ));
        let clean = || {
            acquire(
                &Scripted::sample(CounterMode::Counts, false),
                NonZeroU64::new(7).unwrap(),
                &plan(),
                LIMITS,
                &pool.reserver(),
            )
        };
        let second = collector.observe(clean());
        match issue {
            Some(expected) => {
                assert_eq!(first, CounterObservation::Unavailable(expected));
                assert_eq!(second, CounterObservation::Unavailable(expected));
            }
            None => {
                // A counted loss installs a baseline and the next
                // same-generation read advances from it.
                assert_eq!(first, CounterObservation::Initial);
                assert!(
                    matches!(second, CounterObservation::Advanced { .. }),
                    "a loss-carrying baseline must advance, not latch"
                );
            }
        }
        assert_eq!(
            collector.observe(acquire(
                &Scripted::sample(CounterMode::Counts, false),
                NonZeroU64::new(8).unwrap(),
                &plan(),
                LIMITS,
                &pool.reserver()
            )),
            CounterObservation::GenerationChanged {
                previous: 7,
                current: 8
            }
        );
    }
}

fn native_map(kind: bpf_map_type, key: u32, value: u32, count: u32) -> Map {
    let object = aya_obj::Map::new_from_params(kind as u32, key, value, count, 0);
    let data = MapData::create(object, "counter_fixture", None)
        .expect("actual native map creation is required; no skip");
    match kind {
        bpf_map_type::BPF_MAP_TYPE_PERCPU_ARRAY => Map::PerCpuArray(data),
        bpf_map_type::BPF_MAP_TYPE_PERCPU_HASH => Map::PerCpuHashMap(data),
        bpf_map_type::BPF_MAP_TYPE_LRU_PERCPU_HASH => Map::PerCpuLruHashMap(data),
        bpf_map_type::BPF_MAP_TYPE_ARRAY => Map::Array(data),
        bpf_map_type::BPF_MAP_TYPE_HASH => Map::HashMap(data),
        _ => unreachable!(),
    }
}

fn native_maps(mode: CounterMode) -> BTreeMap<&'static str, Map> {
    use bpf_map_type::*;
    let stats_bytes = match mode {
        CounterMode::Counts => 24,
        CounterMode::Timestamps => 40,
        CounterMode::Latency => 296,
    };
    let mut maps = BTreeMap::from([
        (
            "STATS",
            native_map(BPF_MAP_TYPE_PERCPU_ARRAY, 4, stats_bytes, 512),
        ),
        (
            "RV_COUNTS",
            native_map(BPF_MAP_TYPE_PERCPU_HASH, 16, 8, 4096),
        ),
        ("START", native_map(BPF_MAP_TYPE_HASH, 16, 288, 16384)),
        (
            "COUNTER_HEALTH",
            native_map(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 2),
        ),
        (
            "EVIDENCE",
            native_map(
                BPF_MAP_TYPE_PERCPU_ARRAY,
                4,
                8,
                p11scope_ebpf_common::EVIDENCE_CELLS,
            ),
        ),
        (
            "INTERNAL",
            native_map(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, NATIVE_SLOTS as u32),
        ),
        ("OWNER_CTL", native_map(BPF_MAP_TYPE_ARRAY, 4, 56, 1)),
        ("COOKIE_CTL", native_map(BPF_MAP_TYPE_ARRAY, 4, 40, 1)),
        ("ROOT_CTL", native_map(BPF_MAP_TYPE_ARRAY, 4, 64, 1)),
    ]);
    Array::<_, ThreadOwnerControl>::try_from(maps.get_mut("OWNER_CTL").unwrap())
        .unwrap()
        .set(
            0,
            ThreadOwnerControl {
                limit: 16448,
                ..ThreadOwnerControl::default()
            },
            0,
        )
        .unwrap();
    Array::<_, ImageIdentityControl>::try_from(maps.get_mut("COOKIE_CTL").unwrap())
        .unwrap()
        .set(
            0,
            ImageIdentityControl {
                limit: 262144,
                ..ImageIdentityControl::default()
            },
            0,
        )
        .unwrap();
    maps
}

fn native_values<T: aya::Pod + Copy>(first: T, zero: T) -> PerCpuValues<T> {
    let count = aya::util::nr_cpus().unwrap();
    let mut values = vec![zero; count];
    values[0] = first;
    PerCpuValues::try_from(values).unwrap()
}

fn native_pair_values<T: aya::Pod + Copy>(ends: [T; 2], zero: T) -> PerCpuValues<T> {
    let count = aya::util::nr_cpus().unwrap();
    assert!(
        count >= 2,
        "native counter positives require at least two possible CPUs"
    );
    let mut values = vec![zero; count];
    values[0] = ends[0];
    values[count - 1] = ends[1];
    PerCpuValues::try_from(values).unwrap()
}

fn write_native(maps: &mut BTreeMap<&'static str, Map>, mode: CounterMode, later: bool) {
    let source = Scripted::sample(mode, later);
    for index in [0, 1] {
        let mut first = source.stats[&index][0];
        let mut last = SlotStats::ZERO;
        if index == 0 {
            // Preserve literal aggregate 3/5/1/50/20 -> 8/9/2/90/25,
            // but require the reader to consume a nonzero last CPU.
            last.entered = if later { 3 } else { 1 };
            last.returned = if later { 4 } else { 2 };
            last.errors = u64::from(later);
            last.total_ns = if later { 30 } else { 20 };
            last.max_ns = if later { 18 } else { 15 };
            last.buckets[7] = if later { 2 } else { 1 };
            last.buckets[31] = if later { 2 } else { 1 };
            first.entered -= last.entered;
            first.returned -= last.returned;
            first.errors -= last.errors;
            first.total_ns -= last.total_ns;
            first.buckets[7] -= last.buckets[7];
            first.buckets[31] -= last.buckets[31];
        } else {
            last = first;
            first = SlotStats::ZERO;
        }
        let cells = [first, last];
        match mode {
            CounterMode::Counts => {
                PerCpuArray::<_, CountStats>::try_from(maps.get_mut("STATS").unwrap())
                    .unwrap()
                    .set(
                        index,
                        native_pair_values(
                            cells.map(|cell| CountStats {
                                entered: cell.entered,
                                returned: cell.returned,
                                errors: cell.errors,
                            }),
                            CountStats::default(),
                        ),
                        0,
                    )
                    .unwrap()
            }
            CounterMode::Timestamps => {
                PerCpuArray::<_, TimestampStats>::try_from(maps.get_mut("STATS").unwrap())
                    .unwrap()
                    .set(
                        index,
                        native_pair_values(
                            cells.map(|cell| TimestampStats {
                                entered: cell.entered,
                                returned: cell.returned,
                                errors: cell.errors,
                                total_ns: cell.total_ns,
                                max_ns: cell.max_ns,
                            }),
                            TimestampStats::default(),
                        ),
                        0,
                    )
                    .unwrap()
            }
            CounterMode::Latency => {
                PerCpuArray::<_, SlotStats>::try_from(maps.get_mut("STATS").unwrap())
                    .unwrap()
                    .set(index, native_pair_values(cells, SlotStats::ZERO), 0)
                    .unwrap()
            }
        }
    }
    let mut rvs =
        PerCpuHashMap::<_, RvKey, u64>::try_from(maps.get_mut("RV_COUNTS").unwrap()).unwrap();
    for (key, values) in source.rvs {
        let last = if later && key.rv != HIGH_RV { 2 } else { 1 };
        rvs.insert(key, native_pair_values([values[0] - last, last], 0), 0)
            .unwrap();
    }
}

#[test]
#[ignore = "requires an explicitly granted native map-only BPF lane; no attach/program load"]
fn counter_reader_native_maps_match_all_modes() {
    // Actual Aya map creation/update/info/lookup validates the native ABI,
    // possible-CPU fold and full64 key path; a scripted source cannot.
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let pool = test_pool();
        let mut maps = native_maps(mode);
        write_native(&mut maps, mode, false);
        let mut collector = CounterCollector::new(LIMITS, pool.reserver());
        let source = NativeSource::new(|name| maps.get(name).map(ReadMap::from), mode, 0).unwrap();
        assert_eq!(
            collector.observe(acquire(
                &source,
                NonZeroU64::new(7).unwrap(),
                &plan(),
                LIMITS,
                &pool.reserver()
            )),
            CounterObservation::Initial
        );
        write_native(&mut maps, mode, true);
        let source = NativeSource::new(|name| maps.get(name).map(ReadMap::from), mode, 0).unwrap();
        match collector.observe(acquire(
            &source,
            NonZeroU64::new(7).unwrap(),
            &plan(),
            LIMITS,
            &pool.reserver(),
        )) {
            CounterObservation::Advanced { deltas, .. } => {
                assert_eq!(
                    (
                        deltas[0].slot,
                        deltas[0].entered,
                        deltas[0].returned,
                        deltas[0].errors
                    ),
                    (0, 5, 4, 1)
                );
                assert_eq!(
                    deltas[0].rv_counts,
                    BTreeMap::from([(0, 2), (HIGH_RV, 1), (u64::MAX, 1)])
                );
                assert_eq!(
                    deltas[0].target,
                    AttachKey {
                        object: PinnedObjectId(1),
                        file_offset: 0x80
                    }
                );
                assert_eq!(
                    deltas[1].target,
                    AttachKey {
                        object: PinnedObjectId(2),
                        file_offset: 0x80
                    }
                );
                assert_eq!(
                    (deltas[0].total_ns, deltas[0].max_ns),
                    if mode == CounterMode::Counts {
                        (0, 0)
                    } else {
                        (40, 25)
                    }
                );
                assert_eq!(
                    (deltas[0].buckets[7], deltas[0].buckets[31]),
                    if mode == CounterMode::Latency {
                        (2, 2)
                    } else {
                        (0, 0)
                    }
                );
            }
            other => panic!("actual native read failed: {other:?}"),
        }
    }
}
