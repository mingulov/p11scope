
use super::*;
use crate::discovery::identity::PinnedObjectId;
use crate::fixture_guard::DieWithParent as _;
use crate::metrics::KernelEvidence;
use crate::metrics::counter_collector::{
    CounterCell, CounterCollector, CounterField, CounterHealth, CounterIssue, CounterLimits,
    CounterObservation, CounterRow, ReadStage, ReadWindow,
};
use crate::plan::{AttachKey, AttachPlan, Slot};
use crate::semantics_edge::resources::{SEMANTIC_TRANSITION_SCRATCH, SemanticResourcePool};
use aya::maps::{Array, Map, MapData, PerCpuArray, PerCpuHashMap, PerCpuValues};
use aya_obj::generated::bpf_map_type;
use p11scope_ebpf_common::{
    CountStats, CounterMode, ImageIdentityControl, RootAffiliationControl, RvKey, SlotStats,
    ThreadOwnerControl, TimestampStats,
};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::num::NonZeroU64;

const LIMITS: CounterLimits = CounterLimits {
    rows: 4,
    rv_keys: 12,
};
const HIGH_RV: u64 = 0x1_0000_0001;

fn slot(index: u32, object: u32) -> Slot {
    Slot {
        index,
        descriptor_index: 0,
        object: PinnedObjectId(object),
        object_path: "/provider.so".into(),
        file_offset: 0x80,
        names: if index == 0 {
            vec!["alias-a".into(), "alias-b".into()]
        } else {
            vec!["alias-a".into()]
        },
        aliased: index == 0,
        semantics: crate::kinds::DESCRIPTORS[0],
        semantic_authorized: false,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![],
    }
}

fn plan() -> AttachPlan {
    AttachPlan::from_slots(vec![slot(0, 1), slot(1, 2)])
}

fn test_pool() -> SemanticResourcePool {
    SemanticResourcePool::reference_limit(32 * 1024 * 1024)
}

#[test]
fn reader_shape_causes_are_distinct_and_complete() {
    let mut seen = Vec::with_capacity(ReaderShapeCause::ALL.len());
    for cause in ReaderShapeCause::ALL {
        assert!(
            !seen.contains(&cause),
            "duplicate reader shape cause: {cause:?}"
        );
        seen.push(cause);
    }
    assert_eq!(
        ReaderShapeCause::ALL.len(),
        38,
        "every new cause variant must join ALL"
    );
}

#[test]
fn banked_stats_view_follows_the_aggregate_template() {
    // Fixed native artifacts carry a per-mode STATS template, so the
    // view shape equals the mode there.
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        assert_eq!(stats_view_shape(mode, mode), mode, "{mode:?}");
    }
    // Bank objects carry the legacy 24-byte aggregate template in every
    // mode; only the bank cells vary. The typed view must follow the
    // aggregate template, never the cell mode: a timestamps/latency view
    // over the 24-byte map refuses with a shape error.
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        assert_eq!(
            stats_view_shape(mode, CounterMode::Counts),
            CounterMode::Counts,
            "{mode:?} banked read over the legacy aggregate"
        );
    }
}

fn key(slot: u32, rv: u64) -> RvKey {
    RvKey { slot, _pad: 0, rv }
}

/// Only the native I/O boundary is scripted. Acquisition, checked wire
/// folds, resource ownership and collector transactions are production.
struct Scripted {
    mode: CounterMode,
    cpus: usize,
    stats: BTreeMap<u32, Vec<SlotStats>>,
    rvs: Vec<(RvKey, [u64; 2])>,
    rv_lookup: Option<BTreeMap<(u32, u64), [u64; 2]>>,
    published: Option<crate::attach::counter_banks::CounterPublishedSnapshot>,
    health: CounterHealth,
    kernel: KernelEvidence,
    routing: Option<CounterIssue>,
    fault_bits: u64,
    fail: Option<ReadStage>,
    accesses: Cell<usize>,
    rv_reads: Cell<usize>,
    clocks: [Option<u64>; 2],
    clock_reads: Cell<usize>,
}

impl Scripted {
    fn sample(mode: CounterMode, later: bool) -> Self {
        let (entered, returned, errors, total_ns, max_ns, rv) = if later {
            (8, 9, 2, 90, 25, [4, 2, 3])
        } else {
            (3, 5, 1, 50, 20, [2, 1, 2])
        };
        let mut buckets = [0; 32];
        buckets[7] = if later { 4 } else { 2 };
        buckets[31] = if later { 5 } else { 3 };
        Self {
            mode,
            cpus: 2,
            stats: BTreeMap::from([
                (
                    0,
                    vec![
                        SlotStats {
                            entered,
                            returned,
                            errors,
                            total_ns,
                            max_ns,
                            buckets,
                        },
                        SlotStats::ZERO,
                    ],
                ),
                (
                    1,
                    vec![
                        SlotStats {
                            entered: if later { 2 } else { 1 },
                            returned: if later { 2 } else { 1 },
                            ..SlotStats::ZERO
                        },
                        SlotStats::ZERO,
                    ],
                ),
            ]),
            rvs: vec![
                (key(0, 0), [rv[0], 0]),
                (key(0, HIGH_RV), [rv[1], 0]),
                (key(0, u64::MAX), [rv[2], 0]),
            ],
            rv_lookup: None,
            published: None,
            health: CounterHealth::default(),
            kernel: KernelEvidence::default(),
            fail: None,
            routing: None,
            fault_bits: 0,
            accesses: Cell::new(0),
            rv_reads: Cell::new(0),
            clocks: if later {
                [Some(30), Some(40)]
            } else {
                [Some(10), Some(20)]
            },
            clock_reads: Cell::new(0),
        }
    }

    fn access(&self, stage: ReadStage) -> Result<(), ReadStage> {
        self.accesses.set(self.accesses.get() + 1);
        if self.fail == Some(stage) && (stage != ReadStage::Rvs || self.rv_reads.get() == 2) {
            Err(stage)
        } else {
            Ok(())
        }
    }
}

impl CounterSource for Scripted {
    fn mode(&self) -> CounterMode {
        self.mode
    }
    fn possible_cpus(&self) -> usize {
        self.cpus
    }
    fn published_snapshot(
        &self,
    ) -> Option<&crate::attach::counter_banks::CounterPublishedSnapshot> {
        self.published.as_ref()
    }
    fn routing(&self) -> Result<Option<CounterIssue>, ReadStage> {
        // The scripted override applies only with zero fault bits; any
        // nonzero bits run the single production policy, so scripted
        // and production routing cannot disagree.
        if self.fault_bits == 0 {
            return Ok(self.routing);
        }
        Ok(super::bank_fault_issue(
            crate::attach::counter_banks::BankReadStatus::Healthy,
            self.fault_bits,
        ))
    }
    fn rv_exhausted(&self) -> Result<bool, ReadStage> {
        use crate::attach::counter_banks::BANK_RV_FAULT;
        Ok(self.fault_bits & BANK_RV_FAULT != 0)
    }
    fn rv_keys(&self) -> impl Iterator<Item = Result<RvKey, ReadStage>> + '_ {
        self.rvs.iter().map(|(key, _)| Ok(*key))
    }
    fn rv_total(&self, wanted: &RvKey) -> Result<Result<u64, CounterIssue>, ReadStage> {
        self.rv_reads.set(self.rv_reads.get() + 1);
        self.access(ReadStage::Rvs)?;
        let values = if let Some(lookup) = &self.rv_lookup {
            lookup.get(&(wanted.slot, wanted.rv)).unwrap()
        } else {
            &self
                .rvs
                .iter()
                .find(|(key, _)| (key.slot, key.rv) == (wanted.slot, wanted.rv))
                .unwrap()
                .1
        };
        Ok(values[0]
            .checked_add(values[1])
            .ok_or(CounterIssue::FoldOverflow(CounterField::Rv(wanted.rv))))
    }
    fn fold_row(
        &self,
        slot: &Slot,
        rvs: &[(RvKey, u64)],
        limits: CounterLimits,
    ) -> Result<Result<CounterRow, CounterIssue>, ReadStage> {
        self.access(ReadStage::Stats)?;
        let values = self.stats.get(&slot.index).ok_or(ReadStage::Stats)?;
        let rvs = || rvs.iter().copied();
        Ok(match self.mode {
            CounterMode::Counts => {
                let cells: Vec<_> = values
                    .iter()
                    .map(|v| CountStats {
                        entered: v.entered,
                        returned: v.returned,
                        errors: v.errors,
                    })
                    .collect();
                CounterRow::fold(
                    slot,
                    self.mode,
                    cells.iter().map(CounterCell::Counts),
                    rvs(),
                    limits,
                    0,
                )
            }
            CounterMode::Timestamps => {
                let cells: Vec<_> = values
                    .iter()
                    .map(|v| TimestampStats {
                        entered: v.entered,
                        returned: v.returned,
                        errors: v.errors,
                        total_ns: v.total_ns,
                        max_ns: v.max_ns,
                    })
                    .collect();
                CounterRow::fold(
                    slot,
                    self.mode,
                    cells.iter().map(CounterCell::Timestamps),
                    rvs(),
                    limits,
                    0,
                )
            }
            CounterMode::Latency => CounterRow::fold(
                slot,
                self.mode,
                values.iter().map(CounterCell::Latency),
                rvs(),
                limits,
                0,
            ),
        })
    }
    fn health(&self) -> Result<CounterHealth, ReadStage> {
        self.access(ReadStage::Health)?;
        Ok(self.health)
    }
    fn kernel(&self) -> Result<KernelEvidence, ReadStage> {
        self.access(ReadStage::KernelEvidence)?;
        Ok(self.kernel)
    }
    fn now(&self) -> Option<u64> {
        let index = self.clock_reads.get();
        self.clock_reads.set(index + 1);
        self.clocks[index % 2]
    }
}

#[test]
fn banked_fold_failure_partitions_rows_with_named_gap() {
    // One slot's STATS cell is unreadable (its bank fails to fold);
    // the readable slot's rows stay exact with a named gap count,
    // instead of voiding every bank.
    let (_dir, history, snapshot, pool) =
        crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
    let mut source = Scripted::sample(CounterMode::Counts, false);
    let last_stats = source.stats.remove(&1).unwrap();
    source.stats.insert(2, last_stats);
    source.rvs.push((key(2, 0x1_0000_0204), [1, 0]));
    source.published = Some(snapshot);
    // Drop one slot's STATS: only its bank fails to fold.
    source.stats.remove(&2);
    let limits = CounterLimits {
        rows: 3,
        rv_keys: 12,
    };
    let read = acquire(
        &source,
        NonZeroU64::new(19).unwrap(),
        &history,
        limits,
        &pool.reserver(),
    )
    .expect("one bad bank cell must not void the readable bank");
    let view = read.view();
    let rows = view.rows.unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].view().slot, 0);
    assert_eq!(rows[0].view().returned, 5);
    assert_eq!(rows[1].view().slot, 2);
    assert_eq!(
        (
            rows[1].view().entered,
            rows[1].view().returned,
            rows[1].view().errors
        ),
        (0, 0, 0),
        "failed slot folds zero as unknown"
    );
    assert!(rows[1].view().rv_counts.is_empty());
    assert_eq!(view.gaps.failed_slots, 1);
    assert!(!view.gaps.health_failed);
    assert!(!view.gaps.kernel_failed);
}

/// A function whose hook was taken off and put on again has two slots for one
/// place: what the first counted stays, and both are read.
#[test]
fn a_place_hooked_again_is_read_from_both_of_its_slots() {
    let pool = test_pool();
    let one = |index| {
        let budget = crate::capacity::CounterBudget::new(8192).unwrap();
        AttachPlan::from_slots_with_policy(
            vec![slot(index, 1)],
            crate::plan::AdmissionPolicy::counters(budget),
        )
        .unwrap()
    };
    let mut again = one(0);
    again.deactivate(0);
    again.extend_exact(one(0)).unwrap();
    assert_eq!(again.slots.len(), 2, "the counts of the first stay in its slot");
    let read = acquire(
        &Scripted::sample(CounterMode::Counts, false),
        NonZeroU64::new(19).unwrap(),
        &again,
        CounterLimits {
            rows: 3,
            rv_keys: 12,
        },
        &pool.reserver(),
    )
    .expect("a place that is hooked again does not void the reading");
    let rows = read.view().rows.unwrap();
    let returned: Vec<_> = rows.iter().map(|row| row.view().returned).collect();
    assert_eq!(returned, [5, 1]);
}

#[test]
fn first_read_fold_gap_keeps_rows_slot_aligned() {
    // A first-read bank gap must not shorten the row vector: the
    // failed non-last slot folds a zero placeholder (unknown, named
    // by failed_slots) so the rows stay slot-aligned with later
    // exact reads instead of latching Topology on a positional
    // mismatch.
    let pool = test_pool();
    let history = plan();
    let mut source = Scripted::sample(CounterMode::Counts, false);
    source.stats.remove(&0);
    let read = acquire(
        &source,
        NonZeroU64::new(19).unwrap(),
        &history,
        CounterLimits {
            rows: 3,
            rv_keys: 12,
        },
        &pool.reserver(),
    )
    .expect("a first-read bank gap must stay slot-aligned");
    let view = read.view();
    let rows = view.rows.unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].view().slot, 0);
    assert_eq!(
        (
            rows[0].view().entered,
            rows[0].view().returned,
            rows[0].view().errors
        ),
        (0, 0, 0),
        "failed slot folds zero as unknown"
    );
    assert!(
        rows[0].view().rv_counts.is_empty(),
        "failed slot drops its RVs like the legacy zero-with-gap path"
    );
    assert_eq!(rows[1].view().slot, 1);
    assert_eq!(rows[1].view().returned, 1);
    assert_eq!(view.gaps.failed_slots, 1);
    assert!(!view.gaps.health_failed);
    assert!(!view.gaps.kernel_failed);
}

#[test]
fn first_read_fold_gap_then_exact_recovers_without_latch() {
    // First read gaps a non-last slot, the second exact read must
    // telescope from the partial baseline, and a third exact read
    // must still advance (no sticky Topology latch).
    let pool = test_pool();
    let history = plan();
    let limits = CounterLimits {
        rows: 4,
        rv_keys: 12,
    };
    let generation = NonZeroU64::new(19).unwrap();
    let mut collector = CounterCollector::new(limits, pool.reserver());
    let mut gapped = Scripted::sample(CounterMode::Counts, false);
    gapped.stats.remove(&0);
    let initial = acquire(&gapped, generation, &history, limits, &pool.reserver()).unwrap();
    assert_eq!(initial.view().gaps.failed_slots, 1);
    assert_eq!(collector.observe(Ok(initial)), CounterObservation::Initial);
    let exact = Scripted::sample(CounterMode::Counts, true);
    let second = acquire(&exact, generation, &history, limits, &pool.reserver()).unwrap();
    assert!(second.view().gaps.is_clean());
    let observed = collector.observe(Ok(second));
    let CounterObservation::Advanced { deltas, .. } = observed else {
        panic!("exact recovery after a first-read bank gap must telescope, got {observed:?}");
    };
    assert_eq!(
        deltas
            .iter()
            .map(|delta| (delta.slot, delta.entered, delta.returned))
            .collect::<Vec<_>>(),
        [(0, 8, 9), (1, 1, 1)],
        "telescoped deltas count from the zero placeholder"
    );
    let again = Scripted::sample(CounterMode::Counts, true);
    let third = acquire(&again, generation, &history, limits, &pool.reserver()).unwrap();
    assert!(
        matches!(
            collector.observe(Ok(third)),
            CounterObservation::Advanced { .. }
        ),
        "a third exact read must still advance, not latch"
    );
}

#[test]
fn generation_change_fold_gap_then_exact_recovers_without_latch() {
    // Same recovery across a generation change: the new
    // generation's first read gaps a non-last slot, the next
    // exact read in that generation must telescope.
    let pool = test_pool();
    let history = plan();
    let limits = CounterLimits {
        rows: 4,
        rv_keys: 12,
    };
    let mut collector = CounterCollector::new(limits, pool.reserver());
    let first = Scripted::sample(CounterMode::Counts, false);
    let initial = acquire(
        &first,
        NonZeroU64::new(19).unwrap(),
        &history,
        limits,
        &pool.reserver(),
    )
    .unwrap();
    assert_eq!(collector.observe(Ok(initial)), CounterObservation::Initial);
    let mut gapped = Scripted::sample(CounterMode::Counts, true);
    gapped.stats.remove(&0);
    let changed = acquire(
        &gapped,
        NonZeroU64::new(20).unwrap(),
        &history,
        limits,
        &pool.reserver(),
    )
    .unwrap();
    assert_eq!(changed.view().gaps.failed_slots, 1);
    assert_eq!(
        collector.observe(Ok(changed)),
        CounterObservation::GenerationChanged {
            previous: 19,
            current: 20,
        }
    );
    let exact = Scripted::sample(CounterMode::Counts, true);
    let recovered = acquire(
        &exact,
        NonZeroU64::new(20).unwrap(),
        &history,
        limits,
        &pool.reserver(),
    )
    .unwrap();
    let observed = collector.observe(Ok(recovered));
    assert!(
        matches!(observed, CounterObservation::Advanced { .. }),
        "exact recovery after a generation-change bank gap must telescope, got {observed:?}"
    );
}

#[test]
fn banked_health_failure_degrades_evidence_keeps_folded_rows() {
    // Health read fails after rows folded; rows stay exact with a
    // degraded-evidence gap, instead of voiding the read.
    let pool = test_pool();
    let history = plan();
    let mut source = Scripted::sample(CounterMode::Counts, false);
    source.fail = Some(ReadStage::Health);
    let read = acquire(
        &source,
        NonZeroU64::new(19).unwrap(),
        &history,
        CounterLimits {
            rows: 3,
            rv_keys: 12,
        },
        &pool.reserver(),
    )
    .expect("health failure must degrade evidence, not void folded rows");
    let view = read.view();
    assert_eq!(view.rows.unwrap().len(), 2);
    assert!(view.gaps.health_failed);
    assert!(!view.gaps.kernel_failed);
    assert_eq!(view.gaps.failed_slots, 0);
}

#[test]
fn banked_kernel_failure_degrades_evidence_keeps_folded_rows() {
    // Kernel evidence read fails after rows folded; rows stay exact
    // with a degraded-evidence gap, instead of voiding the read.
    let pool = test_pool();
    let history = plan();
    let mut source = Scripted::sample(CounterMode::Counts, false);
    source.fail = Some(ReadStage::KernelEvidence);
    let read = acquire(
        &source,
        NonZeroU64::new(19).unwrap(),
        &history,
        CounterLimits {
            rows: 3,
            rv_keys: 12,
        },
        &pool.reserver(),
    )
    .expect("kernel failure must degrade evidence, not void folded rows");
    let view = read.view();
    assert_eq!(view.rows.unwrap().len(), 2);
    assert!(view.gaps.kernel_failed);
    assert!(!view.gaps.health_failed);
    assert_eq!(view.gaps.failed_slots, 0);
}

#[test]
fn banked_exact_acquisition_has_no_gaps() {
    let pool = test_pool();
    let history = plan();
    let source = Scripted::sample(CounterMode::Counts, false);
    let read = acquire(
        &source,
        NonZeroU64::new(19).unwrap(),
        &history,
        CounterLimits {
            rows: 3,
            rv_keys: 12,
        },
        &pool.reserver(),
    )
    .expect("exact bank reads stay exact with no gaps");
    let view = read.view();
    assert_eq!(view.rows.unwrap().len(), 2);
    assert!(view.gaps.is_clean());
    assert_eq!(view.gaps.failed_slots, 0);
    assert!(!view.gaps.health_failed);
    assert!(!view.gaps.kernel_failed);
}

#[test]
fn banked_acquisition_rejects_hole_rvs_and_missing_published_rows() {
    for hole_rv in [true, false] {
        let (_dir, history, snapshot, pool) =
            crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
        assert_eq!(snapshot.original_indices(), [0, 2]);
        let mut source = Scripted::sample(CounterMode::Counts, false);
        let last_stats = source.stats.remove(&1).unwrap();
        source.stats.insert(2, last_stats);
        source.rvs.push((key(2, 0x1_0000_0204), [1, 0]));
        source.published = Some(snapshot);
        let limits = CounterLimits {
            rows: 3,
            rv_keys: 12,
        };
        let generation = NonZeroU64::new(19).unwrap();
        let mut collector = CounterCollector::new(limits, pool.reserver());
        let initial = acquire(&source, generation, &history, limits, &pool.reserver()).unwrap();
        assert_eq!(
            initial
                .view()
                .rows
                .unwrap()
                .iter()
                .map(|row| row.view().slot)
                .collect::<Vec<_>>(),
            [0, 2]
        );
        assert_eq!(collector.observe(Ok(initial)), CounterObservation::Initial);
        let charged = pool.snapshot().charged_bytes;
        source.accesses.set(0);
        source.rv_reads.set(0);
        if hole_rv {
            source.rvs.push((key(1, 0), [0, 0]));
        } else {
            source.stats.remove(&2);
        }
        let read = acquire(&source, generation, &history, limits, &pool.reserver())
            .expect("per-bank gaps must not void the acquisition");
        if !hole_rv {
            assert_eq!(read.view().gaps.failed_slots, 1);
        }
        let observed = collector.observe(Ok(read));
        assert_eq!(
            observed,
            CounterObservation::Unavailable(CounterIssue::Topology)
        );
        let baseline = collector.current().unwrap().view();
        let rows = baseline.rows.unwrap();
        assert_eq!(
            rows.iter()
                .map(|row| (row.view().slot, row.view().entered, row.view().returned))
                .collect::<Vec<_>>(),
            [(0, 3, 5), (2, 1, 1)],
            "failed acquisition must retain the complete physical baseline"
        );
        assert_eq!(rows[0].view().rv_counts.get(&HIGH_RV), Some(&1));
        assert_eq!(rows[1].view().rv_counts.get(&0x1_0000_0204), Some(&1));
        assert_eq!(pool.snapshot().charged_bytes, charged);
    }
}

#[test]
fn banked_acquisition_uses_validated_bounds_and_charged_membership() {
    let (_dir, history, snapshot, _owner_pool) =
        crate::attach::counter_banks::tests::growth_snapshot_fixture(true);
    assert_eq!(snapshot.original_indices(), [0, 8191]);
    assert_eq!(
        (
            snapshot.logical_slots(),
            snapshot.rv_keys(),
            snapshot.start_rows(),
            snapshot.possible_cpus()
        ),
        (8192, 65536, 16384, 2)
    );
    let mut source = Scripted::sample(CounterMode::Counts, false);
    let last_stats = source.stats.remove(&1).unwrap();
    source.stats.insert(8191, last_stats);
    source.rvs = (0..65536)
        .map(|ordinal| {
            let slot = if ordinal < 32768 { 0 } else { 8191 };
            let rv = match ordinal {
                0 => 7,
                1 => 0x1_0000_0007,
                _ => 0x2_0000_0000 + ordinal,
            };
            (key(slot, rv), [1, 0])
        })
        .collect();
    source.rv_lookup = Some(
        source
            .rvs
            .iter()
            .map(|(key, values)| ((key.slot, key.rv), *values))
            .collect(),
    );
    source.published = Some(snapshot);
    let limits = CounterLimits {
        rows: 8192,
        rv_keys: 65536,
    };
    let pool = test_pool();
    let baseline = pool.snapshot().charged_bytes;
    // Probe the separate existing row-storage component. The independent
    // transient lower bound below includes 8192 direct membership bytes.
    let storage = ReadReservation::reserve(2, 65536, &pool.reserver()).unwrap();
    let row_storage = pool.snapshot().charged_bytes - baseline;
    drop(storage);
    let read = acquire(
        &source,
        NonZeroU64::new(23).unwrap(),
        &history,
        limits,
        &pool.reserver(),
    )
    .unwrap();
    let view = read.view();
    let rows = view.rows.unwrap();
    assert_eq!(
        rows.iter().map(|row| row.view().slot).collect::<Vec<_>>(),
        [0, 8191]
    );
    assert_eq!(
        (
            rows[0].view().rv_counts.len(),
            rows[1].view().rv_counts.len()
        ),
        (32768, 32768)
    );
    assert_eq!(rows[0].view().rv_counts.get(&7), Some(&1));
    assert_eq!(rows[0].view().rv_counts.get(&0x1_0000_0007), Some(&1));
    assert_eq!(
        pool.snapshot().charged_bytes,
        baseline + row_storage,
        "only the two authoritative rows retain storage, despite the 8192-position span"
    );
    // 65536*(16-byte key+8-byte total)  + 288 per-CPU scratch  + 160 padding;
    // this old transient allowance does not pay for 8192 membership bytes.
    assert!(pool.snapshot().peak_charged_bytes >= baseline + row_storage + 1_573_312 + 8192);
    drop(read);
    assert_eq!(pool.snapshot().charged_bytes, baseline);
    let refused = SemanticResourcePool::reference_limit(baseline + row_storage + 1_573_312);
    source.accesses.set(0);
    source.rv_reads.set(0);
    assert_eq!(
        acquire(
            &source,
            NonZeroU64::new(23).unwrap(),
            &history,
            limits,
            &refused.reserver()
        )
        .err(),
        Some(ReadStage::Budget)
    );
    assert_eq!((source.accesses.get(), source.rv_reads.get()), (0, 0));
    for bad in [
        CounterLimits {
            rows: 8193,
            rv_keys: 65536,
        },
        CounterLimits {
            rows: 8192,
            rv_keys: 65537,
        },
    ] {
        assert_eq!(
            acquire(
                &source,
                NonZeroU64::new(23).unwrap(),
                &history,
                bad,
                &pool.reserver()
            )
            .err(),
            Some(ReadStage::Shape(ReaderShapeCause::PlanLimitsMismatch))
        );
    }
    for cpus in [0, 3] {
        source.cpus = cpus;
        assert_eq!(
            acquire(
                &source,
                NonZeroU64::new(23).unwrap(),
                &history,
                limits,
                &pool.reserver()
            )
            .err(),
            Some(ReadStage::Shape(ReaderShapeCause::SnapshotModeMismatch)),
            "possible CPUs {cpus} against a 2-CPU preparation"
        );
    }
    source.cpus = 2;
    source.mode = CounterMode::Timestamps;
    assert_eq!(
        acquire(
            &source,
            NonZeroU64::new(23).unwrap(),
            &history,
            limits,
            &pool.reserver()
        )
        .err(),
        Some(ReadStage::Shape(ReaderShapeCause::SnapshotModeMismatch))
    );
    assert!(transient_bytes(CounterMode::Counts, usize::MAX, 65536).is_none());
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let fixed = Scripted::sample(mode, false);
        assert_eq!(
            acquire(
                &fixed,
                NonZeroU64::new(23).unwrap(),
                &plan(),
                limits,
                &pool.reserver()
            )
            .err(),
            Some(ReadStage::Shape(ReaderShapeCause::PlanLimitsMismatch)),
            "format2 bounds must not broaden any ordinary fixed artifact"
        );
    }
}

#[test]
fn banked_source_reports_prepared_mode_and_refuses_mismatch() {
    use crate::attach::counter_banks::tests::growth_snapshot_fixture_for;
    let modes = [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ];
    for mode in modes {
        let (_dir, history, snapshot, pool) = growth_snapshot_fixture_for(mode, false);
        assert_eq!(snapshot.original_indices(), [0, 2]);
        let mut source = Scripted::sample(mode, false);
        let last_stats = source.stats.remove(&1).unwrap();
        source.stats.insert(2, last_stats);
        source.rvs.push((key(2, 0x1_0000_0204), [1, 0]));
        source.published = Some(snapshot);
        let read = acquire(
            &source,
            NonZeroU64::new(41).unwrap(),
            &history,
            LIMITS,
            &pool.reserver(),
        )
        .unwrap();
        let view = read.view();
        assert_eq!(view.mode, mode);
        let rows = view.rows.unwrap();
        assert_eq!(
            rows.iter().map(|row| row.view().slot).collect::<Vec<_>>(),
            [0, 2]
        );
        assert!(rows.iter().all(|row| row.view().mode == mode));
    }
    for prepared in modes {
        for requested in modes {
            if requested == prepared {
                continue;
            }
            let (_dir, history, snapshot, pool) = growth_snapshot_fixture_for(prepared, false);
            let mut source = Scripted::sample(requested, false);
            let last_stats = source.stats.remove(&1).unwrap();
            source.stats.insert(2, last_stats);
            source.published = Some(snapshot);
            assert_eq!(
                acquire(
                    &source,
                    NonZeroU64::new(41).unwrap(),
                    &history,
                    LIMITS,
                    &pool.reserver(),
                )
                .err(),
                Some(ReadStage::Shape(ReaderShapeCause::SnapshotModeMismatch)),
                "{requested:?} source against {prepared:?} preparation"
            );
        }
    }
}

fn banked_scripted_sample(
    snapshot: crate::attach::counter_banks::CounterPublishedSnapshot,
    later: bool,
) -> Scripted {
    let mut source = Scripted::sample(CounterMode::Counts, later);
    let last_stats = source.stats.remove(&1).unwrap();
    source.stats.insert(2, last_stats);
    source
        .rvs
        .push((key(2, 0x1_0000_0204), [if later { 2 } else { 1 }, 0]));
    source.published = Some(snapshot);
    source
}
