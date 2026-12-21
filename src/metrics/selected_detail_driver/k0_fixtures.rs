//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/metrics/selected_detail_driver.rs

//! Healthy and refused K0 ledgers for fixture consumers outside
//! this file's test module. The builders are shared with the K0
//! tests (moved here verbatim), so fixtures and tests construct
//! identical windows through the production selection/open/close
//! calls.
use super::super::KernelEvidence;
use super::super::counter_collector::{
    CounterCell, CounterHealth, CounterLimits, CounterRead, CounterRow, ReadReservation, ReadWindow,
};
use super::*;
use crate::attach::counter_banks::tests::{
    stage_toggle_banks, toggle_object_plan, toggle_provider,
};
use crate::discovery::identity::PinnedObjectId;
use crate::semantics_edge::resources::SemanticResourcePool;
use p11scope_ebpf_common::{CountStats, RvKey, SlotStats, TimestampStats};
use std::num::NonZeroU64;

pub(in crate::metrics) fn window_of(started: u64, finished: u64) -> Option<ReadWindow> {
    ReadWindow::new(Some(started), Some(finished))
}

/// A scripted read with explicit per-row return-value totals through
/// the genuine fold and pack (mirrors `scripted_read`, which carries
/// no return values). `rvs` parallels `plan.slots`: one (rv, total)
/// list per row.
pub(in crate::metrics) fn scripted_read_with_rvs(
    pool: &SemanticResourcePool,
    plan: &AttachPlan,
    generation: NonZeroU64,
    mode: CounterMode,
    counts: &[(u64, u64, u64)],
    rvs: &[Vec<(u64, u64)>],
    window: Option<ReadWindow>,
) -> CounterRead {
    assert_eq!(
        counts.len(),
        plan.slots.len(),
        "one explicit sample per plan slot"
    );
    assert_eq!(
        rvs.len(),
        plan.slots.len(),
        "one return-value list per plan slot"
    );
    let keys: usize = rvs.iter().map(Vec::len).sum();
    let limits = CounterLimits {
        rows: plan.slots.len(),
        rv_keys: keys,
    };
    let mut rows = Vec::with_capacity(plan.slots.len());
    let held_counts: Vec<CountStats> = counts
        .iter()
        .map(|&(entered, returned, errors)| CountStats {
            entered,
            returned,
            errors,
        })
        .collect();
    let held_timestamps: Vec<TimestampStats> = counts
        .iter()
        .map(|&(entered, returned, errors)| TimestampStats {
            entered,
            returned,
            errors,
            total_ns: 10 * returned,
            max_ns: u64::from(returned != 0) * 10,
        })
        .collect();
    let held_latency: Vec<SlotStats> = counts
        .iter()
        .map(|&(entered, returned, errors)| SlotStats {
            entered,
            returned,
            errors,
            total_ns: 10 * returned,
            max_ns: u64::from(returned != 0) * 10,
            buckets: [0; 32],
        })
        .collect();
    for (slot, index) in plan.slots.iter().zip(0..) {
        let cells: Vec<CounterCell<'_>> = match mode {
            CounterMode::Counts => {
                vec![CounterCell::Counts(&held_counts[index])]
            }
            CounterMode::Timestamps => {
                vec![CounterCell::Timestamps(&held_timestamps[index])]
            }
            CounterMode::Latency => {
                vec![CounterCell::Latency(&held_latency[index])]
            }
        };
        let slot_rvs = rvs[index].iter().map(|&(rv, total)| {
            (
                RvKey {
                    slot: slot.index,
                    _pad: 0,
                    rv,
                },
                total,
            )
        });
        rows.push(
            CounterRow::fold(slot, mode, cells, slot_rvs, limits, 0).expect("explicit cells fold"),
        );
    }
    let reservation =
        ReadReservation::reserve(rows.len(), keys, &pool.reserver()).expect("read reserves");
    CounterRead::new(
        generation,
        mode,
        window,
        Ok(rows),
        CounterHealth::default(),
        KernelEvidence::default(),
        reservation,
    )
    .expect("scripted read packs")
}

/// Window limits for return-value reads: every row plus every key.
pub(in crate::metrics) fn limits_with_rvs(plan: &AttachPlan, keys: usize) -> CounterLimits {
    CounterLimits {
        rows: plan.slots.len(),
        rv_keys: keys,
    }
}

/// A scripted read whose return-value totals mirror `returned` on
/// every row (`rv {0: returned}`): the production shape, where
/// every counted return adds exactly one return-value count. K0
/// render twins use this; the torn-read twin scripts its return
/// values explicitly through `scripted_read_with_rvs`.
pub(in crate::metrics) fn scripted_read_consistent(
    pool: &SemanticResourcePool,
    plan: &AttachPlan,
    generation: NonZeroU64,
    mode: CounterMode,
    counts: &[(u64, u64, u64)],
    window: Option<ReadWindow>,
) -> CounterRead {
    let rvs: Vec<Vec<(u64, u64)>> = counts
        .iter()
        .map(|&(_, returned, _)| vec![(0, returned)])
        .collect();
    scripted_read_with_rvs(pool, plan, generation, mode, counts, &rvs, window)
}

/// Window limits for consistent return-value reads: one key per row.
pub(in crate::metrics) fn limits_consistent(plan: &AttachPlan) -> CounterLimits {
    limits_with_rvs(plan, plan.slots.len())
}

/// One staged broad capture: a real pinned provider file, a
/// `Counters` plan over it, and banks staged through the genuine
/// publication algorithm. The directory holds the scene alive.
pub(in crate::metrics) struct BroadScene {
    pub(in crate::metrics) _dir: tempfile::TempDir,
    #[allow(dead_code)]
    pub(in crate::metrics) path: std::path::PathBuf,
    pub(in crate::metrics) objects: PinnedObjects,
    pub(in crate::metrics) object: PinnedObjectId,
    pub(in crate::metrics) plan: AttachPlan,
    pub(in crate::metrics) banks: crate::attach::counter_banks::CounterBanks,
    pub(in crate::metrics) pool: SemanticResourcePool,
}

pub(in crate::metrics) fn stage_single_provider(
    pool: SemanticResourcePool,
    slots: u32,
) -> BroadScene {
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"driver broad provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "Driver-digest");
    let object = objects.pinned().next().unwrap().id;
    let mut plan = toggle_object_plan(object, slots);
    let banks = stage_toggle_banks(&pool, &objects, &mut plan);
    BroadScene {
        _dir: dir,
        path,
        objects,
        object,
        plan,
        banks,
        pool,
    }
}

pub(in crate::metrics) fn k0_stage(
    scene: &BroadScene,
    name: &str,
    ledger: &mut SelectionLedger,
) -> Option<ResolvedSelection> {
    run_metrics_selection_stage(
        name,
        &scene.plan,
        &Scope::Pid(std::process::id()),
        None,
        ledger,
    )
}

pub(in crate::metrics) fn k0_clean() -> K0Facts {
    Ok(Some(LifecycleFacts::default()))
}

/// Scripted broad generation shared by the K0 fixture ledgers
/// (matches the K0 tests' broad generation).
const K0_FIXTURE_GENERATION: u64 = 7;

/// A healthy K0 ledger for `mode`, built through the same
/// production selection/open/close calls as the K0 tests: the
/// name resolves, a scripted before-read opens the window, an
/// after-read closes it. Renders `selection`, `aggregate` and
/// `detail`; no events and no lineage, exactly as production K0.
pub(crate) fn k0_healthy_ledger(mode: CounterMode) -> SelectionLedger {
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let scene = stage_single_provider(pool, 4);
    let mut ledger = SelectionLedger::new();
    let resolved = k0_stage(&scene, "C_Toggle0002", &mut ledger)
        .expect("live name resolves for the K0 window");
    assert_eq!(resolved.slot, 2, "toggle scene resolves slot 2");
    let generation = NonZeroU64::new(K0_FIXTURE_GENERATION).unwrap();
    let before = scripted_read_consistent(
        &scene.pool,
        &scene.plan,
        generation,
        mode,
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
        mode,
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
    ledger
}

/// A refused-selection ledger: the name resolves nowhere, so the
/// selection records with a named refusal and no window opens (no
/// aggregate/detail). Production records every select attempt this
/// way, resolved or not.
pub(crate) fn k0_refused_ledger() -> SelectionLedger {
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let scene = stage_single_provider(pool, 4);
    let mut ledger = SelectionLedger::new();
    let resolved = k0_stage(&scene, "C_NoSuchEndpoint", &mut ledger);
    assert!(resolved.is_none(), "unknown name refuses");
    assert!(
        ledger
            .selection_outcome()
            .is_some_and(|(_, refusal)| refusal.is_some()),
        "the refusal records on the ledger"
    );
    ledger
}
