//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics/joint/machine.rs
use super::*;
use crate::attach::capture::NativeDomainId;
use crate::attach::image_query::CompleteEpochs;
use crate::discovery::caller_registry::{ExeIdentity, REFUSED_LINK_LIMIT};
use crate::discovery::identity::RetainedInventoryTarget;
use crate::discovery::identity::test_fixture::real_scan_pin;
use crate::process::PidPin;
use crate::semantic_capture::{Endpoint, Invalidation, InvalidationScope};
use crate::semantics_edge::resources::{SEMANTIC_RESOURCE_LIMIT, SemanticResourcePool};
use p11scope_ebpf_common::ImageIdentity;
use std::sync::Arc;

fn watched_target() -> RetainedInventoryTarget {
    let pins = real_scan_pin(
        &std::env::current_exe().unwrap(),
        None,
        1,
        "binding-reservation-test",
    );
    pins.retain_inventory_target(PinnedObjectId(0)).unwrap()
}

/// Id lists built with the exact production shape
/// (`filter_map(...).collect()`, as `current_instances` builds them),
/// so capacities follow the pinned-toolchain growth law for real.
fn growth_ids(base: u64, len: usize) -> Vec<InstanceId> {
    let partitions: Vec<(u64, Option<InstanceId>)> = (0..len as u64)
        .map(|offset| (base + offset, Some(InstanceId::from_raw(base + offset))))
        .collect();
    partitions.iter().filter_map(|(_, id)| *id).collect()
}

fn scripted_receipt(
    domain: NativeDomainId,
    cookie: u64,
    watched: &RetainedInventoryTarget,
    ids: Vec<InstanceId>,
) -> CurrentPartitionReceipt {
    CurrentPartitionReceipt::scripted(
        domain,
        ImageIdentity {
            task_cookie: cookie,
            exec_id: 1,
        },
        Arc::new(PidPin::test_proc_only(4321)),
        Endpoint {
            object: PinnedObjectId(0),
            file_slot: 0,
            offset: 0x1200,
        },
        0,
        watched.share(),
        CompleteEpochs {
            local: 0,
            global: 0,
            fault: 0,
            sticky: 0,
            record_flags: 0,
        },
        0,
        ids,
    )
}

/// Every process runs a program whose file is refused, under the longest link
/// there is.
fn with_longest_links(receipts: Vec<CurrentPartitionReceipt>) -> Vec<CurrentPartitionReceipt> {
    let link = "x".repeat(REFUSED_LINK_LIMIT);
    let program = ExeIdentity::of_refused_file(link.clone()).expect("the longest link");
    assert!(ExeIdentity::of_refused_file(link + "x").is_none());
    receipts
        .into_iter()
        .map(|receipt| receipt.with_program(program.clone()))
        .collect()
}

fn scripted_invalidation(domain: NativeDomainId, cookie: u64, ids: Vec<InstanceId>) -> TickOutcome {
    TickOutcome::Invalidation(Invalidation::scripted(
        domain,
        InvalidationScope::InstancesRetired {
            image: ImageIdentity {
                task_cookie: cookie,
                exec_id: 1,
            },
            file_slot: 0,
            ids,
        },
        None,
    ))
}

fn accumulator(domain: NativeDomainId, budgets: CollectedBudgets) -> CollectedReports {
    let pool = SemanticResourcePool::reference_limit(SEMANTIC_RESOURCE_LIMIT);
    let lease = pool
        .reserve(budgets.bytes)
        .expect("the test pool covers the computed budgets");
    CollectedReports::for_test(domain, budgets, lease).expect("exact test capacities")
}

/// The binder's up to four refresh receipts reach the stash after the
/// reservation measured it, so the nested limit must carry an explicit
/// binder margin: a saturated tick (1,024 receipts naming the full
/// 4,096-id mint budget with growth-law capacities) plus four binder
/// receipts re-naming that pool must still fit the production limit
/// and merge. Count and per-receipt checks pass on both trees; only
/// the cumulative nested limit distinguishes them.
#[test]
fn binding_nested_limit_covers_binder_receipts_at_saturation() {
    const PARTITIONS: usize = 1_024;
    let domain = NativeDomainId::mint();
    let watched = watched_target();
    let watched_bound = watched
        .retained_copy_allocation_charge()
        .expect("a measurable watched copy");
    let mut receipts = Vec::with_capacity(PARTITIONS + REFRESHES_PER_BIND);
    let mut next_id = 0u64;
    for index in 0..PARTITIONS {
        let len = if index < 819 {
            5
        } else if index == 819 {
            1
        } else {
            0
        };
        let ids = growth_ids(next_id, len);
        next_id += len as u64;
        if len == 5 {
            assert_eq!(
                ids.capacity(),
                8,
                "the twin's saturation shape needs the pinned growth law"
            );
        }
        if len == 1 {
            assert_eq!(
                ids.capacity(),
                4,
                "the twin's saturation shape needs the pinned growth law"
            );
        }
        receipts.push(scripted_receipt(
            domain,
            1_000 + index as u64,
            &watched,
            ids,
        ));
    }
    assert_eq!(
        next_id, MAX_INSTANCES as u64,
        "the saturated tick names the whole mint budget"
    );
    let mut binder_base = 0u64;
    for (slot, len) in [1_025usize, 1_025, 1_025, 1_021].iter().enumerate() {
        let ids = growth_ids(binder_base, *len);
        binder_base += *len as u64;
        receipts.push(scripted_receipt(domain, 2_000 + slot as u64, &watched, ids));
    }
    assert_eq!(binder_base, MAX_INSTANCES as u64);
    assert_eq!(receipts.len(), PARTITIONS + REFRESHES_PER_BIND);
    // The four binder receipts re-scan bound pairs, so overlap with
    // tick keys is honest; disjointness among the four follows from
    // the binder's distinct pairs.
    let binder_ids: usize = receipts[PARTITIONS..]
        .iter()
        .map(|receipt| receipt.instances().len())
        .sum();
    assert_eq!(binder_ids, MAX_INSTANCES);

    let without: usize = receipts
        .iter()
        .map(|receipt| receipt.owned_storage_bytes().unwrap())
        .sum();
    let receipts = with_longest_links(receipts);
    let budgets = collected_budgets(PARTITIONS, 0, 0, watched_bound, 0).expect("saturated budgets");
    assert_eq!(
        budgets.receipt_limit,
        PARTITIONS + REFRESHES_PER_BIND + crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM
    );
    // The margin terms are load-bearing and exact: varying only the
    // watched bound must move the production nested limit by one
    // watched copy per tick receipt, exactly four per-receipt
    // allowances for the post-reservation binder receipts, and one
    // per post-snapshot interest headroom unit.
    let shifted =
        collected_budgets(PARTITIONS, 0, 0, watched_bound + 1_000, 0).expect("shifted budgets");
    assert_eq!(
        shifted.nested_limit - budgets.nested_limit,
        (PARTITIONS + REFRESHES_PER_BIND + crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM)
            * 1_000
    );
    let measured: usize = receipts
        .iter()
        .map(|receipt| receipt.owned_storage_bytes().expect("a measurable receipt"))
        .sum();
    assert!(
        measured <= budgets.nested_limit,
        "a saturated tick plus 4 binder receipts must fit the nested limit: \
             measured={measured} limit={}",
        budgets.nested_limit
    );
    assert_eq!(
        measured - without,
        receipts.len() * (REFUSED_LINK_LIMIT + OWNED_ALLOCATION_PADDING)
    );
    let mut reports = accumulator(domain, budgets);
    assert_eq!(
        reports.receipt_limit_for_test(),
        PARTITIONS + REFRESHES_PER_BIND + crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM
    );
    assert!(
        receipts.iter().all(|receipt| {
            receipt
                .owned_storage_bytes()
                .is_some_and(|bytes| bytes <= reports.nested_per_receipt_for_test())
        }),
        "every receipt passes the per-receipt sanity check"
    );
    let batch = SemanticBatch::from_tick_report(
        domain,
        TickReport::scripted(Vec::new(), receipts),
        Vec::new(),
        0,
    )
    .expect("a scripted batch respects lane bounds");
    reports
        .merge(batch)
        .expect("an honest saturated transaction must merge");
    assert_eq!(reports.nested_used_for_test(), measured);
}

/// Queued take-requested refresh interests join the receipt
/// reservation: each drains into one receipt on the pass, so a
/// burst the old formula ignored latched the merge. The boundary
/// merge (partitions + binder + queued + post-snapshot headroom)
/// must succeed; the headroom is unconditional headroom for gated
/// post-snapshot creation.
#[test]
fn receipt_limit_covers_queued_refresh_interests() {
    use crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM;
    const PARTITIONS: usize = 3;
    const QUEUED: usize = 5;
    let domain = NativeDomainId::mint();
    let watched = watched_target();
    let watched_bound = watched
        .retained_copy_allocation_charge()
        .expect("a measurable watched copy");
    let budgets =
        collected_budgets(PARTITIONS, 0, 0, watched_bound, QUEUED).expect("queued budgets");
    assert_eq!(
        budgets.receipt_limit,
        PARTITIONS + REFRESHES_PER_BIND + QUEUED + REFRESH_POST_SNAPSHOT_HEADROOM
    );
    let legacy = collected_budgets(PARTITIONS, 0, 0, watched_bound, 0).expect("legacy budgets");
    assert_eq!(
        legacy.receipt_limit,
        PARTITIONS + REFRESHES_PER_BIND + REFRESH_POST_SNAPSHOT_HEADROOM
    );
    let receipts: Vec<CurrentPartitionReceipt> =
        (0..PARTITIONS + REFRESHES_PER_BIND + QUEUED + REFRESH_POST_SNAPSHOT_HEADROOM)
            .map(|index| scripted_receipt(domain, 1_000 + index as u64, &watched, Vec::new()))
            .collect();
    let mut reports = accumulator(domain, budgets);
    let batch = SemanticBatch::from_tick_report(
        domain,
        TickReport::scripted(Vec::new(), receipts),
        Vec::new(),
        0,
    )
    .expect("a scripted batch respects lane bounds");
    reports
        .merge(batch)
        .expect("the queued burst must merge, not latch");
}

/// Queued refresh interests need nested bytes, not just count room:
/// each drains into a refresh receipt that re-scans its bound pair
/// (overlap with tick keys is honest, as for binder receipts), so
/// each needs a full per-receipt allowance of ids plus padding plus
/// its own watched copy. A saturated tick plus a full queue of
/// watched-copy receipts must fit the production nested limit and
/// merge; without the queued term the same bytes refuse.
#[test]
fn binding_nested_limit_covers_queued_refresh_at_saturation() {
    use crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM;
    const PARTITIONS: usize = 1_024;
    const QUEUED: usize = 1_024;
    let domain = NativeDomainId::mint();
    let watched = watched_target();
    let watched_bound = watched
        .retained_copy_allocation_charge()
        .expect("a measurable watched copy");
    let mut receipts = Vec::with_capacity(PARTITIONS + QUEUED);
    let mut next_id = 0u64;
    for index in 0..PARTITIONS {
        let len = if index < 819 {
            5
        } else if index == 819 {
            1
        } else {
            0
        };
        let ids = growth_ids(next_id, len);
        next_id += len as u64;
        receipts.push(scripted_receipt(
            domain,
            1_000 + index as u64,
            &watched,
            ids,
        ));
    }
    assert_eq!(
        next_id, MAX_INSTANCES as u64,
        "the saturated tick names the whole mint budget"
    );
    // The queued interests re-scan bound pairs: overlap with tick
    // keys is honest, and each receipt still owns its own list,
    // padding and watched copy. Sized past the whole pre-fix
    // cumulative limit, so the old formula latches this burst.
    for index in 0..QUEUED {
        let base = (index as u64 * 512) % MAX_INSTANCES as u64;
        receipts.push(scripted_receipt(
            domain,
            3_000 + index as u64,
            &watched,
            growth_ids(base, 512),
        ));
    }
    assert_eq!(receipts.len(), PARTITIONS + QUEUED);
    let receipts = with_longest_links(receipts);
    let budgets =
        collected_budgets(PARTITIONS, 0, 0, watched_bound, QUEUED).expect("queued budgets");
    assert_eq!(
        budgets.receipt_limit,
        PARTITIONS + REFRESHES_PER_BIND + QUEUED + REFRESH_POST_SNAPSHOT_HEADROOM
    );
    // The queued term is load-bearing and exact: varying only the
    // watched bound must move the production nested limit by one
    // watched copy per tick receipt, per binder allowance, per
    // queued interest, and per headroom unit.
    let shifted = collected_budgets(PARTITIONS, 0, 0, watched_bound + 1_000, QUEUED)
        .expect("shifted budgets");
    assert_eq!(
        shifted.nested_limit - budgets.nested_limit,
        (PARTITIONS + REFRESHES_PER_BIND + QUEUED + REFRESH_POST_SNAPSHOT_HEADROOM) * 1_000
    );
    let legacy = collected_budgets(PARTITIONS, 0, 0, watched_bound, 0).expect("legacy budgets");
    let measured: usize = receipts
        .iter()
        .map(|receipt| receipt.owned_storage_bytes().expect("a measurable receipt"))
        .sum();
    assert!(
        measured > legacy.nested_limit,
        "the queued burst must exceed the pre-fix byte limit, or the twin is vacuous: \
             measured={measured} legacy={}",
        legacy.nested_limit
    );
    assert!(
        measured <= budgets.nested_limit,
        "a saturated tick plus a full queued burst must fit the nested limit: \
             measured={measured} limit={}",
        budgets.nested_limit
    );
    let mut reports = accumulator(domain, budgets);
    assert!(
        receipts.iter().all(|receipt| {
            receipt
                .owned_storage_bytes()
                .is_some_and(|bytes| bytes <= reports.nested_per_receipt_for_test())
        }),
        "every receipt passes the per-receipt sanity check"
    );
    let batch = SemanticBatch::from_tick_report(
        domain,
        TickReport::scripted(Vec::new(), receipts),
        Vec::new(),
        0,
    )
    .expect("a scripted batch respects lane bounds");
    reports
        .merge(batch)
        .expect("an honest saturated transaction must merge");
    assert_eq!(reports.nested_used_for_test(), measured);
}

/// Merging batches accumulate their carried take-drain shed: a
/// multi-tick pass discloses every tick's shed, never only the
/// last one.
#[test]
fn merge_accumulates_take_refresh_shed() {
    let domain = NativeDomainId::mint();
    let watched = watched_target();
    let watched_bound = watched
        .retained_copy_allocation_charge()
        .expect("a measurable watched copy");
    let budgets = collected_budgets(0, 0, 0, watched_bound, 0).expect("empty-tick budgets");
    let mut reports = accumulator(domain, budgets);
    for (shed, stale) in [(2u32, 4u32), (3u32, 1u32)] {
        let mut report = TickReport::scripted(Vec::new(), Vec::new());
        report.take_refresh_shed = shed;
        report.take_refresh_stale = stale;
        let batch = SemanticBatch::from_tick_report(domain, report, Vec::new(), 0)
            .expect("a scripted batch respects lane bounds");
        reports.merge(batch).expect("quiet batches merge");
    }
    let carried = reports
        .batch
        .as_mut()
        .expect("the accumulator retains its batch")
        .take_refresh_shed();
    assert_eq!(carried, 5, "both ticks' shed accumulate");
    let stale = reports
        .batch
        .as_mut()
        .expect("the accumulator retains its batch")
        .take_refresh_stale();
    assert_eq!(stale, 5, "both ticks' stale counts accumulate");
}

/// The pending-Q merge carries the report's take-drain shed onto
/// the accumulator like the batch merge does.
#[test]
fn merge_pending_q_carries_take_refresh_shed() {
    let domain = NativeDomainId::mint();
    let watched = watched_target();
    let watched_bound = watched
        .retained_copy_allocation_charge()
        .expect("a measurable watched copy");
    let budgets = collected_budgets(0, 0, 0, watched_bound, 0).expect("empty-tick budgets");
    let mut reports = accumulator(domain, budgets);
    let mut report = TickReport::default();
    report.take_refresh_shed = 3;
    report.take_refresh_stale = 4;
    reports
        .merge_pending_q(domain, &mut report)
        .expect("a quiet pending report merges");
    let carried = reports
        .batch
        .as_mut()
        .expect("the accumulator retains its batch")
        .take_refresh_shed();
    assert_eq!(carried, 3, "the pending shed joins the accumulator");
    let stale = reports
        .batch
        .as_mut()
        .expect("the accumulator retains its batch")
        .take_refresh_stale();
    assert_eq!(stale, 4, "the pending stale count joins the accumulator");
}

/// Outcome-owned invalidation id lists count toward the same
/// cumulative nested limit in `merge`: an over-bound invalidation
/// batch refuses with the named storage reason, while an honest
/// saturated shape binds with exact accounting.
#[test]
fn merge_measures_invalidation_id_bytes() {
    let domain = NativeDomainId::mint();
    let watched = watched_target();
    let watched_bound = watched
        .retained_copy_allocation_charge()
        .expect("a measurable watched copy");
    let budgets = collected_budgets(0, 0, 0, watched_bound, 0).expect("unpartitioned budgets");
    // Sized past the whole limit including the post-snapshot
    // interest headroom: the over-bound shape must refuse.
    let heavy: Vec<TickOutcome> = (0..512u64)
        .map(|slot| scripted_invalidation(domain, slot, growth_ids(slot * 1_024, 1_024)))
        .collect();
    let heavy_bytes: usize = heavy
        .iter()
        .map(|outcome| outcome.owned_storage_bytes().expect("measurable"))
        .sum();
    assert!(
        heavy_bytes > budgets.nested_limit,
        "the over-bound shape must exceed the whole nested limit: \
             {heavy_bytes} vs {}",
        budgets.nested_limit
    );
    let mut reports = accumulator(domain, budgets);
    let batch = SemanticBatch::from_tick_report(
        domain,
        TickReport::scripted(heavy, Vec::new()),
        Vec::new(),
        0,
    )
    .expect("a scripted batch respects lane bounds");
    assert_eq!(
        reports.merge(batch).unwrap_err(),
        SemanticRefusal::ProviderStorage
    );

    let budgets = collected_budgets(0, 0, 0, watched_bound, 0).expect("unpartitioned budgets");
    let mut reports = accumulator(domain, budgets);
    let saturated: Vec<TickOutcome> = (0..MAX_INSTANCES as u64)
        .map(|slot| scripted_invalidation(domain, slot, growth_ids(slot, 1)))
        .collect();
    let saturated_bytes: usize = saturated
        .iter()
        .map(|outcome| outcome.owned_storage_bytes().expect("measurable"))
        .sum();
    assert!(
        saturated_bytes <= reports.nested_limit_for_test(),
        "honest saturation (one id per outcome, the full mint budget) must fit: \
             {saturated_bytes} vs {}",
        reports.nested_limit_for_test()
    );
    let batch = SemanticBatch::from_tick_report(
        domain,
        TickReport::scripted(saturated, Vec::new()),
        Vec::new(),
        0,
    )
    .expect("a scripted batch respects lane bounds");
    reports
        .merge(batch)
        .expect("honest invalidation saturation must merge");
    assert_eq!(reports.nested_used_for_test(), saturated_bytes);
}

/// The pending-Q merge measures outcome-owned id lists exactly like
/// `merge`: over-bound invalidations refuse, honest saturation binds.
#[test]
fn merge_pending_q_measures_invalidation_id_bytes() {
    let domain = NativeDomainId::mint();
    let watched = watched_target();
    let watched_bound = watched
        .retained_copy_allocation_charge()
        .expect("a measurable watched copy");
    let budgets = collected_budgets(0, 0, 0, watched_bound, 0).expect("unpartitioned budgets");
    // Sized past the whole limit including the post-snapshot
    // interest headroom: the over-bound shape must refuse.
    let heavy: Vec<TickOutcome> = (0..512u64)
        .map(|slot| scripted_invalidation(domain, slot, growth_ids(slot * 1_024, 1_024)))
        .collect();
    let heavy_bytes: usize = heavy
        .iter()
        .map(|outcome| outcome.owned_storage_bytes().expect("measurable"))
        .sum();
    assert!(
        heavy_bytes > budgets.nested_limit,
        "the over-bound shape must exceed the whole nested limit: \
             {heavy_bytes} vs {}",
        budgets.nested_limit
    );
    let mut reports = accumulator(domain, budgets);
    let mut report = TickReport::scripted(heavy, Vec::new());
    assert_eq!(
        reports.merge_pending_q(domain, &mut report).unwrap_err(),
        SemanticRefusal::ProviderStorage
    );

    let budgets = collected_budgets(0, 0, 0, watched_bound, 0).expect("unpartitioned budgets");
    let mut reports = accumulator(domain, budgets);
    let saturated: Vec<TickOutcome> = (0..MAX_INSTANCES as u64)
        .map(|slot| scripted_invalidation(domain, slot, growth_ids(slot, 1)))
        .collect();
    let saturated_bytes: usize = saturated
        .iter()
        .map(|outcome| outcome.owned_storage_bytes().expect("measurable"))
        .sum();
    assert!(
        saturated_bytes <= reports.nested_limit_for_test(),
        "honest saturation (one id per outcome, the full mint budget) must fit: \
             {saturated_bytes} vs {}",
        reports.nested_limit_for_test()
    );
    let mut report = TickReport::scripted(saturated, Vec::new());
    reports
        .merge_pending_q(domain, &mut report)
        .expect("honest invalidation saturation must merge");
    assert_eq!(reports.nested_used_for_test(), saturated_bytes);
}

/// A disclosing tick batch must land its disclosure quadrant in
/// the collected accumulator: the drained identity plus the
/// router count snapshots. Dropping the incoming batch here
/// loses drained-once disclosures for good.
#[test]
fn collected_merge_carries_reload_disclosure_quadrant() {
    use crate::discovery::instances::{InstanceId, RELOAD_NOT_EXCLUDED_LABEL};

    let domain = NativeDomainId::mint();
    let watched = watched_target();
    let watched_bound = watched
        .retained_copy_allocation_charge()
        .expect("a measurable watched copy");
    let budgets = collected_budgets(0, 0, 0, watched_bound, 0).expect("unpartitioned budgets");
    let mut reports = accumulator(domain, budgets);
    let mut tick = TickReport::scripted(Vec::new(), Vec::new());
    tick.reload_not_excluded.push(ReloadNotExcludedReport {
        label: RELOAD_NOT_EXCLUDED_LABEL,
        image: ImageIdentity {
            task_cookie: 0x51,
            exec_id: 7,
        },
        file_slot: 3,
        ids: vec![InstanceId::from_raw(1)],
    });
    tick.continued_across_global = 4;
    tick.joined_across_global = 2;
    let batch = SemanticBatch::from_tick_report(domain, tick, Vec::new(), 0)
        .expect("a scripted batch respects lane bounds");
    assert!(
        reports.merge(batch).expect("a disclosing batch merges"),
        "a batch with no awaiting floor completes the collection"
    );
    let kept = reports.batch.as_ref().expect("the accumulator is retained");
    assert_eq!(
        kept.reload_not_excluded().len(),
        1,
        "the collected union must keep the drained disclosure"
    );
    assert_eq!(kept.reload_not_excluded()[0].file_slot, 3);
    assert_eq!(
        kept.reload_not_excluded()[0].ids,
        vec![InstanceId::from_raw(1)]
    );
    assert_eq!(kept.continued_across_global(), 4);
    assert_eq!(kept.joined_across_global(), 2);
}

/// Control: a quiet batch merges nothing into the disclosure
/// quadrant; the union carries, never invents.
#[test]
fn collected_merge_keeps_quiet_batch_quiet() {
    let domain = NativeDomainId::mint();
    let watched = watched_target();
    let watched_bound = watched
        .retained_copy_allocation_charge()
        .expect("a measurable watched copy");
    let budgets = collected_budgets(0, 0, 0, watched_bound, 0).expect("unpartitioned budgets");
    let mut reports = accumulator(domain, budgets);
    let batch = SemanticBatch::from_tick_report(
        domain,
        TickReport::scripted(Vec::new(), Vec::new()),
        Vec::new(),
        0,
    )
    .expect("a scripted batch respects lane bounds");
    reports.merge(batch).expect("a quiet batch merges");
    let kept = reports.batch.as_ref().expect("the accumulator is retained");
    assert!(kept.reload_not_excluded().is_empty());
    assert_eq!(kept.continued_across_global(), 0);
    assert_eq!(kept.joined_across_global(), 0);
}

/// The pending-Q merge moves the same disclosure quadrant: the
/// incoming report's drained identity and count snapshots join
/// the accumulator, and the report is drained.
#[test]
fn pending_q_merge_carries_reload_disclosure_quadrant() {
    use crate::discovery::instances::{InstanceId, RELOAD_NOT_EXCLUDED_LABEL};

    let domain = NativeDomainId::mint();
    let watched = watched_target();
    let watched_bound = watched
        .retained_copy_allocation_charge()
        .expect("a measurable watched copy");
    let budgets = collected_budgets(0, 0, 0, watched_bound, 0).expect("unpartitioned budgets");
    let mut reports = accumulator(domain, budgets);
    let mut pending = TickReport::scripted(Vec::new(), Vec::new());
    pending.reload_not_excluded.push(ReloadNotExcludedReport {
        label: RELOAD_NOT_EXCLUDED_LABEL,
        image: ImageIdentity {
            task_cookie: 0x51,
            exec_id: 7,
        },
        file_slot: 3,
        ids: vec![InstanceId::from_raw(1)],
    });
    pending.continued_across_global = 4;
    pending.joined_across_global = 2;
    assert!(
        reports
            .merge_pending_q(domain, &mut pending)
            .expect("a disclosing pending report merges"),
        "a report with no awaiting floor completes the collection"
    );
    assert!(
        pending.reload_not_excluded.is_empty(),
        "the union takes the pending quadrant"
    );
    assert_eq!(
        pending.continued_across_global, 0,
        "the union takes the pending snapshots"
    );
    assert_eq!(
        pending.joined_across_global, 0,
        "the union takes the pending snapshots"
    );
    let kept = reports.batch.as_ref().expect("the accumulator is retained");
    assert_eq!(
        kept.reload_not_excluded().len(),
        1,
        "the pending-Q union must keep the drained disclosure"
    );
    assert_eq!(kept.reload_not_excluded()[0].file_slot, 3);
    assert_eq!(
        kept.reload_not_excluded()[0].ids,
        vec![InstanceId::from_raw(1)]
    );
    assert_eq!(kept.continued_across_global(), 4);
    assert_eq!(kept.joined_across_global(), 2);
}

/// Control: a quiet pending report merges nothing into the
/// disclosure quadrant.
#[test]
fn pending_q_merge_keeps_quiet_report_quiet() {
    let domain = NativeDomainId::mint();
    let watched = watched_target();
    let watched_bound = watched
        .retained_copy_allocation_charge()
        .expect("a measurable watched copy");
    let budgets = collected_budgets(0, 0, 0, watched_bound, 0).expect("unpartitioned budgets");
    let mut reports = accumulator(domain, budgets);
    let mut pending = TickReport::scripted(Vec::new(), Vec::new());
    reports
        .merge_pending_q(domain, &mut pending)
        .expect("a quiet pending report merges");
    let kept = reports.batch.as_ref().expect("the accumulator is retained");
    assert!(kept.reload_not_excluded().is_empty());
    assert_eq!(kept.continued_across_global(), 0);
    assert_eq!(kept.joined_across_global(), 0);
}

/// The pre-grant extension bound is an engineering limit: it may
/// be raised, never lowered.
#[test]
fn pregrant_close_timeout_floor() {
    assert!(super::PREGRANT_CLOSE_TIMEOUT >= std::time::Duration::from_secs(2));
}

fn extend_open_inputs() -> super::PregrantExtendInputs {
    super::PregrantExtendInputs {
        pre_grant: true,
        journal_linked: true,
        failed: false,
        requested: false,
        attempted: 0,
        pending_h0: 0,
        begin_table_full_or_refused: false,
        hold_open: true,
        timed_out: false,
    }
}

/// F1: the wire-capacity bound closes at exactly RAW_CAPACITY —
/// one row below extends, the bound itself closes.
#[test]
fn pregrant_extend_closes_at_raw_capacity() {
    let mut below = extend_open_inputs();
    below.attempted = super::RAW_CAPACITY - 1;
    assert!(
        super::should_extend(below),
        "one row below the wire bound extends"
    );
    let mut at = extend_open_inputs();
    at.attempted = super::RAW_CAPACITY;
    assert!(
        !super::should_extend(at),
        "the wire bound closes at exactly RAW_CAPACITY"
    );
}

/// Every other close conjunct is exact too: all green extends, any
/// single red closes, and the H0 bound is exact like the wire one.
#[test]
fn pregrant_extend_conjoins_every_close_condition() {
    assert!(
        super::should_extend(extend_open_inputs()),
        "all green extends"
    );
    let mut red = extend_open_inputs();
    red.pre_grant = false;
    assert!(!super::should_extend(red), "a grant closes");
    let mut red = extend_open_inputs();
    red.journal_linked = false;
    assert!(!super::should_extend(red), "an unlinked lane closes");
    let mut red = extend_open_inputs();
    red.failed = true;
    assert!(!super::should_extend(red), "a failed collection closes");
    let mut red = extend_open_inputs();
    red.requested = true;
    assert!(!super::should_extend(red), "a request closes");
    let mut red = extend_open_inputs();
    red.pending_h0 = super::MAX_PENDING;
    assert!(
        !super::should_extend(red),
        "the H0 bound closes at exactly MAX_PENDING"
    );
    let mut red = extend_open_inputs();
    red.begin_table_full_or_refused = true;
    assert!(!super::should_extend(red), "a full table closes");
    let mut red = extend_open_inputs();
    red.hold_open = false;
    assert!(!super::should_extend(red), "no hold closes");
    let mut red = extend_open_inputs();
    red.timed_out = true;
    assert!(!super::should_extend(red), "an expired bound closes");
}

/// F4: the close reason names the first failing conjunct in
/// `should_extend` order, splits Q from demand requests, and is
/// `None` when the quantum would extend.
#[test]
fn pregrant_close_reason_names_first_failing_conjunct() {
    use super::PregrantCloseReason;
    assert_eq!(
        super::pregrant_close_reason(extend_open_inputs(), false),
        None,
        "an extending quantum names no close reason"
    );
    let mut red = extend_open_inputs();
    red.failed = true;
    assert_eq!(
        super::pregrant_close_reason(red, false),
        Some(PregrantCloseReason::Custody),
        "a failed collection loses custody"
    );
    let mut red = extend_open_inputs();
    red.requested = true;
    assert_eq!(
        super::pregrant_close_reason(red, true),
        Some(PregrantCloseReason::Q),
        "a finish Q names Q"
    );
    assert_eq!(
        super::pregrant_close_reason(red, false),
        Some(PregrantCloseReason::Request),
        "a demand names request"
    );
    let mut red = extend_open_inputs();
    red.attempted = super::RAW_CAPACITY;
    assert_eq!(
        super::pregrant_close_reason(red, false),
        Some(PregrantCloseReason::RawCapacity),
        "the wire bound names RAW"
    );
    let mut red = extend_open_inputs();
    red.pending_h0 = super::MAX_PENDING;
    assert_eq!(
        super::pregrant_close_reason(red, false),
        Some(PregrantCloseReason::MaxPending),
        "the H0 bound names MAX_PENDING"
    );
    let mut red = extend_open_inputs();
    red.begin_table_full_or_refused = true;
    assert_eq!(
        super::pregrant_close_reason(red, false),
        Some(PregrantCloseReason::BeginTable),
        "a full table names the table"
    );
    let mut red = extend_open_inputs();
    red.hold_open = false;
    assert_eq!(
        super::pregrant_close_reason(red, false),
        Some(PregrantCloseReason::NoHold),
        "no hold names idleness"
    );
    let mut red = extend_open_inputs();
    red.timed_out = true;
    assert_eq!(
        super::pregrant_close_reason(red, false),
        Some(PregrantCloseReason::Timeout),
        "an expired bound names timeout"
    );
    // Order: an early conjunct wins over every later one.
    let mut red = extend_open_inputs();
    red.failed = true;
    red.requested = true;
    red.attempted = super::RAW_CAPACITY;
    red.pending_h0 = super::MAX_PENDING;
    red.begin_table_full_or_refused = true;
    red.hold_open = false;
    red.timed_out = true;
    assert_eq!(
        super::pregrant_close_reason(red, true),
        Some(PregrantCloseReason::Custody),
        "the first failing conjunct wins"
    );
}

/// A retained watchdog barrier decision hits only for its own
/// stalled frame and frontier: a changed frame or a changed
/// frontier misses and rescans instead of reusing a stale
/// decision.
#[test]
fn watchdog_barrier_decision_invalidates_on_frame_or_frontier_change() {
    use super::WatchdogBarrierDecision;
    use crate::semantics_objects::journal::ConsumptionOrdinal;
    use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity;
    let decision = WatchdogBarrierDecision {
        identity: RawQuantumIdentity::for_test(7),
        frontier: ConsumptionOrdinal::for_test(9),
        barrier: false,
    };
    assert_eq!(
        decision.matches(
            RawQuantumIdentity::for_test(7),
            ConsumptionOrdinal::for_test(9)
        ),
        Some(false),
        "the same frame and frontier hit"
    );
    assert_eq!(
        decision.matches(
            RawQuantumIdentity::for_test(8),
            ConsumptionOrdinal::for_test(9)
        ),
        None,
        "a changed frame rescans"
    );
    assert_eq!(
        decision.matches(
            RawQuantumIdentity::for_test(7),
            ConsumptionOrdinal::for_test(10)
        ),
        None,
        "a changed frontier rescans"
    );
    let barrier = WatchdogBarrierDecision {
        identity: RawQuantumIdentity::for_test(7),
        frontier: ConsumptionOrdinal::for_test(9),
        barrier: true,
    };
    assert_eq!(
        barrier.matches(
            RawQuantumIdentity::for_test(7),
            ConsumptionOrdinal::for_test(9)
        ),
        Some(true),
        "a retained barrier reuses too"
    );
}
