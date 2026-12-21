//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/ledger.rs

use super::*;
use crate::semantics_edge::resources::SemanticResourcePool;

#[test]
fn shared_ledger_released_original_keeps_generation_and_live_siblings_distinct() {
    let pool = SemanticResourcePool::default();
    let events = crate::events::EventsDomain::test_standin(0xf19a);
    let producers = crate::attach::SessionDrainProducers::test_pair(
        crate::attach::capture::NativeDomainId::mint(),
        events,
    );
    let mut ledger = StagingLedger::with_resources(pool.reserver());
    let original = ledger.reserve_raw(&producers).unwrap();
    assert!(!ledger.original_is_released(&original));
    ledger.charge_h8open_from_raw(1, 1, &original).unwrap();
    ledger.charge_model_from_open(1, 1, &original).unwrap();
    ledger.release_raw(&original);
    ledger.release_h8open(1);
    assert!(
        !ledger.original_is_released(&original),
        "the actual Model alias still owns custody"
    );
    ledger.charge_model(2, 1).unwrap();
    ledger.release_model(1);
    assert!(ledger.original_is_released(&original));
    assert_eq!(
        ledger.census(),
        1,
        "unrelated healthy Model custody must remain live"
    );
    let reused_slot = ledger.reserve_raw(&producers).unwrap();
    assert!(reused_slot.id != original.id);
    assert!(!ledger.original_is_released(&reused_slot));
    assert!(ledger.original_is_released(&original));
    let mut foreign = StagingLedger::with_resources(pool.reserver());
    let foreign_original = foreign.reserve_raw(&producers).unwrap();
    foreign.release_raw(&foreign_original);
    assert!(foreign.original_is_released(&foreign_original));
    assert!(!ledger.original_is_released(&foreign_original));
    assert!(!foreign.original_is_released(&original));
    ledger.release_raw(&reused_slot);
    assert!(ledger.original_is_released(&reused_slot));
    ledger.release_model(2);
    assert_eq!(ledger.census(), 0);
}

#[test]
fn shared_ledger_pool_refuses_before_index_or_member_allocation() {
    let pool = SemanticResourcePool::default();
    let baseline = pool.snapshot().charged_bytes;
    pool.reference_set_limit(baseline);
    let mut ledger = StagingLedger::with_resources(pool.reserver());
    let (result, allocations, bytes) =
        crate::test_alloc::count_allocs_during(|| ledger.charge_h8open(1, 20));
    assert_eq!(result, Err(LedgerRefusal::Full));
    assert_eq!((allocations, bytes), (0, 0));
    assert_eq!(ledger.census(), 0);
    assert_eq!(pool.snapshot().charged_bytes, baseline);
}

#[test]
fn shared_ledger_actual_pool_retains_index_and_each_physical_role() {
    let pool = SemanticResourcePool::default();
    let baseline = pool.snapshot().charged_bytes;
    let mut ledger = StagingLedger::with_resources(pool.reserver());
    let (_, allocations, bytes) =
        crate::test_alloc::count_allocs_during(|| ledger.prepare_capacity().unwrap());
    assert_eq!(allocations, 1);
    let index = pool.snapshot().charged_bytes;
    assert_eq!(index, baseline + bytes + OWNED_ALLOCATION_PADDING);
    let (id, allocations, bytes) = crate::test_alloc::count_allocs_during(|| {
        ledger
            .charge_role(Role::H8Open, StagingLedger::key(1), None, 20)
            .unwrap()
    });
    assert_eq!((allocations, bytes), (0, 0));
    ledger
        .charge_role(Role::Model, StagingLedger::key(1), Some(id), 30)
        .unwrap();
    assert_eq!(ledger.census(), 1);
    assert_eq!(
        pool.snapshot().charged_bytes,
        index + 50 + 2 * OWNED_ALLOCATION_PADDING
    );
    ledger.release_h8open(1);
    assert_eq!(ledger.census(), 1);
    assert_eq!(
        pool.snapshot().charged_bytes,
        index + 30 + OWNED_ALLOCATION_PADDING
    );
    ledger.release_model(1);
    assert_eq!(pool.snapshot().charged_bytes, index);
    drop(ledger);
    assert_eq!(pool.snapshot().charged_bytes, baseline);
}

#[test]
fn shared_ledger_actual_pool_holds_4096_operations_with_all_roles() {
    let pool = SemanticResourcePool::default();
    let baseline = pool.snapshot().charged_bytes;
    let mut ledger = StagingLedger::with_resources(pool.reserver());
    ledger.prepare_capacity().unwrap();
    let index = pool.snapshot().charged_bytes;
    let (_, allocations, bytes) = crate::test_alloc::count_allocs_during(|| {
        for key in 1..=4_096 {
            let id = ledger
                .charge_role(Role::Raw, StagingLedger::key(key), None, 1)
                .unwrap();
            for (role, bytes) in [
                (Role::H8Open, 2),
                (Role::Model, 3),
                (Role::H9Staged, 4),
                (Role::Association, 5),
            ] {
                ledger
                    .charge_role(role, StagingLedger::key(key), Some(id), bytes)
                    .unwrap();
            }
        }
    });
    assert_eq!((allocations, bytes), (0, 0));
    assert_eq!((ledger.census(), ledger.charged_bytes()), (4_096, 61_440));
    let charged = pool.snapshot().charged_bytes;
    assert_eq!(
        charged,
        index + 61_440 + 5 * 4_096 * OWNED_ALLOCATION_PADDING
    );
    let (result, allocations, bytes) =
        crate::test_alloc::count_allocs_during(|| ledger.charge_h8open(4_097, 2));
    assert_eq!(result, Err(LedgerRefusal::Full));
    assert_eq!((allocations, bytes), (0, 0));
    assert_eq!(pool.snapshot().charged_bytes, charged);
    ledger.release_all_h8open();
    assert_eq!(ledger.census(), 4_096);
    assert_eq!(
        pool.snapshot().charged_bytes,
        charged - 4_096 * (2 + OWNED_ALLOCATION_PADDING)
    );
    drop(ledger);
    assert_eq!(pool.snapshot().charged_bytes, baseline);
}

/// A synchronous charge while a budgeted H8 void owns the table
/// fails fast in debug builds (it would corrupt the sweep's
/// retained chain state). The machine defers collection while
/// voiding, so production never poses this; the assert catches
/// regressions. Release builds omit the check.
#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "no sync charge while a budgeted void owns the table")]
fn shared_ledger_sync_charge_while_void_pending_panics_in_debug() {
    let pool = SemanticResourcePool::default();
    let mut ledger = StagingLedger::with_resources(pool.reserver());
    ledger.prepare_capacity().unwrap();
    ledger.charge_h8open(1, 10).unwrap();
    ledger.start_h8_void();
    assert!(ledger.h8_void_pending());
    let _ = ledger.charge_h8open(2, 10);
}

/// A synchronous release while a budgeted H8 void owns the table
/// fails fast in debug builds, like the charge arm above.
#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "no sync release while a budgeted void owns the table")]
fn shared_ledger_sync_release_while_void_pending_panics_in_debug() {
    let pool = SemanticResourcePool::default();
    let mut ledger = StagingLedger::with_resources(pool.reserver());
    ledger.prepare_capacity().unwrap();
    ledger.charge_h8open(1, 10).unwrap();
    ledger.start_h8_void();
    assert!(ledger.h8_void_pending());
    ledger.release_h8open(1);
}

/// A bulk H8 release while a budgeted H8 void owns the table fails
/// fast in debug builds, like the single-release arm above: the
/// stop-path teardown funnels through the same guard, never
/// straight to the table.
#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "no sync release while a budgeted void owns the table")]
fn shared_ledger_sync_release_all_while_void_pending_panics_in_debug() {
    let pool = SemanticResourcePool::default();
    let mut ledger = StagingLedger::with_resources(pool.reserver());
    ledger.prepare_capacity().unwrap();
    ledger.charge_h8open(1, 10).unwrap();
    ledger.start_h8_void();
    assert!(ledger.h8_void_pending());
    ledger.release_all_h8open();
}

#[test]
fn shared_ledger_resumable_void_keeps_shared_model_and_merged_alias() {
    // One shared H8+Model operation, one merged H8+Model with two
    // aliases and one merged H8-only with two aliases (via a Raw
    // release): the resumable void driven one unit at a time
    // removes every H8 while preserving the Model siblings and
    // merged aliases with exact IDs, bytes and pool refund.
    let pool = SemanticResourcePool::default();
    let baseline = pool.snapshot().charged_bytes;
    let mut ledger = StagingLedger::with_resources(pool.reserver());
    ledger.prepare_capacity().unwrap();
    let index = pool.snapshot().charged_bytes;
    let shared = ledger
        .charge_role(Role::H8Open, StagingLedger::key(1), None, 10)
        .unwrap();
    ledger
        .charge_role(Role::Model, StagingLedger::key(1), Some(shared), 20)
        .unwrap();
    let merged_h8 = ledger
        .charge_role(Role::H8Open, StagingLedger::key(2), None, 10)
        .unwrap();
    let merged_model = ledger
        .charge_role(Role::Model, StagingLedger::key(3), None, 20)
        .unwrap();
    let merged_head = ledger
        .table
        .as_mut()
        .unwrap()
        .merge(merged_h8, merged_model)
        .unwrap();
    assert_eq!(merged_head, merged_h8);
    let vacating_h8 = ledger
        .charge_role(Role::H8Open, StagingLedger::key(4), None, 10)
        .unwrap();
    let vacating_raw = ledger
        .charge_role(Role::Raw, StagingLedger::key(5), None, 1)
        .unwrap();
    ledger
        .table
        .as_mut()
        .unwrap()
        .merge(vacating_h8, vacating_raw)
        .unwrap();
    ledger.release_role(Role::Raw, StagingLedger::key(5));
    for key in 100..110u64 {
        ledger
            .charge_role(Role::H8Open, StagingLedger::key(key), None, 10)
            .unwrap();
    }
    assert_eq!(ledger.roles_for_test()[1], 13);
    assert_eq!((ledger.census(), ledger.charged_bytes()), (13, 170));
    assert_eq!(
        pool.snapshot().charged_bytes,
        index + 170 + 15 * OWNED_ALLOCATION_PADDING
    );
    ledger.start_h8_void();
    assert!(ledger.h8_void_pending());
    let mut steps = 0;
    let mut saw_partial = false;
    loop {
        let (done, spent) = ledger.poll_h8_void(1);
        assert!(spent <= 1, "one-unit credit spent {spent}");
        steps += 1;
        if done {
            break;
        }
        saw_partial = true;
        assert!(steps < 20_000, "the void sweep must complete");
    }
    assert!(saw_partial, "one-unit credits must need several steps");
    assert!(!ledger.h8_void_pending());
    assert_eq!(ledger.roles_for_test()[1], 0);
    assert_eq!((ledger.census(), ledger.charged_bytes()), (2, 40));
    assert_eq!(
        pool.snapshot().charged_bytes,
        index + 40 + 2 * OWNED_ALLOCATION_PADDING,
        "one exact refund per removed H8 lease"
    );
    let table = ledger.table.as_ref().unwrap();
    assert_eq!(
        table.reservation(Role::Model, StagingLedger::key(1)),
        Some(shared)
    );
    assert_eq!(
        table.member_bytes(Role::Model, StagingLedger::key(1)),
        Some(20)
    );
    assert_eq!(table.reservation(Role::H8Open, StagingLedger::key(1)), None);
    assert_eq!(
        table.reservation(Role::Model, StagingLedger::key(3)),
        Some(merged_head)
    );
    assert_eq!(
        table.member_bytes(Role::Model, StagingLedger::key(3)),
        Some(20)
    );
    assert!(!table.reservation_is_released(merged_h8));
    assert!(!table.reservation_is_released(merged_model));
    assert!(table.reservation_is_released(vacating_h8));
    assert!(table.reservation_is_released(vacating_raw));
    assert_eq!(table.reservation(Role::H8Open, StagingLedger::key(4)), None);
    drop(ledger);
    assert_eq!(pool.snapshot().charged_bytes, baseline);
}

/// A refused budgeted mint must not consume a vacancy: 4,096
/// exact-fit pool refusals leave census zero and all vacancies
/// usable, and the recovered pool mints the original ticket
/// sequence without a sync-replay panic.
#[test]
fn refused_mint_restores_free_slot_across_storm() {
    let pool = SemanticResourcePool::default();
    let mut fallback = StagingLedger::with_resources(pool.reserver());
    fallback.prepare_capacity().unwrap();
    assert_eq!(fallback.census(), 0);
    assert_eq!(
        fallback.free_list_len_for_test(),
        MAX_UNSETTLED_STAGED,
        "a fresh table lists every vacancy"
    );
    pool.reference_set_limit(pool.snapshot().charged_bytes);
    let bytes = 16u64;
    for _ in 0..MAX_UNSETTLED_STAGED {
        let mut cursor = fallback
            .start_keyassoc_mint(bytes)
            .expect("admission passes; the pool refuses at commit");
        loop {
            let mut gate = LeafBudget::new(64);
            match fallback.mint_step(&mut cursor, &mut gate) {
                MintStepOutcome::Yield => continue,
                MintStepOutcome::Done(Err(_)) => break,
                MintStepOutcome::Done(Ok(_)) => {
                    panic!("an exact-fit pool must refuse the mint")
                }
            }
        }
        assert_eq!(fallback.census(), 0, "a refusal mints nothing");
    }
    assert_eq!(fallback.census(), 0);
    assert_eq!(
        fallback.free_list_len_for_test(),
        MAX_UNSETTLED_STAGED,
        "repeated refusals must not exhaust the free list"
    );
    pool.reference_set_limit(usize::MAX);
    for ticket in 1..=MAX_UNSETTLED_STAGED as u64 {
        let minted = fallback.mint_keyassoc(bytes).unwrap();
        assert_eq!(minted, ticket, "the original ticket sequence survives");
    }
    assert_eq!(fallback.census(), MAX_UNSETTLED_STAGED);
    assert_eq!(fallback.free_list_len_for_test(), 0);
}

/// A budgeted mint commit charges its free-list pop plus both
/// index-link head reads: one empty-bucket mint debits exactly
/// walk head + pop + id link + key link (4 units, 4 reads).
#[test]
fn budgeted_mint_commit_charges_pop_and_both_links() {
    let pool = SemanticResourcePool::default();
    let mut fallback = StagingLedger::with_resources(pool.reserver());
    fallback.prepare_capacity().unwrap();
    let mut cursor = fallback.start_keyassoc_mint(16).unwrap();
    fallback.reset_test_leaf_reads_for_test();
    fallback.reset_test_slot_visits_for_test();
    fallback.reset_test_preflight_reads_for_test();
    let mut gate = LeafBudget::new(64);
    let outcome = fallback.mint_step(&mut cursor, &mut gate);
    assert!(
        matches!(outcome, MintStepOutcome::Done(Ok(1))),
        "an empty bucket mints ticket 1 in one step"
    );
    assert_eq!(gate.spent(), 4, "walk head + pop + two link heads");
    assert_eq!(
        fallback.test_leaf_reads_for_test(),
        4,
        "every charged leaf performed its read"
    );
    assert_eq!(fallback.test_slot_visits_for_test(), 0);
    assert_eq!(fallback.test_preflight_reads_for_test(), 0);
    assert_eq!(fallback.census(), 1);
}

/// A link-grant refusal restores the popped slot and drops the
/// pool lease without consuming a ticket: the retry re-pops and
/// commits without re-walking.
#[test]
fn budgeted_mint_commit_yield_restores_slot_without_rewalk() {
    let pool = SemanticResourcePool::default();
    let mut fallback = StagingLedger::with_resources(pool.reserver());
    fallback.prepare_capacity().unwrap();
    let pool_before = pool.snapshot().charged_bytes;
    let mut cursor = fallback.start_keyassoc_mint(16).unwrap();
    let mut gate = LeafBudget::new(2);
    let outcome = fallback.mint_step(&mut cursor, &mut gate);
    assert!(
        matches!(outcome, MintStepOutcome::Yield),
        "walk plus pop fit, but the two link heads need fresh credit"
    );
    assert_eq!(gate.spent(), 2);
    assert_eq!(fallback.census(), 0, "a yielded commit mints nothing");
    assert_eq!(
        fallback.free_list_len_for_test(),
        MAX_UNSETTLED_STAGED,
        "the yielded pop restores its vacancy"
    );
    assert_eq!(
        pool.snapshot().charged_bytes,
        pool_before,
        "the yielded commit holds no pool lease"
    );
    fallback.reset_test_leaf_reads_for_test();
    let mut gate = LeafBudget::new(64);
    let outcome = fallback.mint_step(&mut cursor, &mut gate);
    assert!(
        matches!(outcome, MintStepOutcome::Done(Ok(1))),
        "the retry commits the retained walk"
    );
    assert_eq!(gate.spent(), 3, "pop plus two link heads, with no re-walk");
    assert_eq!(fallback.test_leaf_reads_for_test(), 3);
    assert_eq!(fallback.census(), 1);
}

/// A budgeted mint on an unindexed table with its head window
/// occupied completes within bounded 64-credit retries: the free
/// scan resumes past the visited head instead of re-scanning from
/// zero forever (no resume wedges the minting disposal, which
/// re-polls with a fresh gate per credit).
#[test]
fn budgeted_mint_unindexed_head_window_completes_with_bounded_retries() {
    let mut fallback = StagingLedger::new();
    // One past the indexed cutoff (13,106 indexed, 13,107 linear).
    fallback
        .prepare_capacity_with_slots_for_test(13_107)
        .unwrap();
    for _ in 0..64 {
        fallback.mint_keyassoc(16).unwrap();
    }
    assert_eq!(fallback.census(), 64);
    let mut cursor = fallback.start_keyassoc_mint(16).unwrap();
    let mut done = None;
    for retry in 0..1000 {
        let mut gate = LeafBudget::new(64);
        match fallback.mint_step(&mut cursor, &mut gate) {
            MintStepOutcome::Yield => {
                assert!(gate.spent() <= 64, "retry {retry} spent above INV-2");
            }
            MintStepOutcome::Done(result) => {
                done = Some(result);
                break;
            }
        }
    }
    assert_eq!(
        done,
        Some(Ok(65)),
        "the resumed scan mints past the occupied head"
    );
    assert_eq!(fallback.census(), 65);
}

/// A link-grant yield after a pop resets the free scan to the
/// restored slot, so the retry re-takes it instead of striding
/// past. Driven with one-credit gates so the walk-completing call
/// deterministically pops and link-yields in one step; the reset
/// itself is pinned white-box (behaviorally the census gate would
/// mask a strided restore).
#[test]
fn budgeted_mint_link_yield_resets_free_scan_to_restored_slot() {
    let mut fallback = StagingLedger::new();
    fallback
        .prepare_capacity_with_slots_for_test(13_107)
        .unwrap();
    let mut cursor = fallback.start_keyassoc_mint(16).unwrap();
    let mut committed = false;
    for _ in 0..14_000 {
        let mut gate = LeafBudget::new(1);
        let outcome = fallback.mint_step(&mut cursor, &mut gate);
        if matches!(cursor.phase, LedgerMintPhase::Commit) {
            assert!(
                matches!(outcome, MintStepOutcome::Yield),
                "the one credit pops but cannot grant both link heads"
            );
            assert_eq!(
                gate.spent(),
                1,
                "the single credit pops; both link heads wait for fresh credit"
            );
            committed = true;
            break;
        }
    }
    assert!(committed, "the walk completes within its bound");
    assert_eq!(
        cursor.free_scan, 0,
        "the link yield resets the scan to the restored slot"
    );
    assert_eq!(fallback.census(), 0, "a yielded commit mints nothing");
    let mut gate = LeafBudget::new(64);
    assert!(
        matches!(
            fallback.mint_step(&mut cursor, &mut gate),
            MintStepOutcome::Done(Ok(1))
        ),
        "the retry commits the restored slot"
    );
    assert_eq!(fallback.census(), 1);
}

/// A restarted mint pairs its fresh walk with a fresh free scan:
/// the interleaved mint that stole the walked ticket invalidates
/// the retained scan position along with the walk (white-box pin
/// of the reset).
#[test]
fn budgeted_mint_restart_resets_free_scan() {
    let pool = SemanticResourcePool::default();
    let mut fallback = StagingLedger::with_resources(pool.reserver());
    fallback.prepare_capacity().unwrap();
    let mut cursor = fallback.start_keyassoc_mint(16).unwrap();
    cursor.free_scan = 64;
    fallback.restart_keyassoc_mint(&mut cursor).unwrap();
    assert_eq!(cursor.free_scan, 0, "a restarted mint re-scans from zero");
}
