//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::{
    DeferredExitHooks, DeferredPush, ExitHookState, HolderScanBudget, MAX_DEFERRED_EXIT_HOOKS,
};

#[test]
fn holder_pool_holds_1024_credits_of_64_units() {
    assert_eq!(HolderScanBudget::limit(), 65_536);
    let pool = HolderScanBudget::new();
    assert!(pool.try_charge(65_536));
    assert_eq!(pool.deferrals(), 0);
    assert!(!pool.try_charge(1));
    assert_eq!(pool.deferrals(), 1);
    pool.reset();
    assert_eq!(pool.deferrals(), 0);
    assert!(pool.try_charge(1_100));
}

#[test]
fn holder_pool_reservation_holds_are_not_pool_exhaustion() {
    // An ordinary scan refused only by the held front's
    // reservation (its total fits the pool) waits for the front:
    // it counts no budget deferral, and the front's own scan
    // still spends past the reservation up to the limit. Only a
    // total past the limit exhausts the pool.
    let pool = HolderScanBudget::new();
    pool.set_reservation(1_100);
    assert!(pool.try_charge(64_436));
    assert!(
        !pool.try_charge(1_100),
        "the reservation holds the ordinary scan"
    );
    assert_eq!(
        pool.deferrals(),
        0,
        "a reservation hold is not pool exhaustion"
    );
    assert!(
        pool.try_charge_front(1_100),
        "the front spends its reservation"
    );
    assert!(!pool.try_charge(1), "the spent pool refuses past the limit");
    assert_eq!(pool.deferrals(), 1, "only the over-limit refusal exhausts");
    // The payload keeps the largest attempted total: a further
    // over-limit refusal records its own total past the first.
    assert!(!pool.try_charge(1_100));
    assert_eq!(
        pool.over_limit_attempted(),
        66_636,
        "the payload keeps the largest attempted total"
    );
}

#[test]
fn deferred_hooks_gate_until_the_drain() {
    let mut hooks = DeferredExitHooks::new();
    assert_eq!(hooks.hook_state(7), ExitHookState::Ready);
    assert!(matches!(hooks.push_deferred(7, 100), DeferredPush::Queued));
    assert!(matches!(hooks.push_deferred(7, 200), DeferredPush::Queued));
    assert_eq!(hooks.hook_state(7), ExitHookState::Deferred);
    assert_eq!(hooks.hook_state(9), ExitHookState::Ready);
    assert_eq!(hooks.peek_for_drain(), Some((7, 100)));
    hooks.pop_drained();
    assert_eq!(hooks.hook_state(7), ExitHookState::Deferred);
    assert_eq!(hooks.peek_for_drain(), Some((7, 200)));
    hooks.pop_drained();
    assert_eq!(hooks.hook_state(7), ExitHookState::Ready);
    assert_eq!(hooks.peek_for_drain(), None);
    hooks.pop_drained();
}

#[test]
fn deferred_hook_overflow_blinds_then_latches() {
    assert_eq!(MAX_DEFERRED_EXIT_HOOKS, 1_024);
    let mut hooks = DeferredExitHooks::new();
    for i in 0..1_024 {
        assert!(matches!(hooks.push_deferred(7, i), DeferredPush::Queued));
    }
    assert_eq!(hooks.queue_len_for_test(), 1_024);
    assert!(matches!(
        hooks.push_deferred(7, 1_024),
        DeferredPush::BlindTransition
    ));
    assert_eq!(hooks.hook_state(7), ExitHookState::Blinded);
    assert!(matches!(
        hooks.push_deferred(7, 1_025),
        DeferredPush::AlreadyBlind
    ));
    for pid in 8..(8 + 4_095) {
        assert!(matches!(
            hooks.push_deferred(pid, 0),
            DeferredPush::BlindTransition
        ));
    }
    assert_eq!(hooks.blinded_len_for_test(), 4_096);
    assert!(!hooks.latched_for_test());
    assert!(matches!(
        hooks.push_deferred(500_000, 0),
        DeferredPush::LatchTransition
    ));
    assert!(hooks.latched_for_test());
    assert_eq!(hooks.hook_state(9), ExitHookState::Blinded);
    assert!(matches!(
        hooks.push_deferred(500_001, 0),
        DeferredPush::AlreadyBlind
    ));
}
