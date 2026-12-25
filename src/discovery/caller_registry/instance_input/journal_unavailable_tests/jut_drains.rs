//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/instance_input/journal_unavailable_tests.rs

//! Twins for the Births work-queue drains (D3): the tick queue and
//! the reseed-awaiting queue replace the per-pass registry scans.
//! Every twin asserts exact units — popped entries, re-queue
//! lengths, per-feed visit counts — so a reintroduced scan or a
//! dropped hook fails loudly instead of slowing silently. The
//! test-only coverage differentials run inside every drain call
//! below, so any missed kindling panics here too.

use super::*;
use crate::discovery::caller_registry::instance_input::{
    RESEED_DRAIN_PER_PASS, TICK_DRAIN_PER_PASS,
};

/// 70 dirty feeds, bound 64: each pass pops exactly 64, ticked
/// feeds re-queue, and two passes visit every feed (fair
/// round-robin — no scan, no starvation).
#[test]
pub(super) fn tick_drain_bounds_visits_and_round_robins() {
    assert_eq!(
        TICK_DRAIN_PER_PASS, 64,
        "precondition: the twin pins the bound it asserts"
    );
    let mut scene = UnlinkedScene::with_limits(256);
    let mut ids = Vec::new();
    for router in 0..70u64 {
        let (key, id) = scene.register(router);
        scene
            .registry
            .pose_staged_head_for_test(&key, 1000 + router);
        ids.push(id);
    }
    assert_eq!(
        scene.registry.tick_queued_len_for_test(),
        70,
        "every staged push queues exactly one tick entry"
    );
    let popped1 = scene.registry.tick_reseed_cooldowns();
    assert_eq!(popped1, 64, "pass 1 pops exactly the bound");
    assert_eq!(
        scene.registry.tick_queued_len_for_test(),
        70,
        "pass 1 costs 64 pops: ticked feeds re-queue behind the 6 unpopped"
    );
    let popped2 = scene.registry.tick_reseed_cooldowns();
    assert_eq!(popped2, 64, "pass 2 pops exactly the bound");
    // Round-robin order: pass 1 ticked feeds[0..64] once; pass 2
    // ticked feeds[64..70] once and feeds[0..58] twice. The first
    // tick arms the stuck streak at zero, the second raises it to
    // one — so the streak distribution pins the visit counts.
    let mut zeros = 0usize;
    let mut ones = 0usize;
    for id in &ids {
        match scene.registry.backlog_head_stuck_for_test(*id) {
            Some(0) => zeros += 1,
            Some(1) => ones += 1,
            other => panic!("feed ticks exactly once or twice in two passes: {other:?}"),
        }
    }
    assert_eq!(
        (ones, zeros),
        (58, 12),
        "58 feeds ticked twice, 12 once: every feed visited, none thrice"
    );
}

/// One dirty feed ticks once per pass: the drain snapshots its
/// intake, so the re-queue waits for the next pass instead of
/// re-popping itself 64 times (regression pin for the same-pass
/// re-pop the first drain version had).
#[test]
pub(super) fn one_dirty_feed_ticks_once_per_pass() {
    let mut scene = UnlinkedScene::new();
    let (key, id) = scene.register(0);
    scene.registry.pose_staged_head_for_test(&key, 41);
    assert_eq!(
        scene.registry.tick_queued_len_for_test(),
        1,
        "precondition: one dirty feed queues one entry"
    );
    let popped = scene.registry.tick_reseed_cooldowns();
    assert_eq!(
        popped, 1,
        "one entry pops once; the re-queue waits for the next pass"
    );
    assert_eq!(
        scene.registry.tick_queued_len_for_test(),
        1,
        "the still-dirty feed re-queues"
    );
    assert_eq!(
        scene.registry.backlog_head_stuck_for_test(id),
        Some(0),
        "the first tick arms the streak at zero, exactly once"
    );
}

/// A queued-but-boring feed and a never-registered id each cost one
/// pop and drop without re-queueing; the visit still refreshes
/// reseed membership without ticking.
#[test]
pub(super) fn boring_and_retired_entries_drop_costing_one_pop() {
    let mut scene = UnlinkedScene::new();
    let (key, id) = scene.register(0);
    scene
        .registry
        .pose_fallback_feed_for_test(&key, true, birth_receipt());
    assert_eq!(
        scene.registry.tick_queued_len_for_test(),
        0,
        "precondition: an eligible-but-drained feed needs no tick"
    );
    assert_eq!(
        scene.registry.reseed_queued_len_for_test(),
        1,
        "precondition: the eligible feed is reseed-queued"
    );
    scene.registry.note_tick_dirty(id);
    scene
        .registry
        .note_tick_dirty(RegistryInstanceId::from_raw(777));
    assert_eq!(
        scene.registry.tick_queued_len_for_test(),
        2,
        "precondition: two entries queued by hand"
    );
    let popped = scene.registry.tick_reseed_cooldowns();
    assert_eq!(popped, 2, "both entries pop");
    assert_eq!(
        scene.registry.tick_queued_len_for_test(),
        0,
        "boring proves boring and retired drops: neither re-queues"
    );
    assert_eq!(
        scene.registry.backlog_head_stuck_for_test(id),
        Some(0),
        "the boring visit ticks nothing"
    );
    assert_eq!(
        scene.registry.reseed_queued_len_for_test(),
        1,
        "the visit still refreshes reseed membership (deduped, still one)"
    );
}

/// 70 eligible feeds, bound 64: each pass verifies 64 and queues 64
/// distinct images, and three passes offer every feed at least
/// twice (fair round-robin pinned exactly: 52 feeds thrice, 18
/// twice — no scan, no strand, no starvation).
#[test]
pub(super) fn reseed_drain_matches_scan_oracle_and_is_fair() {
    assert_eq!(
        RESEED_DRAIN_PER_PASS, 64,
        "precondition: the twin pins the bound it asserts"
    );
    let mut scene = UnlinkedScene::with_limits(256);
    let mut keys = Vec::new();
    for router in 0..70u64 {
        let (key, _) = scene.register(router);
        scene
            .registry
            .pose_fallback_feed_for_test(&key, true, birth_receipt());
        keys.push(key);
    }
    // Oracle: the full-scan predicate every feed must satisfy.
    for key in &keys {
        assert!(
            scene.registry.joint_reseed_eligible(key),
            "precondition: every posed feed is reseed-eligible"
        );
    }
    assert_eq!(
        scene.registry.reseed_queued_len_for_test(),
        70,
        "every eligibility kindles exactly one reseed entry"
    );
    let mut offers = std::collections::HashMap::new();
    for _ in 0..3 {
        let queued = scene.registry.queue_reseed_for_awaiting_feeds();
        assert_eq!(
            queued, 64,
            "each pass verifies 64 survivors and queues 64 distinct images"
        );
        for image in scene.registry.drain_joint_reseed_queue() {
            *offers.entry(image.task_cookie).or_insert(0usize) += 1;
        }
    }
    assert_eq!(offers.len(), 70, "every feed offered within three passes");
    let threes = offers.values().filter(|count| **count == 3).count();
    let twos = offers.values().filter(|count| **count == 2).count();
    assert_eq!(
        (threes, twos),
        (52, 18),
        "FIFO order pins the exact offer distribution: {offers:?}"
    );
}

/// Two awaiting feeds sharing one image queue one offer per pass,
/// and both survive to re-offer next pass (the shared offer may
/// serve either feed — staying queued never strands the other).
#[test]
pub(super) fn dup_image_feeds_share_one_offer_and_retry() {
    let mut scene = UnlinkedScene::with_limits(64);
    let image = ImageIdentity {
        task_cookie: 42,
        exec_id: 9,
    };
    for router in [500u64, 501] {
        let (key, _) = scene.register_key(InstanceKey::scripted(
            scene.domain,
            image,
            InstanceId::from_raw(router),
            scene.module.clone(),
        ));
        scene
            .registry
            .pose_fallback_feed_for_test(&key, true, birth_receipt());
    }
    assert_eq!(
        scene.registry.reseed_queued_len_for_test(),
        2,
        "precondition: both dup-image feeds queue"
    );
    let first = scene.registry.queue_reseed_for_awaiting_feeds();
    assert_eq!(first, 1, "one image queues one offer");
    assert_eq!(
        scene.registry.reseed_queued_len_for_test(),
        2,
        "both survivors re-queue"
    );
    let drained = scene.registry.drain_joint_reseed_queue();
    assert_eq!(drained.len(), 1, "exactly one image queued");
    assert_eq!(
        (drained[0].task_cookie, drained[0].exec_id),
        (42, 9),
        "the queued image is the shared one"
    );
    let second = scene.registry.queue_reseed_for_awaiting_feeds();
    assert_eq!(
        second, 1,
        "still-awaiting feeds re-offer next pass: no strand"
    );
}

/// A program whose reads failed more often than starts are queued at once for
/// it is not given up: every later pass still offers it a new start.
#[test]
pub(super) fn a_program_past_its_immediate_starts_is_offered_one_every_pass() {
    use crate::attach::BirthObservationRefusal::HooksMoved;
    let mut scene = UnlinkedScene::with_limits(64);
    let (key, _) = scene.register(500);
    scene
        .registry
        .pose_fallback_feed_for_test(&key, true, birth_receipt());
    let mut at_once = 0;
    while scene
        .registry
        .maybe_queue_take_reseed(&key, key.image, Some(HooksMoved), false)
    {
        at_once += 1;
        assert_eq!(scene.registry.drain_joint_reseed_queue().len(), 1);
        assert!(at_once < 100, "the starts queued at once have a limit");
    }
    for pass in 1..=5 {
        assert_eq!(
            scene.registry.queue_reseed_for_awaiting_feeds(),
            1,
            "pass {pass} after {at_once} starts at once"
        );
        assert_eq!(scene.registry.drain_joint_reseed_queue().len(), 1);
    }
}

/// D3 integration: all Births queues and indexes cohere in one
/// flow — 70 feeds kindled eligible then dirtied (70 stale reseed
/// entries), drained over bounded passes, then watchdog-tripped
/// (away-move) and ticked to boring. Every step asserts exact
/// units; the test-only differentials inside each drain prove no
/// hook was missed anywhere in the flow.
#[test]
pub(super) fn all_birth_queues_cohere_over_bounded_passes() {
    let mut scene = UnlinkedScene::with_limits(256);
    let mut keys = Vec::new();
    for router in 0..70u64 {
        let (key, _) = scene.register(router);
        scene
            .registry
            .pose_fallback_feed_for_test(&key, true, birth_receipt());
        keys.push(key);
    }
    assert_eq!(
        scene.registry.reseed_queued_len_for_test(),
        70,
        "70 eligibilities queue 70 reseed entries"
    );
    for key in &keys {
        scene.registry.pose_staged_head_for_test(key, 5000);
    }
    assert_eq!(
        scene.registry.tick_queued_len_for_test(),
        70,
        "70 staged pushes queue 70 tick entries"
    );
    // Staging opens neither arm (resumable, undrained): the 70
    // reseed entries are stale now and must drop at pop-verify.
    for key in &keys {
        assert!(
            !scene.registry.joint_reseed_eligible(key),
            "staged feeds hold no reseed arm"
        );
    }
    // Pass 1: 64 ticks; the reseed intake pops 64 stale entries
    // and queues nothing.
    assert_eq!(scene.registry.tick_reseed_cooldowns(), 64);
    assert_eq!(
        scene.registry.queue_reseed_for_awaiting_feeds(),
        0,
        "stale entries queue nothing"
    );
    assert_eq!(
        scene.registry.reseed_queued_len_for_test(),
        6,
        "64 stale entries drop, 6 wait"
    );
    // Pass 2: 64 more ticks; the last 6 stale entries drop.
    assert_eq!(scene.registry.tick_reseed_cooldowns(), 64);
    assert_eq!(
        scene.registry.queue_reseed_for_awaiting_feeds(),
        0,
        "the last stale entries queue nothing"
    );
    assert_eq!(
        scene.registry.reseed_queued_len_for_test(),
        0,
        "no stale entry survives two passes"
    );
    assert_eq!(
        scene.registry.tick_queued_len_for_test(),
        70,
        "staged feeds stay tick-queued"
    );
    // The watchdog trips every feed (away-move, no hook): staging
    // empties, arms stay closed, backlog residue keeps each feed
    // tick-queued exactly until its visit clears it.
    scene.registry.note_joint_watchdog_trip();
    assert_eq!(scene.registry.tick_reseed_cooldowns(), 64);
    assert_eq!(
        scene.registry.tick_queued_len_for_test(),
        6,
        "64 visits clear 64 residues and drop; 6 wait"
    );
    // Pass 4: the last 6 pop and clear; nothing re-queues.
    assert_eq!(scene.registry.tick_reseed_cooldowns(), 6);
    assert_eq!(
        scene.registry.tick_queued_len_for_test(),
        0,
        "boring feeds drop; both queues rest empty"
    );
    for key in &keys {
        assert!(
            !scene.registry.joint_reseed_eligible(key),
            "tripped feeds hold no reseed arm"
        );
    }
}

/// The watchdog trip closes reseed arms with no queue hook
/// (away-move): the stale entry drops at pop-verify and queues
/// nothing.
#[test]
pub(super) fn stale_reseed_entries_drop_at_pop_verify() {
    let mut scene = UnlinkedScene::new();
    let (key, _) = scene.register(0);
    scene
        .registry
        .pose_fallback_feed_for_test(&key, true, birth_receipt());
    assert!(
        scene.registry.joint_reseed_eligible(&key),
        "precondition: the posed feed is eligible"
    );
    assert_eq!(
        scene.registry.reseed_queued_len_for_test(),
        1,
        "precondition: the eligible feed queued"
    );
    scene.registry.note_joint_watchdog_trip();
    assert!(
        !scene.registry.joint_reseed_eligible(&key),
        "the trip closes eligibility"
    );
    let queued = scene.registry.queue_reseed_for_awaiting_feeds();
    assert_eq!(queued, 0, "the stale entry queues nothing");
    assert_eq!(
        scene.registry.reseed_queued_len_for_test(),
        0,
        "the stale entry drops at pop-verify"
    );
}

/// A watchdog trip pends the staged head's release and the next
/// ledger contact flushes it: tripped feeds deliver exactly once,
/// never stranded, never twice.
#[test]
pub(super) fn watchdog_trip_pending_release_flushes_on_ledger_contact() {
    let mut scene = UnlinkedScene::new();
    let (key, id) = scene.register(0);
    scene
        .registry
        .pose_fallback_feed_for_test(&key, true, birth_receipt());
    scene.registry.pose_staged_head_for_test(&key, 41);
    assert_eq!(
        scene.registry.feed_staged_len_for_test(id),
        Some(1),
        "the posed head stages"
    );
    scene.registry.note_joint_watchdog_trip();
    assert_eq!(
        scene.registry.feed_has_pending_releases_for_test(id),
        Some(true),
        "the trip pends the head's release"
    );
    let mut ledger = crate::semantics_objects::journal::StagingLedger::new();
    scene.registry.publish_with_ledger(&mut ledger);
    assert_eq!(
        scene.registry.feed_has_pending_releases_for_test(id),
        Some(false),
        "ledger contact flushes the pending release"
    );
}
