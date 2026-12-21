//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;
/// The application's scan ceiling; the refusal text below pins it.
const MAX_SCAN_PIDS: usize = 1024;

/// Twin of `scope_refresh_uses_engine_owned_scope_and_monotonic_view_ids`:
/// fresh IDs mint monotonically from zero,
/// and a mint at the ceiling refuses without burning an ID.
#[test]
fn twin_monotonic_mint_then_ceiling_refusal() {
    let mut alloc = ViewIdAllocator::new();
    assert_eq!(alloc.allocate(MAX_SCAN_PIDS).unwrap(), ProcessViewId(0));
    assert_eq!(alloc.allocate(MAX_SCAN_PIDS).unwrap(), ProcessViewId(1));
    alloc.next = MAX_SCAN_PIDS as u32;
    let error = alloc.allocate(MAX_SCAN_PIDS).unwrap_err();
    assert_eq!(
        error.to_string(),
        "capture process-view capacity 1024 is exhausted"
    );
    assert_eq!(alloc.next, MAX_SCAN_PIDS as u32);
}

/// Twin of `retired_view_ids_are_reused_for_new_generations`:
/// at the ceiling a retired ID recycles
/// into the next admission, and the pool is empty after.
#[test]
fn twin_retired_reuse_at_capacity() {
    let mut alloc = ViewIdAllocator::new();
    alloc.next = MAX_SCAN_PIDS as u32;
    assert!(alloc.allocate(MAX_SCAN_PIDS).is_err());
    // `Engine::empty` has no modules, so the old release takes the
    // modules-empty path and holds nothing: the named set stays empty.
    assert!(alloc.retire_checked(ProcessViewId(7)).is_some());
    assert_eq!(alloc.allocate(MAX_SCAN_PIDS).unwrap(), ProcessViewId(7));
    assert!(alloc.allocate(MAX_SCAN_PIDS).is_err());
}

/// Twin of `release_view_id_double_release_is_a_silent_noop`:
/// the retired pool holds the ID once,
/// so it is reused exactly once and the sequence stays consistent.
#[test]
fn twin_double_release_is_silent_noop() {
    let mut alloc = ViewIdAllocator::new();
    let first = alloc.allocate(MAX_SCAN_PIDS).unwrap();
    let second = alloc.allocate(MAX_SCAN_PIDS).unwrap();
    assert_eq!((first, second), (ProcessViewId(0), ProcessViewId(1)));
    assert!(alloc.retire_checked(first).is_some());
    assert!(
        alloc.retire_checked(first).is_none(),
        "a duplicate retirement lists nothing new and yields no token"
    );
    assert_eq!(
        alloc.allocate(MAX_SCAN_PIDS).unwrap(),
        first,
        "the released ID is reused exactly once"
    );
    assert_eq!(
        alloc.allocate(MAX_SCAN_PIDS).unwrap(),
        ProcessViewId(2),
        "no duplicate retired entry mints the ID to a second live view"
    );
    assert!(alloc.retired.is_empty());
}

/// Twin of `released_view_ids_are_reused_end_to_end`:
/// the next admission reuses the exact
/// released ID value, not just a count.
#[test]
fn twin_reuse_end_to_end_values() {
    let mut alloc = ViewIdAllocator::new();
    let first = alloc.allocate(MAX_SCAN_PIDS).unwrap();
    alloc.retain(first, MAX_SCAN_PIDS).unwrap();
    let second = alloc.allocate(MAX_SCAN_PIDS).unwrap();
    alloc.retain(second, MAX_SCAN_PIDS).unwrap();
    assert_eq!((first, second), (ProcessViewId(0), ProcessViewId(1)));
    assert!(alloc.retire_checked(first).is_some());
    assert_eq!(alloc.allocate(MAX_SCAN_PIDS).unwrap(), first);
}

/// Twin of `view_id_ceiling_follows_max_scan_pids`:
/// the ceiling is read live at each call
/// from the caller's argument — the same allocator admits under one
/// cap and refuses under a lowered one, with no stored copy to go
/// stale. This is the path the switch uses: the `Engine` forwarder
/// passes the current `max_scan_pids` at each call.
#[test]
fn twin_ceiling_follows_max_scan_pids() {
    let mut alloc = ViewIdAllocator::new();
    alloc.next = 256;
    assert!(alloc.allocate(300).is_ok());
    assert!(alloc.allocate(256).is_err());
    // Retaining follows the same per-call ceiling.
    let mut alloc = ViewIdAllocator::new();
    alloc.retain(ProcessViewId(9), 300).unwrap();
    assert_eq!(alloc.next, 10);
    assert!(alloc.retain(ProcessViewId(10), 10).is_err());
    assert!(alloc.retain(ProcessViewId(9), 11).is_ok());
}

/// Twin of `retain_view_id_advances_the_floor_and_names_the_ceiling`:
/// retaining pins the floor past the ID,
/// and the ceiling refusal names the effective value byte-exactly.
#[test]
fn twin_retain_advances_floor_and_names_ceiling() {
    let mut alloc = ViewIdAllocator::new();
    alloc.retain(ProcessViewId(1), 2).unwrap();
    assert_eq!(alloc.next, 2);
    assert!(alloc.allocate(2).is_err());
    let error = alloc.retain(ProcessViewId(2), 2).unwrap_err();
    assert_eq!(
        error.to_string(),
        "capture process-view capacity 2 is exhausted"
    );
}

/// The ID-space overflow guard pins the same text as the old mint
/// and retain paths; like `owner_id_exhaustion_does_not_wrap_or_create_reservation`
/// it refuses without burning or
/// wrapping. On 32-bit targets the ceiling check always fires first
/// (the ceiling cannot exceed the ID space there), so this edge
/// exists only on 64-bit, exactly like the old code.
#[test]
fn twin_id_space_overflow_refuses_without_burn() {
    #[cfg(target_pointer_width = "64")]
    {
        let mut alloc = ViewIdAllocator::new();
        alloc.next = u32::MAX;
        let error = alloc.allocate(usize::MAX).unwrap_err();
        assert_eq!(error.to_string(), "process view ID space exhausted");
        assert_eq!(alloc.next, u32::MAX);
        let error = alloc
            .retain(ProcessViewId(u32::MAX), usize::MAX)
            .unwrap_err();
        assert_eq!(error.to_string(), "process view ID space exhausted");
        // The top ID itself never mints: the increment fails
        // before the handout, so the refusal names the space end
        // and the floor stays put.
        let mut alloc = ViewIdAllocator::new();
        alloc.next = u32::MAX - 1;
        assert_eq!(alloc.mint(usize::MAX).unwrap(), ProcessViewId(u32::MAX - 1));
        assert_eq!(alloc.next, u32::MAX);
        assert_eq!(
            alloc.mint(usize::MAX).unwrap_err().to_string(),
            "process view ID space exhausted"
        );
        assert_eq!(alloc.next, u32::MAX);
    }
}

/// Twin of the maintained-set phases of
/// `carried_fix2_release_holds_only_named_ids` (with the
/// maintained-state releases): with the named set already built,
/// a release holds its ID exactly when a committed row still names
/// it; while held, allocation mints past it and the ID waits on the
/// free list; once the rebuild re-owns the row under the carrier,
/// the freed ID recycles first and a rowless release recycles at
/// once with no commit between. The lazy first-release vector
/// (`:123085-123104`) runs live in the differential suite, which
/// also proves the call-site composition.
#[test]
fn twin_holdback_skips_named_ids() {
    const MO_R: u32 = 90;
    const MO_L: u32 = 91;
    const CARRIED: u32 = u32::MAX - 2;
    let view_r = ProcessViewId(MO_R);
    let mut alloc = ViewIdAllocator::new();
    alloc.next = 100;
    alloc.refresh(BTreeSet::from([MO_R, MO_L]));
    // R exits while its row still names it: the release holds the ID.
    assert!(
        alloc.retire_checked(view_r).is_none(),
        "a held retirement lists the ID but yields no token"
    );
    assert_eq!(alloc.held_count(), 1, "a named release holds its ID");
    // While the ID is held, allocation mints past it.
    assert_eq!(
        alloc.allocate(MAX_SCAN_PIDS).unwrap(),
        ProcessViewId(100),
        "allocation skips the held ID"
    );
    assert!(
        alloc.retired.contains(&MO_R),
        "the held ID waits on the free list"
    );
    // A ghost entry poisons the named set first, so the exact-set
    // assert below proves the refresh rebuilt it.
    alloc.named.insert(1000);
    alloc.refresh(BTreeSet::from([MO_L, CARRIED]));
    assert_eq!(
        alloc.held_count(),
        0,
        "a carrier-owned row holds no numeric ID"
    );
    assert_eq!(
        alloc.named,
        BTreeSet::from([MO_L, CARRIED]),
        "the commit refresh rebuilds the named set exactly"
    );
    // The freed ID recycles into a rowless view, which exits at once.
    assert_eq!(
        alloc.allocate(MAX_SCAN_PIDS).unwrap(),
        view_r,
        "the freed ID recycles first"
    );
    assert!(alloc.retire_checked(view_r).is_some());
    assert!(
        alloc.retired.contains(&MO_R),
        "the released ID returns to the free list"
    );
    assert_eq!(alloc.held_count(), 0, "a rowless release holds nothing");
    assert_eq!(
        alloc.allocate(MAX_SCAN_PIDS).unwrap(),
        view_r,
        "the rowless release recycles at once, with no commit between"
    );
}

/// Generated edge case: reuse is last-in-first-out among the
/// available IDs. The old code documents this order in its pick
/// comment but no old test retires more than
/// one ID at a time.
#[test]
fn twin_reuse_is_last_in_first_out() {
    let mut alloc = ViewIdAllocator::new();
    for id in [5, 6, 7] {
        assert!(alloc.retire_checked(ProcessViewId(id)).is_some());
    }
    assert_eq!(alloc.allocate(MAX_SCAN_PIDS).unwrap(), ProcessViewId(7));
    assert_eq!(alloc.allocate(MAX_SCAN_PIDS).unwrap(), ProcessViewId(6));
    assert_eq!(alloc.allocate(MAX_SCAN_PIDS).unwrap(), ProcessViewId(5));
    assert!(alloc.retired.is_empty());
}

/// Generated edge case: the pick skips held IDs wherever they sit,
/// keeps their free-list order, mints while every free ID is held,
/// and hands a freed ID out again on its own once the last naming
/// row retires.
#[test]
fn twin_reuse_skips_held_and_keeps_order() {
    let mut alloc = ViewIdAllocator::new();
    for id in [5, 6, 7] {
        assert!(alloc.retire_checked(ProcessViewId(id)).is_some());
    }
    alloc.refresh(BTreeSet::from([6]));
    assert_eq!(alloc.allocate(MAX_SCAN_PIDS).unwrap(), ProcessViewId(7));
    assert_eq!(alloc.allocate(MAX_SCAN_PIDS).unwrap(), ProcessViewId(5));
    assert_eq!(alloc.retired, vec![6], "the held ID waits on the free list");
    assert_eq!(
        alloc.allocate(MAX_SCAN_PIDS).unwrap(),
        ProcessViewId(0),
        "with every free ID held, allocation mints"
    );
    alloc.refresh(BTreeSet::new());
    assert_eq!(
        alloc.allocate(MAX_SCAN_PIDS).unwrap(),
        ProcessViewId(6),
        "the freed ID becomes available on its own"
    );
}

/// Generated edge case: the peek-then-handout token flow removes
/// exactly the handed ID and reports none when the list is empty.
#[test]
fn twin_peek_then_handout_removes_only_handed_id() {
    let mut alloc = ViewIdAllocator::new();
    assert!(alloc.retire_checked(ProcessViewId(5)).is_some());
    assert!(alloc.retire_checked(ProcessViewId(6)).is_some());
    let token = alloc.next_reusable().unwrap();
    assert_eq!(token.id(), 6);
    assert_eq!(alloc.retired, vec![5, 6], "the peek removes nothing");
    assert_eq!(alloc.reuse(token).unwrap(), ProcessViewId(6));
    assert_eq!(alloc.retired, vec![5]);
    let token = alloc.next_reusable().unwrap();
    assert_eq!(alloc.reuse(token).unwrap(), ProcessViewId(5));
    assert_eq!(alloc.next_reusable(), None);
}

/// The single-use contract, in release-shaped logic: two tokens for
/// one ID hand it out exactly once, and the loser is refused with
/// the exact typed reason instead of minting a second live view.
/// The retire-issued token is invalidated by the handout too.
#[test]
fn contract_reuse_refuses_second_token_for_same_id() {
    let mut alloc = ViewIdAllocator::new();
    let issued = alloc.retire_checked(ProcessViewId(5)).unwrap();
    let first = alloc.next_reusable().unwrap();
    let second = alloc.next_reusable().unwrap();
    assert_eq!(alloc.reuse(first).unwrap(), ProcessViewId(5));
    assert_eq!(
        alloc.reuse(second),
        Err(ReuseRefused::Absent { id: 5 }),
        "the peeked duplicate is refused"
    );
    assert_eq!(
        alloc.reuse(issued),
        Err(ReuseRefused::Absent { id: 5 }),
        "the retire-issued token is refused after the handout"
    );
    assert!(alloc.retired.is_empty());
}

/// The holdback contract, in release-shaped logic: a token peeked
/// while available is refused once a refresh holds its ID, the
/// refusal touches no set, and the other listed ID still hands out.
#[test]
fn contract_reuse_refuses_id_held_after_peek() {
    let mut alloc = ViewIdAllocator::new();
    assert!(alloc.retire_checked(ProcessViewId(5)).is_some());
    assert!(alloc.retire_checked(ProcessViewId(6)).is_some());
    let token = alloc.next_reusable().unwrap();
    assert_eq!(token.id(), 6);
    alloc.refresh(BTreeSet::from([6]));
    assert_eq!(
        alloc.reuse(token),
        Err(ReuseRefused::Held { id: 6 }),
        "the refresh-staled token is refused"
    );
    assert_eq!(alloc.retired, vec![5, 6], "a refusal removes nothing");
    assert_eq!(alloc.held, BTreeSet::from([6]));
    assert_eq!(
        alloc.allocate(MAX_SCAN_PIDS).unwrap(),
        ProcessViewId(5),
        "the other listed ID still hands out"
    );
}

/// The issuance contract: a fresh rowless retirement yields the one
/// token that hands the ID out, while duplicate and held
/// retirements list (or keep listed) the ID but yield no token.
#[test]
fn contract_retire_issues_only_immediately_reusable() {
    let mut alloc = ViewIdAllocator::new();
    let token = alloc.retire_checked(ProcessViewId(5)).unwrap();
    assert_eq!(alloc.reuse(token).unwrap(), ProcessViewId(5));
    assert!(alloc.retire_checked(ProcessViewId(6)).is_some());
    assert!(
        alloc.retire_checked(ProcessViewId(6)).is_none(),
        "a duplicate retirement yields no token"
    );
    alloc.refresh(BTreeSet::from([7]));
    assert!(
        alloc.retire_checked(ProcessViewId(7)).is_none(),
        "a held retirement yields no token"
    );
    assert_eq!(alloc.retired, vec![6, 7]);
    assert_eq!(alloc.held, BTreeSet::from([7]));
}

/// A duplicate retirement still applies the holdback verdict: an ID
/// listed while no row named it is held once a row names it again,
/// exactly like the old tail, whose dedup skips only the push.
#[test]
fn twin_duplicate_retire_reapplies_holdback_verdict() {
    let mut alloc = ViewIdAllocator::new();
    assert!(alloc.retire_checked(ProcessViewId(7)).is_some());
    assert_eq!(alloc.held_count(), 0);
    alloc.named.insert(7);
    assert!(
        alloc.retire_checked(ProcessViewId(7)).is_none(),
        "the duplicate retirement yields no token"
    );
    assert_eq!(
        alloc.retired,
        vec![7],
        "the duplicate retirement lists nothing twice"
    );
    assert_eq!(alloc.held_count(), 1, "the duplicate verdict holds the ID");
    assert_eq!(
        alloc.allocate(MAX_SCAN_PIDS).unwrap(),
        ProcessViewId(0),
        "allocation skips the newly held ID"
    );
}

/// The rowless path of `release_view_id`: with no committed rows no
/// verdict can hold anything, even when the named set carries a
/// stale entry — so the retirement is immediately reusable. Twin of
/// the rowless-engine phase.
#[test]
fn contract_rowless_retire_pushes_without_verdict() {
    let mut alloc = ViewIdAllocator::new();
    alloc.named.insert(7);
    let token = alloc.retire_rowless(ProcessViewId(7)).unwrap();
    assert_eq!(alloc.held_count(), 0, "no rows means no held IDs");
    assert_eq!(alloc.reuse(token).unwrap(), ProcessViewId(7));
    assert!(alloc.retire_rowless(ProcessViewId(8)).is_some());
    assert!(
        alloc.retire_rowless(ProcessViewId(8)).is_none(),
        "a duplicate rowless retirement yields no token"
    );
}

/// Generated edge case: at a zero ceiling every mint and retain
/// refuses, but a retired ID still recycles because the old pick
/// runs before the ceiling check.
#[test]
fn twin_zero_ceiling_refuses_mint_but_recycles() {
    let mut alloc = ViewIdAllocator::new();
    assert_eq!(
        alloc.allocate(0).unwrap_err().to_string(),
        "capture process-view capacity 0 is exhausted"
    );
    assert_eq!(
        alloc.retain(ProcessViewId(0), 0).unwrap_err().to_string(),
        "capture process-view capacity 0 is exhausted"
    );
    assert!(alloc.retire_checked(ProcessViewId(9)).is_some());
    assert_eq!(alloc.allocate(0).unwrap(), ProcessViewId(9));
}

/// Generated edge case: the retain floor only ever advances.
#[test]
fn twin_retain_never_moves_floor_backwards() {
    let mut alloc = ViewIdAllocator::new();
    alloc.retain(ProcessViewId(5), MAX_SCAN_PIDS).unwrap();
    assert_eq!(alloc.next, 6);
    alloc.retain(ProcessViewId(2), MAX_SCAN_PIDS).unwrap();
    assert_eq!(alloc.next, 6, "the floor only advances");
}

/// Generated edge case: the ceiling is exclusive — minting at one
/// below it succeeds once and the next admission refuses.
#[test]
fn twin_mint_boundary_is_exclusive() {
    let mut alloc = ViewIdAllocator::new();
    alloc.next = 3;
    assert_eq!(alloc.mint(4).unwrap(), ProcessViewId(3));
    assert_eq!(
        alloc.allocate(4).unwrap_err().to_string(),
        "capture process-view capacity 4 is exhausted"
    );
}

/// The ceiling lives entirely outside the allocator: the same
/// instance refuses, admits and retains under whatever cap the
/// caller passes at each call, so no stored copy can go stale when
/// discovery reassigns `--max-scan-pids` after construction.
#[test]
fn twin_ceiling_is_read_per_call_not_stored() {
    let mut alloc = ViewIdAllocator::new();
    alloc.next = 5;
    assert_eq!(
        alloc.allocate(4).unwrap_err().to_string(),
        "capture process-view capacity 4 is exhausted"
    );
    assert_eq!(alloc.next, 5, "a refused mint burns nothing");
    assert_eq!(alloc.allocate(6).unwrap(), ProcessViewId(5));
    assert_eq!(
        alloc.retain(ProcessViewId(9), 9).unwrap_err().to_string(),
        "capture process-view capacity 9 is exhausted"
    );
    alloc.retain(ProcessViewId(7), 10).unwrap();
    assert_eq!(alloc.next, 8);
    assert_eq!(alloc.allocate(10).unwrap(), ProcessViewId(8));
}
