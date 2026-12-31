//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/scan_pass.rs

/// Cache-victim liveness reclaims only on proof: a proved change
/// (a different start time, or no process holding the pid); an
/// unknown verdict sorts live.
#[test]
fn generation_liveness_reclaims_only_on_proof() {
    use crate::process::{EndProof, Life};
    assert!(super::generation_live_from(&Life::Runs));
    assert!(!super::generation_live_from(&Life::Ended(
        EndProof::for_test(1, false)
    )));
    assert!(
        super::generation_live_from(&Life::Unknown("refused".into())),
        "an unknown verdict proves nothing"
    );
}

use super::{
    BUDGET_STOP_DEMOTE_AFTER, ChargeOutcome, MemberOutcome, ResumeCursor, ScanPassOwner,
    demotion_gap_subject,
};
use crate::discovery::scan::{
    COLLECTION_STOP_REASON, CollectionWork, IO_CEILING_REASON, InventoryWindowLimits,
    SCAN_CLOCK_REASON, SCAN_DEADLINE_REASON, WORK_CEILING_REASON, WindowId,
};
use std::collections::{BTreeMap, BTreeSet};

fn detailed(work: u64, io: u64) -> ScanPassOwner {
    ScanPassOwner::detailed(work, io)
}

fn window_limits() -> InventoryWindowLimits {
    InventoryWindowLimits::new(1024, 100, 10, 100, 10).unwrap()
}

fn inventory_limits() -> crate::discovery::scan::InventoryDiscoveryLimits {
    crate::discovery::scan::InventoryDiscoveryLimits::new(
        64,
        window_limits(),
        crate::discovery::scan::InventoryRetainedLimits::new(10, 10, 10, 10, 10, 1024).unwrap(),
    )
    .unwrap()
}

fn refusing_collection() -> CollectionWork {
    CollectionWork::new(|_| false)
}

/// Decoded memory stays within examined memory: deep scans join
/// both tiers, maps-matches join examined only, and the events that
/// clear examined (cut-short, unattempted, reuse) clear decoded too.
/// A later maps-match keeps an earlier deep proof.
#[test]
fn decoded_stays_within_examined_and_clears_with_it() {
    let mut pass = detailed(100, 1024);
    let scanned = (7, Some(70));
    let matched = (8, Some(80));
    pass.cursor_mut().note_member_outcomes(&[
        (scanned, MemberOutcome::Decoded, 0),
        (matched, MemberOutcome::Examined, 0),
    ]);
    assert_eq!(
        pass.cursor().decoded_for_test(),
        BTreeSet::from([scanned]),
        "only deep scans join decoded memory"
    );
    assert!(
        pass.cursor()
            .examined_for_test()
            .is_superset(&pass.cursor().decoded_for_test()),
        "decoded stays within examined"
    );
    pass.cursor_mut()
        .note_member_outcomes(&[(scanned, MemberOutcome::Examined, 0)]);
    assert!(
        pass.cursor().decoded_for_test().contains(&scanned),
        "a later maps-match keeps the deep proof"
    );
    pass.cursor_mut()
        .note_member_outcomes(&[(scanned, MemberOutcome::CutShortOther, 0)]);
    assert!(
        !pass.cursor().decoded_for_test().contains(&scanned)
            && !pass.cursor().examined_for_test().contains(&scanned),
        "cut-short clears both tiers"
    );
    pass.cursor_mut().note_member_outcomes(&[
        (scanned, MemberOutcome::Decoded, 0),
        (matched, MemberOutcome::Unattempted, 0),
    ]);
    assert!(pass.cursor().decoded_for_test().contains(&scanned));
    assert!(!pass.cursor().examined_for_test().contains(&matched));
    let tiers = pass
        .cursor()
        .tiers_for_selection(|pid| if pid == 7 { Some(70) } else { None });
    assert_eq!(tiers.decoded, BTreeSet::from([7]));
    assert!(tiers.examined.contains(&7));
}

/// Only definitive proof (deep scan or maps-match) clears a
/// budget-stop demotion note; stalls leave it standing.
#[test]
fn only_proof_clears_a_demotion_note() {
    assert!(MemberOutcome::Decoded.clears_demotion());
    assert!(MemberOutcome::Examined.clears_demotion());
    assert!(!MemberOutcome::CutShortBudgetStop.clears_demotion());
    assert!(!MemberOutcome::CutShortOther.clears_demotion());
    assert!(!MemberOutcome::Unattempted.clears_demotion());
}

/// Owner 2 (admission refactor), renew/terminal table: every stop
/// on every scope either renews next pass with cursor resume or
/// stays put. A tripped nonzero work ceiling renews at `end_pass`
/// (fresh allowance, counted exhaustion) and the refused tail
/// retries first; clean passes accumulate spend; collection stops
/// and zero caps never admit; deadlines clear at their own batch
/// end and I/O stays capture-lifetime. N/A cells are
/// marked with their reason (a charge site only trips its own
/// stop; Inventory windows reject a zero cap at construction).
#[test]
fn admission_owner2_pass_budget_renews_and_resumes() {
    // Detailed work × tripped ceiling: renews with a fresh
    // allowance and a counted exhaustion; the cursor resumes.
    let mut pass = detailed(100, 1024);
    assert_eq!(pass.charge_work(100), ChargeOutcome::Admitted);
    assert_eq!(
        pass.charge_work(1),
        ChargeOutcome::Stopped {
            reason: WORK_CEILING_REASON,
            terminal: false,
        }
    );
    assert_eq!(pass.stopped_reason(), Some(WORK_CEILING_REASON));
    pass.cursor_mut().note_member_outcomes(&[
        ((1, Some(10)), MemberOutcome::Examined, 0),
        ((2, Some(20)), MemberOutcome::Examined, 0),
        ((3, Some(30)), MemberOutcome::CutShortBudgetStop, 0),
        ((4, Some(40)), MemberOutcome::CutShortBudgetStop, 0),
    ]);
    assert_eq!(pass.end_pass(), Some(WORK_CEILING_REASON));
    assert_eq!(pass.interval_exhaustions(), 1);
    assert_eq!(pass.stopped_reason(), None);
    assert_eq!(pass.charge_work(1), ChargeOutcome::Admitted);
    assert_eq!(
        pass.cursor().order_members(&[
            (1, Some(10)),
            (2, Some(20)),
            (3, Some(30)),
            (4, Some(40)),
            (5, Some(50))
        ]),
        vec![5, 3, 4, 1, 2],
        "never-attempted first, then cut-short retries, then examined"
    );
    // Detailed work × clean pass: spend accumulates (no trip, no
    // reset), so the lifetime anti-DoS bound holds until the
    // first trip; a heavy workload trips honestly again, one
    // counted gap per quantum.
    let mut pass = detailed(100, 1024);
    assert_eq!(pass.charge_work(90), ChargeOutcome::Admitted);
    assert_eq!(pass.end_pass(), None);
    assert_eq!(pass.interval_exhaustions(), 0);
    assert_eq!(
        pass.charge_work(50),
        ChargeOutcome::Stopped {
            reason: WORK_CEILING_REASON,
            terminal: false,
        },
        "the clean pass kept its spend"
    );
    assert_eq!(pass.end_pass(), Some(WORK_CEILING_REASON));
    assert_eq!(pass.interval_exhaustions(), 1);
    assert_eq!(pass.charge_work(100), ChargeOutcome::Admitted);
    assert_eq!(
        pass.charge_work(1),
        ChargeOutcome::Stopped {
            reason: WORK_CEILING_REASON,
            terminal: false,
        },
        "the fresh quantum trips honestly again"
    );
    assert_eq!(pass.end_pass(), Some(WORK_CEILING_REASON));
    assert_eq!(pass.interval_exhaustions(), 2);
    // A reported stop renews silently: its row already published.
    let mut pass = detailed(100, 1024);
    assert_eq!(
        pass.charge_work(101),
        ChargeOutcome::Stopped {
            reason: WORK_CEILING_REASON,
            terminal: false,
        }
    );
    assert_eq!(pass.take_scan_stop_reason(), Some(WORK_CEILING_REASON));
    assert_eq!(pass.end_pass(), None);
    assert_eq!(pass.interval_exhaustions(), 1);
    assert_eq!(pass.stopped_reason(), None);
    assert_eq!(pass.charge_work(1), ChargeOutcome::Admitted);

    // Detailed work × deadline: `end_pass` leaves time stops
    // alone; the batch end clears them via `set_deadline(None)`.
    let mut pass = detailed(100, 1024);
    pass.set_deadline(Some(1000));
    assert_eq!(pass.check_deadline(Some(1001)), Some(SCAN_DEADLINE_REASON));
    assert_eq!(pass.end_pass(), None);
    assert_eq!(pass.stopped_reason(), Some(SCAN_DEADLINE_REASON));
    pass.set_deadline(None);
    assert_eq!(pass.stopped_reason(), None);
    assert_eq!(pass.charge_work(1), ChargeOutcome::Admitted);

    // Detailed work × clock: same shape (an unreadable clock is
    // transient, but its latch still heals at the batch end).
    let mut pass = detailed(100, 1024);
    pass.set_deadline(Some(1000));
    assert_eq!(pass.check_deadline(None), Some(SCAN_CLOCK_REASON));
    assert_eq!(pass.end_pass(), None);
    assert_eq!(pass.stopped_reason(), Some(SCAN_CLOCK_REASON));
    pass.set_deadline(None);
    assert_eq!(pass.stopped_reason(), None);
    assert_eq!(pass.charge_work(1), ChargeOutcome::Admitted);

    // Detailed work × collection stop: terminal, kept across passes.
    let mut pass = detailed(100, 1024);
    pass.set_collection_work(refusing_collection());
    assert_eq!(
        pass.charge_work(1),
        ChargeOutcome::Stopped {
            reason: COLLECTION_STOP_REASON,
            terminal: true,
        }
    );
    assert_eq!(pass.end_pass(), None);
    assert_eq!(pass.stopped_reason(), Some(COLLECTION_STOP_REASON));
    assert_eq!(
        pass.charge_work(1),
        ChargeOutcome::Stopped {
            reason: COLLECTION_STOP_REASON,
            terminal: true,
        },
        "a collection stop never heals"
    );

    // Detailed work × zero cap: terminal, never admits.
    let mut pass = detailed(0, 1024);
    assert_eq!(
        pass.charge_work(1),
        ChargeOutcome::Stopped {
            reason: WORK_CEILING_REASON,
            terminal: true,
        }
    );
    assert_eq!(pass.end_pass(), None);
    assert_eq!(pass.stopped_reason(), Some(WORK_CEILING_REASON));
    assert_eq!(
        pass.charge_work(1),
        ChargeOutcome::Stopped {
            reason: WORK_CEILING_REASON,
            terminal: true,
        },
        "a zero cap re-trips every pass without progress"
    );

    // Detailed work × I/O ceiling: N/A (work charging never trips
    // the I/O allowance; the I/O site owns that stop below).

    // Detailed I/O × I/O ceiling: renews silently. The per-pass
    // allowance resets and the latch clears (L1-5 ends: no
    // capture-lifetime terminal I/O stop); the renewal files no
    // interval row because every I/O trip already surfaces via
    // its member take-rows each pass.
    let mut pass = detailed(100, 64);
    assert_eq!(pass.charge_io(64), ChargeOutcome::Admitted);
    assert_eq!(
        pass.charge_io(1),
        ChargeOutcome::Stopped {
            reason: IO_CEILING_REASON,
            terminal: false,
        }
    );
    assert_eq!(pass.end_pass(), None);
    assert_eq!(pass.stopped_reason(), None);
    assert_eq!(pass.charge_io(64), ChargeOutcome::Admitted);
    // The lifetime total keeps counting for headroom reporting
    // (refused attempts record nothing).
    assert_eq!(pass.attempted_io_bytes(), 128);

    // Detailed I/O × collection stop: terminal.
    let mut pass = detailed(100, 64);
    pass.set_collection_work(refusing_collection());
    assert_eq!(
        pass.charge_io(1),
        ChargeOutcome::Stopped {
            reason: COLLECTION_STOP_REASON,
            terminal: true,
        }
    );
    assert_eq!(pass.end_pass(), None);

    // Detailed I/O × zero cap: terminal.
    let mut pass = detailed(100, 0);
    assert_eq!(
        pass.charge_io(1),
        ChargeOutcome::Stopped {
            reason: IO_CEILING_REASON,
            terminal: true,
        }
    );
    assert_eq!(pass.end_pass(), None);
    assert_eq!(pass.stopped_reason(), Some(IO_CEILING_REASON));

    // Detailed I/O × work/deadline/clock: N/A (the I/O allowance
    // never trips work or time stops).

    // Inventory window × work ceiling (control: windows already
    // renew; the owner preserves that behavior exactly).
    let mut pass = ScanPassOwner::inventory(inventory_limits());
    let window = pass
        .begin_window_with_limits(WindowId::new(1), window_limits(), 1000)
        .unwrap();
    let scan = pass.checkpoint(window.clone()).unwrap();
    for _ in 0..10 {
        assert_eq!(pass.charge_work(10), ChargeOutcome::Admitted);
    }
    assert_eq!(
        pass.charge_work(1),
        ChargeOutcome::Stopped {
            reason: WORK_CEILING_REASON,
            terminal: false,
        }
    );
    // End-of-pass with an active window is a no-op safeguard:
    // windows own their own renewal.
    assert_eq!(pass.end_pass(), None);
    assert_eq!(pass.stopped_reason(), Some(WORK_CEILING_REASON));
    pass.finish_scan(scan).unwrap();
    pass.finish_window(window).unwrap();
    let window = pass
        .begin_window_with_limits(WindowId::new(2), window_limits(), 2000)
        .unwrap();
    let scan = pass.checkpoint(window.clone()).unwrap();
    assert_eq!(pass.charge_work(1), ChargeOutcome::Admitted);
    pass.finish_scan(scan).unwrap();
    pass.finish_window(window).unwrap();

    // Inventory window × I/O ceiling (control, same shape).
    let mut pass = ScanPassOwner::inventory(inventory_limits());
    let window = pass
        .begin_window_with_limits(WindowId::new(1), window_limits(), 1000)
        .unwrap();
    let scan = pass.checkpoint(window.clone()).unwrap();
    assert_eq!(pass.charge_io(1024), ChargeOutcome::Admitted);
    assert_eq!(
        pass.charge_io(1),
        ChargeOutcome::Stopped {
            reason: IO_CEILING_REASON,
            terminal: false,
        }
    );
    pass.finish_scan(scan).unwrap();
    pass.finish_window(window).unwrap();
    let window = pass
        .begin_window_with_limits(WindowId::new(2), window_limits(), 2000)
        .unwrap();
    let scan = pass.checkpoint(window.clone()).unwrap();
    assert_eq!(pass.charge_io(1), ChargeOutcome::Admitted);
    pass.finish_scan(scan).unwrap();
    pass.finish_window(window).unwrap();

    // Inventory × zero cap: N/A (the window constructor rejects
    // a zero limit, so the shape is unrepresentable).
    assert!(InventoryWindowLimits::new(0, 100, 10, 100, 10).is_err());
    assert!(InventoryWindowLimits::new(1024, 0, 10, 100, 10).is_err());

    // Inventory × deadline/clock/collection: covered by
    // construction (the stop latch and renewal are shared with
    // the Detailed legs above; windows clear them at the same
    // boundaries as today).

    // Cgroup inventory × collection stop: the shared hook stops
    // terminally through the same owner.
    let mut pass = detailed(100, 1024);
    pass.set_collection_work(refusing_collection());
    assert_eq!(
        pass.charge_work(1),
        ChargeOutcome::Stopped {
            reason: COLLECTION_STOP_REASON,
            terminal: true,
        }
    );
    assert_eq!(pass.end_pass(), None);
    assert_eq!(
        pass.charge_io(1),
        ChargeOutcome::Stopped {
            reason: COLLECTION_STOP_REASON,
            terminal: true,
        },
        "the shared stop fences every scope it guards"
    );
}

/// Owner 2c table: whole-file hashing carries its charged offset
/// across passes, so a file larger than one window resumes instead
/// of restarting at offset 0 forever (L3-2). Fresh files start at
/// 0; noted progress extends (monotone: out-of-order notes never
/// move the offset back); completion drops the entry; a changed
/// file (new pin, hence a new key) misses and restarts; past the
/// cap the stalest entry evicts. The read split partitions every
/// request into already-charged prefix (re-read free) and suffix
/// (charged): pure prefix, straddle, pure suffix, exact boundary.
#[test]
fn admission_owner2c_hash_resume_carries_offsets() {
    use crate::discovery::scan::InspectedFileKey;
    use scopekit_procfs::maps::Device;
    fn key_for(pin_ctime: (i64, i64), inode: u64) -> InspectedFileKey {
        let file = tempfile::NamedTempFile::new().unwrap();
        let (ino, size, _) = scopekit_identity::file::change::pin_of(file.as_file())
            .unwrap()
            .parts();
        let pin = scopekit_identity::file::change::Pin::from_parts(ino, size, pin_ctime);
        InspectedFileKey {
            device: Device { major: 0, minor: 1 },
            inode,
            stamp: scopekit_identity::Stamp::joined(7, pin, None),
        }
    }
    let mut pass = detailed(u64::MAX, u64::MAX);
    let key = key_for((100, 0), 11);
    assert_eq!(pass.hash_resume_offset(&key), 0);
    pass.note_hash_resume(key, 100);
    assert_eq!(pass.hash_resume_offset(&key), 100);
    pass.note_hash_resume(key, 250);
    assert_eq!(pass.hash_resume_offset(&key), 250);
    pass.note_hash_resume(key, 200);
    assert_eq!(
        pass.hash_resume_offset(&key),
        250,
        "out-of-order notes never move the offset back"
    );
    pass.drop_hash_resume(&key);
    assert_eq!(pass.hash_resume_offset(&key), 0);
    // A changed file carries a new pin, hence a new key: miss.
    let changed = key_for((101, 0), 11);
    assert_ne!(key.stamp, changed.stamp);
    pass.note_hash_resume(key, 100);
    assert_eq!(pass.hash_resume_offset(&changed), 0);
    // Past the cap the stalest entry evicts (bounded memory).
    let mut pass = detailed(u64::MAX, u64::MAX);
    let first = key_for((1, 0), 1);
    pass.note_hash_resume(first, 10);
    let mut last = first;
    for index in 2..=(super::HASH_RESUME_CAP as u64 + 1) {
        last = key_for((index as i64, 0), index);
        pass.note_hash_resume(last, 10);
    }
    assert_eq!(
        pass.hash_resume_offset(&first),
        0,
        "the stalest entry evicted past the cap"
    );
    assert_eq!(pass.hash_resume_offset(&last), 10);
    // The read split: (prefix free, suffix charged).
    assert_eq!(ScanPassOwner::hash_read_split(100, 0, 1000), (100, 900));
    assert_eq!(ScanPassOwner::hash_read_split(100, 100, 500), (0, 500));
    assert_eq!(ScanPassOwner::hash_read_split(100, 50, 30), (30, 0));
    assert_eq!(
        ScanPassOwner::hash_read_split(100, 50, 100),
        (50, 50),
        "a straddling request splits at the consumed edge"
    );
    assert_eq!(ScanPassOwner::hash_read_split(0, 0, 10), (0, 10));
    assert_eq!(
        ScanPassOwner::hash_read_split(50, 200, 40),
        (0, 40),
        "a request past the offset charges whole"
    );
}

/// Adopted bug-1 ordering twin, re-cut onto the cursor: under-cap
/// members the last applied pass did not examine scan before
/// re-scanned incumbents (ascending within each tier). Empty
/// cursor stays plain ascending.
#[test]
fn owner2_cursor_orders_never_attempted_first() {
    let mut pass = detailed(u64::MAX, u64::MAX);
    pass.cursor_mut().note_member_outcomes(&[
        ((10, Some(1)), MemberOutcome::Examined, 0),
        ((20, Some(2)), MemberOutcome::Examined, 0),
    ]);
    assert_eq!(
        pass.cursor()
            .order_members(&[(30, None), (10, Some(1)), (40, None), (20, Some(2))]),
        vec![30, 40, 10, 20]
    );
    let fresh = detailed(u64::MAX, u64::MAX);
    assert_eq!(
        fresh.cursor().order_members(&[(30, None), (10, None)]),
        vec![10, 30]
    );
    assert_eq!(
        pass.cursor().order_members(&[(10, Some(1)), (20, Some(2))]),
        vec![10, 20]
    );
}

/// Adopted bug-1 cut-short twin, re-cut onto the cursor: a
/// deep-scanned member whose own scan a truncating gap cut short
/// stays fresh for a retry instead of joining examined memory. A
/// gap-free scan still joins.
#[test]
fn owner2_cursor_keeps_cut_short_members_fresh_for_retry() {
    let mut pass = detailed(u64::MAX, u64::MAX);
    pass.cursor_mut().note_member_outcomes(&[
        ((11, Some(110)), MemberOutcome::CutShortBudgetStop, 0),
        ((12, Some(120)), MemberOutcome::Examined, 0),
    ]);
    assert_eq!(
        pass.cursor().examined_for_test(),
        [(12, Some(120))].into_iter().collect()
    );
    assert_eq!(
        pass.cursor()
            .order_members(&[(11, Some(110)), (12, Some(120)), (13, Some(130))]),
        vec![13, 11, 12],
        "the cut-short member retries right after the newcomer"
    );
}

/// Adopted bug-1 L3-2 twin, re-cut onto the cursor: a member cut
/// short every pass keeps fresh retry priority for
/// `BUDGET_STOP_DEMOTE_AFTER` passes, then scans after
/// never-scanned members until one of its scans completes. It
/// never joins examined memory while stuck.
#[test]
fn owner2_cursor_demotes_member_cut_short_every_pass_behind_newcomers() {
    let mut pass = detailed(u64::MAX, u64::MAX);
    let stuck = (11, None);
    for streak in 1..BUDGET_STOP_DEMOTE_AFTER {
        let demoted = pass.cursor_mut().note_member_outcomes(&[(
            stuck,
            MemberOutcome::CutShortBudgetStop,
            0,
        )]);
        assert!(demoted.is_empty(), "pass {streak} still retries first");
        assert!(
            !pass.cursor().examined_for_test().contains(&stuck),
            "pass {streak}: the retrying member still counts as fresh"
        );
    }
    let demoted =
        pass.cursor_mut()
            .note_member_outcomes(&[(stuck, MemberOutcome::CutShortBudgetStop, 0)]);
    assert_eq!(
        demoted,
        vec![stuck],
        "past the bound the stuck member yields"
    );
    assert!(
        !pass.cursor().examined_for_test().contains(&stuck),
        "the demoted member never joins examined memory"
    );
    assert_eq!(
        pass.cursor().order_members(&[stuck, (12, None)]),
        vec![12, 11],
        "past the bound the stuck member scans after never-scanned pids"
    );
    // A gap-free scan completes it: the streak clears and the
    // member joins examined memory genuinely.
    pass.cursor_mut()
        .note_member_outcomes(&[(stuck, MemberOutcome::Examined, 0)]);
    assert!(
        pass.cursor().streaks_for_test().is_empty(),
        "completing clears the streak"
    );
    assert!(pass.cursor().examined_for_test().contains(&stuck));
}

/// Adopted bug-1 demote-gap twin, re-cut onto the cursor: the
/// stuck member yields exactly one bounded named gap — never a
/// row per pass — and completing keeps the episode's history.
#[test]
fn owner2_cursor_demoted_member_files_one_bounded_gap_until_it_completes() {
    let mut pass = detailed(u64::MAX, u64::MAX);
    let stuck = (11, None);
    let mut crossings = 0;
    for _ in 0..BUDGET_STOP_DEMOTE_AFTER {
        crossings += pass
            .cursor_mut()
            .note_member_outcomes(&[(stuck, MemberOutcome::CutShortBudgetStop, 0)])
            .len();
    }
    assert_eq!(crossings, 1, "one named gap for the stuck member");
    assert_eq!(
        demotion_gap_subject(),
        "member scan budget-stopped 3 passes without completing"
    );
    // Still stuck two passes later: no second row.
    for _ in 0..2 {
        crossings += pass
            .cursor_mut()
            .note_member_outcomes(&[(stuck, MemberOutcome::CutShortBudgetStop, 0)])
            .len();
    }
    assert_eq!(crossings, 1, "no per-pass flood while stuck");
}

/// Adopted bug-1 streak-reuse twin, re-cut onto the cursor: pid
/// reuse starts a fresh streak — a recycled pid never inherits
/// the old incarnation's demotion.
#[test]
fn owner2_cursor_streak_restarts_on_pid_reuse() {
    let mut pass = detailed(u64::MAX, u64::MAX);
    for _ in 0..BUDGET_STOP_DEMOTE_AFTER {
        pass.cursor_mut().note_member_outcomes(&[(
            (11, Some(100)),
            MemberOutcome::CutShortBudgetStop,
            0,
        )]);
    }
    assert_eq!(
        pass.cursor().order_members(&[(11, Some(100)), (12, None)]),
        vec![12, 11],
        "the old incarnation is demoted"
    );
    // The pid is recycled with a new start-time: fresh streak.
    let demoted = pass.cursor_mut().note_member_outcomes(&[(
        (11, Some(200)),
        MemberOutcome::CutShortBudgetStop,
        0,
    )]);
    assert!(demoted.is_empty(), "the new incarnation starts unstuck");
    assert_eq!(
        pass.cursor().streaks_for_test().get(&(11, Some(200))),
        Some(&1),
        "the recycled pid accrues its own streak from one"
    );
    assert_eq!(
        pass.cursor().order_members(&[(11, Some(200)), (12, None)]),
        vec![12, 11],
        "the recycled pid retries after the newcomer, never demoted"
    );
}

/// Adopted bug-1 budget-only twin, re-cut onto the cursor: only a
/// budget stop accrues toward demotion. Other truncations keep
/// ordinary fresh retry priority without accruing, while unattempted
/// members stay never-attempted (ahead of retried members), so a
/// deferred tail retries before a retried prefix and no refused
/// prefix can camp at the head.
#[test]
fn owner2_cursor_demotion_counts_only_budget_stops() {
    let mut pass = detailed(u64::MAX, u64::MAX);
    for _ in 0..BUDGET_STOP_DEMOTE_AFTER {
        let demoted = pass.cursor_mut().note_member_outcomes(&[
            ((21, Some(210)), MemberOutcome::CutShortOther, 0),
            ((22, Some(220)), MemberOutcome::Unattempted, 0),
        ]);
        assert!(demoted.is_empty(), "non-budget outcomes never accrue");
    }
    assert!(pass.cursor().streaks_for_test().is_empty());
    assert_eq!(
        pass.cursor()
            .order_members(&[(21, Some(210)), (22, Some(220)), (23, None)]),
        vec![22, 23, 21],
        "unattempted members stay never-attempted, ahead of retried members"
    );
    // A budget stop does accrue.
    pass.cursor_mut().note_member_outcomes(&[(
        (21, Some(210)),
        MemberOutcome::CutShortBudgetStop,
        0,
    )]);
    assert_eq!(
        pass.cursor().streaks_for_test().get(&(21, Some(210))),
        Some(&1)
    );
}

/// The demotion bound is exactly three: the adopted live-proof
/// constant, shared by the cursor and the gap sentence.
#[test]
fn owner2_cursor_demotion_bound_is_three() {
    assert_eq!(BUDGET_STOP_DEMOTE_AFTER, 3);
    assert!(demotion_gap_subject().contains('3'));
}

/// Fair-share ordering: within the retry tier the least-spent member
/// scans first, so a low-pid refused prefix that already spent its
/// turns cannot camp at the head ahead of a high-pid tail that spent
/// little. Never-attempted members still precede all retries.
#[test]
fn owner2_cursor_orders_retry_tier_by_least_spent_first() {
    let mut pass = detailed(u64::MAX, u64::MAX);
    pass.cursor_mut().note_member_outcomes(&[
        ((10, Some(100)), MemberOutcome::CutShortOther, 5000),
        ((500, Some(5000)), MemberOutcome::CutShortOther, 100),
    ]);
    assert_eq!(
        pass.cursor()
            .order_members(&[(10, Some(100)), (500, Some(5000)), (501, Some(5010))]),
        vec![501, 500, 10],
        "the least-spent retry scans first, regardless of pid"
    );
}

/// Cursor debug output never renders the executable bytes it uses
/// only as an identity discriminator.
#[test]
fn decode_cursor_key_debug_redacts_exec_bytes() {
    use crate::discovery::scan::InspectedFileKey;
    use scopekit_procfs::maps::Device;
    let file = tempfile::NamedTempFile::new().unwrap();
    let pin = scopekit_identity::file::change::pin_of(file.as_file()).unwrap();
    let secret = b"/private/secret-image";
    let key = super::DecodeCursorKey {
        pid: 7,
        start_time: 70,
        file: InspectedFileKey {
            device: Device { major: 8, minor: 1 },
            inode: 11,
            stamp: scopekit_identity::Stamp::joined(7, pin, None),
        },
        exec: Some(secret.to_vec()),
    };
    let rendered = format!("{key:?}");
    assert!(rendered.contains("<redacted>"), "{rendered}");
    assert!(
        !rendered.contains(&format!("{secret:?}")),
        "the raw byte vector must not render: {rendered}"
    );
    assert!(
        !rendered.contains("47, 112"),
        "even the byte values must not render: {rendered}"
    );
}

/// Start-time projection memoizes one `/proc` read per distinct
/// task even when cursor bookkeeping records that task in every
/// tier, and publishes the exact count for the caller to charge.
#[test]
fn owner2_cursor_selection_reads_each_task_start_once() {
    let mut pass = detailed(u64::MAX, u64::MAX);
    for pid in 0..10_000u32 {
        let task = (pid, Some(u64::from(pid) + 1));
        let cursor = pass.cursor_mut();
        cursor.examined.insert(task);
        cursor.fresh.insert(task);
        cursor.streaks.insert(task, BUDGET_STOP_DEMOTE_AFTER);
        cursor.own_spend.insert(task, 1);
    }
    let calls = std::cell::Cell::new(0u64);
    let tiers = pass.cursor().tiers_for_selection(|pid| {
        calls.set(calls.get() + 1);
        Some(u64::from(pid) + 1)
    });
    assert_eq!(calls.get(), 10_000);
    assert_eq!(tiers.identity_checks, 10_000);
}

/// Pruning drops departed pids from every cursor tier while live
/// members keep their exact tier and spend state.
#[test]
fn owner2_cursor_prune_to_live_drops_departed_members_everywhere() {
    let mut pass = detailed(u64::MAX, u64::MAX);
    pass.cursor_mut().note_member_outcomes(&[
        ((10, Some(100)), MemberOutcome::Examined, 500),
        ((11, Some(110)), MemberOutcome::CutShortBudgetStop, 100),
        ((12, Some(120)), MemberOutcome::Examined, 700),
        ((13, Some(130)), MemberOutcome::CutShortOther, 50),
    ]);
    pass.cursor_mut().prune_to_live(&BTreeSet::from([10, 11]));
    assert_eq!(
        pass.cursor().examined_for_test(),
        BTreeSet::from([(10, Some(100))])
    );
    assert_eq!(
        pass.cursor().fresh_for_test(),
        BTreeSet::from([(11, Some(110))])
    );
    assert_eq!(
        pass.cursor().streaks_for_test(),
        BTreeMap::from([((11, Some(110)), 1)])
    );
    assert_eq!(
        pass.cursor().own_spend_for_test(),
        BTreeMap::from([((10, Some(100)), 500), ((11, Some(110)), 100)])
    );
}

/// Restoration (controller ruling 18:58, D): pruning drops a
/// departed member from every tier, a demoted budget-stop streak
/// included, while each live member keeps its exact row.
#[test]
fn cursor_prune_to_live_drops_departed_pids_from_every_tier() {
    let mut cursor = super::ResumeCursor::default();
    let live_examined = (11u32, Some(110u64));
    let gone_examined = (12u32, Some(120u64));
    let live_retry = (13u32, Some(130u64));
    let gone_retry = (14u32, Some(140u64));
    let live_streak = (15u32, Some(150u64));
    let gone_streak = (16u32, Some(160u64));
    cursor.note_member_outcomes(&[
        (live_examined, MemberOutcome::Examined, 7),
        (gone_examined, MemberOutcome::Examined, 8),
        (live_retry, MemberOutcome::CutShortOther, 9),
        (gone_retry, MemberOutcome::CutShortOther, 10),
    ]);
    for _ in 0..BUDGET_STOP_DEMOTE_AFTER {
        cursor.note_member_outcomes(&[
            (live_streak, MemberOutcome::CutShortBudgetStop, 1),
            (gone_streak, MemberOutcome::CutShortBudgetStop, 1),
        ]);
    }
    assert_eq!(
        cursor.examined_for_test(),
        BTreeSet::from([live_examined, gone_examined])
    );
    assert_eq!(cursor.fresh, BTreeSet::from([live_retry, gone_retry]));
    assert_eq!(cursor.streaks_for_test().len(), 2);
    assert_eq!(cursor.own_spend_for_test().len(), 6);
    cursor.prune_to_live(&BTreeSet::from([11u32, 13, 15]));
    assert_eq!(cursor.examined_for_test(), BTreeSet::from([live_examined]));
    assert_eq!(cursor.fresh, BTreeSet::from([live_retry]));
    assert_eq!(
        cursor.streaks_for_test(),
        BTreeMap::from([(live_streak, BUDGET_STOP_DEMOTE_AFTER)])
    );
    assert_eq!(
        cursor.own_spend_for_test(),
        BTreeMap::from([
            (live_examined, 7),
            (live_retry, 9),
            (live_streak, u64::from(BUDGET_STOP_DEMOTE_AFTER)),
        ])
    );
}

/// Own-spend accumulation: per-member spend totals across passes,
/// pruned to live pids and cleared on pid reuse, so fair-share
/// ordering reflects what each incarnation actually spent.
#[test]
fn owner2_cursor_accumulates_own_spend_and_clears_on_reuse() {
    let mut pass = detailed(u64::MAX, u64::MAX);
    pass.cursor_mut().note_member_outcomes(&[
        ((10, Some(100)), MemberOutcome::CutShortOther, 5000),
        ((11, Some(110)), MemberOutcome::CutShortOther, 100),
    ]);
    assert_eq!(
        pass.cursor().own_spend_for_test().get(&(10, Some(100))),
        Some(&5000)
    );
    pass.cursor_mut().note_member_outcomes(&[(
        (10, Some(100)),
        MemberOutcome::CutShortOther,
        3000,
    )]);
    assert_eq!(
        pass.cursor().own_spend_for_test().get(&(10, Some(100))),
        Some(&8000),
        "spend accumulates across passes"
    );
    pass.cursor_mut()
        .note_member_outcomes(&[((10, Some(200)), MemberOutcome::CutShortOther, 50)]);
    assert_eq!(
        pass.cursor().own_spend_for_test().get(&(10, Some(200))),
        Some(&50),
        "a recycled pid starts fresh"
    );
    assert!(
        !pass
            .cursor()
            .own_spend_for_test()
            .contains_key(&(10, Some(100))),
        "the old incarnation's spend never transfers"
    );
}

/// A process that waits longer than a round goes first only while no pass
/// ever scanned it.
#[test]
fn only_a_process_never_scanned_becomes_overdue() {
    let mut cursor = ResumeCursor::default();
    let (scanned, never, other) = ((1, Some(10)), (2, Some(20)), (3, Some(30)));
    cursor.note_member_outcomes(&[(scanned, MemberOutcome::Decoded, 1)]);
    for _ in 0..6 {
        cursor.note_member_outcomes(&[
            (scanned, MemberOutcome::Unattempted, 0),
            (never, MemberOutcome::Unattempted, 0),
            (other, MemberOutcome::Decoded, 1),
        ]);
    }
    let tiers = cursor.tiers_for_selection(|pid| Some(u64::from(pid) * 10));
    assert_eq!(tiers.overdue.keys().copied().collect::<Vec<_>>(), [2]);
}

/// The next round of a cgroup begins once each listed process had its turn,
/// and only then.
#[test]
fn a_round_ends_when_each_listed_process_had_its_turn() {
    let mut cursor = ResumeCursor::default();
    let listed = BTreeSet::from([1, 2]);
    cursor.note_turns([(1, Some(10))]);
    assert!(!cursor.new_round_when_done(&listed));
    assert!(cursor.had_turn(&(1, Some(10))) && cursor.had_turn(&(1, None)));
    assert!(
        !cursor.had_turn(&(1, Some(11))),
        "another process with that pid"
    );
    cursor.note_turns([(2, None)]);
    assert!(cursor.new_round_when_done(&listed));
    assert!(!cursor.had_turn(&(1, Some(10))) && !cursor.had_turn(&(2, None)));
}
