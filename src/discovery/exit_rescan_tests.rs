//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use super::*;
use scopekit_procfs::maps::Device;

fn key(ino: u64) -> ObjectKey {
    ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: ino,
    }
}

fn record(pid: u32, admitted_ns: u64, proven: bool, mapped: Option<Vec<ObjectKey>>) -> ExitRescan {
    ExitRescan::new(
        ProcessViewId::for_test(pid),
        pid,
        admitted_ns,
        Some(77),
        proven,
        mapped,
    )
}

fn tally(pid: u32, hook_ts_ns: u64, calls: Option<u64>) -> ExitCallTally {
    ExitCallTally {
        pid,
        hook_ts_ns,
        calls,
        late: false,
    }
}

fn late(pid: u32, hook_ts_ns: u64) -> ExitCallTally {
    ExitCallTally {
        pid,
        hook_ts_ns,
        calls: Some(1),
        late: true,
    }
}

/// Rule 3: a proven exit with zero captured calls and every listed
/// provider file attached owes nothing; flipping any one of the three
/// conditions owes a record.
#[test]
fn only_a_proven_zero_call_fully_covered_exit_is_silent() {
    let covers = |k: &ObjectKey| *k == key(1);
    let mut silent = ExitRescanLedger::default();
    assert!(silent.hold(record(10, 100, true, Some(vec![key(1)]))));
    silent.note_tallies([tally(10, 200, Some(0))]);
    silent.settle_coverage(covers, true);
    assert!(silent.records()[0].silent());
    assert!(silent.owed().is_empty());
    assert!(!silent.latches());

    // No provider mapping at all is covered too.
    let mut none_mapped = ExitRescanLedger::default();
    none_mapped.hold(record(11, 100, true, Some(Vec::new())));
    none_mapped.note_tallies([tally(11, 200, Some(0))]);
    none_mapped.settle_coverage(covers, true);
    assert!(none_mapped.owed().is_empty());

    // K > 0: owed, with the exact count.
    let mut called = ExitRescanLedger::default();
    called.hold(record(12, 100, true, Some(vec![key(1)])));
    called.note_tallies([tally(12, 200, Some(5))]);
    called.settle_coverage(covers, true);
    let owed = called.owed();
    assert_eq!(owed.len(), 1);
    assert_eq!(owed[0].subject, "/proc/12/mem");
    assert_eq!(
        owed[0].reason,
        "memory re-scan failed while it exited; 5 captured calls"
    );

    // K == 0 but a provider file with no attached table: owed.
    let mut unscanned = ExitRescanLedger::default();
    unscanned.hold(record(13, 100, true, Some(vec![key(1), key(2)])));
    unscanned.note_tallies([tally(13, 200, Some(0))]);
    unscanned.settle_coverage(covers, true);
    assert_eq!(
        unscanned.owed()[0].reason,
        "memory re-scan failed while it exited; 0 captured calls; a provider mapping it held was not scanned"
    );

    // An unknown listing is never covered.
    let mut unlisted = ExitRescanLedger::default();
    unlisted.hold(record(14, 100, true, None));
    unlisted.note_tallies([tally(14, 200, Some(0))]);
    unlisted.settle_coverage(|_| true, true);
    assert_eq!(unlisted.records()[0].covered, Some(false));
    assert_eq!(unlisted.owed().len(), 1);

    // Unsettled coverage is not silent either.
    let mut unsettled = ExitRescanLedger::default();
    unsettled.hold(record(15, 100, true, Some(Vec::new())));
    unsettled.note_tallies([tally(15, 200, Some(0))]);
    assert_eq!(unsettled.owed().len(), 1);

    // Not yet proven exited, zero calls, fully covered: still owed.
    let mut pending = ExitRescanLedger::default();
    pending.hold(record(16, 100, false, Some(Vec::new())));
    pending.note_tallies([tally(16, 200, Some(0))]);
    pending.settle_coverage(covers, true);
    assert!(!pending.records()[0].silent());
    assert_eq!(pending.owed().len(), 1);
    assert_eq!(pending.owed()[0].reason, EXIT_RESCAN_UNPROVEN_REASON);
}

/// An unknown or still-awaited count is never silent.
#[test]
fn unknown_and_awaited_counts_stay_owed() {
    let mut unknown = ExitRescanLedger::default();
    unknown.hold(record(20, 100, true, Some(Vec::new())));
    unknown.note_tallies([tally(20, 200, None)]);
    unknown.settle_coverage(|_| true, true);
    assert_eq!(unknown.records()[0].calls, ExitCalls::Unknown);
    assert_eq!(
        unknown.owed()[0].reason,
        "memory re-scan failed while it exited; captured call count unknown"
    );

    let mut awaited = ExitRescanLedger::default();
    awaited.hold(record(21, 100, true, Some(Vec::new())));
    awaited.settle_coverage(|_| true, true);
    assert_eq!(awaited.records()[0].calls, ExitCalls::Awaiting);
    assert_eq!(awaited.owed().len(), 1);
}

/// The count binds to the record's own process: the earliest exit of
/// its pid at or after the view's admission. A predecessor's earlier
/// exit and a successor's later one never bind, in either arrival order.
#[test]
fn tallies_bind_to_the_first_exit_after_admission() {
    let mut ledger = ExitRescanLedger::default();
    ledger.note_tallies([tally(30, 50, Some(9))]);
    ledger.hold(record(30, 100, true, Some(Vec::new())));
    assert_eq!(ledger.records()[0].calls, ExitCalls::Awaiting);
    ledger.note_tallies([tally(30, 400, Some(7)), tally(30, 300, Some(2))]);
    assert_eq!(ledger.records()[0].calls, ExitCalls::Known(2));
    assert_eq!(ledger.records()[0].exit_hook_ns, Some(300));
    // A record filed after its tally arrived binds from the held tallies.
    let mut late_record = ExitRescanLedger::default();
    late_record.note_tallies([tally(31, 300, Some(4)), tally(32, 300, Some(8))]);
    late_record.hold(record(31, 100, true, Some(Vec::new())));
    assert_eq!(late_record.records()[0].calls, ExitCalls::Known(4));
}

/// A late CALL on an already-retired exit adds to the bound count
/// exactly once, whether it arrives with the base tally or after it.
#[test]
fn late_calls_add_to_the_bound_exit_once() {
    let mut ledger = ExitRescanLedger::default();
    ledger.hold(record(40, 100, true, Some(Vec::new())));
    ledger.note_tallies([tally(40, 200, Some(3)), late(40, 200)]);
    assert_eq!(ledger.records()[0].calls, ExitCalls::Known(4));
    ledger.note_tallies([late(40, 200), late(40, 999)]);
    assert_eq!(ledger.records()[0].calls, ExitCalls::Known(5));
    ledger.note_tallies([]);
    assert_eq!(ledger.records()[0].calls, ExitCalls::Known(5));
}

/// A pending record latches until the view's retirement decides it:
/// proven clears the latch, unproven keeps it. Another view or pid
/// never decides it.
#[test]
fn pending_records_latch_until_retirement_decides() {
    let mut ledger = ExitRescanLedger::default();
    ledger.hold(record(50, 100, false, Some(Vec::new())));
    assert!(ledger.latches());
    assert_eq!(
        ledger.owed()[0].reason,
        "memory re-scan failed and the process was not proven exited"
    );
    ledger.settle_retired(ProcessViewId::for_test(51), 50, Some(77), true);
    ledger.settle_retired(ProcessViewId::for_test(50), 51, Some(77), true);
    ledger.settle_retired(ProcessViewId::for_test(50), 50, Some(78), true);
    assert!(
        ledger.latches(),
        "another generation of the pid never decides it"
    );
    ledger.settle_retired(ProcessViewId::for_test(50), 50, Some(77), true);
    assert!(!ledger.latches());
    assert_eq!(ledger.records()[0].proof, ExitProof::Proven);

    // A released view id never decides it: the id may name another
    // process now; capture end decides by pid and start time.
    let mut released = ExitRescanLedger::default();
    released.hold(record(53, 100, false, Some(Vec::new())));
    released.release_view(ProcessViewId::for_test(53));
    released.settle_retired(ProcessViewId::for_test(53), 53, Some(77), true);
    assert_eq!(released.records()[0].proof, ExitProof::Pending);
    assert!(released.records()[0].view_released);

    let mut departed = ExitRescanLedger::default();
    departed.hold(record(52, 100, false, Some(Vec::new())));
    departed.settle_retired(ProcessViewId::for_test(52), 52, Some(77), false);
    assert_eq!(departed.records()[0].proof, ExitProof::Unproven);
    assert!(departed.latches());
}

/// A repeat failure of the same view merges (a proof upgrades it, the
/// listings union); the full ledger refuses and latches.
#[test]
fn repeats_merge_and_a_full_ledger_latches() {
    let mut ledger = ExitRescanLedger::default();
    assert!(ledger.hold(record(60, 100, false, Some(vec![key(1)]))));
    assert!(ledger.hold(record(60, 100, true, Some(vec![key(2)]))));
    assert_eq!(ledger.records().len(), 1);
    assert_eq!(ledger.records()[0].proof, ExitProof::Proven);
    assert_eq!(ledger.records()[0].mapped, Some(vec![key(1), key(2)]));
    assert!(ledger.hold(record(60, 100, true, None)));
    assert_eq!(ledger.records()[0].mapped, None);

    let mut full = ExitRescanLedger::default();
    for pid in 0..EXIT_RESCAN_LIMIT as u32 {
        assert!(full.hold(record(1000 + pid, 1, true, Some(Vec::new()))));
    }
    assert!(!full.latches());
    assert!(!full.hold(record(99_999, 1, true, Some(Vec::new()))));
    assert!(full.overflowed());
    assert!(full.latches());
}

/// A loader event of the pid at or after the failed scan's start means
/// the process may have mapped a provider file the listing never saw:
/// the record stays named. Earlier events, other pids' events and a
/// complete witness stream leave it silent; a lost loader record or a
/// full witness set trusts no listing.
#[test]
fn a_later_loader_event_or_lost_witness_keeps_the_record_named() {
    let silent_twin = || {
        let mut ledger = ExitRescanLedger::default();
        ledger.hold(record(70, 100, true, Some(Vec::new())).with_scan_ns(Some(500)));
        ledger.note_tallies([tally(70, 900, Some(0))]);
        ledger
    };
    let mut quiet = silent_twin();
    quiet.note_loader_witness(70, 499);
    quiet.note_loader_witness(71, 600);
    quiet.settle_coverage(|_| true, true);
    assert!(quiet.owed().is_empty(), "{:?}", quiet.records());

    let mut loaded = silent_twin();
    loaded.note_loader_witness(70, 500);
    loaded.settle_coverage(|_| true, true);
    assert_eq!(loaded.records()[0].covered, Some(false));
    assert_eq!(loaded.owed().len(), 1);

    let mut lost = silent_twin();
    lost.settle_coverage(|_| true, false);
    assert_eq!(lost.owed().len(), 1);

    let mut full = silent_twin();
    for pid in 0..LOADER_WITNESS_LIMIT as u32 {
        full.note_loader_witness(1000 + pid, 1);
    }
    full.settle_coverage(|_| true, true);
    assert!(full.owed().is_empty(), "a full set alone still trusts");
    full.note_loader_witness(99_999, 1);
    full.settle_coverage(|_| true, true);
    assert_eq!(full.owed().len(), 1, "a dropped witness trusts no listing");

    // Unknown scan time: any loader event of the pid counts.
    let mut untimed = ExitRescanLedger::default();
    untimed.hold(record(72, 100, true, Some(Vec::new())));
    untimed.note_tallies([tally(72, 900, Some(0))]);
    untimed.note_loader_witness(72, 1);
    untimed.settle_coverage(|_| true, true);
    assert_eq!(untimed.owed().len(), 1);

    // Coverage is re-judged at every settle: a later witness un-silences.
    let mut late = silent_twin();
    late.settle_coverage(|_| true, true);
    assert!(late.owed().is_empty());
    late.note_loader_witness(70, 700);
    late.settle_coverage(|_| true, true);
    assert_eq!(late.owed().len(), 1);
}

/// Capture end decides a still-pending record with one final proof:
/// proven clears the latch, unproven keeps it; decided records stay.
#[test]
fn capture_end_decides_pending_records_once() {
    let mut ledger = ExitRescanLedger::default();
    ledger.hold(record(80, 100, false, Some(Vec::new())));
    ledger.hold(record(81, 100, false, Some(Vec::new())));
    ledger.hold(record(82, 100, true, Some(Vec::new())));
    ledger.settle_retired(ProcessViewId::for_test(81), 81, Some(77), false);
    assert!(ledger.latches());
    ledger.settle_unretired(|record| record.pid != 82);
    assert_eq!(ledger.records()[0].proof, ExitProof::Proven);
    assert_eq!(
        ledger.records()[1].proof,
        ExitProof::Unproven,
        "decided stays"
    );
    assert_eq!(ledger.records()[2].proof, ExitProof::Proven);
    assert!(ledger.latches(), "the unproven retirement keeps the latch");

    let mut unproven = ExitRescanLedger::default();
    unproven.hold(record(83, 100, false, Some(Vec::new())));
    unproven.settle_unretired(|_| false);
    assert_eq!(unproven.records()[0].proof, ExitProof::Unproven);
    assert!(unproven.latches());
    assert_eq!(
        unproven.owed()[0].reason,
        EXIT_RESCAN_UNPROVEN_REASON,
        "still named, under the unproven reason"
    );
}

/// A repeat merge keeps the earliest scan time and the first sampled
/// executable.
#[test]
fn repeats_keep_the_earliest_scan_and_the_admission_executable() {
    let mut ledger = ExitRescanLedger::default();
    ledger.hold(
        record(90, 100, true, Some(Vec::new()))
            .with_scan_ns(Some(700))
            .with_executable(Some(Some("/usr/bin/helper".into()))),
    );
    ledger.hold(
        record(90, 100, true, Some(Vec::new()))
            .with_scan_ns(Some(600))
            .with_executable(Some(None)),
    );
    assert_eq!(ledger.records()[0].scan_ns, Some(600));
    assert_eq!(
        ledger.records()[0].executable,
        Some(Some("/usr/bin/helper".into()))
    );
}

/// The listing is judged against the plan once, at the first settle
/// after filing: a file whose tables retire later (its last process
/// gone) does not un-cover the record, and a file attached only later
/// does not cover it.
#[test]
fn the_listing_is_judged_against_the_plan_once() {
    let mut retired = ExitRescanLedger::default();
    retired.hold(record(95, 100, true, Some(vec![key(7)])).with_scan_ns(Some(10)));
    retired.note_tallies([tally(95, 900, Some(0))]);
    retired.settle_coverage(|_| true, true);
    assert!(retired.owed().is_empty());
    retired.settle_coverage(|_| false, true);
    assert!(retired.owed().is_empty(), "{:?}", retired.records());

    let mut late = ExitRescanLedger::default();
    late.hold(record(96, 100, true, Some(vec![key(7)])).with_scan_ns(Some(10)));
    late.note_tallies([tally(96, 900, Some(0))]);
    late.settle_coverage(|_| false, true);
    late.settle_coverage(|_| true, true);
    assert_eq!(late.owed().len(), 1);
}

/// The stashed first-read listing is the stashing pid's only, and is
/// consumed by its first take.
#[test]
fn the_first_read_stash_is_per_pid_and_taken_once() {
    let mut ledger = ExitRescanLedger::default();
    ledger.stash_first_read(10, Some(vec![key(3), key(1), key(3)]));
    assert_eq!(ledger.take_first_read(11), None, "another pid's stash");
    assert_eq!(ledger.take_first_read(10), None, "a wrong take clears it");
    ledger.stash_first_read(10, Some(vec![key(3), key(1), key(3)]));
    assert_eq!(ledger.take_first_read(10), Some(vec![key(1), key(3)]));
    assert_eq!(ledger.take_first_read(10), None);
}

/// An EVENTS ring loss makes every count unknown: a silent record (proven,
/// zero calls, covered) is owed again with an unknown count.
#[test]
fn a_forgotten_count_is_never_silent() {
    let mut ledger = ExitRescanLedger::default();
    ledger.hold(record(90, 100, true, Some(vec![key(1)])).with_scan_ns(Some(10)));
    ledger.note_tallies([tally(90, 900, Some(0))]);
    ledger.settle_coverage(|_| true, true);
    assert!(ledger.records()[0].silent());
    ledger.forget_counts();
    assert_eq!(ledger.records()[0].calls, ExitCalls::Unknown);
    assert!(!ledger.records()[0].silent());
    assert_eq!(ledger.owed().len(), 1);
}
