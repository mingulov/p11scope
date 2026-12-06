use super::*;
use p11scope_manifest::maps::Device;

fn key(ino: u64) -> ObjectKey {
    ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: ino,
    }
}

fn record(pid: u32, admitted_ns: u64, proven: bool, mapped: Option<Vec<ObjectKey>>) -> ExitRescan {
    ExitRescan::new(
        ProcessViewId(pid),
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
    silent.settle_coverage(covers);
    assert!(silent.records()[0].silent());
    assert!(silent.owed().is_empty());
    assert!(!silent.latches());

    // No provider mapping at all is covered too.
    let mut none_mapped = ExitRescanLedger::default();
    none_mapped.hold(record(11, 100, true, Some(Vec::new())));
    none_mapped.note_tallies([tally(11, 200, Some(0))]);
    none_mapped.settle_coverage(covers);
    assert!(none_mapped.owed().is_empty());

    // K > 0: owed, with the exact count.
    let mut called = ExitRescanLedger::default();
    called.hold(record(12, 100, true, Some(vec![key(1)])));
    called.note_tallies([tally(12, 200, Some(5))]);
    called.settle_coverage(covers);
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
    unscanned.settle_coverage(covers);
    assert_eq!(
        unscanned.owed()[0].reason,
        "memory re-scan failed while it exited; 0 captured calls; a provider mapping it held was not scanned"
    );

    // An unknown listing is never covered.
    let mut unlisted = ExitRescanLedger::default();
    unlisted.hold(record(14, 100, true, None));
    unlisted.note_tallies([tally(14, 200, Some(0))]);
    unlisted.settle_coverage(|_| true);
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
    pending.settle_coverage(covers);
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
    unknown.settle_coverage(|_| true);
    assert_eq!(unknown.records()[0].calls, ExitCalls::Unknown);
    assert_eq!(
        unknown.owed()[0].reason,
        "memory re-scan failed while it exited; captured call count unknown"
    );

    let mut awaited = ExitRescanLedger::default();
    awaited.hold(record(21, 100, true, Some(Vec::new())));
    awaited.settle_coverage(|_| true);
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
    ledger.settle_retired(ProcessViewId(51), 50, true);
    ledger.settle_retired(ProcessViewId(50), 51, true);
    assert!(ledger.latches());
    ledger.settle_retired(ProcessViewId(50), 50, true);
    assert!(!ledger.latches());
    assert_eq!(ledger.records()[0].proof, ExitProof::Proven);

    let mut departed = ExitRescanLedger::default();
    departed.hold(record(52, 100, false, Some(Vec::new())));
    departed.settle_retired(ProcessViewId(52), 52, false);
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
