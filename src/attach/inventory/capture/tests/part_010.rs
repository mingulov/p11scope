// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::super::callers::CallerRowFault;

/// Every reason a witness integrity row can carry reaches the report, and
/// no witness gap may name a process by its kernel tgid.
#[test]
fn no_witness_integrity_reason_carries_a_process_number() {
    const TGID: u32 = 918_273;
    const SCOPE: u32 = 564_738;
    // SAFETY: both are plain integer records.
    let (key, mut value): (CallerObjectKey, CallerObjectUse) =
        unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
    value.host_tgid = TGID;
    value.witness_endpoint = 3;
    let outside = witness_rejection(&BTreeMap::new(), Some(SCOPE), &value).unwrap();
    let failed = BTreeMap::from([(3, "attach refused".to_string())]);
    let failed = witness_rejection(&failed, Some(SCOPE), &value).unwrap();
    let faults = [
        CallerRowFault::InvalidKey,
        CallerRowFault::InvalidValue,
        CallerRowFault::Vanished,
        CallerRowFault::UnpublishedEndpoint,
        CallerRowFault::BindingMismatch { published: 7 },
        CallerRowFault::Rejected(outside),
        CallerRowFault::Rejected(failed),
        CallerRowFault::CountDecrease {
            before: 9,
            after: 4,
        },
    ];
    for fault in faults {
        // A new variant must join the list above.
        match &fault {
            CallerRowFault::InvalidKey
            | CallerRowFault::InvalidValue
            | CallerRowFault::Vanished
            | CallerRowFault::UnpublishedEndpoint
            | CallerRowFault::BindingMismatch { .. }
            | CallerRowFault::Rejected(_)
            | CallerRowFault::CountDecrease { .. } => {}
        }
        let reason = row_fault_reason(&key, fault);
        assert!(
            !reason.contains(&TGID.to_string()) && !reason.contains(&SCOPE.to_string()),
            "{reason}"
        );
    }
}

/// What one read delivers of row `key(1, 0)`: the first-sight count, the later
/// counts, the calls told apart as those of a changed file, and whether some
/// wait.
type OneRead = (Vec<u64>, Vec<u64>, Vec<(u64, u64)>, bool);

fn read_while(
    book: &mut CaptureBook,
    rows: &mut FakeRows,
    answer: FileAnswer,
) -> OneRead {
    let window = ReadWindow::new(16, Instant::now() + Duration::from_secs(5)).unwrap();
    let mut batch = read_witnesses_from(None, book, CapturePhase::Active, window);
    read_rows_asking(rows, book, &mut batch, window, 8, &mut monotonic_ns, &|_| {
        answer
    });
    (
        batch.rows.iter().map(|row| row.entry_count).collect(),
        batch.counts.iter().map(|update| update.count).collect(),
        batch
            .files
            .after_change
            .iter()
            .map(|calls| (calls.proven, calls.count))
            .collect(),
        batch.files.waiting,
    )
}

fn book_with_one_row() -> (CaptureBook, FakeRows) {
    let mut book = test_book(8, 8, None);
    let mut fixture = SetFixture::new(8);
    for endpoint in &fixture.pass("a.so", 2).endpoints {
        book.published.insert(endpoint.id.0, endpoint.object);
    }
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    (book, rows)
}

#[test]
fn calls_made_while_a_file_is_read_again_are_reported_after_it() {
    let (mut book, mut rows) = book_with_one_row();
    let held = (vec![], vec![], vec![], true);
    // Even the first sight of a program waits.
    assert_eq!(read_while(&mut book, &mut rows, FileAnswer::Reading), held);
    let proven = read_while(&mut book, &mut rows, FileAnswer::Proven);
    assert_eq!(proven, (vec![1], vec![], vec![], false));
    set_count(&mut rows, 1, 9);
    assert_eq!(read_while(&mut book, &mut rows, FileAnswer::Reading), held);
    set_count(&mut rows, 1, 12);
    assert_eq!(read_while(&mut book, &mut rows, FileAnswer::Reading), held);
    let proven = read_while(&mut book, &mut rows, FileAnswer::Proven);
    assert_eq!(proven, (vec![], vec![12], vec![], false));
}

#[test]
fn calls_after_the_last_proof_of_a_changed_file_are_told_apart() {
    let (mut book, mut rows) = book_with_one_row();
    read_while(&mut book, &mut rows, FileAnswer::Proven);
    set_count(&mut rows, 1, 5);
    let proven = read_while(&mut book, &mut rows, FileAnswer::Proven);
    assert_eq!(proven, (vec![], vec![5], vec![], false));
    set_count(&mut rows, 1, 9);
    read_while(&mut book, &mut rows, FileAnswer::Reading);
    let changed = read_while(&mut book, &mut rows, FileAnswer::Changed);
    assert_eq!(changed, (vec![], vec![], vec![(5, 9)], false));
}

#[test]
fn a_file_once_found_changed_stays_changed() {
    let (mut book, mut rows) = book_with_one_row();
    read_while(&mut book, &mut rows, FileAnswer::Proven);
    let object = *book.published.values().next().unwrap();
    book.changed_objects.insert(object);
    set_count(&mut rows, 1, 9);
    let read = read_while(&mut book, &mut rows, FileAnswer::Proven);
    assert_eq!(read, (vec![], vec![], vec![(1, 9)], false));
}
