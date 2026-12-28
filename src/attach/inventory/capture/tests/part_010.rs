// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov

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

fn read_batch(
    book: &mut CaptureBook,
    rows: &mut FakeRows,
    answer: FileAnswer,
    max_rows: usize,
    last: bool,
) -> WitnessBatch {
    let mut window = ReadWindow::new(max_rows, Instant::now() + Duration::from_secs(5)).unwrap();
    if last {
        window = window.at_end(false);
    }
    read_in(book, rows, answer, window)
}

/// Every object is the same file of the kernel.
fn read_in(
    book: &mut CaptureBook,
    rows: &mut FakeRows,
    answer: FileAnswer,
    window: ReadWindow,
) -> WitnessBatch {
    let mut batch = read_witnesses_from(None, book, CapturePhase::Active, window);
    let files = HeldFiles {
        answers: &|objects, _| objects.iter().map(|one| (*one, answer)).collect(),
        same_file: &|_, _| true,
    };
    read_rows_asking(rows, book, &mut batch, window, 8, &mut monotonic_ns, files);
    batch
}

fn read_while(book: &mut CaptureBook, rows: &mut FakeRows, answer: FileAnswer) -> OneRead {
    let batch = read_batch(book, rows, answer, 16, false);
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

/// The end waits a limited time for all files, from the first one that makes
/// it wait. A file that is not read by then was not found changed, and the
/// report does not say so. During the capture there is no such limit.
#[test]
fn only_the_last_readings_give_up_a_file_and_say_why() {
    let (mut book, mut rows) = book_with_one_row();
    read_while(&mut book, &mut rows, FileAnswer::Proven);
    set_count(&mut rows, 1, 9);
    read_batch(&mut book, &mut rows, FileAnswer::Reading, 16, false);
    assert_eq!(book.last_reading_until, None, "a pass follows");
    let began = Instant::now();
    let batch = read_batch(&mut book, &mut rows, FileAnswer::Reading, 16, true);
    assert!(batch.files.waiting && batch.files.after_change.is_empty());
    let until = book.last_reading_until.expect("the end waits");
    assert!(until >= began + LAST_READING_TIME && until <= Instant::now() + LAST_READING_TIME);
    // The limit does not move with the next reading.
    read_batch(&mut book, &mut rows, FileAnswer::Reading, 16, true);
    assert_eq!(book.last_reading_until, Some(until));
    book.last_reading_until = Some(Instant::now());
    let batch = read_batch(&mut book, &mut rows, FileAnswer::Reading, 16, true);
    let object = *book.published.values().next().unwrap();
    assert_eq!(batch.changed_objects, [object]);
    assert_eq!(batch.files.unread, [(object, Unread::InTime)]);
    let [calls] = batch.files.after_change[..] else {
        panic!("{:?}", batch.files)
    };
    let told = (calls.proven, calls.count, calls.unread);
    assert_eq!(told, (1, 9, Some(Unread::InTime)));
    // What is put back once more would be read by nobody.
    assert!(!batch.files.waiting);
}

/// The user asked a second time to stop: the reading does not wait, and the
/// file is named as one that was not read in time.
#[test]
fn a_file_is_given_up_at_once_when_the_user_asks_twice() {
    let (mut book, mut rows) = book_with_one_row();
    read_while(&mut book, &mut rows, FileAnswer::Proven);
    set_count(&mut rows, 1, 9);
    let window = ReadWindow::new(16, Instant::now() + Duration::from_secs(5)).unwrap();
    let batch = read_in(
        &mut book,
        &mut rows,
        FileAnswer::Reading,
        window.at_end(true),
    );
    let object = *book.published.values().next().unwrap();
    assert_eq!(batch.files.unread, [(object, Unread::InTime)]);
    assert_eq!(batch.files.after_change.len(), 1);
    assert!(!batch.files.waiting);
}

/// Nobody saw other bytes in a file that could not be read.
#[test]
fn a_file_that_cannot_be_read_is_told_apart_from_a_changed_one() {
    let (mut book, mut rows) = book_with_one_row();
    read_while(&mut book, &mut rows, FileAnswer::Proven);
    set_count(&mut rows, 1, 9);
    let batch = read_batch(&mut book, &mut rows, FileAnswer::Unreadable, 16, false);
    let object = *book.published.values().next().unwrap();
    assert_eq!(batch.changed_objects, [object]);
    assert_eq!(batch.files.unread, [(object, Unread::Failed)]);
    let unread: Vec<_> = batch.files.after_change.iter().map(|one| one.unread).collect();
    assert_eq!(unread, [Some(Unread::Failed)]);
}

/// A sweep of the counts can take several readings. When one of them put a
/// count back, the one that completes the sweep says that calls still wait.
#[test]
fn a_sweep_that_put_a_count_back_is_not_complete() {
    let (mut book, mut rows) = book_with_one_row();
    rows.insert(key(2, 0), Some(value(41, 0)));
    let sweep = |book: &mut CaptureBook, rows: &mut FakeRows, answers: [FileAnswer; 2]| {
        let first = read_batch(book, rows, answers[0], 1, false);
        assert!(!first.refresh_sweep_completed);
        loop {
            let batch = read_batch(book, rows, answers[1], 1, false);
            if batch.refresh_sweep_completed {
                assert!(!batch.refresh_sweep_gaps, "nothing failed");
                return batch.files.waiting;
            }
        }
    };
    let proven = [FileAnswer::Proven; 2];
    for _ in 0..3 {
        sweep(&mut book, &mut rows, proven);
    }
    set_count(&mut rows, 1, 9);
    let first_waits = [FileAnswer::Reading, FileAnswer::Proven];
    assert!(
        sweep(&mut book, &mut rows, first_waits),
        "a count is to come"
    );
    assert!(!sweep(&mut book, &mut rows, proven), "it has come");
}

/// While hooks of the new bytes are still to be set, the old hooks alone count
/// some functions: they are heard until one round after the last new hook.
#[test]
fn old_hooks_are_heard_until_every_new_one_is_set() {
    let mut fixture = SetFixture::new(8);
    let mut harness = Harness::new(8, None);
    let old = fixture.pass("old.so", 2);
    let new = fixture.pass("new.so", 2);
    let same = |_, _| true;
    let receipt = harness.extend(old.clone(), &fixture.set);
    harness.book.note_replaced(&receipt, same);
    let old = old.endpoints[0].object;
    harness.book.changed_objects.insert(old);

    let one = ExtendWindow::new(1, Instant::now() + Duration::from_secs(30)).unwrap();
    let receipt = harness.extend_with_custody(new, &fixture.set, one, &mut || Ok(()));
    assert_eq!(
        (receipt.attached.len(), receipt.deferred.endpoints.len()),
        (1, 1)
    );
    harness.book.note_replaced(&receipt, same);
    assert!(harness.book.replaced.is_empty(), "a new hook is missing");

    let receipt = harness.extend(receipt.deferred, &fixture.set);
    assert_eq!(receipt.attached.len(), 1);
    harness.book.note_replaced(&receipt, |_, _| false);
    assert!(harness.book.replaced.is_empty(), "hooks of another file");
    harness.book.note_replaced(&receipt, same);
    assert_eq!(harness.book.replaced, BTreeMap::from([(old, 1)]));
}

/// A scan can see the new bytes and hook them before a reading notices that
/// the file changed. The calls until that reading go to the gap; later ones
/// are only in the row of the new file.
#[test]
fn old_hooks_fall_silent_when_the_change_is_noticed_after_the_new_hooks() {
    // One reading over all rows, and readings of one row each.
    for max_rows in [16, 1] {
        let mut book = test_book(8, 8, None);
        let mut fixture = SetFixture::new(8);
        for name in ["old.so", "new.so"] {
            for endpoint in &fixture.pass(name, 2).endpoints {
                book.published.insert(endpoint.id.0, endpoint.object);
                book.attached.insert(endpoint.id.0);
            }
        }
        let mut rows = FakeRows::default();
        for program in [1, 2] {
            rows.insert(key(program, 0), Some(value(40, 0)));
        }
        let mut told = |count: u32, answer: FileAnswer| -> Vec<u64> {
            for program in [1, 2] {
                set_count(&mut rows, program, count.into());
            }
            let mut told = Vec::new();
            for _ in 0..12 {
                let batch = read_batch(&mut book, &mut rows, answer, max_rows, false);
                told.extend(batch.files.after_change.iter().map(|one| one.count));
            }
            told
        };
        assert!(told(1, FileAnswer::Proven).is_empty());
        assert_eq!(told(9, FileAnswer::Changed), [9, 9], "{max_rows} rows");
        assert!(told(12, FileAnswer::Changed).is_empty(), "{max_rows} rows");
    }
}

/// When the reading that notices the change went over all calls, it was the
/// last one to hear the old hooks.
#[test]
fn a_whole_reading_after_the_new_hooks_is_the_last_of_the_old_ones() {
    let (mut book, mut rows) = book_with_one_row();
    let mut fixture = SetFixture::new(8);
    fixture.pass("a.so", 2);
    for endpoint in &fixture.pass("new.so", 2).endpoints {
        book.published.insert(endpoint.id.0, endpoint.object);
        book.attached.insert(endpoint.id.0);
    }
    read_while(&mut book, &mut rows, FileAnswer::Proven);
    set_count(&mut rows, 1, 9);
    let noticed = read_while(&mut book, &mut rows, FileAnswer::Changed);
    assert_eq!(noticed.2, [(1, 9)]);
    set_count(&mut rows, 1, 12);
    let next = read_while(&mut book, &mut rows, FileAnswer::Changed);
    assert_eq!(next.2, []);
}

/// The old hooks of a replaced file fall silent after one more whole round.
#[test]
fn a_replaced_file_is_heard_for_one_more_round() {
    let (mut book, mut rows) = book_with_one_row();
    read_while(&mut book, &mut rows, FileAnswer::Proven);
    let object = *book.published.values().next().unwrap();
    book.changed_objects.insert(object);
    let rounds = book.cursor.refresh_sweeps_completed();
    book.replaced.insert(object, rounds + 1);
    set_count(&mut rows, 1, 9);
    let heard = read_while(&mut book, &mut rows, FileAnswer::Changed);
    assert_eq!(heard.2, [(1, 9)]);
    set_count(&mut rows, 1, 12);
    let silent = read_while(&mut book, &mut rows, FileAnswer::Changed);
    assert_eq!(silent.2, []);
}

/// A reading asks for all its files at once and gives them one short wait,
/// which never goes past the end of the capture's last wait.
#[test]
fn the_files_of_a_reading_share_one_short_wait() {
    let (mut book, mut rows) = book_with_one_row();
    rows.insert(key(2, 0), Some(value(41, 0)));
    let asked = std::cell::RefCell::new(Vec::new());
    let mut read = |book: &mut CaptureBook| {
        let window = ReadWindow::new(16, Instant::now() + Duration::from_secs(5)).unwrap();
        let mut batch = read_witnesses_from(None, book, CapturePhase::Active, window);
        let ask = |objects: &BTreeSet<u32>, until| {
            asked.borrow_mut().push(until);
            let reading = |one: &u32| (*one, FileAnswer::Reading);
            objects.iter().map(reading).collect()
        };
        let began = Instant::now();
        read_rows_asking(
            &mut rows,
            book,
            &mut batch,
            window,
            8,
            &mut monotonic_ns,
            HeldFiles {
                answers: &ask,
                same_file: &|_, _| false,
            },
        );
        let [until] = asked.borrow_mut().drain(..).collect::<Vec<_>>()[..] else {
            panic!("asked more than once")
        };
        (began, until)
    };
    let (began, until) = read(&mut book);
    assert!(until >= began + SOON && until <= Instant::now() + SOON);
    let end = Instant::now();
    book.last_reading_until = Some(end);
    assert_eq!(read(&mut book).1, end);
}

/// The capture's own copies of the files that it hooked.
type HeldTargets = BTreeMap<u32, RetainedInventoryTarget>;

fn is_same_file(held: &HeldTargets, one: AttachObjectId, other: AttachObjectId) -> bool {
    let sameness = held[&one.index()].sameness(&held[&other.index()]);
    sameness == scopekit_identity::file::Sameness::Same
}

/// Hooks the files of `delta` as the capture does.
fn hook(harness: &mut Harness, held: &mut HeldTargets, fixture: &SetFixture, delta: TargetDelta) {
    for object in &delta.objects {
        let target = fixture.set.target(*object).unwrap();
        held.insert(object.index(), target.share());
    }
    let receipt = harness.extend(delta, &fixture.set);
    let same_file = |one, other| is_same_file(held, one, other);
    harness.book.note_replaced(&receipt, same_file);
}

/// One reading over all rows that asks the held files themselves: the calls
/// counted, by file, and the calls left out.
fn read_asking(
    book: &mut CaptureBook,
    rows: &mut FakeRows,
    held: &HeldTargets,
) -> (Vec<(u32, u64)>, Vec<u64>) {
    let window = ReadWindow::new(16, Instant::now() + Duration::from_secs(5)).unwrap();
    let mut batch = read_witnesses_from(None, book, CapturePhase::Active, window);
    let files = HeldFiles {
        answers: &|objects, until| {
            let answer = |one: &u32| (*one, held[one].file_answer_until(until).unwrap());
            objects.iter().map(answer).collect()
        },
        same_file: &|one, other| is_same_file(held, one, other),
    };
    read_rows_asking(rows, book, &mut batch, window, 8, &mut monotonic_ns, files);
    let first = batch.rows.iter().map(|row| (row.object, row.entry_count));
    let later = batch.counts.iter().map(|row| (row.object, row.count));
    let counted = first.chain(later).map(|(object, count)| (object.index(), count));
    let left_out = batch.files.after_change.iter().map(|one| one.count);
    (counted.collect(), left_out.collect())
}

/// A library is written over, a reading of the counts notices it, and its first
/// bytes are back before the next pass. The pass sets new hooks, and later calls
/// are in the row of the new file alone.
#[test]
fn calls_count_again_after_a_noticed_change_was_undone() {
    let mut fixture = SetFixture::new(16);
    let mut harness = Harness::new(16, None);
    let mut rows = FakeRows::default();
    let mut held = HeldTargets::new();

    let delta = fixture.pass("lib.so", 2);
    hook(&mut harness, &mut held, &fixture, delta);
    rows.insert(key(1, 0), Some(value(40, 0)));
    let read = read_asking(&mut harness.book, &mut rows, &held);
    assert_eq!(read, (vec![(0, 1)], vec![]));

    std::thread::sleep(Duration::from_millis(40));
    std::fs::write(&fixture.paths[0], "other bytes, and more of them").unwrap();
    set_count(&mut rows, 1, 5);
    let read = read_asking(&mut harness.book, &mut rows, &held);
    assert_eq!(read, (vec![], vec![5]));

    std::thread::sleep(Duration::from_millis(40));
    fixture.paths.clear();
    let delta = fixture.pass("lib.so", 2);
    assert_eq!(delta.endpoints.len(), 2, "the file is hooked anew");
    let endpoint = delta.endpoints[0].id.0;
    hook(&mut harness, &mut held, &fixture, delta);
    // From here on the old hooks see each call, too. They are heard once more,
    // for the calls before the new hooks.
    rows.insert(key(1, 1), Some(value(40, endpoint)));
    set_count(&mut rows, 1, 6);
    let read = read_asking(&mut harness.book, &mut rows, &held);
    assert_eq!(read, (vec![(1, 1)], vec![6]));
    set_count(&mut rows, 1, 7);
    let read = read_asking(&mut harness.book, &mut rows, &held);
    assert_eq!(read, (vec![], vec![]));
}
