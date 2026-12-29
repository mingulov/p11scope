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

fn read_in(
    book: &mut CaptureBook,
    rows: &mut FakeRows,
    answer: FileAnswer,
    window: ReadWindow,
) -> WitnessBatch {
    let mut batch = read_witnesses_from(None, book, CapturePhase::Active, window);
    let ask = |objects: &BTreeSet<u32>, _| objects.iter().map(|one| (*one, answer)).collect();
    read_rows_asking(rows, book, &mut batch, window, 8, &mut monotonic_ns, &ask);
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
            &ask,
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

/// Hooks the files of `delta` as the capture does.
fn hook(harness: &mut Harness, held: &mut HeldTargets, fixture: &SetFixture, delta: TargetDelta) {
    for object in &delta.objects {
        let target = fixture.set.target(*object).unwrap();
        held.insert(object.index(), target.share());
    }
    harness.take_hooks_off();
    harness.extend(delta, &fixture.set);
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
    let ask = |objects: &BTreeSet<u32>, until: Instant| {
        let left = until.saturating_duration_since(Instant::now());
        let answer = |one: &u32| (*one, held[one].answer_for_calls(left).unwrap());
        objects.iter().map(answer).collect()
    };
    read_rows_asking(rows, book, &mut batch, window, 8, &mut monotonic_ns, &ask);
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
    assert_eq!(harness.files_with_hooks(), [1], "the old hooks are gone");
    // One more call was counted by the old hooks before they left.
    rows.insert(key(1, 1), Some(value(40, endpoint)));
    set_count(&mut rows, 1, 6);
    let read = read_asking(&mut harness.book, &mut rows, &held);
    assert_eq!(read, (vec![(1, 1)], vec![6]));
    let read = read_asking(&mut harness.book, &mut rows, &held);
    assert_eq!(read, (vec![], vec![]));
}

/// Calls that were not read yet when somebody opened the library for writing: the
/// hooks left before he wrote, so all of them are in the row of the old file.
/// In a process of its own, because leases are switched on for all of it.
#[test]
fn calls_before_a_write_count_also_when_they_are_read_after_it() {
    const TEST: &str = "attach::inventory::capture::tests::calls_before_a_write_count_also_when_they_are_read_after_it";
    if !crate::test_support::isolation::enter(TEST, "calls-before-a-write") {
        return;
    }
    p11scope_providers::guard::set_up(true, |_| {});
    for is_told_first in [false, true] {
        let mut fixture = SetFixture::new(16);
        let mut harness = Harness::new(16, None);
        let mut rows = FakeRows::default();
        let mut held = HeldTargets::new();
        let delta = fixture.pass("lib.so", 2);
        hook(&mut harness, &mut held, &fixture, delta);
        rows.insert(key(1, 0), Some(value(40, 0)));
        let read = read_asking(&mut harness.book, &mut rows, &held);
        assert_eq!(read, (vec![(0, 1)], vec![]));

        let target = &held[&0];
        let _hook = target.hook_file().hook(|_| std::io::Result::Ok(())).unwrap();
        set_count(&mut rows, 1, 5);
        std::thread::sleep(Duration::from_millis(40));
        std::fs::write(&fixture.paths[0], "other bytes, and more of them").unwrap();
        if is_told_first {
            let (checked, _) = harness.targets.recheck(None, |_| false, Instant::now());
            assert_eq!(checked, [(PinnedObjectId(0), Ok(FileAnswer::Changed))]);
            let object = harness.book.published[&0];
            harness.book.changed_objects.insert(object);
        }
        harness.book.note_files_that_count_all(&harness.targets);
        let read = read_asking(&mut harness.book, &mut rows, &held);
        assert_eq!(read, (vec![(0, 5)], vec![]), "{is_told_first}");
        harness.take_hooks_off();
        assert!(!harness.book.stuck_hooks);
    }
}

impl Harness {
    fn take_hooks_off(&mut self) {
        let Self { io, targets, links, book, .. } = self;
        book.take_hooks_off(links, targets, |link| io.detach(link));
    }

    /// The files that still have links, each once.
    fn files_with_hooks(&self) -> Vec<u32> {
        use super::super::activation::InventoryLinkIdentity as Link;
        let file = |link: &InventoryLinked<(FakeLink, u32)>| match link.target {
            Link::Entry(id) | Link::Return(id) => self.book.published[&id].index(),
            Link::EntryGroup(serial) | Link::ReturnGroup(serial) => {
                self.book.groups[serial as usize].object.index()
            }
            Link::Lifecycle(name) => panic!("{name}"),
        };
        let files: BTreeSet<_> = self.links.iter().map(file).collect();
        files.into_iter().collect()
    }
}

/// Programs that load a library after it was written over run into the hooks of
/// its old bytes. They leave when a reading has seen the change, those of other
/// files stay, and a function that is still to be hooked gets no hook any more.
#[test]
fn hooks_leave_a_library_that_was_written_over() {
    for new in [Harness::new, Harness::multi] {
        let mut fixture = SetFixture::new(16);
        let mut harness = new(16, None);
        let mut deltas = [fixture.pass("one.so", 3), fixture.pass("two.so", 2)];
        let later = deltas[0].endpoints.pop().unwrap();
        for delta in deltas {
            harness.extend(delta, &fixture.set);
        }
        assert_eq!(harness.files_with_hooks(), [0, 1]);
        harness.take_hooks_off();
        assert_eq!(harness.files_with_hooks(), [0, 1], "nothing changed");

        std::thread::sleep(Duration::from_millis(40));
        std::fs::write(&fixture.paths[0], "other bytes, and more of them").unwrap();
        let (checked, _) = harness.targets.recheck(None, |_| false, crate::clock::now());
        assert_eq!(checked, [(PinnedObjectId(0), Ok(FileAnswer::Changed))]);
        harness.book.changed_objects.insert(later.object);
        harness.take_hooks_off();
        assert_eq!(harness.files_with_hooks(), [1]);
        assert!(!harness.book.stuck_hooks);

        let delta = TargetDelta { endpoints: vec![later], ..TargetDelta::default() };
        let receipt = harness.extend(delta, &fixture.set);
        assert_eq!((receipt.attached.len(), receipt.failed.len()), (0, 1));
        assert_eq!(harness.files_with_hooks(), [1]);
    }
}

/// Nobody is told twice, and the link stays with its owner.
#[test]
fn hooks_that_cannot_be_taken_out_are_named_once() {
    let mut fixture = SetFixture::new(8);
    let mut harness = Harness::new(8, None);
    let delta = fixture.pass("lib.so", 2);
    let object = delta.endpoints[0].object;
    harness.extend(delta, &fixture.set);
    fixture.set.target(object).unwrap().end();
    let Harness { targets, links, book, .. } = &mut harness;
    book.take_hooks_off(links, targets, |_| bail!("not closed"));
    assert!(std::mem::take(&mut book.stuck_hooks));
    book.take_hooks_off(links, targets, |_| bail!("not closed"));
    assert!(!book.stuck_hooks);
    assert_eq!(links.len(), 2);
}
