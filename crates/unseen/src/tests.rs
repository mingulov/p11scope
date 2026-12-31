//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The book alone: each program counts once, whichever fact comes first.

use super::*;

const PID: u32 = 4242;

fn counts(book: &UnseenPrograms) -> (u64, u64, u64) {
    let seen = book.report();
    (
        seen.ended_unread.count,
        seen.alive_at_end.count,
        seen.not_tracked,
    )
}

fn live(pids: &[u32]) -> BTreeSet<u32> {
    pids.iter().copied().collect()
}

fn born(at: u64) -> Option<Born> {
    Some(Born {
        ticks: at,
        not_before: Some(at),
    })
}

/// A look at the processes when only `pids` run.
fn only(pids: &[u32]) -> impl Fn(u32) -> Option<Option<Born>> + '_ {
    |pid| pids.contains(&pid).then_some(None)
}

/// A list of `pids` made between `start` and the next moment; nobody else
/// runs.
fn list(book: &mut UnseenPrograms, pids: &[u32], start: u64) {
    book.listed(
        &live(pids),
        Some(start),
        Some(start + 1),
        true,
        only(pids),
        BTreeSet::new,
    );
}

fn gone(book: &mut UnseenPrograms, pid: u32, at: u64) -> bool {
    book.found_gone(pid, at, None, BTreeSet::new)
}

fn end(book: &mut UnseenPrograms, pid: u32, at: u64) -> Ended {
    book.ended(pid, at, true, BTreeSet::new)
}

#[test]
fn an_end_and_a_wait_of_one_program_count_once_in_any_order() {
    let mut end_last = UnseenPrograms::default();
    assert!(end_last.arrived(PID, Some(10), None));
    assert_eq!(end(&mut end_last, PID, 20), Ended::Unread { waited: true });
    assert_eq!(end(&mut end_last, PID, 20), Ended::Repeated);
    let mut end_first = UnseenPrograms::default();
    assert_eq!(
        end(&mut end_first, PID, 20),
        Ended::Unread { waited: false }
    );
    assert!(end_first.arrived(PID, Some(10), None));
    let mut found = UnseenPrograms::default();
    assert!(found.arrived(PID, Some(10), None));
    assert!(found.found_gone(PID, 25, None, BTreeSet::new));
    assert_eq!(end(&mut found, PID, 20), Ended::Unread { waited: true });
    for book in [&mut end_last, &mut end_first, &mut found] {
        assert!(!book.waits(PID));
        list(book, &[], 30);
        book.finish(&[], only(&[]));
        assert_eq!(counts(book), (1, 0, 0));
        assert_eq!(book.report().ended_unread.pids(), [PID]);
    }
}

#[test]
fn a_late_record_of_a_program_that_left_the_list_counts_nothing_more() {
    let mut book = UnseenPrograms::default();
    list(&mut book, &[PID], 10);
    book.arrived(PID, Some(11), None);
    list(&mut book, &[], 20);
    assert_eq!(counts(&book), (1, 0, 0));
    end(&mut book, PID, 15);
    assert_eq!(counts(&book), (1, 0, 0));
    // The next program with this number.
    assert_eq!(end(&mut book, PID, 25), Ended::Unread { waited: false });
    assert_eq!(counts(&book), (2, 0, 0));
}

#[test]
fn a_program_first_seen_after_the_list_stays_in_the_book() {
    let mut book = UnseenPrograms::default();
    book.arrived(PID, Some(25), None);
    list(&mut book, &[], 20);
    assert_eq!(counts(&book), (0, 0, 0));
    list(&mut book, &[], 30);
    assert_eq!(counts(&book), (1, 0, 0));
}

/// A list of a cgroup does not name who left it. Only who is gone has ended.
#[test]
fn a_process_off_the_list_that_still_runs_did_not_end() {
    let mut book = UnseenPrograms::default();
    book.arrived(PID, Some(10), None);
    book.listed(
        &live(&[]),
        Some(20),
        Some(21),
        true,
        only(&[PID]),
        BTreeSet::new,
    );
    assert_eq!(counts(&book), (0, 0, 0));
    assert!(!book.waits(PID));
    book.finish(&[], only(&[PID]));
    assert_eq!(counts(&book), (0, 1, 0));
}

#[test]
fn an_end_that_came_before_the_news_of_the_reading_is_taken_back() {
    let mut book = UnseenPrograms::default();
    end(&mut book, PID, 20);
    end(&mut book, PID + 1, 20);
    assert_eq!(counts(&book), (2, 0, 0));
    // A look that began after the end read another program.
    book.read(PID, 21, None);
    assert_eq!(counts(&book), (2, 0, 0));
    book.read(PID, 15, None);
    assert_eq!(counts(&book), (1, 0, 0));
    assert_eq!(book.report().ended_unread.pids(), [PID + 1]);
}

/// Readings count from the time they were made, not from the end of the pass:
/// a program that started in between was not read.
#[test]
fn a_reading_speaks_for_the_program_of_its_time() {
    for exec_first in [true, false] {
        let mut book = UnseenPrograms::default();
        if exec_first {
            book.started(PID, 15, true);
            book.read(PID, 12, born(5));
        } else {
            book.read(PID, 12, born(5));
            book.started(PID, 15, true);
        }
        assert!(book.waits(PID), "exec first: {exec_first}");
        assert_eq!(end(&mut book, PID, 20), Ended::Unread { waited: true });
        assert_eq!(counts(&book), (1, 0, 0));
        // The same with a later reading.
        let mut read = UnseenPrograms::default();
        read.started(PID, 15, true);
        read.read(PID, 16, born(5));
        assert_eq!(end(&mut read, PID, 20), Ended::Read);
        assert_eq!(counts(&read), (0, 0, 0));
    }
}

/// The main thread can end before the others, which still can be read.
#[test]
fn a_reading_after_the_end_of_the_main_thread_counts_for_the_same_process() {
    let mut book = UnseenPrograms::default();
    end(&mut book, PID, 20);
    book.read(PID, 30, born(5));
    assert_eq!(counts(&book), (0, 0, 0));
    // One that started after that end is another process.
    let mut other = UnseenPrograms::default();
    end(&mut other, PID, 20);
    other.read(PID, 30, born(25));
    assert_eq!(counts(&other), (1, 0, 0));
}

/// The list says that the first one is gone, so the end during that list is
/// its own, and who is listed later is another one.
#[test]
fn an_end_during_a_list_is_not_that_of_the_next_program() {
    for end_first in [true, false] {
        let mut book = UnseenPrograms::default();
        book.arrived(PID, Some(110), None);
        list(&mut book, &[], 200);
        list(&mut book, &[PID], 300);
        if end_first {
            end(&mut book, PID, 200);
        }
        book.arrived(PID, Some(310), None);
        if !end_first {
            end(&mut book, PID, 200);
        }
        assert!(book.waits(PID), "end first: {end_first}");
        list(&mut book, &[], 400);
        assert_eq!(counts(&book), (2, 0, 0));
    }
}

/// An end after the caller lost sight of a read process is that of another
/// one, unless the first is seen again.
#[test]
fn an_end_after_the_process_was_lost_from_sight_is_another_one() {
    for (again, unread) in [(false, 1), (true, 0)] {
        let mut book = UnseenPrograms::default();
        book.read(PID, 10, born(5));
        assert!(!book.found_gone(PID, 20, born(5), BTreeSet::new));
        if again {
            book.read(PID, 30, born(5));
        }
        end(&mut book, PID, 40);
        assert_eq!(counts(&book), (unread, 0, 0), "seen again: {again}");
    }
}

/// One batch can bring more ends than the book holds.
#[test]
fn ends_before_the_last_list_never_fill_the_book() {
    let mut book = UnseenPrograms::default();
    list(&mut book, &[], 100);
    let many = 3 * MAX_UNSEEN as u32;
    for pid in 1..=many {
        end(&mut book, pid, 50);
    }
    assert!(!book.overflowed());
    assert_eq!(counts(&book), (u64::from(many), 0, 0));
}

#[test]
fn a_reused_number_is_another_program_by_its_start_time() {
    let mut book = UnseenPrograms::default();
    book.read(PID, 10, born(5));
    // Nobody saw the first one end.
    book.arrived(PID, Some(30), born(25));
    book.finish(&[PID], |_| Some(born(25)));
    assert_eq!(counts(&book), (0, 1, 0));
    // And who waited is not the one that runs at the end.
    let mut both = UnseenPrograms::default();
    list(&mut both, &[], 1);
    both.arrived(PID, Some(10), born(5));
    both.finish(&[PID], |_| Some(born(25)));
    assert_eq!(counts(&both), (1, 1, 0));
}

#[test]
fn what_waits_at_the_end_is_alive_or_ended_and_a_later_end_moves_it() {
    let mut book = UnseenPrograms::default();
    book.arrived(PID, Some(10), None);
    book.arrived(PID + 1, Some(10), None);
    for _ in 0..2 {
        book.finish(&[], only(&[PID + 1]));
        assert_eq!(counts(&book), (1, 1, 0));
    }
    end(&mut book, PID + 1, 20);
    assert_eq!(counts(&book), (2, 0, 0));
    assert!(book.report().alive_at_end.pids().is_empty());
}

/// A list can name a process that nobody collected: it does not run.
#[test]
fn who_is_gone_at_the_stop_does_not_run() {
    let mut book = UnseenPrograms::default();
    book.arrived(PID, Some(10), None);
    book.finish(&[PID], only(&[]));
    assert_eq!(counts(&book), (1, 0, 0));
}

#[test]
fn the_end_counts_who_runs_unread_and_only_once() {
    let mut book = UnseenPrograms::default();
    list(&mut book, &[7], 10);
    book.finish(&[7, PID], only(&[7, PID]));
    assert_eq!(book.report().alive_at_end.pids(), [PID]);
    book.finish(&[7, PID, PID + 1], only(&[7, PID, PID + 1]));
    assert_eq!(counts(&book), (0, 1, 0));
}

#[test]
fn ends_without_room_are_not_tracked_and_old_ones_make_room() {
    let mut book = UnseenPrograms::default();
    let many = MAX_UNSEEN as u32;
    for pid in 1..=many {
        end(&mut book, pid, 5);
    }
    for more in 1..=2 {
        assert_eq!(end(&mut book, many + more, 5), Ended::NoRoom);
    }
    assert!(book.new_overflow() && !book.new_overflow());
    assert_eq!(counts(&book), (u64::from(many), 0, 2));
    let in_hand = || live(&[8]);
    book.listed(&live(&[7]), Some(10), Some(11), true, only(&[7]), in_hand);
    assert_eq!(
        book.ended(many + 3, 12, true, in_hand),
        Ended::Unread { waited: false }
    );
    assert_eq!(
        book.retained().0,
        3,
        "7 is on the list, 8 can come again, and the new one"
    );
    assert_eq!(counts(&book), (u64::from(many) + 1, 0, 2));
}

#[test]
fn a_waiting_program_that_ends_without_room_counts_once() {
    let mut book = UnseenPrograms::default();
    book.arrived(9_999, Some(4), None);
    for pid in 1..=MAX_UNSEEN as u32 {
        end(&mut book, pid, 5);
    }
    for _ in 0..2 {
        assert_eq!(end(&mut book, 9_999, 6), Ended::NoRoom);
    }
    list(&mut book, &[], 10);
    assert_eq!(counts(&book), (MAX_UNSEEN as u64, 0, 1));
    // The next program with this number is another one.
    assert_eq!(end(&mut book, 9_999, 12), Ended::Unread { waited: false });
}

/// Every running program without room counts, and each only once.
#[test]
fn a_running_program_without_room_counts_once() {
    let mut book = UnseenPrograms::default();
    for pid in 1..=MAX_RUNNING as u32 {
        assert!(book.arrived(pid, Some(4), None));
    }
    let late = MAX_RUNNING as u32 + 1;
    for _ in 0..3 {
        assert!(!book.arrived(late, Some(5), None));
        assert!(!book.arrived(late + 1, Some(5), None));
    }
    assert_eq!(counts(&book), (0, 0, 2));
    assert_eq!(end(&mut book, late, 6), Ended::NoRoom);
    book.read(late + 1, 6, None);
    assert_eq!(counts(&book), (0, 0, 1));
}

/// Most programs are known before they end: by their start (exec), or because
/// they were seen to run. Each way in which such a one ends keeps the limit.
#[test]
fn programs_that_were_known_before_their_end_keep_the_limit() {
    let many = 2 * MAX_UNSEEN as u32 + 1_000;
    for way in 0..4 {
        let mut book = UnseenPrograms::default();
        list(&mut book, &[], 1);
        for round in 0..3_u64 {
            let at = 100 * (round + 1);
            let first = 1 + round as u32 * many;
            let pids: Vec<u32> = (first..first + many).collect();
            for pid in &pids {
                book.started(*pid, at, true);
                match way {
                    0 => assert_ne!(end(&mut book, *pid, at + 1), Ended::Repeated),
                    1 => assert!(gone(&mut book, *pid, at + 1)),
                    // Another process has the number by now.
                    2 => book.read(*pid, at + 3, born(at + 2)),
                    // The next list lacks them all.
                    _ => {}
                }
                assert!(book.ended <= MAX_UNSEEN);
            }
            list(&mut book, &[], at + 50);
            // The records of those that were only found gone.
            if way == 1 || way == 3 {
                for pid in &pids {
                    end(&mut book, *pid, at + 1);
                }
            }
            assert!(book.ended <= MAX_UNSEEN);
        }
        // Nobody counts twice, and nobody is lost.
        let (ended, running, not_tracked) = counts(&book);
        assert_eq!(
            (ended + not_tracked, running),
            (3 * u64::from(many), 0),
            "way {way}: {ended} ended, {not_tracked} not tracked"
        );
        assert!(ended >= MAX_UNSEEN as u64 && not_tracked > 0);
        assert!(book.overflowed());
        let kept = (book.lives.values().flatten()).filter(|life| life.is_over());
        assert_eq!(kept.count(), book.ended);
    }
}

/// A program that was read has nothing to count when it ends without room.
#[test]
fn read_programs_that_end_without_room_do_not_count() {
    let mut book = UnseenPrograms::default();
    let many = 2 * MAX_UNSEEN as u32;
    for pid in 1..=many {
        book.read(pid, 5, None);
        assert_eq!(end(&mut book, pid, 6), Ended::Read);
    }
    assert_eq!(counts(&book), (0, 0, 0));
    assert!(book.retained().0 <= MAX_UNSEEN);
}

/// An end belongs to one program: the next one with this number is another.
#[test]
fn an_end_speaks_for_one_program_only() {
    let mut book = UnseenPrograms::default();
    end(&mut book, PID, 5);
    list(&mut book, &[], 10);
    book.arrived(PID, Some(12), None);
    assert!(book.waits(PID));
    book.finish(&[], only(&[]));
    assert_eq!(counts(&book), (2, 0, 0));

    // The list at 10 did not name it: an end at 5 is that of an older one.
    let mut late = UnseenPrograms::default();
    list(&mut late, &[], 10);
    list(&mut late, &[PID], 20);
    late.arrived(PID, Some(21), None);
    assert_eq!(end(&mut late, PID, 5), Ended::Unread { waited: false });
    late.finish(&[], only(&[PID]));
    assert_eq!(counts(&late), (1, 1, 0));
}

/// Two processes had one number between two lists.
#[test]
fn a_second_end_or_a_start_after_the_end_is_another_program() {
    let mut book = UnseenPrograms::default();
    book.started(PID, 10, true);
    book.started(PID, 11, true);
    end(&mut book, PID, 20);
    assert_eq!(end(&mut book, PID, 30), Ended::Unread { waited: false });
    assert_eq!(counts(&book), (2, 0, 0));
    // An older start that comes late is that of a program that ended.
    book.started(PID, 15, true);
    assert!(!book.waits(PID));
    book.started(PID, 40, true);
    assert!(book.waits(PID));
    book.finish(&[], only(&[PID]));
    assert_eq!(counts(&book), (2, 1, 0));
}

/// The walk over all ends is made once after each list, however many come.
#[test]
fn room_is_looked_for_once_after_each_list() {
    let mut book = UnseenPrograms::default();
    for pid in 1..=MAX_UNSEEN as u32 {
        end(&mut book, pid, 50);
    }
    for start in [10, 20] {
        let asked = std::cell::Cell::new(0);
        book.listed(&live(&[]), Some(start), None, true, only(&[]), || {
            asked.set(asked.get() + 1);
            BTreeSet::new()
        });
        for pid in [9_998, 9_999] {
            book.ended(pid, 50, true, || {
                asked.set(asked.get() + 1);
                BTreeSet::new()
            });
        }
        assert_eq!(asked.get(), 1);
    }
}

/// Beyond the kept numbers only the count is known.
#[test]
fn a_program_without_a_kept_number_is_only_counted() {
    let mut counted = Counted::default();
    counted.add(1);
    counted.add(1);
    counted.take_back(1);
    assert_eq!((counted.count, counted.pids()), (1, vec![1]));
    counted.take_back(1);
    counted.count = 1;
    assert_eq!(counted.numbers(), "");
}

#[test]
fn the_text_says_how_many_and_which_and_nothing_when_all_were_read() {
    assert_eq!(Unseen::default().text(), None);
    let one = Unseen::new(&[12], &[], 0);
    assert_eq!(
        one.text().unwrap(),
        "1 program ended before p11scope could read it (pids 12)"
    );
    let ended: Vec<u32> = (1..=12).collect();
    let all = Unseen::new(&ended, &[20, 21], 3);
    assert_eq!(
        all.text().unwrap(),
        "12 programs ended before p11scope could read them (pids 1, 2, 3, 4, 5, 6, 7, 8, \
         9, 10, and 2 more), 2 programs still ran unread at the end (pids 20, 21), up to 3 programs could not be followed"
    );
    assert_eq!(all.total(), 17);
    let json = all.json();
    assert_eq!(json["ended_unread"], 12);
    assert_eq!(json["alive_at_end_pids"], serde_json::json!([20, 21]));
    assert_eq!(json["not_tracked"], 3);
}

/// What is told of a program that p11scope read, late or for another number.
#[test]
fn a_late_reading_of_the_former_process_says_nothing_of_the_new_one() {
    let mut book = UnseenPrograms::default();
    book.read(PID, 557, born(480));
    end(&mut book, PID, 707);
    end(&mut book, PID, 738);
    assert_eq!(counts(&book), (1, 0, 0));
    book.read(PID, 701, born(480));
    assert_eq!(counts(&book), (1, 0, 0));
}

#[test]
fn a_process_that_left_and_came_back_is_read_again() {
    let runs = |pids: &'static [u32]| move |pid: u32| pids.contains(&pid).then_some(born(50));
    let mut book = UnseenPrograms::default();
    book.listed(
        &live(&[PID]),
        Some(100),
        Some(101),
        true,
        runs(&[PID]),
        BTreeSet::new,
    );
    book.read(PID, 100, born(50));
    book.found_gone(PID, 200, born(50), BTreeSet::new);
    book.listed(
        &live(&[]),
        Some(210),
        Some(211),
        true,
        runs(&[PID]),
        BTreeSet::new,
    );
    // It can have started another program outside.
    let mut only_at_the_stop = book.clone();
    only_at_the_stop.finish(&[PID], runs(&[PID]));
    assert_eq!(counts(&only_at_the_stop), (0, 1, 0));
    book.listed(
        &live(&[PID]),
        Some(300),
        Some(301),
        true,
        runs(&[PID]),
        BTreeSet::new,
    );
    book.arrived(PID, Some(301), born(50));
    assert!(book.waits(PID));
    let mut runs_on = book.clone();
    let mut read = book.clone();
    end(&mut book, PID, 310);
    book.finish(&[], runs(&[]));
    assert_eq!(counts(&book), (1, 0, 0));
    runs_on.finish(&[PID], runs(&[PID]));
    assert_eq!(counts(&runs_on), (0, 1, 0));
    read.read(PID, 305, born(50));
    read.finish(&[PID], runs(&[PID]));
    assert_eq!(counts(&read), (0, 0, 0));
}

#[test]
fn a_part_of_the_list_does_not_say_who_left() {
    let mut book = UnseenPrograms::default();
    list(&mut book, &[PID], 10);
    book.read(PID, 12, born(5));
    let runs = |_: u32| Some(born(5));
    book.listed(&live(&[]), Some(20), Some(21), false, runs, BTreeSet::new);
    book.arrived(PID, Some(30), born(5));
    book.finish(&[PID], runs);
    assert_eq!(counts(&book), (0, 0, 0));
}

#[test]
fn a_program_that_a_followed_one_starts_has_to_be_read_again() {
    let runs = |pid: u32| (pid == PID).then_some(born(50));
    let mut book = UnseenPrograms::default();
    book.listed(
        &live(&[PID]),
        Some(100),
        Some(101),
        true,
        runs,
        BTreeSet::new,
    );
    book.read(PID, 100, born(50));
    book.started(PID, 200, true);
    // A reading that began before says nothing of the new program.
    book.read(PID, 199, born(50));
    let mut unread = book.clone();
    end(&mut unread, PID, 300);
    assert_eq!(counts(&unread), (1, 0, 0));
    book.read(PID, 201, born(50));
    end(&mut book, PID, 300);
    book.finish(&[], only(&[]));
    assert_eq!(counts(&book), (0, 0, 0));
}

#[test]
fn a_program_with_its_own_row_is_not_named_again() {
    let mut book = UnseenPrograms::default();
    list(&mut book, &[PID], 10);
    book.read(PID, 11, None);
    book.started(PID, 20, true);
    book.last_has_own_row(PID);
    let mut next = book.clone();
    end(&mut book, PID, 30);
    assert_eq!(counts(&book), (0, 0, 0));
    // The row says nothing of what it starts later.
    next.started(PID, 25, true);
    end(&mut next, PID, 30);
    assert_eq!(counts(&next), (1, 0, 0));
}

/// The numbers of the helpers here are above every real one.
const HELPER: u32 = 1 << 30;

#[test]
fn a_helper_is_left_out_whenever_it_is_told() {
    let helper = HELPER;
    helper_forked(helper, 100);
    let mut early = UnseenPrograms::default();
    list(&mut early, &[], 90);
    early.arrived(helper, Some(110), None);
    child_collected(helper, || Some(200));
    assert!(!is_helper(helper));
    // Listed while it ran, told only after it was collected.
    let mut late = UnseenPrograms::default();
    list(&mut late, &[], 90);
    late.arrived(helper, Some(110), None);
    late.started(helper, 150, true);
    for book in [&mut early, &mut late] {
        assert_eq!(end(book, helper, 199), Ended::NotAsked);
        book.finish(&[], only(&[]));
        assert_eq!(counts(book), (0, 0, 0));
    }
}

#[test]
fn a_program_that_had_the_number_before_or_after_a_helper_counts() {
    let helper = HELPER + 1;
    helper_forked(helper, 100);
    child_collected(helper, || Some(200));
    let mut book = UnseenPrograms::default();
    assert_eq!(end(&mut book, helper, 50), Ended::Unread { waited: false });
    list(&mut book, &[], 210);
    assert_eq!(end(&mut book, helper, 250), Ended::Unread { waited: false });
    assert_eq!(counts(&book), (2, 0, 0));
}

/// Without a clock in common the end is known only as "not later than now".
#[test]
fn the_end_of_a_helper_that_was_collected_before_its_record_came() {
    let helper = HELPER + 2;
    let mut book = UnseenPrograms::default();
    list(&mut book, &[], 90);
    helper_forked(helper, 100);
    child_collected(helper, || Some(200));
    let told = book.ended(helper, 260, false, BTreeSet::new);
    assert_eq!(told, Ended::NotAsked);
    assert_eq!(counts(&book), (0, 0, 0));
}

#[test]
fn a_capture_of_one_process_counts_it_and_nobody_else() {
    let mut book = UnseenPrograms::about(Some(PID));
    book.read(PID, 100, born(50));
    book.arrived(PID + 1, Some(110), None);
    book.started(PID + 2, 110, true);
    assert_eq!(end(&mut book, PID + 1, 120), Ended::NotAsked);
    book.started(PID, 130, true);
    assert_eq!(end(&mut book, PID, 140), Ended::Unread { waited: true });
    // Another process gets the number.
    assert_eq!(end(&mut book, PID, 500), Ended::NotAsked);
    book.finish(&[PID, PID + 2], only(&[PID, PID + 2]));
    assert_eq!(counts(&book), (1, 0, 0));
}

/// The book of `run` with the command `PID`.
fn held() -> UnseenPrograms {
    let mut book = UnseenPrograms::default();
    book.new_programs_are_held(PID);
    book.read(PID, 5, None);
    list(&mut book, &[PID], 10);
    book
}

#[test]
fn nothing_is_missing_of_a_program_that_was_held() {
    let mut book = held();
    for pid in 1..=50 {
        assert_eq!(end(&mut book, pid, 100), Ended::Held { waited: false });
    }
    book.arrived(60, Some(20), None);
    assert!(book.is_held(60));
    book.started(60, 30, true);
    book.finish(&[PID, 60], only(&[PID, 60]));
    assert_eq!(counts(&book), (0, 0, 0));
}

/// A program is looked at before anybody reported it. The answer is the same.
#[test]
fn a_program_that_nobody_reported_yet_is_held_too() {
    assert!(
        !UnseenPrograms::default().is_held_now(7),
        "nothing is stopped"
    );
    let mut book = held();
    assert!(book.is_held_now(7) && !book.is_held(7));
    assert!(!book.is_held_now(PID), "the command itself never is");

    book.went_on_unhooked(8, 25);
    assert!(!book.is_held_now(8), "it went on without its hooks");
    end(&mut book, 8, 30);
    assert!(!book.is_held_now(8), "nor after its end");

    end(&mut book, 9, 30);
    assert!(book.is_held_now(9), "the number can have a new process");
    book.hold_fails(40);
    assert!(
        !book.is_held_now(7) && !book.is_held_now(9),
        "no stop works now"
    );
    book.hold_works_again(50);
    assert!(!book.is_held_now(7), "it can have started before");
    list(&mut book, &[PID], 60);
    assert!(book.is_held_now(7), "it started after the last list");
}

#[test]
fn what_the_command_starts_in_its_place_is_not_held() {
    let mut book = held();
    book.started(PID, 30, true);
    assert_eq!(end(&mut book, PID, 40), Ended::Unread { waited: true });
    assert_eq!(counts(&book), (1, 0, 0));
}

#[test]
fn a_program_that_went_on_without_its_hooks_counts_until_it_starts_another() {
    let mut book = held();
    book.arrived(7, Some(20), None);
    book.went_on_unhooked(7, 25);
    book.went_on_unhooked(8, 25);
    assert!(!book.is_held(7));
    assert_eq!(end(&mut book, 8, 50), Ended::Unread { waited: true });
    let mut next = book.clone();
    end(&mut book, 7, 50);
    assert_eq!(counts(&book), (2, 0, 0));
    next.started(7, 30, true);
    assert_eq!(end(&mut next, 7, 50), Ended::Held { waited: true });
    assert_eq!(counts(&next), (1, 0, 0));
}

#[test]
fn only_programs_that_ran_while_files_stopped_nobody_count() {
    let mut book = held();
    book.arrived(7, Some(20), None);
    end(&mut book, 7, 30);
    book.arrived(8, Some(35), None);
    book.hold_fails(40);
    end(&mut book, 8, 45);
    book.hold_works_again(60);
    list(&mut book, &[PID], 70);
    end(&mut book, 9, 80);
    assert_eq!(counts(&book), (1, 0, 0));
    assert_eq!(book.report().ended_unread.pids(), [8]);
    book.arrived(10, Some(85), None);
    book.finish(&[PID, 10], only(&[PID, 10]));
    // What is said stays said.
    book.hold_fails(90);
    end(&mut book, 10, 95);
    assert_eq!(counts(&book), (1, 0, 0));
}

/// A program that only forked, whose end is told after a list that was made
/// later: nothing says when it started, so it can have run while files stopped
/// nobody.
#[test]
fn an_end_told_after_a_later_list_does_not_say_when_the_program_started() {
    let mut book = held();
    book.hold_fails(40);
    book.hold_works_again(60);
    list(&mut book, &[PID], 70);
    assert_eq!(end(&mut book, 9, 65), Ended::Unread { waited: false });
    assert_eq!(counts(&book), (1, 0, 0));
}

/// A list that names only a part does not say that the others did not run yet.
#[test]
fn a_part_of_the_list_does_not_say_who_had_not_started() {
    let mut book = UnseenPrograms::default();
    list(&mut book, &[], 10);
    book.listed(
        &live(&[]),
        Some(50),
        Some(51),
        false,
        only(&[7]),
        BTreeSet::new,
    );
    list(&mut book, &[7], 60);
    let no_limit = Some(Born {
        ticks: 1,
        not_before: None,
    });
    book.arrived(7, Some(62), no_limit);
    // Its exec, told late: the same program.
    book.started(7, 30, true);
    book.finish(&[7], only(&[7]));
    assert_eq!(counts(&book), (0, 1, 0));
}

/// A full book let a program go: its end, told after more lists, counts it no
/// second time.
#[test]
fn an_end_told_several_lists_late_is_not_counted_twice() {
    let mut book = UnseenPrograms::default();
    let many = MAX_UNSEEN as u32;
    let full = || (1..=many).collect();
    assert!(book.arrived(many + 1, Some(4), None));
    for pid in 1..=many {
        end(&mut book, pid, 5);
    }
    for start in [10, 20, 30] {
        book.listed(
            &live(&[]),
            Some(start),
            Some(start + 1),
            true,
            only(&[]),
            full,
        );
    }
    assert_eq!(counts(&book), (u64::from(many), 0, 1));
    assert_eq!(end(&mut book, many + 1, 8), Ended::NoRoom);
    assert_eq!(counts(&book), (u64::from(many), 0, 1));
}

/// The same for one that found no room while it ran.
#[test]
fn an_end_of_one_without_room_is_not_counted_twice() {
    let mut book = UnseenPrograms::default();
    for pid in 1..=MAX_RUNNING as u32 {
        assert!(book.arrived(pid, Some(4), None));
    }
    let late = MAX_RUNNING as u32 + 1;
    assert!(!book.arrived(late, Some(5), None));
    let running: Vec<u32> = (1..late).collect();
    list(&mut book, &running, 10);
    assert_eq!(end(&mut book, late, 8), Ended::NoRoom);
    assert_eq!(counts(&book), (0, 0, 1));
}

/// A list can miss a program before the kernel's record of its end was read.
/// Making room must not lose that the end is already counted.
#[test]
fn a_record_that_comes_after_its_program_made_room_counts_nothing() {
    let mut book = UnseenPrograms::default();
    book.arrived(PID, Some(10), None);
    list(&mut book, &[], 20);
    assert_eq!(counts(&book), (1, 0, 0));
    list(&mut book, &[], 30);
    // The book is full, so the next end forgets the old ones.
    for pid in 1..=MAX_UNSEEN as u32 {
        end(&mut book, pid, 40);
    }
    assert!(!book.is_known(PID), "it made room");
    let before = counts(&book);
    list(&mut book, &[], 50);
    list(&mut book, &[], 60);
    book.started(PID, 12, true);
    assert!(matches!(end(&mut book, PID, 15), Ended::Repeated));
    assert_eq!(counts(&book), before);
    assert!(!book.overflowed() && !book.is_known(PID));
    // The next program with that number counts as ever.
    assert_eq!(end(&mut book, PID, 70), Ended::Unread { waited: false });
}

/// Programs that were read and ended later count apart, once each: by the
/// record of the end, by a list that lacks them, or by a look at the stop.
/// Another program in the same process (exec) ends the one before it.
#[test]
fn a_program_that_ended_after_it_was_read_counts_once() {
    let read = || {
        let mut book = UnseenPrograms::default();
        list(&mut book, &[1, PID], 10);
        book.read(1, 12, None);
        book.read(PID, 12, None);
        book
    };
    let mut goes_on = read();
    goes_on.finish(&[1, PID], only(&[1, PID]));
    assert_eq!(goes_on.ended_after_read(), 0);

    let mut told = read();
    assert_eq!(end(&mut told, PID, 20), Ended::Read);
    list(&mut told, &[1], 30);
    told.finish(&[1], only(&[1]));
    assert_eq!(told.ended_after_read(), 1);

    let mut missed = read();
    list(&mut missed, &[1], 30);
    assert_eq!(end(&mut missed, PID, 20), Ended::Read);
    missed.finish(&[1], only(&[1]));
    assert_eq!(missed.ended_after_read(), 1);

    let mut at_the_stop = read();
    at_the_stop.finish(&[1], only(&[1]));
    assert_eq!(at_the_stop.ended_after_read(), 1);

    let mut replaced = read();
    replaced.started(PID, 20, true);
    assert_eq!(replaced.ended_after_read(), 1);
    replaced.started(PID, 21, true);
    assert_eq!(replaced.ended_after_read(), 1, "nobody read the second one");
    replaced.finish(&[1, PID], only(&[1, PID]));
    assert_eq!(counts(&replaced), (0, 1, 0));
}
