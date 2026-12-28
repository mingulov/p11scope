//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The book alone: each program counts once, whichever fact comes first.

use super::*;

const PID: u32 = 4242;

fn counts(book: &UnseenPrograms) -> (u64, u64, u64) {
    let seen = book.report();
    (
        seen.ended_unread.count(),
        seen.alive_at_end.count(),
        seen.not_tracked,
    )
}

fn live(pids: &[u32]) -> BTreeSet<u32> {
    pids.iter().copied().collect()
}

#[test]
fn an_end_and_a_wait_of_one_program_count_once_in_any_order() {
    let mut end_last = UnseenPrograms::default();
    assert!(end_last.wait_for(PID, Some(10), 0));
    assert_eq!(end_last.ended(PID, 20), EndTaken::OfWaiting);
    assert_eq!(end_last.ended(PID, 20), EndTaken::Repeated);
    let mut end_first = UnseenPrograms::default();
    assert_eq!(end_first.ended(PID, 20), EndTaken::OfOther);
    assert!(end_first.wait_for(PID, Some(10), 0));
    let mut found = UnseenPrograms::default();
    assert!(found.wait_for(PID, Some(10), 0));
    assert!(found.found_gone(PID));
    assert_eq!(found.ended(PID, 20), EndTaken::OfWaiting);
    for book in [&mut end_last, &mut end_first, &mut found] {
        assert!(book.has_ended(PID));
        book.listed(&live(&[]), Some(30), Some(31));
        book.finish(&[], |_, _| true, |_| false);
        assert_eq!(counts(book), (1, 0, 0));
        assert_eq!(book.report().ended_unread.pids(), [PID]);
    }
}

#[test]
fn a_late_record_of_a_program_that_left_the_list_counts_nothing_more() {
    let mut book = UnseenPrograms::default();
    book.listed(&live(&[PID]), Some(10), Some(11));
    book.wait_for(PID, Some(11), 0);
    book.listed(&live(&[]), Some(20), Some(21));
    assert_eq!(counts(&book), (1, 0, 0));
    assert_eq!(book.ended(PID, 15), EndTaken::OfOther);
    assert_eq!(counts(&book), (1, 0, 0));
    // The next program with this number.
    assert_eq!(book.ended(PID, 25), EndTaken::OfOther);
    assert_eq!(counts(&book), (2, 0, 0));
}

#[test]
fn a_program_first_seen_after_the_list_stays_in_the_book() {
    let mut book = UnseenPrograms::default();
    book.wait_for(PID, Some(25), 0);
    book.listed(&live(&[]), Some(20), Some(21));
    assert_eq!(counts(&book), (0, 0, 0));
    book.listed(&live(&[]), Some(30), Some(31));
    assert_eq!(counts(&book), (1, 0, 0));
}

#[test]
fn a_read_program_is_not_counted_and_an_end_that_came_first_is_taken_back() {
    let mut book = UnseenPrograms::default();
    book.wait_for(PID, Some(10), 0);
    book.settle(PID);
    book.finish(&[], |_, _| true, |_| false);
    assert_eq!(counts(&book), (0, 0, 0));
    book.ended(PID, 20);
    book.ended(PID + 1, 20);
    assert_eq!(counts(&book), (2, 0, 0));
    // A look that began after the end read another program.
    book.was_read(PID, 21);
    assert_eq!(counts(&book), (2, 0, 0));
    book.was_read(PID, 15);
    assert_eq!(counts(&book), (1, 0, 0));
    assert_eq!(book.report().ended_unread.pids(), [PID + 1]);
}

#[test]
fn what_waits_at_the_end_is_alive_or_ended_and_a_later_end_moves_it() {
    let mut book = UnseenPrograms::default();
    book.wait_for(PID, Some(10), 0);
    book.wait_for(PID + 1, Some(10), 0);
    book.finish(&[], |_, _| true, |pid| pid == PID);
    book.finish(&[], |_, _| true, |pid| pid == PID);
    assert_eq!(counts(&book), (1, 1, 0));
    book.ended(PID + 1, 20);
    assert_eq!(counts(&book), (2, 0, 0));
    assert!(book.report().alive_at_end.pids().is_empty());
}

#[test]
fn ends_without_room_are_not_tracked_and_old_ones_make_room() {
    let mut book = UnseenPrograms::default();
    let many = MAX_UNSEEN as u32;
    for pid in 1..=many {
        book.ended(pid, 5);
    }
    assert_eq!(book.ended(many + 1, 5), EndTaken::NoRoom { first: true });
    assert_eq!(book.ended(many + 2, 5), EndTaken::NoRoom { first: false });
    assert_eq!(counts(&book), (u64::from(many), 0, 2));
    assert!(
        !book.wants_room(),
        "no list yet: every end can be asked for"
    );
    book.listed(&live(&[7]), Some(10), Some(11));
    assert!(book.wants_room());
    book.forget_old_ends(&live(&[8]));
    assert_eq!(book.ends_kept(), 2, "7 is on the list, 8 is still held");
    assert_eq!(book.ended(many + 3, 12), EndTaken::OfOther);
}

#[test]
fn the_text_says_how_many_and_which_and_nothing_when_all_were_read() {
    assert_eq!(Unseen::default().text(), None);
    let one = Unseen::for_test(&[12], &[], 0);
    assert_eq!(
        one.text().unwrap(),
        "1 program ended before p11scope could read it (pids 12)"
    );
    let ended: Vec<u32> = (1..=12).collect();
    let all = Unseen::for_test(&ended, &[20, 21], 3);
    assert_eq!(
        all.text().unwrap(),
        "12 programs ended before p11scope could read them (pids 1, 2, 3, 4, 5, 6, 7, 8, \
         9, 10, and 2 more), 2 programs still ran unread at the end (pids 20, 21), 3 programs could not be followed"
    );
    assert_eq!(all.total(), 17);
    let json = all.json();
    assert_eq!(json["ended_unread"], 12);
    assert_eq!(json["alive_at_end_pids"], serde_json::json!([20, 21]));
    assert_eq!(json["not_tracked"], 3);
}
