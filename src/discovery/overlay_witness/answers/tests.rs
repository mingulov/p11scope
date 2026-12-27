//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov

use super::*;
use scopekit_identity::file::change::Pin;

const SAME: WitnessOutcome = WitnessOutcome {
    verdict: WitnessVerdict::SameFile,
    diagnosis: None,
};
const OTHER: WitnessOutcome = WitnessOutcome {
    verdict: WitnessVerdict::OtherFile,
    diagnosis: None,
};
const QUICK: Duration = Duration::from_micros(1);

/// Long after the change times of [`question`].
fn later(pass: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(10_000 + pass)
}

fn row(inode: u64) -> ObjectKey {
    ObjectKey {
        device: scopekit_procfs::maps::Device {
            major: 0,
            minor: 42,
        },
        inode,
    }
}

fn question(pid: u32, changed: i64) -> Question {
    Question {
        pid,
        start_time: 5,
        range: (0x1000, 0x2000),
        mapped: row(7),
        file: Stamp::joined(42, Pin::from_parts(7, 100, (changed, 0))),
    }
}

/// One pass over these programs; the kernel says `outcome` about each. Who was
/// asked, and who waits for the next pass.
fn pass(
    answers: &mut Answers,
    number: u64,
    pids: impl Iterator<Item = u32>,
    outcome: WitnessOutcome,
) -> (Vec<u32>, Vec<u32>) {
    let (mut asked, mut waiting) = (Vec::new(), Vec::new());
    answers.begin_pass(later(number));
    for pid in pids {
        let questions = [question(pid, 100)];
        match answers.next(&questions) {
            Next::Ask => {
                answers.note(&questions, outcome, QUICK);
                asked.push(pid);
            }
            Next::Wait => waiting.push(pid),
            Next::Known(known) => assert_eq!(known, outcome),
        }
    }
    (asked, waiting)
}

#[test]
fn a_large_cgroup_is_answered_over_several_passes() {
    let mut answers = Answers::default();
    let mut first = Vec::new();
    for number in 1..=3 {
        let (asked, waiting) = pass(&mut answers, number, 0..150, SAME);
        assert!(asked.len() <= QUESTIONS_PER_PASS as usize);
        first.extend(asked);
        first.sort_unstable();
        first.dedup();
        assert_eq!(first.len() + waiting.len(), 150, "pass {number}");
    }
    assert_eq!(first, (0..150).collect::<Vec<_>>());
    // From then on only some are asked again, each in turn.
    let mut again = Vec::new();
    for number in 4..=13 {
        let (now, waiting) = pass(&mut answers, number, 0..150, SAME);
        assert!(now.len() <= ASKED_AGAIN_PER_PASS && waiting.is_empty());
        again.extend(now);
    }
    again.sort_unstable();
    again.dedup();
    assert_eq!(again, first, "every answer had its turn");
}

#[test]
fn slow_answers_end_the_share_of_a_pass_too() {
    let mut answers = Answers::default();
    answers.begin_pass(later(1));
    let first = [question(1, 100)];
    assert_eq!(answers.next(&first), Next::Ask);
    answers.note(&first, SAME, TIME_PER_PASS);
    assert_eq!(answers.next(&[question(2, 100)]), Next::Wait);
    answers.begin_pass(later(2));
    assert_eq!(answers.next(&[question(2, 100)]), Next::Ask);
}

/// The program loaded the library again after a change in its container.
#[test]
fn the_same_file_can_become_another_one_in_its_turn() {
    let mut answers = Answers::default();
    let one = [question(1, 100)];
    answers.begin_pass(later(1));
    answers.note(&one, SAME, QUICK);
    answers.begin_pass(later(2));
    assert_eq!(answers.next(&one), Next::Ask);
    assert_eq!(answers.note(&one, OTHER, QUICK), OTHER);
    assert_eq!(answers.next(&one), Next::Known(OTHER));
}

/// Keys do not come and go with the load of the machine.
#[test]
fn an_answer_stands_while_the_repeated_question_gets_none() {
    let failed = unavailable(WitnessStage::TargetOverdue);
    for earlier in [SAME, OTHER] {
        let mut answers = Answers::default();
        let one = [question(1, 100)];
        answers.begin_pass(later(1));
        answers.note(&one, earlier, QUICK);
        answers.begin_pass(later(2));
        assert_eq!(answers.next(&one), Next::Ask);
        assert_eq!(answers.note(&one, failed, QUICK), earlier);
        assert_eq!(answers.next(&one), Next::Known(earlier));
        // No question is left in this pass: the same.
        answers.begin_pass(later(3));
        answers.spend_share_for_test();
        assert_eq!(answers.next(&one), Next::Known(earlier));
    }
}

#[test]
fn many_other_files_leave_a_turn_for_the_same_file() {
    let mut answers = Answers::default();
    answers.begin_pass(later(1));
    for pid in 0..60 {
        let outcome = if pid < 4 { SAME } else { OTHER };
        answers.note(&[question(pid, 100)], outcome, QUICK);
    }
    answers.begin_pass(later(2));
    let due = |it: &u32| answers.kept[&question(*it, 100)].is_due;
    assert_eq!((0..4).filter(due).count(), SAME_AGAIN_PER_PASS);
    assert_eq!((0..60).filter(due).count(), ASKED_AGAIN_PER_PASS);
}

/// A changed copy, another program with the number and another mapping are all
/// new questions.
#[test]
fn an_answer_is_about_one_file_and_one_mapping_only() {
    let mut answers = Answers::default();
    answers.begin_pass(later(1));
    let known = question(1, 100);
    answers.note(&[known], SAME, QUICK);
    assert_eq!(answers.next(&[known]), Next::Known(SAME));
    let start_time = Question {
        start_time: 6,
        ..known
    };
    let range = Question {
        range: (0x2000, 0x3000),
        ..known
    };
    let mapped = Question {
        mapped: row(8),
        ..known
    };
    for other in [question(1, 101), start_time, range, mapped] {
        assert_eq!(answers.next(&[other]), Next::Ask, "{other:?}");
        assert_eq!(answers.next(&[known, other]), Next::Ask, "{other:?}");
    }
}

/// The file can have been copied between its opening and the reading of its
/// stamp: the stamp is then the one of the copy, the answer is not.
#[test]
fn an_answer_about_a_file_that_changed_a_moment_ago_is_not_kept() {
    let mut answers = Answers::default();
    for changed in [9_999, 10_000, 10_001, 20_000] {
        answers.begin_pass(later(0));
        let fresh = question(1, changed);
        answers.note(&[fresh], SAME, QUICK);
        assert_eq!(answers.next(&[fresh]), Next::Ask, "changed at {changed}");
    }
}

/// A program can load the library again and get the new file.
#[test]
fn another_file_is_asked_about_again_in_turn() {
    let mut answers = Answers::default();
    let programs = 3 * ASKED_AGAIN_PER_PASS as u32;
    let (asked, waiting) = pass(&mut answers, 1, 0..programs, OTHER);
    assert_eq!((asked.len(), waiting.len()), (programs as usize, 0));
    let mut again = Vec::new();
    for number in 2..=4 {
        let (now, waiting) = pass(&mut answers, number, 0..programs, OTHER);
        assert_eq!((now.len(), waiting.len()), (ASKED_AGAIN_PER_PASS, 0));
        again.extend(now);
    }
    again.sort_unstable();
    assert_eq!(again, (0..programs).collect::<Vec<_>>());
    // Those that have ended do not keep the turns of the others.
    let (now, _) = pass(&mut answers, 5, programs..programs + 1, OTHER);
    assert_eq!(now, [programs]);
    let (now, _) = pass(&mut answers, 6, 0..programs + 1, OTHER);
    assert!(now.len() <= ASKED_AGAIN_PER_PASS);
}

#[test]
fn one_mapping_of_another_file_decides_for_all() {
    let mut answers = Answers::default();
    answers.begin_pass(later(1));
    let (one, two) = (question(1, 100), question(2, 100));
    let failed = unavailable(WitnessStage::TargetOverdue);
    answers.note(&[one], SAME, QUICK);
    answers.note(&[two], failed, QUICK);
    assert_eq!(answers.next(&[one, two]), Next::Known(failed));
    answers.note(&[one], OTHER, QUICK);
    assert_eq!(answers.next(&[one, two]), Next::Known(OTHER));
    assert_eq!(answers.next(&[two, one]), Next::Known(OTHER));
}

#[test]
fn only_the_answers_used_last_are_kept() {
    let mut answers = Answers::default();
    answers.begin_pass(later(1));
    answers.note(&[question(1, 100)], SAME, QUICK);
    answers.begin_pass(later(2));
    for pid in 2..=u32::try_from(ANSWERS_KEPT).unwrap() + 1 {
        answers.note(&[question(pid, 100)], SAME, QUICK);
    }
    answers.begin_pass(later(3));
    assert_eq!(answers.kept.len(), ANSWERS_KEPT);
    assert_eq!(answers.next(&[question(1, 100)]), Next::Ask);
    assert!(answers.kept.contains_key(&question(2, 100)));
    answers.begin_pass(later(3 + KEPT_UNUSED_PASSES));
    answers.pass += KEPT_UNUSED_PASSES;
    answers.begin_pass(later(4 + KEPT_UNUSED_PASSES));
    assert!(answers.kept.is_empty(), "about programs that are gone");
}
