//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov

use super::course::{course, text};
use super::search::{Plan, played, played_and_told, search};
use super::truth::Kind;
use super::watch::Files;
use std::sync::Arc;
use std::time::Duration;

fn setting(name: &str) -> Option<u64> {
    let value = std::env::var(name).ok()?;
    Some(
        value
            .parse()
            .unwrap_or_else(|_| panic!("{name} is a number")),
    )
}

/// Shows what p11scope decided in the course in the file that
/// `P11SCOPE_COURSE` names, and its whole report.
#[test]
fn a_course_from_a_file() {
    let Some(file) = std::env::var_os("P11SCOPE_COURSE") else {
        return;
    };
    let words = std::fs::read_to_string(file).expect("the file with the course");
    let (report, faults) = played_and_told(&course(&words), &Arc::new(Files::new()), true);
    if let Some(report) = report {
        println!("{}", report.decisions.as_deref().unwrap_or_default());
        println!("{}", report.text());
    }
    for fault in &faults {
        println!("{fault}");
    }
    assert!(faults.is_empty());
}

/// Faults of today. Who repairs one takes it out here.
const KNOWN: [(Kind, &str); 8] = [
    // The use of a library that has no place in the report has a gap, but not
    // the number of calls.
    (Kind::LeftOut, "a gap has no number"),
    (Kind::Short, "a gap has no number"),
    // Calls read after the counting ended have the number, but not the process.
    (Kind::Nameless, "in gaps that name no process"),
    // Calls that nobody can be proven to have made stand at the library, with
    // their number. A process number that was used twice within one look, two
    // program starts after the call (the binder keeps the last two), or a
    // process that has ended after a program start.
    (Kind::Unidentified, "exec_after_admission"),
    // Calls of two programs of a process were read before the record that says
    // when the second one started.
    (Kind::Unidentified, "exec_ambiguous"),
    // A process started two programs one right after the other. The first one's
    // call showed that it began, and it was gone when p11scope looked.
    (Kind::Unidentified, "exec_transition"),
    // Calls made while the counting ends are in a gap with their number, and
    // the row ends a moment too late for them.
    (Kind::WrongVerdict, "told elsewhere: some"),
    // The program became another one before a look showed the library in it.
    // The gap has the calls and the process.
    (Kind::TakenBack, "no mapping ties the caller to this module"),
];

/// Made-up courses, each time the same few. `scripts/find-faults.sh` plays as
/// many as a time allows.
#[test]
fn a_report_says_what_was() {
    let plan = Plan {
        seed: setting("P11SCOPE_COURSES_SEED").unwrap_or(1),
        longest: 40,
    };
    let findings = match setting("P11SCOPE_COURSES_SECONDS") {
        None => search(plan, 250, Duration::from_secs(60)),
        Some(seconds) => search(plan, u64::MAX, Duration::from_secs(seconds)),
    };
    println!("{findings}");
    if let Some(file) = std::env::var_os("P11SCOPE_COURSES_FAILING") {
        std::fs::write(file, &findings.failing).expect("the list of failing courses");
    }
    assert!(
        !findings.other_than(&KNOWN),
        "a fault that is not known, see above"
    );
}

/// What a course is told as in a test is what is played.
#[test]
fn a_course_is_the_same_as_its_text() {
    let words = "A starts\nA loads x\nB starts\nA calls x 3 times\np11scope has published\n\
                 A forks C\nthe next look misses C\nC becomes another program\nA unloads x\n\
                 the next record is lost\nB starts itself anew\n200 ms go by\nB ends\n\
                 the user stops p11scope\n";
    assert_eq!(text(&course(words)), words);
}

/// The kinds of fault in the report of a course.
fn kinds(words: &str) -> Vec<Kind> {
    let (_, faults) = played(&course(words), &Arc::new(Files::new()));
    for fault in &faults {
        println!("{fault}");
    }
    faults.iter().map(|fault| fault.kind).collect()
}

#[test]
fn a_plain_course_has_no_fault() {
    let words = "A starts
                 A loads x
                 p11scope has published
                 A calls x 3 times
                 p11scope has published
                 A calls x 2 times
                 A ends";
    assert_eq!(kinds(words), []);
}

/// Three courses of KI-58: a program that starts during the capture calls
/// before p11scope knows it, or knows what it has loaded.
#[test]
fn a_program_that_was_not_whole_at_the_first_look_keeps_its_calls() {
    let words = "C starts
                 C loads x
                 p11scope has set its hooks
                 C calls x 1 times
                 p11scope has looked at the programs
                 p11scope has published
                 C calls x 1 times";
    assert_eq!(kinds(words), []);
}

#[test]
fn a_program_that_calls_before_its_library_is_seen_gets_the_calls() {
    let words = "A starts
                 A loads x
                 C starts
                 p11scope has set its hooks
                 C loads x
                 the next look misses C
                 C calls x 1 times";
    assert_eq!(kinds(words), []);
}

#[test]
fn a_program_that_calls_before_it_is_seen_gets_the_calls() {
    let words = "A starts
                 A loads y
                 p11scope has set its hooks
                 A forks C
                 the next look misses C
                 C calls y 1 times";
    assert_eq!(kinds(words), []);
}

/// A program that starts itself anew after a call keeps that call.
#[test]
fn a_program_that_starts_another_one_after_its_call_keeps_the_call() {
    let words = "C starts
                 C loads x
                 p11scope has read the counters
                 C calls x 1 times
                 p11scope has published
                 p11scope has published
                 C starts itself anew
                 C loads x
                 C calls x 1 times";
    assert_eq!(kinds(words), []);
}

/// The program was read after the process had become another one: the call of
/// the first one is not told at the second.
#[test]
fn a_program_does_not_get_the_calls_of_the_one_before_it() {
    let words = "B starts
                 B loads x
                 p11scope has published
                 p11scope has looked at the programs
                 A starts
                 A loads x
                 A calls x 1 times
                 p11scope has looked at the programs
                 p11scope has read the records
                 A becomes another program
                 the next records come late
                 A loads x";
    assert!(!kinds(words).contains(&Kind::SomeoneElses));
}

/// A process whose calls are all counted becomes another program after a look
/// showed a second library in it.
#[test]
fn a_program_ends_with_all_its_calls_counted() {
    let words = "B starts
                 B loads x
                 p11scope has published
                 B calls x 1 times
                 p11scope has set its hooks
                 B loads y
                 p11scope has set its hooks
                 B becomes another program";
    assert_eq!(kinds(words), []);
}
