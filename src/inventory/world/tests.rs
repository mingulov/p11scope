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
const KNOWN: [(Kind, &str); 7] = [
    // KI-58 in docs/known-limitations.md: calls of a new program are taken back
    // into a gap, or stand at the library without their program. Its row then
    // says that there were none.
    (Kind::TakenBack, "no mapping ties the caller to this module"),
    (Kind::TakenBack, "the current physical owner is not proven"),
    (Kind::Unidentified, "some have no known program"),
    (Kind::WrongVerdict, "told elsewhere: some"),
    // The use of a library that has no place in the report has a gap, but not
    // the number of calls.
    (Kind::LeftOut, "a gap has no number"),
    (Kind::Short, "a gap has no number"),
    // Calls read after the counting ended have the number, but not the process.
    (Kind::Nameless, "in gaps that name no process"),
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
