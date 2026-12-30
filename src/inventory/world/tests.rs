//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov

use super::machine::World;
use super::watch::{Report, play};
use p11scope_made_up_world::course::course;
use p11scope_made_up_world::search::{Plan, caught, search};
use p11scope_made_up_world::{Event, Fault, Kind, judge, same};
use std::time::Duration;

/// The report of a course, or why there is none, and what is wrong with it.
/// `explain` puts what p11scope decided on the way in the report.
fn played_and_told(course: &[Event], explain: bool) -> (Option<Report>, Vec<Fault>) {
    let (report, faults) = caught(|| {
        let _clock = crate::clock::posed::pose_all();
        let world = World::new(course);
        let report = play(&world, explain);
        let complete = world.lost_records() == 0 && world.room().is_none();
        let faults = judge(&world.ran(), complete, &report.said());
        (report, faults)
    });
    (report, faults)
}

fn played(course: &[Event]) -> (Option<Report>, Vec<Fault>) {
    played_and_told(course, false)
}

/// Each course gets its own library files.
fn player() -> impl Fn(&[Event]) -> (Vec<String>, Vec<Fault>) {
    move |course| {
        let (report, faults) = played(course);
        (report.map_or_else(Vec::new, |report| report.says()), faults)
    }
}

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
    let (report, faults) = played_and_told(&course(&words), true);
    if let Some(report) = report {
        println!("{}", report.decisions.as_deref().unwrap_or_default());
        println!("{}", report.text());
        println!("inventory tells no errors, mechanisms, sessions or keys: these are not judged");
    }
    for fault in &faults {
        println!("{fault}");
    }
    assert!(faults.is_empty());
}

/// Faults of today: a kind, and words that are all in the text. Who repairs one
/// takes it out here.
const KNOWN: [(Kind, &[&str]); 14] = [
    // The use of a library that has no place in the report has a gap, but not
    // the number of calls.
    (Kind::LeftOut, &["a gap has no number"]),
    (Kind::Short, &["a gap has no number"]),
    // Calls read after the counting ended have the number, but not the process.
    (Kind::Nameless, &["in gaps that name no process"]),
    // Calls that nobody can be proven to have made stand at the library, with
    // their number: the process started another program after them, before a
    // later look found the program unchanged.
    (
        Kind::Unidentified,
        &[
            "the process ran another program after",
            "exec_after_admission",
        ],
    ),
    // The same for a process number that was used twice within one look.
    (
        Kind::Unidentified,
        &["the process number was used twice", "exec_after_admission"],
    ),
    // p11scope saw the next program of a process and settled the calls before
    // the record of its start had come: a start that hangs. No rule can refuse
    // a record that is not there, and the calls before it stand at that program.
    (
        Kind::SomeoneElses,
        &["it was seen, and the run went on, before its start was recorded"],
    ),
    (
        Kind::WrongVerdict,
        &["it was seen, and the run went on, before its start was recorded"],
    ),
    // Calls of two programs of a process were read before the record that says
    // when the second one started.
    (Kind::Unidentified, &["exec_ambiguous"]),
    // A process started two programs one right after the other. The first one's
    // call showed that it began, and it was gone when p11scope looked.
    (Kind::Unidentified, &["exec_transition"]),
    // Calls made while the counting ends are in a gap with their number, and
    // the row ends a moment too late for them.
    (Kind::WrongVerdict, &["told elsewhere: some"]),
    // The program became another one, or ended, before a look showed the
    // library in it. The gap has the calls and the process. A program that
    // still runs has the row of its calls, also when it unloaded the library.
    (
        Kind::TakenBack,
        &[
            "no look showed the library after the calls",
            "no mapping ties the caller to this module",
            "the program has ended",
        ],
    ),
    // R69: one file admitted under two numbers shares its endpoints between
    // two modules, so no row takes the calls.
    (
        Kind::TakenBack,
        &["their endpoint is shared by 2 admitted modules"],
    ),
    // R69, the same fault one step later: the pair's owner changed with the
    // second identity, and the staged counts are demoted to a gap.
    (
        Kind::TakenBack,
        &["the current physical owner is not proven"],
    ),
    // A rewritten library's new row claims its whole span while its hooks
    // were not on yet, and the changed-identity gap carries no number.
    (Kind::WrongVerdict, &["told elsewhere: none"]),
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
        None => search(plan, 250, Duration::from_secs(60), player),
        Some(seconds) => search(plan, u64::MAX, Duration::from_secs(seconds), player),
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

/// The kinds of fault in the report of a course.
fn kinds(words: &str) -> Vec<Kind> {
    let (_, faults) = played(&course(words));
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

/// The library is unloaded before a look shows it in the program, which lives
/// on: the program has the row, not only a gap.
#[test]
fn a_program_that_unloads_the_library_before_a_look_keeps_its_calls() {
    let words = "C starts
                 C loads x
                 p11scope has set its hooks
                 C calls x 5 times
                 C unloads x
                 p11scope has published
                 p11scope has published
                 p11scope has published";
    assert_eq!(kinds(words), []);
    // The hooks are there because another program holds the library.
    let words = "A starts
                 A loads x
                 p11scope has set its hooks
                 p11scope has published
                 p11scope has published
                 C starts
                 C loads x
                 C calls x 5 times
                 C unloads x
                 p11scope has published
                 p11scope has published
                 p11scope has published";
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

/// The new program of a process is seen before the record of its start: the
/// calls of the one before it are not told at it.
#[test]
fn a_start_that_hangs_leaves_the_calls_with_the_program_before() {
    let words = "B starts
                 B loads x
                 p11scope has published
                 A starts
                 A loads x
                 A calls x 3 times
                 p11scope has opened a program
                 A is about to become another program
                 A unloads x
                 p11scope has read the counters
                 p11scope has read the records
                 p11scope has read the records
                 A becomes another program
                 A loads x
                 A calls x 5 times
                 p11scope has published
                 p11scope has published";
    assert!(!kinds(words).contains(&Kind::SomeoneElses));
}

/// The sum of the programs that ended holds the calls of those it names.
#[test]
fn the_sum_of_ended_programs_names_who_made_its_calls() {
    let words = "B starts
                 B loads x
                 p11scope has published
                 A starts
                 A loads x
                 A calls x 3 times
                 A becomes another program
                 A loads x
                 p11scope has read the counters
                 A becomes another program
                 p11scope has published
                 p11scope has published";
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

/// Two threads of a program are in calls at the same time.
/// EACH START COUNTS (see `machine::Machine::calls`).
#[test]
fn calls_of_two_threads_that_overlap() {
    let words = "A starts
                 A loads x
                 p11scope has published
                 A enters x
                 A thread 2 enters x
                 p11scope has published
                 A thread 2 returns
                 A returns
                 p11scope has published
                 p11scope has published";
    assert_eq!(kinds(words), []);
}

/// A process forks and starts a program while a call of it runs.
#[test]
fn fork_and_exec_with_a_call_running() {
    let words = "A starts
                 A loads x
                 p11scope has published
                 A enters x
                 A forks C
                 p11scope has published
                 p11scope has published
                 A becomes another program
                 p11scope has published
                 p11scope has published";
    assert_eq!(kinds(words), []);
}

/// The session numbers of two programs are equal, and their calls stay apart.
#[test]
fn two_programs_with_equal_session_numbers() {
    let words = "A starts
                 A loads x
                 B starts
                 B loads x
                 p11scope has published
                 A opens a session in x
                 B opens a session in x
                 A signs with mechanism 251 in x
                 B closes session 1 in x
                 p11scope has published
                 p11scope has published";
    assert_eq!(kinds(words), []);
}

/// A call that is left by a jump was made.
/// EACH START COUNTS (see `machine::Machine::calls`).
#[test]
fn a_call_that_never_returns() {
    let words = "A starts
                 A loads x
                 p11scope has published
                 A enters x
                 p11scope has published
                 A jumps out
                 p11scope has published
                 A ends";
    assert_eq!(kinds(words), []);
}

/// A call that runs when the watching starts is not counted, and the row says
/// that some may be missing.
/// EACH START COUNTS (see `machine::Machine::calls`).
#[test]
fn a_call_in_flight_when_the_watching_starts() {
    let words = "A starts
                 A loads x
                 A enters x
                 p11scope has set its hooks
                 p11scope has published
                 A returns
                 A calls x 2 times
                 p11scope has published
                 p11scope has published";
    assert_eq!(kinds(words), []);
}

/// A call made while the hooks are taken off is counted by the kernel and read
/// after the counting has ended: no row has it.
#[test]
fn a_call_after_the_end_of_the_counting_is_in_no_row() {
    let words = "C starts
                 C loads x
                 p11scope has read the counters
                 C closes session 1 in x
                 p11scope has set its hooks
                 the user stops p11scope
                 p11scope has read the counters
                 C calls x 1 times";
    assert_eq!(kinds(words), []);
}

/// One missed proof must not cost a program its row for good: the library it
/// calls is refused for one pass, then back. All calls stay in the row.
#[test]
fn a_call_stays_in_its_row_when_its_library_is_refused_for_one_pass() {
    let words = "A starts
                 A loads x
                 p11scope has published
                 A calls x 3 times
                 p11scope has published
                 p11scope has published
                 the next look refuses x
                 A calls x 1 times
                 p11scope has published
                 A calls x 2 times
                 p11scope has published
                 p11scope has published
                 A ends";
    assert_eq!(kinds(words), []);
}

/// The same with the proof missing for two passes.
#[test]
fn a_call_stays_in_its_row_when_its_library_is_refused_for_two_passes() {
    let words = "A starts
                 A loads x
                 p11scope has published
                 A calls x 3 times
                 p11scope has published
                 p11scope has published
                 the next look refuses x
                 A calls x 1 times
                 p11scope has published
                 the next look refuses x
                 p11scope has published
                 A calls x 2 times
                 p11scope has published
                 p11scope has published
                 A ends";
    assert_eq!(kinds(words), []);
}

/// The same with the proof missing for five passes.
#[test]
fn a_call_stays_in_its_row_when_its_library_is_refused_for_five_passes() {
    let words = "A starts
                 A loads x
                 p11scope has published
                 A calls x 3 times
                 p11scope has published
                 p11scope has published
                 the next look refuses x
                 A calls x 1 times
                 p11scope has published
                 the next look refuses x
                 p11scope has published
                 the next look refuses x
                 p11scope has published
                 the next look refuses x
                 p11scope has published
                 the next look refuses x
                 p11scope has published
                 A calls x 2 times
                 p11scope has published
                 p11scope has published
                 A ends";
    assert_eq!(kinds(words), []);
}

/// One library of a program is refused; the row of its other library keeps
/// every call, and the other program that shares it is not touched.
#[test]
fn a_call_stays_in_its_row_when_another_library_is_refused_for_one_pass() {
    let words = "A starts
                 A loads x
                 A loads y
                 B starts
                 B loads x
                 p11scope has published
                 A calls x 3 times
                 B calls x 3 times
                 p11scope has published
                 p11scope has published
                 the next look refuses y
                 A calls x 1 times
                 p11scope has published
                 A calls x 2 times
                 B calls x 2 times
                 p11scope has published
                 p11scope has published
                 A ends
                 B ends";
    assert_eq!(kinds(words), []);
}

/// The same with the proof missing for two passes.
#[test]
fn a_call_stays_in_its_row_when_another_library_is_refused_for_two_passes() {
    let words = "A starts
                 A loads x
                 A loads y
                 B starts
                 B loads x
                 p11scope has published
                 A calls x 3 times
                 B calls x 3 times
                 p11scope has published
                 p11scope has published
                 the next look refuses y
                 A calls x 1 times
                 p11scope has published
                 the next look refuses y
                 p11scope has published
                 A calls x 2 times
                 B calls x 2 times
                 p11scope has published
                 p11scope has published
                 A ends
                 B ends";
    assert_eq!(kinds(words), []);
}

/// The same with the proof missing for five passes.
#[test]
fn a_call_stays_in_its_row_when_another_library_is_refused_for_five_passes() {
    let words = "A starts
                 A loads x
                 A loads y
                 B starts
                 B loads x
                 p11scope has published
                 A calls x 3 times
                 B calls x 3 times
                 p11scope has published
                 p11scope has published
                 the next look refuses y
                 A calls x 1 times
                 p11scope has published
                 the next look refuses y
                 p11scope has published
                 the next look refuses y
                 p11scope has published
                 the next look refuses y
                 p11scope has published
                 the next look refuses y
                 p11scope has published
                 A calls x 2 times
                 B calls x 2 times
                 p11scope has published
                 p11scope has published
                 A ends
                 B ends";
    assert_eq!(kinds(words), []);
}

/// One pass does not read the program at all; the next one does again. All
/// calls stay in the row.
#[test]
fn a_call_stays_in_its_row_when_one_pass_does_not_read_its_program() {
    let words = "A starts
                 A loads x
                 p11scope has published
                 A calls x 3 times
                 p11scope has published
                 p11scope has published
                 the next look misses A
                 A calls x 1 times
                 p11scope has published
                 A calls x 2 times
                 p11scope has published
                 p11scope has published
                 A ends";
    assert_eq!(kinds(words), []);
}

/// The same with two passes not reading the program.
#[test]
fn a_call_stays_in_its_row_when_two_passes_do_not_read_its_program() {
    let words = "A starts
                 A loads x
                 p11scope has published
                 A calls x 3 times
                 p11scope has published
                 p11scope has published
                 the next look misses A
                 A calls x 1 times
                 p11scope has published
                 the next look misses A
                 p11scope has published
                 A calls x 2 times
                 p11scope has published
                 p11scope has published
                 A ends";
    assert_eq!(kinds(words), []);
}

/// The same with five passes not reading the program.
#[test]
fn a_call_stays_in_its_row_when_five_passes_do_not_read_its_program() {
    let words = "A starts
                 A loads x
                 p11scope has published
                 A calls x 3 times
                 p11scope has published
                 p11scope has published
                 the next look misses A
                 A calls x 1 times
                 p11scope has published
                 the next look misses A
                 p11scope has published
                 the next look misses A
                 p11scope has published
                 the next look misses A
                 p11scope has published
                 the next look misses A
                 p11scope has published
                 A calls x 2 times
                 p11scope has published
                 p11scope has published
                 A ends";
    assert_eq!(kinds(words), []);
}

/// The program runs another one while its proof is missing: what was held is
/// given up with its number, and every call is told exactly once.
#[test]
fn calls_held_over_an_exec_are_told_once() {
    let words = "A starts
                 A loads x
                 p11scope has published
                 A calls x 3 times
                 p11scope has published
                 p11scope has published
                 the next look refuses x
                 A calls x 1 times
                 p11scope has published
                 the next look refuses x
                 p11scope has published
                 A becomes another program
                 A loads x
                 A calls x 2 times
                 p11scope has published
                 p11scope has published
                 A ends";
    assert_eq!(kinds(words), []);
}

/// The program ends while its proof is missing: what was held is given up
/// with its number, and every call is told exactly once.
#[test]
fn calls_held_when_the_program_ends_are_told_once() {
    let words = "A starts
                 A loads x
                 p11scope has published
                 A calls x 3 times
                 p11scope has published
                 p11scope has published
                 the next look refuses x
                 A calls x 1 times
                 p11scope has published
                 the next look refuses x
                 p11scope has published
                 A ends";
    assert_eq!(kinds(words), []);
}

/// A fork while the proof is missing: parent and child keep every call in
/// their own rows once the proof is back.
#[test]
fn calls_held_over_a_fork_stay_in_their_rows() {
    let words = "A starts
                 A loads x
                 p11scope has published
                 A calls x 3 times
                 p11scope has published
                 p11scope has published
                 the next look refuses x
                 A calls x 1 times
                 p11scope has published
                 A forks C
                 C calls x 1 times
                 the next look refuses x
                 p11scope has published
                 p11scope has published
                 A calls x 2 times
                 C calls x 2 times
                 p11scope has published
                 p11scope has published
                 A ends
                 C ends";
    assert_eq!(kinds(words), []);
}

/// The capture ends while the proof is missing: the file had one owner all the
/// time, so the terminal round still places every call in the row.
#[test]
fn calls_held_when_the_capture_ends_are_told_once() {
    let words = "A starts
                 A loads x
                 p11scope has published
                 A calls x 3 times
                 p11scope has published
                 p11scope has published
                 the next look refuses x
                 A calls x 1 times
                 p11scope has published
                 the next look refuses x
                 p11scope has published
                 the user stops p11scope";
    assert_eq!(kinds(words), []);
}

/// Two programs share one library; only one of them is doubted. The other
/// one's row stays right at every pass.
#[test]
fn a_doubted_program_costs_no_other_program_its_row() {
    let words = "A starts
                 A loads x
                 B starts
                 B loads x
                 p11scope has published
                 A calls x 3 times
                 B calls x 3 times
                 p11scope has published
                 p11scope has published
                 the next look at A is cut short
                 A calls x 1 times
                 p11scope has published
                 the next look at A is cut short
                 p11scope has published
                 A calls x 2 times
                 B calls x 2 times
                 p11scope has published
                 p11scope has published
                 A ends
                 B ends";
    assert_eq!(kinds(words), []);
}

/// The fifteen courses for one file change: three program shapes times five
/// moments. `setup` comes first (the scene), `change` is the event. Programs
/// run at the end: ended ones fold their rows away, which would hide whether
/// each call is in its row or in a gap with its number. With `two_late` the
/// second program starts after the change and loads what is current then.
fn change_courses(setup: &[&str], change: &str, two_late: bool) -> Vec<(String, String)> {
    const PUBLISH: &str = "p11scope has published";
    fn fragments(shape: &str) -> (&str, &str, &str) {
        match shape {
            "one" => (
                "A starts\nA loads x",
                "A calls x 3 times",
                "A calls x 2 times",
            ),
            "two" => (
                "A starts\nA loads x\nB starts\nB loads x",
                "A calls x 3 times\nB calls x 3 times",
                "A calls x 2 times\nB calls x 2 times",
            ),
            _ => (
                "A starts\nA loads x\nA loads y",
                "A calls x 3 times\nA calls y 3 times",
                "A calls x 2 times\nA calls y 2 times",
            ),
        }
    }
    let mut courses = Vec::new();
    for shape in ["one", "two", "second-lib"] {
        let (starts, calls1, calls2) = fragments(shape);
        let line = |words: &[&str]| {
            words
                .iter()
                .filter(|word| !word.is_empty())
                .copied()
                .collect::<Vec<_>>()
                .join("\n")
        };
        let late = two_late && shape == "two";
        let (starts, late_starts) = match late {
            true => ("A starts\nA loads x", "B starts\nB loads x"),
            false => (starts, ""),
        };
        let (calls1, late_calls1) = match late {
            true => ("A calls x 3 times", "B calls x 3 times"),
            false => (calls1, ""),
        };
        courses.push((
            format!("{shape}-before-first"),
            line(&[
                &setup.join("\n"),
                change,
                starts,
                late_starts,
                PUBLISH,
                calls1,
                late_calls1,
                PUBLISH,
                PUBLISH,
                calls2,
                PUBLISH,
                PUBLISH,
            ]),
        ));
        courses.push((
            format!("{shape}-between"),
            line(&[
                &setup.join("\n"),
                starts,
                PUBLISH,
                calls1,
                PUBLISH,
                PUBLISH,
                change,
                PUBLISH,
                late_starts,
                late_calls1,
                PUBLISH,
                calls2,
                PUBLISH,
                PUBLISH,
            ]),
        ));
        courses.push((
            format!("{shape}-same-refused"),
            line(&[
                &setup.join("\n"),
                starts,
                PUBLISH,
                calls1,
                PUBLISH,
                PUBLISH,
                change,
                "the next look refuses x",
                PUBLISH,
                late_starts,
                late_calls1,
                PUBLISH,
                calls2,
                PUBLISH,
                PUBLISH,
            ]),
        ));
        courses.push((
            format!("{shape}-same-missed"),
            line(&[
                &setup.join("\n"),
                starts,
                PUBLISH,
                calls1,
                PUBLISH,
                PUBLISH,
                change,
                "the next look misses A",
                PUBLISH,
                late_starts,
                late_calls1,
                PUBLISH,
                calls2,
                PUBLISH,
                PUBLISH,
            ]),
        ));
        courses.push((
            format!("{shape}-after-last"),
            line(&[
                &setup.join("\n"),
                starts,
                PUBLISH,
                calls1,
                PUBLISH,
                PUBLISH,
                calls2,
                PUBLISH,
                change,
                "the user stops p11scope",
            ]),
        ));
    }
    courses
}

/// Plays file-change courses and says which are red, with their faults.
fn red_courses(courses: &[(String, String)]) -> Vec<(String, Vec<Kind>)> {
    let mut red = Vec::new();
    for (name, words) in courses {
        let kinds = kinds(words);
        println!("{name}: {kinds:?}");
        if !kinds.is_empty() {
            red.push((name.clone(), kinds));
        }
    }
    red
}

/// The same file reported under a second device number: the R69 scene. The
/// kernel says the two views are one file. Red until one watched file keeps
/// one module key: nine of fifteen courses lose their post-switch calls to
/// gaps today.
#[test]
#[ignore = "known fault R69, red today: a second device number costs rows until one watched file keeps one module key"]
fn second_device_number_courses() {
    use crate::discovery::identity::{ScriptedAnswer, let_kernel_say_for_test};
    let_kernel_say_for_test(ScriptedAnswer::OneFile);
    let courses = change_courses(
        &["x is on an overlay"],
        "x gets a second device number",
        false,
    );
    let red = red_courses(&courses);
    assert!(
        red.is_empty(),
        "R69: a second device number costs rows: {red:?}"
    );
}

/// A new file at the library's path with new bytes: the R74 scene. Running
/// programs keep the old one; the second program starts after the change and
/// loads the new one.
#[test]
fn replaced_library_courses() {
    let courses = change_courses(&[], "x is replaced", true);
    let red = red_courses(&courses);
    assert!(
        red.is_empty(),
        "R74: a replaced library costs rows: {red:?}"
    );
}

/// The library's file written over in place: same inode, new bytes. Whoever
/// maps it maps what is live now.
#[test]
fn rewritten_library_courses() {
    let courses = change_courses(&[], "x is written over", false);
    let red = red_courses(&courses);
    assert!(
        red.is_empty(),
        "R74: a rewritten library costs rows: {red:?}"
    );
}

/// The library's file touched or linked: same bytes, new times or link count.
/// Both spellings play the fifteen courses.
#[test]
fn touched_library_courses() {
    let mut courses = change_courses(&[], "x is touched", false);
    for (name, _) in &mut courses {
        *name = format!("touched-{name}");
    }
    let mut linked = change_courses(&[], "x is linked", false);
    for (name, _) in &mut linked {
        *name = format!("linked-{name}");
    }
    courses.extend(linked);
    let red = red_courses(&courses);
    assert!(red.is_empty(), "R74: a touched library costs rows: {red:?}");
}

/// The library's first name goes away; the second stays.
#[test]
fn first_name_gone_courses() {
    let courses = change_courses(&[], "x loses its first name", false);
    let red = red_courses(&courses);
    assert!(
        red.is_empty(),
        "R74: losing the first name costs rows: {red:?}"
    );
}

/// The R74 shape: the proof goes missing while the new file's proof still
/// pends — one refused look, one missed look, after the new program maps it.
#[test]
fn proof_missing_during_new_file_proof() {
    const AFTER: &str = "A starts
                 A loads x
                 p11scope has published
                 A calls x 3 times
                 p11scope has published
                 p11scope has published
                 x is replaced
                 p11scope has published
                 B starts
                 B loads x
                 B calls x 3 times
                 p11scope has published";
    const THEN: &str = "A calls x 2 times
                 B calls x 2 times
                 p11scope has published
                 p11scope has published";
    let courses = [
        (
            "late-refused".to_string(),
            format!("{AFTER}\nthe next look refuses x\np11scope has published\n{THEN}"),
        ),
        (
            "late-missed".to_string(),
            format!("{AFTER}\nthe next look misses B\np11scope has published\n{THEN}"),
        ),
    ];
    let red = red_courses(&courses);
    assert!(
        red.is_empty(),
        "R74: a missing proof during the new file's proof costs rows: {red:?}"
    );
}

/// The same course played twice gives the same report.
#[test]
fn two_reports_of_one_course_say_the_same() {
    let plan = Plan {
        seed: 1,
        longest: 40,
    };
    for number in 0..30 {
        let course = plan.made_up(number);
        let said = || played(&course).0.map(|report| report.said());
        if let (Some(one), Some(other)) = (said(), said()) {
            assert_eq!(same(&one, &other).len(), 0);
        }
    }
}
