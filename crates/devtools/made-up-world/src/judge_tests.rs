//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The rules of the judge, each on a report that keeps it and one that breaks it.

use crate::judge::{Kind, judge, same};
use crate::said::{Calls, Counting, Facts, Module, Name, Ran, Row, Said};

const NAME: Name = Name {
    process: 7,
    started: 1,
    program: 3,
};

fn ran(times: u64) -> Ran {
    let mut ran = Ran {
        name: Some(NAME),
        known: [true; 2],
        read: [times, 0],
        ..Ran::default()
    };
    ran.calls[0].push(Calls {
        at_ns: 10,
        times,
        counted: true,
    });
    ran.facts[0] = Facts {
        errors: Some(1),
        ..Facts::default()
    };
    ran
}

fn row(calls: u64) -> Row {
    Row {
        name: Some(NAME),
        lib: 0,
        caller: 1,
        calls,
        counting: Counting::Since {
            since_ns: 1,
            lossy: false,
        },
        until_ns: None,
        earlier_named: false,
        facts: Facts::default(),
    }
}

fn said(rows: Vec<Row>) -> Said {
    Said {
        rows,
        modules: vec![Module::default()],
        ended_ns: 100,
        claims_complete: true,
        ..Said::default()
    }
}

fn kinds(said: &Said) -> Vec<Kind> {
    let faults = judge(&[ran(5)], true, said);
    faults.iter().map(|fault| fault.kind).collect()
}

#[test]
fn a_right_report_has_no_fault() {
    assert_eq!(kinds(&said(vec![row(5)])), []);
}

#[test]
fn a_number_that_is_too_small_and_called_complete_is_two_faults() {
    let kinds = kinds(&said(vec![row(3)]));
    assert!(kinds.contains(&Kind::LeftOut), "{kinds:?}");
    assert!(kinds.contains(&Kind::Short), "{kinds:?}");
    assert!(kinds.contains(&Kind::WrongVerdict), "{kinds:?}");
}

#[test]
fn calls_told_twice_or_at_another_program() {
    assert!(kinds(&said(vec![row(5), row(5)])).contains(&Kind::ToldTwice));
    let mut other = row(5);
    other.name = Some(Name { program: 4, ..NAME });
    assert!(kinds(&said(vec![other])).contains(&Kind::SomeoneElses));
}

#[test]
fn a_wrong_number_of_errors() {
    let mut row = row(5);
    row.facts.errors = Some(2);
    assert_eq!(kinds(&said(vec![row])), [Kind::WrongVerdict]);
}

#[test]
fn two_reports_of_one_course_say_the_same() {
    let five = said(vec![row(5)]);
    assert!(same(&five, &five).is_empty());
    let faults = same(&five, &said(vec![row(4)]));
    assert_eq!(faults.len(), 1);
    assert_eq!(faults[0].kind, Kind::Differ);
}

#[test]
fn a_program_that_runs_has_a_row_or_is_named() {
    let mut gone = said(Vec::new());
    gone.claims_complete = false;
    gone.modules[0].ended = Some(5);
    assert!(kinds(&gone).contains(&Kind::Short), "it still runs");
    assert!(kinds(&gone).contains(&Kind::SomeoneElses), "none has ended");
    let mut ended = ran(5);
    ended.ended = true;
    let faults = judge(std::slice::from_ref(&ended), true, &gone);
    assert_eq!(faults[0].kind, Kind::SomeoneElses, "it is not named");
    gone.modules[0].named = vec![NAME];
    assert!(judge(&[ended], true, &gone).is_empty());
}

#[test]
fn calls_of_one_library_told_at_another() {
    let mut other = row(5);
    other.lib = 1;
    assert!(kinds(&said(vec![other])).contains(&Kind::ToldTwice));
}
