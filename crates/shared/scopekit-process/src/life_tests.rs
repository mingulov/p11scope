//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Every state in which a process can be found, and what `life` says of it.

use crate::generation_probe_test::work_of;
use crate::life::*;
use crate::pin::PidPin;
use crate::task_stat::TaskStat;
use crate::test_support::live_pin_and_child;
use scopekit_procfs::stat::PF_EXITING;
use std::io;
use std::time::Duration;

/// The start time the pin has kept.
const START: u64 = 100;

#[derive(Clone, Copy)]
enum Reading {
    /// State, flags, threads, start time.
    Stat(u8, u32, u32, u64),
    /// The errno of a failed read.
    Fails(i32),
    /// The record makes no sense.
    Garbled,
}
use Reading::{Fails, Garbled, Stat};

impl Reading {
    fn read(self) -> io::Result<TaskStat> {
        match self {
            Stat(state, flags, threads, start) => {
                let state = char::from(state);
                let record = format!(
                    "7 (a b) {state} 1 7 7 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 {threads} 0 {start} 0 0 0"
                );
                Ok(TaskStat::parse(record.as_bytes()).unwrap())
            }
            Fails(errno) => Err(io::Error::from_raw_os_error(errno)),
            Garbled => Err(io::Error::new(io::ErrorKind::InvalidData, "stat comm")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Is {
    Runs,
    Ended,
    /// Ended, and another process may have the number.
    Replaced,
    Unknown,
    /// Cannot occur.
    Never,
}
use Is::{Ended, Never, Replaced, Runs, Unknown};

struct Row {
    what: &'static str,
    reading: Reading,
    /// `kill` says that no process has the number.
    free: bool,
    /// The answer without a pidfd, and with one that is quiet, ready, failed.
    answers: [Is; 4],
}

const fn row(what: &'static str, reading: Reading, free: bool, answers: [Is; 4]) -> Row {
    Row {
        what,
        reading,
        free,
        answers,
    }
}

#[rustfmt::skip]
const ROWS: [Row; 21] = [
    //                                                                                        no pidfd  quiet  ready     failed
    row("it runs",                               Stat(b'R', 0, 1, START), false,             [Runs,     Runs,  Never,    Unknown]),
    row("it sleeps",                             Stat(b'S', 0, 1, START), false,             [Runs,     Runs,  Never,    Unknown]),
    row("it waits for a disk",                   Stat(b'D', 0, 1, START), false,             [Runs,     Runs,  Never,    Unknown]),
    row("it is stopped",                         Stat(b'T', 0, 1, START), false,             [Runs,     Runs,  Never,    Unknown]),
    row("a debugger holds it",                   Stat(b't', 0, 1, START), false,             [Runs,     Runs,  Never,    Unknown]),
    row("several threads run",                   Stat(b'S', 0, 4, START), false,             [Runs,     Runs,  Never,    Unknown]),
    row("its only thread is exiting",            Stat(b'R', PF_EXITING, 1, START), false,    [Runs,     Runs,  Never,    Unknown]),
    row("its main thread is exiting",            Stat(b'R', PF_EXITING, 4, START), false,    [Runs,     Runs,  Never,    Unknown]),
    row("its main thread finished, others run",  Stat(b'Z', PF_EXITING, 4, START), false,    [Runs,     Runs,  Never,    Unknown]),
    row("it finished, not collected",            Stat(b'Z', PF_EXITING, 1, START), false,    [Ended,    Never, Ended,    Unknown]),
    row("released while it was read",            Stat(b'Z', PF_EXITING, 0, START), false,    [Runs,     Runs,  Ended,    Unknown]),
    row("dead, just being released",             Stat(b'X', PF_EXITING, 0, START), false,    [Runs,     Runs,  Ended,    Unknown]),
    row("another process has the number",        Stat(b'S', 0, 1, START + 1), false,         [Replaced, Never, Replaced, Unknown]),
    row("another one had it and finished",       Stat(b'Z', PF_EXITING, 1, START + 1), false, [Replaced, Never, Replaced, Unknown]),
    row("the number is free",                    Fails(libc::ENOENT), true,                  [Ended,    Never, Ended,    Unknown]),
    row("collected between open and read",       Fails(libc::ESRCH), true,                   [Ended,    Never, Ended,    Unknown]),
    row("refused, and collected meanwhile",      Fails(libc::EACCES), true,                  [Ended,    Never, Replaced, Unknown]),
    row("/proc hides it",                        Fails(libc::ENOENT), false,                 [Unknown,  Runs,  Ended,    Unknown]),
    row("/proc refuses it",                      Fails(libc::EACCES), false,                 [Unknown,  Runs,  Replaced, Unknown]),
    row("no descriptor was left to read it",     Fails(libc::EMFILE), false,                 [Unknown,  Runs,  Replaced, Unknown]),
    row("its record makes no sense",             Garbled, false,                             [Unknown,  Runs,  Replaced, Unknown]),
];

/// The pidfd's answers in the order of the columns.
fn pidfd(column: usize) -> io::Result<bool> {
    match column {
        1 => Ok(false),
        2 => Ok(true),
        _ => Err(io::Error::from_raw_os_error(libc::ENOMEM)),
    }
}

/// `Ended` for a process that runs takes its hooks away and loses calls, so it
/// is said only on a proof: a ready pidfd, another start time, the last thread
/// finished, or a free number. A reading that failed is `Unknown`.
#[test]
fn life_in_every_state_a_process_can_be_found_in() {
    let mut states = 0;
    for row in &ROWS {
        for (column, expected) in row.answers.into_iter().enumerate() {
            if expected == Never {
                continue;
            }
            states += 1;
            let life = if column == 0 {
                life_by_stat(7, START, row.reading.read(), || Some(row.free)).unwrap()
            } else {
                life_by_pidfd(7, Some(START), pidfd(column))
            };
            let is = match &life {
                Life::Runs => Runs,
                Life::Unknown(_) => Unknown,
                Life::Ended(proof) => {
                    assert_eq!(proof.by_pidfd(), column == 2, "{}", row.what);
                    let taken = match column {
                        0 => proof.number_taken_again(),
                        _ => taken_again(Some(START), row.reading.read()),
                    };
                    if taken { Replaced } else { Ended }
                }
            };
            assert_eq!(is, expected, "{}, column {column}: {life:?}", row.what);
        }
    }
    assert_eq!(states, 69);
}

/// An unread start time is no proof that the number is still free of others.
#[test]
fn without_a_start_time_the_number_counts_as_taken() {
    assert!(taken_again(None, Stat(b'S', 0, 1, START).read()));
    assert!(!taken_again(None, Fails(libc::ENOENT).read()));
}

/// The words of a failed check are read by callers.
#[test]
fn an_unknown_life_says_why() {
    let refused = || Fails(libc::EACCES).read();
    for life in [
        life_by_stat(7, START, refused(), || Some(false)).unwrap(),
        life_by_pidfd(7, Some(START), refused().map(|_| true)),
    ] {
        assert_eq!(
            life,
            Life::Unknown(
                "cannot check whether original pid 7 exited: Permission denied (os error 13)"
                    .into()
            )
        );
    }
}

/// A refused question about the number leaves the whole answer open, and it
/// is asked only when the record could not be read.
#[test]
fn a_refused_look_is_no_answer() {
    assert_eq!(
        life_by_stat(7, START, Fails(libc::ENOENT).read(), || None),
        None
    );
    let read = life_by_stat(7, START, Stat(b'S', 0, 1, START).read(), || unreachable!());
    assert_eq!(read, Some(Life::Runs));
    assert_eq!(
        life_by_start_metered(std::process::id(), 1, &mut || false),
        None
    );
}

/// Only a pidfd is asked. Without one nothing is read, so that a caller can
/// ask of every process it holds.
#[test]
fn an_end_by_pidfd_is_asked_of_the_pidfd_alone() {
    let (pin, mut child) = live_pin_and_child();
    let by_start = PidPin::test_pidfd_fallback(pin.pid(), pin.start_time());
    assert_eq!(pin.ended_by_pidfd(), None);
    child.0.kill().unwrap();
    assert!(pin.wait_ready(Some(Duration::from_secs(10))).unwrap());
    let (proofs, work) = work_of(|| (pin.ended_by_pidfd(), by_start.ended_by_pidfd()));
    assert!(proofs.0.is_some_and(|proof| proof.by_pidfd()));
    assert_eq!(proofs.1, None);
    assert_eq!((work.stat_reads, work.polls), (0, 1));
}
