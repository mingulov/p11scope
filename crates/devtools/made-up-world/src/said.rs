//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The two sides the judge compares, in words of no command: what each program
//! did, and what a report says of it.

use crate::course::LIBS;
use crate::programs::Image;
use std::collections::BTreeMap;

const LIBRARIES: usize = LIBS as usize;

/// A program in a process. One that starts itself anew stays the same here:
/// nothing a user sees tells the two apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Name {
    pub process: u32,
    pub started: u64,
    pub program: u64,
}

/// What the library knows of its calls beyond their number. A report that says
/// nothing of one of these leaves it out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    pub errors: Option<u64>,
    /// Calls and errors of each mechanism.
    pub mechanisms: Option<BTreeMap<u64, (u64, u64)>>,
    pub sessions_opened: Option<u64>,
    pub keys_made: Option<u64>,
}

impl Facts {
    /// What was true of one program with one library.
    pub fn of(image: &Image, lib: usize) -> Self {
        let Some(library) = &image.libraries[lib] else {
            return Self {
                errors: Some(0),
                mechanisms: Some(BTreeMap::new()),
                sessions_opened: Some(0),
                keys_made: Some(0),
            };
        };
        let errors = library.calls.iter();
        let errors = errors.filter(|call| {
            !matches!(
                call.rv,
                crate::library::Rv::Ok | crate::library::Rv::Pending
            )
        });
        Self {
            errors: Some(errors.count() as u64),
            mechanisms: Some(library.rows.clone()),
            sessions_opened: Some(library.opened),
            keys_made: Some(library.keys),
        }
    }
}

/// Calls of one program into one library, all at one instant.
#[derive(Debug, Clone, Copy)]
pub struct Calls {
    pub at_ns: u64,
    pub times: u64,
    /// The hook was there, so the kernel could count them.
    pub counted: bool,
}

/// What one program did, and how much of it could have been known.
#[derive(Debug, Clone, Default)]
pub struct Ran {
    pub name: Option<Name>,
    /// The file of the program.
    pub path: String,
    pub calls: [Vec<Calls>; LIBRARIES],
    /// The calls the observer has read from the kernel.
    pub read: [u64; LIBRARIES],
    /// The observer had all the time it needs after the last call.
    pub known: [bool; LIBRARIES],
    /// The program does not run any more: it ended or became another one.
    pub ended: bool,
    /// The process went on as another program.
    pub replaced: bool,
    /// A look showed the library in this one after its last call.
    pub looked_after: [bool; LIBRARIES],
    /// A look saw this program, and p11scope read counters or ended a pass
    /// before its start was recorded: it may have settled calls without that
    /// record.
    pub recorded_late: bool,
    /// The number of its process was that of another one too.
    pub number_reused: bool,
    pub facts: [Facts; LIBRARIES],
}

/// How long a row says it counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counting {
    /// Every call since then.
    Since { since_ns: u64, lossy: bool },
    /// Watched and nothing seen, until then.
    NoUse {
        since_ns: u64,
        until_ns: Option<u64>,
    },
    /// Says neither.
    Other,
}

#[derive(Debug, Clone)]
pub struct Row {
    pub name: Option<Name>,
    pub lib: usize,
    /// The number the report gives the program, to find its gaps.
    pub caller: u64,
    pub calls: u64,
    pub counting: Counting,
    pub until_ns: Option<u64>,
    /// The row says that there may have been calls before.
    pub earlier_named: bool,
    pub facts: Facts,
}

/// What a report says of a library besides its rows.
#[derive(Debug, Clone, Default)]
pub struct Module {
    pub lib: usize,
    /// The sum of the programs that ended.
    pub ended: Option<u64>,
    /// The programs named beside that sum.
    pub named: Vec<Name>,
    /// Some programs of the sum are not named: there were too many.
    pub unnamed_ended: bool,
    /// Calls of programs that were not identified, and why.
    pub unidentified: Option<(u64, Vec<String>)>,
    /// A gap says that unidentified programs used it.
    pub unidentified_gap: bool,
}

#[derive(Debug, Clone)]
pub struct Gap {
    /// So many calls are refused to a row, if the gap says a number.
    pub calls: Option<u64>,
    /// The gap stands for a library that has no place in the report.
    pub no_library: bool,
    /// The counters were not read to the end.
    pub not_all_read: bool,
    pub reason: String,
    pub pid: Option<u32>,
    pub caller: Option<u64>,
    pub lib: Option<usize>,
}

/// A process whose program the report does not name.
#[derive(Debug, Clone)]
pub struct Unnamed {
    pub pid: u32,
    pub calls_at_least: u64,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Said {
    pub rows: Vec<Row>,
    pub modules: Vec<Module>,
    pub gaps: Vec<Gap>,
    pub unnamed: Vec<Unnamed>,
    pub ended_ns: u64,
    pub counted_until_ns: Option<u64>,
    pub counting_ended_ns: Option<u64>,
    /// The report says that nothing is missing.
    pub claims_complete: bool,
}
