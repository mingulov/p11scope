//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What a report must say of a course, whatever way p11scope came to it.

use super::course::LIBS;
use super::machine::{Calls, ReadCount, Run, path_of, program_of};
use super::watch::{Files, Report};
use crate::discovery::caller_registry::{
    CallerId, ModuleId, REFUSED_COUNT_SUBJECTS, RegistryGap, UseCoverage,
};
use crate::inventory_present::EdgeView;
use std::collections::BTreeMap;
use std::fmt;

/// The gap for a use of a library that has no place in the report. It does not
/// say how many calls it stands for.
const NO_LIBRARY: &str = "native witness for an unknown module";

/// The gap for counters that were not read to the end.
const NOT_ALL_READ: &str = "native count refresh loss";

/// Whole passes that p11scope has for a program that runs and calls no more.
const ENOUGH_PASSES: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Kind {
    /// More calls are told than there were.
    ToldTwice,
    /// Calls stand at a program that did not make them.
    SomeoneElses,
    /// Calls in a gap that does not say whose they are.
    Nameless,
    /// Calls p11scope has read, and says nothing of.
    LeftOut,
    /// Calls the kernel has counted, and p11scope never read.
    NotRead,
    /// Calls of a program with a row are taken back into a gap.
    TakenBack,
    /// Calls of a program with a row stand at an unidentified program.
    Unidentified,
    /// The row of a program that is well known lacks calls.
    Short,
    /// What is said about the calls is not so.
    WrongVerdict,
    /// p11scope itself fails.
    Breaks,
}

#[derive(Debug, Clone)]
pub(super) struct Fault {
    pub kind: Kind,
    pub text: String,
}

/// The same for the same fault in other courses: its kind, and the text without
/// numbers.
pub(super) type Shape = (Kind, String);

impl Fault {
    pub(super) fn shape(&self) -> Shape {
        let parts = self.text.split(|one: char| one.is_ascii_digit());
        let parts: Vec<&str> = parts.filter(|part| !part.is_empty()).collect();
        (self.kind, parts.join("#"))
    }

    /// Whether this is that fault, or the same with less around it.
    pub(super) fn is(&self, (kind, words): &Shape) -> bool {
        self.kind == *kind && {
            let own = self.shape().1;
            own == *words || own.len() < words.len()
        }
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{:?}: {}", self.kind, self.text)
    }
}

/// A program in a process. One that starts itself anew stays the same here:
/// nothing a user sees tells the two apart.
type Name = (u32, u64, u64);

/// What one program did with one library, and what is told of it.
#[derive(Default)]
struct Pair<'a> {
    calls: Vec<Calls>,
    read: u64,
    /// p11scope had all the time it needs for each of its runs that called.
    well_known: bool,
    rows: Vec<&'a EdgeView>,
    /// How often the process started this program.
    starts: usize,
}

impl Pair<'_> {
    fn told(&self) -> u64 {
        self.rows.iter().map(|row| row.entry_count).sum()
    }
}

struct Judge<'a> {
    report: &'a Report,
    pairs: BTreeMap<(Name, usize), Pair<'a>>,
    faults: Vec<Fault>,
}

/// `complete` says that p11scope got every record and had room for everything.
pub(super) fn judge(
    runs: &[Run],
    read: &[ReadCount],
    complete: bool,
    files: &Files,
    report: &Report,
) -> Vec<Fault> {
    let mut judge = Judge {
        report,
        pairs: BTreeMap::new(),
        faults: Vec::new(),
    };
    judge.what_was(runs, read);
    judge.what_is_told(files);
    judge.sums();
    judge.names(runs);
    judge.programs(files, complete);
    judge.verdicts();
    judge.faults
}

impl<'a> Judge<'a> {
    fn fault(&mut self, kind: Kind, text: String) {
        self.faults.push(Fault { kind, text });
    }

    fn what_was(&mut self, runs: &[Run], read: &[ReadCount]) {
        let name = |run: &Run| (run.pid, run.start_time, run.program);
        for (at, run) in runs.iter().enumerate() {
            let starts = runs.iter().filter(|one| name(one) == name(run)).count();
            let name = name(run);
            for lib in 0..usize::from(LIBS) {
                if run.calls[lib].is_empty() {
                    continue;
                }
                let known = run.passes_since[lib] >= ENOUGH_PASSES;
                let pair = self.pairs.entry((name, lib)).or_insert_with(|| Pair {
                    well_known: true,
                    ..Pair::default()
                });
                pair.calls.extend(&run.calls[lib]);
                pair.well_known &= known;
                pair.starts = starts;
                let of_run = read.iter().filter(|row| (row.run, row.lib) == (at, lib));
                pair.read += of_run.map(|row| row.calls).sum::<u64>();
            }
        }
    }

    fn what_is_told(&mut self, files: &Files) {
        let shown = &self.report.shown;
        for row in &shown.edges {
            let lib = lib_of(self.report, files, row.module);
            let caller = shown.callers.iter().find(|caller| caller.id == row.caller);
            let name = caller.and_then(|caller| {
                let program = program_of(caller.exe.as_ref()?);
                Some((caller.pid, caller.start_time?, program))
            });
            let Some(name) = name else {
                if row.entry_count > 0 {
                    let text = format!("{} calls at a program without a name", row.entry_count);
                    self.fault(Kind::SomeoneElses, text);
                }
                continue;
            };
            self.pairs.entry((name, lib)).or_default().rows.push(row);
        }
    }

    /// Every call that was read is told once.
    fn sums(&mut self) {
        let shown = &self.report.shown;
        let was: u64 = self.pairs.values().map(|pair| pair.read).sum();
        let rows: u64 = self.pairs.values().map(Pair::told).sum();
        let sum = |of: fn(&crate::inventory_present::ModuleView) -> u64| -> u64 {
            shown.modules.iter().map(of).sum()
        };
        let departed = sum(|one| one.departed_use.as_ref().map_or(0, |ended| ended.entries));
        let unbound = sum(|one| {
            one.unbound_use
                .as_ref()
                .map_or(0, |unbound| unbound.entries)
        });
        let refused: u64 = self.refused().map(|(_, calls)| calls).sum();
        let told = rows + departed + unbound + refused;
        let text = format!(
            "{was} calls were read; told are {rows} in rows, {departed} of ended programs, \
             {unbound} of unidentified programs, {refused} in gaps"
        );
        if told > was {
            self.fault(Kind::ToldTwice, text);
        } else if told < was {
            let instead = if self.has_gap(NO_LIBRARY) {
                "a gap has no number"
            } else {
                "no gap"
            };
            self.fault(Kind::LeftOut, format!("{text}; {instead}"));
        }
    }

    /// Calls that are in no row are told of the process that made them, and of
    /// its program where one is named.
    fn names(&mut self, runs: &[Run]) {
        let shown = &self.report.shown;
        let of_pid = |pid: u32, calls: fn(&Pair) -> u64| -> u64 {
            let pairs = self.pairs.iter().filter(|((name, _), _)| name.0 == pid);
            pairs.map(|(_, pair)| calls(pair)).sum()
        };
        let mut faults = Vec::new();
        let mut in_gaps: BTreeMap<Option<u32>, u64> = BTreeMap::new();
        for (gap, calls) in self.refused() {
            *in_gaps.entry(gap.pid).or_default() += calls;
        }
        for (pid, in_gaps) in in_gaps {
            let Some(pid) = pid else {
                let text = format!("{in_gaps} calls are in gaps that name no process");
                faults.push((Kind::Nameless, text));
                continue;
            };
            let (read, rows) = (
                of_pid(pid, |pair| pair.read),
                of_pid(pid, |pair| pair.told()),
            );
            if rows + in_gaps > read {
                let text = format!(
                    "process {pid} made {read} calls; {rows} are in its rows, {in_gaps} in gaps"
                );
                faults.push((Kind::ToldTwice, text));
            }
        }
        for image in &shown.unbound_oldest_pids {
            let pid = image.pid_host;
            let read = of_pid(pid, |pair| pair.read);
            if image.calls_at_least > read {
                let told = image.calls_at_least;
                let text = format!("process {pid} made {read} calls, and {told} are told of it");
                faults.push((Kind::SomeoneElses, text));
            }
            let Some(path) = &image.exe.path else {
                continue;
            };
            let mut called = runs.iter().filter(|run| {
                run.pid == pid && run.calls.iter().flatten().any(|calls| calls.counted)
            });
            if !called.any(|run| *path == path_of(run.program)) {
                let text = format!("{path} did not call as process {pid}, but is named for it");
                faults.push((Kind::SomeoneElses, text));
            }
        }
        for (kind, text) in faults {
            self.fault(kind, text);
        }
    }

    fn has_gap(&self, subject: &str) -> bool {
        let mut gaps = self.report.gaps.iter();
        gaps.any(|(gap, _)| gap.subject == subject)
    }

    fn refused(&self) -> impl Iterator<Item = (&'a RegistryGap, u64)> + use<'a> {
        let gaps = self.report.gaps.iter();
        gaps.filter(|(gap, _)| REFUSED_COUNT_SUBJECTS.contains(&gap.subject.as_str()))
            .map(|(gap, repeats)| (gap, gap.units.unwrap_or(0) * repeats))
    }

    /// Whether all calls of a program that was started several times are told:
    /// in its rows, or in the row of the library that has those that ended.
    fn told_of_each_start(&self, files: &Files, lib: usize, pair: &Pair) -> bool {
        let modules = self.report.shown.modules.iter();
        let of_lib = modules.filter(|module| lib_of(self.report, files, module.id) == lib);
        let ended = of_lib.filter_map(|module| module.departed_use.as_ref());
        let ended: u64 = ended.map(|ended| ended.entries).sum();
        pair.starts > 1 && pair.told() + ended >= pair.read
    }

    /// The calls of each program stand in its row.
    fn programs(&mut self, files: &Files, complete: bool) {
        let shown = &self.report.shown;
        let mut faults = Vec::new();
        for ((name, lib), pair) in &self.pairs {
            let (told, read) = (pair.told(), pair.read);
            let counted = pair.calls.iter().filter(|calls| calls.counted);
            let counted: u64 = counted.map(|calls| calls.times).sum();
            let (pid, _, program) = name;
            let whose = format!("program {program} (number {pid}), library {lib}");
            if read < counted && !self.has_gap(NOT_ALL_READ) {
                let text = format!("{whose}: {counted} calls were counted, {read} read");
                faults.push((Kind::NotRead, text));
            }
            if told > read {
                let text = format!("{whose}: made {read} calls, its row says {told}");
                faults.push((Kind::SomeoneElses, text));
            }
            if told >= read || !pair.well_known || !complete || pair.rows.is_empty() {
                continue;
            }
            let of_lib = |module: ModuleId| lib_of(self.report, files, module) == *lib;
            if self.told_of_each_start(files, *lib, pair) {
                continue;
            }
            let callers: Vec<CallerId> = pair.rows.iter().map(|row| row.caller).collect();
            let gap = self.refused().find(|(gap, _)| {
                gap.module.is_none_or(of_lib)
                    && (gap.caller.is_some_and(|caller| callers.contains(&caller))
                        || gap.pid == Some(*pid))
            });
            let unbound = shown.modules.iter().filter(|module| of_lib(module.id));
            let unbound = unbound.filter_map(|module| module.unbound_use.as_ref());
            let unbound: Vec<&str> = unbound
                .filter(|unbound| unbound.entries > 0)
                .flat_map(|unbound| unbound.reasons.keys().copied())
                .collect();
            let (kind, instead) = match gap {
                Some((gap, _)) => (Kind::TakenBack, format!("a gap says: {}", gap.reason)),
                None if !unbound.is_empty() => {
                    let why = unbound.join(", ");
                    (
                        Kind::Unidentified,
                        format!("some have no known program: {why}"),
                    )
                }
                None if self.has_gap(NO_LIBRARY) => (Kind::Short, "a gap has no number".into()),
                None => (Kind::Short, "nothing says where the others are".into()),
            };
            let text = format!("{whose}: made {read} calls, its row says {told}; {instead}");
            faults.push((kind, text));
        }
        for (kind, text) in faults {
            self.fault(kind, text);
        }
    }

    /// What a row says about its calls is so.
    fn verdicts(&mut self) {
        let mut faults = Vec::new();
        for ((name, lib), pair) in &self.pairs {
            let whose = format!("program {} (number {}), library {lib}", name.2, name.0);
            let between = |since: u64, until: u64| -> u64 {
                let calls = pair.calls.iter();
                let inside = calls.filter(|calls| (since..=until).contains(&calls.at_ns));
                inside.map(|calls| calls.times).sum()
            };
            let shown = &self.report.shown;
            if let Some(ended_ns) = shown.counting_ended_ns {
                let (told, made) = (pair.told(), between(0, ended_ns));
                if told > made {
                    faults.push(format!(
                        "{whose}: made {made} calls until the counting ended, its row says {told}"
                    ));
                }
            }
            for row in &pair.rows {
                let end = shown.counted_until_ns.unwrap_or(shown.ended_ns);
                let (since, until, says) = match row.coverage {
                    UseCoverage::Counted {
                        since_ns,
                        lossy: false,
                        ..
                    } => (since_ns, row.counted_until_ns.unwrap_or(end), pair.told()),
                    UseCoverage::WatchedNoUse { since_ns, until_ns } => {
                        (since_ns, until_ns.unwrap_or(end), 0)
                    }
                    _ => continue,
                };
                let was = between(since, until);
                // The row of one start says nothing of the calls of another.
                // `programs` looks at whether those are told.
                if was > says && pair.starts == 1 {
                    let others = if pair.told() < pair.read {
                        "some"
                    } else {
                        "none"
                    };
                    faults.push(format!(
                        "{whose}: made {was} calls in the time for which the row says that \
                         {says} are all; told elsewhere: {others}"
                    ));
                }
                let missed = pair.calls.iter();
                let missed = missed.filter(|calls| !calls.counted && calls.at_ns < since);
                let missed: u64 = missed.map(|calls| calls.times).sum();
                // Of several starts, the row may be of a later one.
                if row.earlier_calls.is_none() && pair.starts == 1 && missed > 0 {
                    faults.push(format!(
                        "{whose}: made {missed} calls before it was watched, and the row does \
                         not say that some may be missing"
                    ));
                }
            }
        }
        for text in faults {
            self.fault(Kind::WrongVerdict, text);
        }
    }
}

fn lib_of(report: &Report, files: &Files, module: ModuleId) -> usize {
    let module = report.shown.modules.iter().find(|one| one.id == module);
    let paths = &module.expect("the library of a row is shown").paths;
    let is_it = |lib: &usize| {
        files
            .path(*lib)
            .to_str()
            .is_some_and(|path| paths.iter().any(|one| one == path))
    };
    (0..usize::from(LIBS))
        .find(is_it)
        .expect("a library of this world")
}
