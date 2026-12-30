//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What a report must say of a course, whatever way the observer came to it:
//! each number is equal or the missing one is named, never at a wrong program,
//! never twice, "complete" only when nothing is missing, and two reports of
//! the same course say the same.

use crate::course::LIBS;
use crate::said::{Calls, Counting, Name, Ran, Row, Said};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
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
    /// The observer itself fails.
    Breaks,
    /// Two reports of the same course say different things.
    Differ,
}

#[derive(Debug, Clone)]
pub struct Fault {
    pub kind: Kind,
    pub text: String,
}

/// The same for the same fault in other courses: its kind, and the text without
/// numbers.
pub type Shape = (Kind, String);

impl Fault {
    pub fn shape(&self) -> Shape {
        let parts = self.text.split(|one: char| one.is_ascii_digit());
        let parts: Vec<&str> = parts.filter(|part| !part.is_empty()).collect();
        (self.kind, parts.join("#"))
    }

    /// Whether this is that fault, or the same with less around it.
    pub fn is(&self, (kind, words): &Shape) -> bool {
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

/// What one program did with one library, and what is told of it.
#[derive(Default)]
struct Pair<'a> {
    calls: Vec<Calls>,
    read: u64,
    /// p11scope had all the time it needs for each of its runs that called.
    well_known: bool,
    /// A run of it that called still runs.
    running: bool,
    /// The calls read of its runs that do not run any more.
    of_ended: u64,
    rows: Vec<&'a Row>,
    /// How often the process started this program.
    starts: usize,
    /// A look showed the library in a run of it after its last call.
    looked_after: bool,
    /// The process went on as another program after a run of it that called.
    replaced: bool,
    /// The number of its process was that of another one too.
    number_reused: bool,
}

impl Pair<'_> {
    fn told(&self) -> u64 {
        self.rows.iter().map(|row| row.calls).sum()
    }

    /// The numbers of the calls of this program, when each thing that called
    /// has its own power of two.
    fn made(&self) -> u64 {
        self.calls.iter().fold(0, |bits, calls| bits | calls.times)
    }
}

struct Judge<'a> {
    said: &'a Said,
    pairs: BTreeMap<(Name, usize), Pair<'a>>,
    /// Each thing that called has its own power of two, so a number told says
    /// which calls it holds.
    numbered: bool,
    /// The programs that p11scope saw, and went on to read counters or to end a
    /// pass, before their start was recorded.
    late: BTreeSet<Name>,
    faults: Vec<Fault>,
}

/// `complete` says that the observer got every record and had room for
/// everything.
pub fn judge(runs: &[Ran], complete: bool, said: &Said) -> Vec<Fault> {
    let mut judge = Judge {
        said,
        pairs: BTreeMap::new(),
        numbered: numbered(runs),
        late: runs
            .iter()
            .filter(|run| run.recorded_late)
            .filter_map(|run| run.name)
            .collect(),
        faults: Vec::new(),
    };
    judge.what_was(runs);
    judge.what_is_told();
    judge.sums();
    judge.ended_programs();
    judge.whose_calls();
    judge.names(runs);
    judge.programs(complete);
    judge.verdicts();
    judge.facts(runs);
    judge.completeness();
    judge.faults
}

/// Whether each thing that called has a number of its own, a power of two.
fn numbered(runs: &[Ran]) -> bool {
    let mut all = 0u64;
    let calls = runs.iter().flat_map(|run| run.calls.iter().flatten());
    calls.into_iter().all(|one| {
        let own = one.times.is_power_of_two() && all & one.times == 0;
        all |= one.times;
        own
    })
}

/// What two reports of one course must both say, and what each says.
pub fn same(one: &Said, other: &Said) -> Vec<Fault> {
    let of = |said: &Said| {
        let mut calls: BTreeMap<(Option<Name>, usize), u64> = BTreeMap::new();
        for row in &said.rows {
            *calls.entry((row.name, row.lib)).or_default() += row.calls;
        }
        for module in &said.modules {
            let besides = module.ended.unwrap_or(0)
                + module.unidentified.as_ref().map_or(0, |(calls, _)| *calls);
            *calls.entry((None, module.lib)).or_default() += besides;
        }
        calls.retain(|_, calls| *calls > 0);
        calls
    };
    let (one, other) = (of(one), of(other));
    let keys: std::collections::BTreeSet<_> = one.keys().chain(other.keys()).collect();
    let differ = keys
        .into_iter()
        .filter(|key| one.get(key) != other.get(key));
    let text = |key: &(Option<Name>, usize)| {
        let whose = key.0.map_or_else(
            || "not in rows".to_owned(),
            |name| format!("program {} (number {})", name.program, name.process),
        );
        format!(
            "{whose}, library {}: one report says {} calls, the other {}",
            key.1,
            one.get(key).copied().unwrap_or(0),
            other.get(key).copied().unwrap_or(0)
        )
    };
    let fault = |key| Fault {
        kind: Kind::Differ,
        text: text(key),
    };
    differ.map(fault).collect()
}

impl<'a> Judge<'a> {
    /// The cause of calls at `name` that it did not make, when it is a known
    /// one.
    fn cause(&self, name: Name) -> &'static str {
        if self.late.contains(&name) {
            "; it was seen, and the run went on, before its start was recorded"
        } else {
            ""
        }
    }

    fn fault(&mut self, kind: Kind, text: String) {
        self.faults.push(Fault { kind, text });
    }

    fn what_was(&mut self, runs: &[Ran]) {
        for run in runs {
            let Some(name) = run.name else { continue };
            let starts = runs.iter().filter(|one| one.name == run.name).count();
            for lib in 0..usize::from(LIBS) {
                if run.calls[lib].is_empty() {
                    continue;
                }
                let pair = self.pairs.entry((name, lib)).or_insert_with(|| Pair {
                    well_known: true,
                    ..Pair::default()
                });
                pair.calls.extend(&run.calls[lib]);
                pair.well_known &= run.known[lib];
                pair.starts = starts;
                pair.read += run.read[lib];
                pair.running |= !run.ended;
                pair.of_ended += if run.ended { run.read[lib] } else { 0 };
                pair.looked_after |= run.looked_after[lib];
                pair.number_reused |= run.number_reused;
                pair.replaced |= run.replaced;
            }
        }
    }

    fn what_is_told(&mut self) {
        for module in &self.said.modules {
            if module.unidentified_gap && module.unidentified.is_none() {
                let text = format!(
                    "library {}: a gap says that unidentified programs used it, and it has none",
                    module.lib
                );
                self.faults.push(Fault {
                    kind: Kind::WrongVerdict,
                    text,
                });
            }
        }
        for row in &self.said.rows {
            let Some(name) = row.name else {
                if row.calls > 0 {
                    let text = format!("{} calls at a program without a name", row.calls);
                    self.fault(Kind::SomeoneElses, text);
                }
                continue;
            };
            self.pairs
                .entry((name, row.lib))
                .or_default()
                .rows
                .push(row);
        }
    }

    /// Every call that was read is told once.
    fn sums(&mut self) {
        let said = self.said;
        let was: u64 = self.pairs.values().map(|pair| pair.read).sum();
        let rows: u64 = self.pairs.values().map(Pair::told).sum();
        let departed: u64 = said.modules.iter().filter_map(|one| one.ended).sum();
        let unbound: u64 = said
            .modules
            .iter()
            .filter_map(|one| one.unidentified.as_ref())
            .map(|(calls, _)| calls)
            .sum();
        let refused: u64 = self.refused().map(|(_, calls)| calls).sum();
        let told = rows + departed + unbound + refused;
        let text = format!(
            "{was} calls were read; told are {rows} in rows, {departed} of ended programs, \
             {unbound} of unidentified programs, {refused} in gaps"
        );
        if told > was {
            self.fault(Kind::ToldTwice, text);
        } else if told < was {
            let instead = if self.said.gaps.iter().any(|gap| gap.no_library) {
                "a gap has no number"
            } else {
                "no gap"
            };
            self.fault(Kind::LeftOut, format!("{text}; {instead}"));
        }
        self.sums_of_each_library();
    }

    /// The calls of one library are not told at another, and the sum of the
    /// ended programs has no calls of one that runs.
    fn sums_of_each_library(&mut self) {
        for lib in 0..usize::from(LIBS) {
            let pairs = || self.pairs.iter().filter(move |((_, of), _)| *of == lib);
            let was: u64 = pairs().map(|(_, pair)| pair.read).sum();
            let of_ended: u64 = pairs().map(|(_, pair)| pair.of_ended).sum();
            let rows: u64 = pairs().map(|(_, pair)| pair.told()).sum();
            let modules = || self.said.modules.iter().filter(|one| one.lib == lib);
            let departed: u64 = modules().filter_map(|one| one.ended).sum();
            let unbound = modules().filter_map(|one| one.unidentified.as_ref());
            let unbound: u64 = unbound.map(|(calls, _)| calls).sum();
            if rows + departed + unbound > was {
                let text = format!(
                    "library {lib}: {was} calls were read; told are {rows} in rows, {departed} \
                     of ended programs, {unbound} of unidentified programs"
                );
                self.fault(Kind::ToldTwice, text);
            }
            if departed > of_ended {
                let text = format!(
                    "library {lib}: the programs that ended made {of_ended} calls, and their \
                     sum has {departed}"
                );
                self.fault(Kind::SomeoneElses, text);
            }
        }
    }

    /// The sum of the ended programs of a library holds calls of the programs
    /// named beside it only, and each of those made some.
    fn ended_programs(&mut self) {
        let mut faults = Vec::new();
        for module in &self.said.modules {
            let lib = module.lib;
            for name in &module.named {
                let pair = self.pairs.get(&(*name, lib));
                if pair.is_none_or(|pair| pair.read == 0) {
                    faults.push(format!(
                        "program {} (number {}) is named for calls of library {lib}, and made \
                         none{}",
                        name.program,
                        name.process,
                        self.cause(*name)
                    ));
                }
            }
            let Some(ended) = module.ended else { continue };
            if module.unnamed_ended {
                continue;
            }
            let named = module.named.iter();
            let pairs = named.filter_map(|name| self.pairs.get(&(*name, lib)));
            let others = if self.numbered {
                // Bit 0 is a floor, "at least 1", of one of those named.
                let made = pairs.fold(0, |bits, pair| bits | pair.made());
                ended & !made & !u64::from(made != 0) != 0
            } else {
                ended > pairs.map(|pair| pair.read).sum()
            };
            if others {
                faults.push(format!(
                    "library {lib}: the sum of the ended programs has {ended} calls, and some \
                     are of programs that it does not name{}",
                    module
                        .named
                        .iter()
                        .map(|name| self.cause(*name))
                        .max_by_key(|one| one.len())
                        .unwrap_or("")
                ));
            }
        }
        for text in faults {
            self.fault(Kind::SomeoneElses, text);
        }
    }

    /// A row holds calls of its own program only.
    fn whose_calls(&mut self) {
        if !self.numbered {
            return;
        }
        let mut faults = Vec::new();
        for ((name, lib), pair) in &self.pairs {
            for row in &pair.rows {
                // "At least 1" stands for a use whose count is not proven. No
                // call weighs 1 by itself.
                let floor = row.calls == 1 && pair.read > 0;
                if row.calls & !pair.made() != 0 && !floor {
                    faults.push(format!(
                        "program {} (number {}), library {lib}: its row says {}, which holds \
                         calls that it did not make{}",
                        name.program,
                        name.process,
                        row.calls,
                        self.cause(*name)
                    ));
                }
            }
        }
        for text in faults {
            self.fault(Kind::SomeoneElses, text);
        }
    }

    /// Calls that are in no row are told of the process that made them, and of
    /// its program where one is named.
    fn names(&mut self, runs: &[Ran]) {
        let said = self.said;
        let of_pid = |pid: u32, calls: fn(&Pair) -> u64| -> u64 {
            let pairs = self
                .pairs
                .iter()
                .filter(|((name, _), _)| name.process == pid);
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
        for image in &said.unnamed {
            let pid = image.pid;
            let read = of_pid(pid, |pair| pair.read);
            if image.calls_at_least > read {
                let told = image.calls_at_least;
                let text = format!("process {pid} made {read} calls, and {told} are told of it");
                faults.push((Kind::SomeoneElses, text));
            }
            let Some(path) = &image.path else {
                continue;
            };
            let mut called = runs.iter().filter(|run| {
                run.name.is_some_and(|name| name.process == pid)
                    && run.calls.iter().flatten().any(|calls| calls.counted)
            });
            if !called.any(|run| *path == run.path) {
                let text = format!("{path} did not call as process {pid}, but is named for it");
                faults.push((Kind::SomeoneElses, text));
            }
        }
        for (kind, text) in faults {
            self.fault(kind, text);
        }
    }

    fn refused(&self) -> impl Iterator<Item = (&'a crate::said::Gap, u64)> + use<'a> {
        let gaps = self.said.gaps.iter();
        gaps.filter_map(|gap| Some((gap, gap.calls?)))
    }

    /// Whether all calls of a program that was started several times are told:
    /// in its rows, or in the row of the library that has those that ended.
    fn told_of_each_start(&self, lib: usize, pair: &Pair) -> bool {
        let of_lib = self.said.modules.iter().filter(|module| module.lib == lib);
        let ended: u64 = of_lib.filter_map(|module| module.ended).sum();
        pair.starts > 1 && pair.told() + ended >= pair.read
    }

    /// The calls of each program stand in its row.
    fn programs(&mut self, complete: bool) {
        let said = self.said;
        let mut faults = Vec::new();
        for ((name, lib), pair) in &self.pairs {
            let (told, read) = (pair.told(), pair.read);
            let counted = pair.calls.iter().filter(|calls| calls.counted);
            let counted: u64 = counted.map(|calls| calls.times).sum();
            let (pid, program) = (name.process, name.program);
            let whose = format!("program {program} (number {pid}), library {lib}");
            if read < counted && !said.gaps.iter().any(|gap| gap.not_all_read) {
                let text = format!("{whose}: {counted} calls were counted, {read} read");
                faults.push((Kind::NotRead, text));
            }
            if told > read {
                let cause = self.cause(*name);
                let text = format!("{whose}: made {read} calls, its row says {told}{cause}");
                faults.push((Kind::SomeoneElses, text));
            }
            // The row of a program that has ended may be in the sum of those.
            let gone = pair.rows.is_empty() && !pair.running;
            if told >= read || !pair.well_known || !complete || gone {
                continue;
            }
            if self.told_of_each_start(*lib, pair) {
                continue;
            }
            let callers: Vec<u64> = pair.rows.iter().map(|row| row.caller).collect();
            let gap = self.refused().find(|(gap, _)| {
                gap.lib.is_none_or(|of| of == *lib)
                    && (gap.caller.is_some_and(|caller| callers.contains(&caller))
                        || gap.pid == Some(pid))
            });
            let unbound = said.modules.iter().filter(|module| module.lib == *lib);
            let unbound: Vec<&str> = unbound
                .filter_map(|module| module.unidentified.as_ref())
                .filter(|(calls, _)| *calls > 0)
                .flat_map(|(_, reasons)| reasons.iter().map(String::as_str))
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
                None if said.gaps.iter().any(|gap| gap.no_library) => {
                    (Kind::Short, "a gap has no number".into())
                }
                None => (Kind::Short, "nothing says where the others are".into()),
            };
            let says = if pair.rows.is_empty() {
                "it has no row".to_owned()
            } else {
                format!("its row says {told}")
            };
            // What happened to the program, for the faults that are known.
            let looked = if pair.looked_after {
                "a look showed the library after the calls"
            } else {
                "no look showed the library after the calls"
            };
            let still = if pair.running {
                "the program still runs"
            } else {
                "the program has ended"
            };
            let after = if pair.replaced {
                "the process ran another program after"
            } else {
                "no other program came after"
            };
            let number = if pair.number_reused {
                "the process number was used twice"
            } else {
                "the process number was used once"
            };
            let text = format!(
                "{whose}: made {read} calls, {says}; {looked}, {still}, {after}, {number}; \
                 {instead}"
            );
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
            let whose = format!(
                "program {} (number {}), library {lib}",
                name.program, name.process
            );
            let between = |since: u64, until: u64| -> u64 {
                let calls = pair.calls.iter();
                let inside = calls.filter(|calls| (since..=until).contains(&calls.at_ns));
                inside.map(|calls| calls.times).sum()
            };
            let said = self.said;
            if let Some(ended_ns) = said.counting_ended_ns {
                let (told, made) = (pair.told(), between(0, ended_ns));
                if told > made {
                    faults.push(format!(
                        "{whose}: made {made} calls until the counting ended, its row says \
                         {told}{}",
                        self.cause(*name)
                    ));
                }
            }
            for row in &pair.rows {
                let end = said.counted_until_ns.unwrap_or(said.ended_ns);
                let (since, until, says) = match row.counting {
                    Counting::Since {
                        since_ns,
                        lossy: false,
                    } => (since_ns, row.until_ns.unwrap_or(end), pair.told()),
                    Counting::NoUse { since_ns, until_ns } => {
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
                if !row.earlier_named && pair.starts == 1 && missed > 0 {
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

    /// Errors, mechanisms, sessions and keys, where a report says them: each
    /// equal to what was, over all starts of the program.
    fn facts(&mut self, runs: &[Ran]) {
        let mut faults = Vec::new();
        for ((name, lib), pair) in &self.pairs {
            let of = runs.iter().filter(|run| run.name == Some(*name));
            let was: Vec<_> = of.map(|run| &run.facts[*lib]).collect();
            let sum = |one: fn(&crate::said::Facts) -> Option<u64>| -> Option<u64> {
                was.iter().map(|facts| one(facts)).sum()
            };
            let whose = format!(
                "program {} (number {}), library {lib}",
                name.program, name.process
            );
            for row in &pair.rows {
                type Of = fn(&crate::said::Facts) -> Option<u64>;
                let each: [(&str, Of); 3] = [
                    ("errors", |facts| facts.errors),
                    ("sessions", |facts| facts.sessions_opened),
                    ("keys", |facts| facts.keys_made),
                ];
                for (what, one) in each {
                    if let (Some(says), Some(made)) = (one(&row.facts), sum(one))
                        && says != made
                    {
                        faults.push(format!(
                            "{whose}: there were {made} {what}, its row says {says}"
                        ));
                    }
                }
                if let Some(says) = &row.facts.mechanisms {
                    let mut made = BTreeMap::new();
                    for facts in &was {
                        for (mechanism, (calls, errors)) in facts.mechanisms.iter().flatten() {
                            let entry: &mut (u64, u64) = made.entry(*mechanism).or_default();
                            entry.0 += calls;
                            entry.1 += errors;
                        }
                    }
                    if *says != made {
                        faults.push(format!(
                            "{whose}: the mechanisms were {made:?}, its row says {says:?}"
                        ));
                    }
                }
            }
        }
        for text in faults {
            self.fault(Kind::WrongVerdict, text);
        }
    }

    /// "Complete" is true only if no call is missing anywhere.
    fn completeness(&mut self) {
        if !self.said.claims_complete {
            return;
        }
        let made: u64 = self
            .pairs
            .values()
            .flat_map(|pair| &pair.calls)
            .map(|calls| calls.times)
            .sum();
        let rows: u64 = self.pairs.values().map(Pair::told).sum();
        let ended: u64 = self.said.modules.iter().filter_map(|one| one.ended).sum();
        if rows + ended < made {
            let text = format!(
                "the report says nothing is missing, but {made} calls were made and {} are told",
                rows + ended
            );
            self.fault(Kind::WrongVerdict, text);
        }
    }
}
