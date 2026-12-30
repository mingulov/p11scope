//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Plays many courses and cuts a failing one down to the events it needs.

use crate::course::{Event, courses, shorter, text, without_impossible};
use crate::judge::{Fault, Kind, Shape};
use proptest::strategy::{Strategy as _, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner};
use std::cell::Cell;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// What a command says of a course: the kinds of things it says, each once, and
/// what is wrong with it.
pub type Played = (Vec<String>, Vec<Fault>);

/// Plays a course on one thread of a search, and keeps what it needs between
/// courses.
pub trait Player: Fn(&[Event]) -> Played {}
impl<T: Fn(&[Event]) -> Played> Player for T {}

/// The report of a course, or why there is none: a panic is a fault too.
pub fn caught<T>(play: impl FnOnce() -> (T, Vec<Fault>)) -> (Option<T>, Vec<Fault>) {
    match catch_unwind(AssertUnwindSafe(play)) {
        Ok((report, faults)) => (Some(report), faults),
        Err(panic) => {
            let text = panic.downcast_ref::<String>().cloned();
            let text = text.or_else(|| panic.downcast_ref::<&str>().map(|text| text.to_string()));
            let text = text.unwrap_or_else(|| "it panics".into());
            let kind = Kind::Breaks;
            (None, vec![Fault { kind, text }])
        }
    }
}

/// So many courses with the same fault are cut down, and the shortest is shown.
const CUT_DOWN: u64 = 6;

/// Which courses are made up. The same plan and number give the same course.
#[derive(Debug, Clone, Copy)]
pub struct Plan {
    pub seed: u64,
    pub longest: usize,
}

impl Plan {
    /// The course with this number.
    pub fn made_up(self, number: u64) -> Vec<Event> {
        self.course(number).1.current()
    }

    fn course(self, number: u64) -> (TestRunner, impl ValueTree<Value = Vec<Event>>) {
        let mut seed = [0; 32];
        seed[..8].copy_from_slice(&self.seed.to_le_bytes());
        seed[8..16].copy_from_slice(&number.to_le_bytes());
        let config = Config {
            failure_persistence: None,
            ..Config::default()
        };
        let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed);
        let mut runner = TestRunner::new_with_rng(config, rng);
        let tree = courses(self.longest).new_tree(&mut runner);
        (runner, tree.expect("each choice is good"))
    }

    /// The course cut down to what this fault needs, and the fault in it: the
    /// generator's own way first, which makes each event simple, then one event
    /// after the other is left out until each one is needed.
    fn cut_down(self, number: u64, shape: &Shape, play: &impl Player) -> Short {
        let (mut runner, tree) = self.course(number);
        let mut found = simplest(&mut runner, tree, shape, play);
        loop {
            let events = found.course.len();
            let tree = shorter(found.course).new_tree(&mut runner);
            let shape = found.fault.shape();
            found = simplest(&mut runner, tree.expect("no choice"), &shape, play);
            if found.course.len() == events {
                return Short {
                    number,
                    ..possible(found, play)
                };
            }
        }
    }
}

/// Without the events that cannot happen, if the fault stays without them.
fn possible(found: Short, play: &impl Player) -> Short {
    let course = without_impossible(&found.course);
    let shape = found.fault.shape();
    let mut faults = play(&course).1.into_iter();
    match faults.find(|fault| fault.is(&shape)) {
        Some(fault) => Short {
            course,
            fault,
            ..found
        },
        None => found,
    }
}

/// The simplest course of `tree` that still has the fault.
fn simplest(
    runner: &mut TestRunner,
    tree: impl ValueTree<Value = Vec<Event>>,
    shape: &Shape,
    play: &impl Player,
) -> Short {
    let last = Cell::new(None);
    let failed = runner.run_one(tree, |course| {
        let mut faults = play(&course).1.into_iter();
        faults
            .find(|fault| fault.is(shape))
            .map_or(Ok(()), |fault| {
                last.set(Some(fault));
                Err(TestCaseError::fail("a fault"))
            })
    });
    match (failed, last.take()) {
        (Err(TestError::Fail(_, course)), Some(fault)) => Short {
            course,
            number: 0,
            fault,
        },
        (other, _) => panic!("a course did not fail again: {other:?}"),
    }
}

/// A course that is cut down, which one it was, and what is wrong there.
struct Short {
    course: Vec<Event>,
    number: u64,
    fault: Fault,
}

/// One fault, however many courses have it.
struct Found {
    first: Duration,
    courses: Vec<u64>,
    shortest: Option<Short>,
}

impl Found {
    /// Puts together what `other` has found of the same fault.
    fn join(&mut self, other: Self) {
        self.first = self.first.min(other.first);
        self.courses.extend(other.courses);
        other
            .shortest
            .into_iter()
            .for_each(|short| self.keep(short));
    }

    fn keep(&mut self, short: Short) {
        let kept = self.shortest.as_ref().map(|kept| kept.course.len());
        if kept.is_none_or(|events| short.course.len() < events) {
            self.shortest = Some(short);
        }
    }
}

/// What a search has found.
pub struct Findings {
    seed: u64,
    played: u64,
    took: Duration,
    found: BTreeMap<Shape, Found>,
    /// In how many reports each thing was said: a world in which something
    /// never happens finds no fault in it.
    said: BTreeMap<String, u64>,
    /// The number of each failing course with its fault as it is before it is
    /// cut down, one in a line, to compare two versions of p11scope.
    pub failing: String,
}

impl Findings {
    /// Whether there is a fault that is none of these: a kind, and words that
    /// are all in its text.
    pub fn other_than(&self, known: &[(Kind, &[&str])]) -> bool {
        self.found.keys().any(|(kind, text)| {
            let is_it = |(known, words): &(Kind, &[&str])| {
                kind == known && words.iter().all(|one| text.contains(one))
            };
            !known.iter().any(is_it)
        })
    }
}

impl fmt::Display for Findings {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let seconds = self.took.as_secs_f64();
        let (played, seed) = (self.played, self.seed);
        let rate = played as f64 / seconds;
        writeln!(
            out,
            "{played} courses in {seconds:.1} s, {rate:.0} in a second, seed {seed}"
        )?;
        for (what, times) in &self.said {
            writeln!(out, "{times:>9} reports say: {what}")?;
        }
        for found in self.found.values() {
            let (courses, first) = (found.courses.len(), found.first.as_secs_f64());
            writeln!(out, "\nIn {courses} courses, the first after {first:.2} s:")?;
            if let Some(Short {
                course,
                number,
                fault,
            }) = &found.shortest
            {
                writeln!(
                    out,
                    "{fault}\ncourse {number}, cut down to {} events:",
                    course.len()
                )?;
                write!(out, "{}", text(course))?;
            }
        }
        Ok(())
    }
}

/// What all workers have found together.
#[derive(Default)]
struct Shared {
    found: Mutex<BTreeMap<Shape, Found>>,
    said: Mutex<BTreeMap<String, u64>>,
    next: AtomicU64,
    played: AtomicU64,
}

impl Shared {
    /// Notes the fault of a course, and says whether to cut the course down.
    fn note(&self, shape: &Shape, number: u64, after: Duration) -> bool {
        let mut found = self.found.lock().expect("no other worker broke");
        let found = found.entry(shape.clone()).or_insert_with(|| Found {
            first: after,
            courses: Vec::new(),
            shortest: None,
        });
        found.courses.push(number);
        found.courses.len() as u64 <= CUT_DOWN
    }

    fn keep(&self, shape: &Shape, short: Short) {
        let mut found = self.found.lock().expect("no other worker broke");
        found.get_mut(shape).expect("it was noted").keep(short);
    }

    fn failing(&self) -> String {
        let found = self.found.lock().expect("no worker broke");
        let lines = found.iter().flat_map(|((kind, words), found)| {
            let line = move |number| format!("{number} {kind:?}: {words}\n");
            found.courses.iter().map(line)
        });
        lines.collect()
    }

    /// Faults that turn out to be one when their courses are cut down, as one.
    fn joined(self) -> (BTreeMap<Shape, Found>, BTreeMap<String, u64>) {
        let mut joined: BTreeMap<Shape, Found> = BTreeMap::new();
        for (shape, found) in self.found.into_inner().expect("no worker broke") {
            let cut = found.shortest.as_ref().map(|short| short.fault.shape());
            match joined.entry(cut.unwrap_or(shape)) {
                Entry::Vacant(first) => _ = first.insert(found),
                Entry::Occupied(mut same) => same.get_mut().join(found),
            }
        }
        (joined, self.said.into_inner().expect("no worker broke"))
    }
}

/// Plays courses `0..count`, or as many of them as the time allows.
pub fn search<P: Player>(
    plan: Plan,
    count: u64,
    time: Duration,
    player: impl Fn() -> P + Sync,
) -> Findings {
    let began = Instant::now();
    let shared = Shared::default();
    let work = || {
        let play = player();
        let mut said: BTreeMap<String, u64> = BTreeMap::new();
        while began.elapsed() < time {
            let number = shared.next.fetch_add(1, Ordering::Relaxed);
            if number >= count {
                break;
            }
            let (says, faults) = play(&plan.course(number).1.current());
            shared.played.fetch_add(1, Ordering::Relaxed);
            for what in says {
                *said.entry(what).or_default() += 1;
            }
            let shapes: BTreeSet<Shape> = faults.iter().map(Fault::shape).collect();
            for shape in shapes {
                if shared.note(&shape, number, began.elapsed()) {
                    shared.keep(&shape, plan.cut_down(number, &shape, &play));
                }
            }
        }
        let mut all = shared.said.lock().expect("no other worker broke");
        for (what, times) in said {
            *all.entry(what).or_default() += times;
        }
    };
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(work);
        }
    });
    let (played, took) = (shared.played.load(Ordering::Relaxed), began.elapsed());
    let failing = shared.failing();
    let (found, said) = shared.joined();
    Findings {
        seed: plan.seed,
        played,
        took,
        found,
        said,
        failing,
    }
}
