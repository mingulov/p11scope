// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov
// A library is ended and started again while other threads are inside a call:
// single orders, and random courses against a small library that knows the truth.

struct CourseRng(u64);
impl CourseRng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// The library itself: small handle numbers that begin anew at each start.
#[derive(Default)]
struct TrueLibrary {
    running: bool,
    sessions: BTreeSet<u64>,
    objects: BTreeMap<u64, u64>,
    made: u64,
}

#[derive(Clone, Copy, Debug)]
enum Step {
    Init,
    Fin,
    Open,
    Create(u64),
    Destroy(u64, u64),
    Sign(u64, u64),
}

impl TrueLibrary {
    /// The answer, and the true key of a creation or a use.
    fn run(&mut self, step: Step) -> (Done, Option<u64>) {
        match step {
            Step::Init if self.running => (rv(CkRv::CRYPTOKI_ALREADY_INITIALIZED), None),
            Step::Init => {
                self.running = true;
                (ok(), None)
            }
            _ if !self.running => (rv(CkRv::CRYPTOKI_NOT_INITIALIZED), None),
            Step::Fin => {
                self.running = false;
                self.sessions.clear();
                self.objects.clear();
                (ok(), None)
            }
            Step::Open => {
                let h = (1..).find(|h| !self.sessions.contains(h)).unwrap();
                self.sessions.insert(h);
                (ok().session_out(h), None)
            }
            Step::Create(s) | Step::Destroy(s, _) | Step::Sign(s, _)
                if !self.sessions.contains(&s) =>
            {
                (rv(CkRv::SESSION_HANDLE_INVALID), None)
            }
            Step::Create(_) => {
                let h = (1..).find(|h| !self.objects.contains_key(h)).unwrap();
                self.made += 1;
                self.objects.insert(h, self.made);
                (ok().result(0, h), Some(self.made))
            }
            Step::Destroy(_, o) => match self.objects.remove(&o) {
                Some(_) => (ok(), None),
                None => (rv(CkRv::OBJECT_HANDLE_INVALID), None),
            },
            Step::Sign(_, o) => match self.objects.get(&o) {
                Some(key) => (ok(), Some(*key)),
                None => (rv(CkRv::KEY_HANDLE_INVALID), None),
            },
        }
    }
}

fn step_call(step: Step) -> Call {
    match step {
        Step::Init => init_call(),
        Step::Fin => call("C_Finalize"),
        Step::Open => open_in(slot(SLOT1)),
        Step::Create(s) => create(s),
        Step::Destroy(s, o) => destroy(s, o),
        Step::Sign(s, o) => sign_init(s, o),
    }
}

/// What became of the uses in all courses of one kind.
#[derive(Default, Debug)]
struct CourseTally {
    wrong: usize,
    named: usize,
    unnamed: usize,
    false_unseen: usize,
    /// The first course with a wrong key or a false reason.
    first: Option<String>,
}

/// What a course hides from the reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hidden {
    Nothing,
    /// Some calls, and the reader is told so.
    CallsToldLost,
    /// Some creations, and nobody says it.
    Creations,
}

/// A step of one thread, with the answer once the library has done it.
type OpenStep = (Step, CallToken, Option<Done>);

struct Course {
    rng: CourseRng,
    h: Hist,
    lib: TrueLibrary,
    open: Vec<Option<OpenStep>>,
    /// The true key of each creation and each use.
    truth: BTreeMap<CallToken, u64>,
    uses: BTreeSet<CallToken>,
    named: BTreeSet<CallToken>,
    of_model: BTreeMap<ObjectId, u64>,
    wrong: usize,
    log: Vec<String>,
    cut: u64,
}

impl Course {
    fn new(seed: u64, threads: usize) -> Self {
        let mut course = Self {
            rng: CourseRng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1),
            h: Hist::qualified(),
            lib: TrueLibrary::default(),
            open: vec![None; threads],
            truth: BTreeMap::new(),
            uses: BTreeSet::new(),
            named: BTreeSet::new(),
            of_model: BTreeMap::new(),
            wrong: 0,
            log: Vec::new(),
            cut: 0,
        };
        // Start in order, so that the first history is proven.
        for step in [Step::Init, Step::Open] {
            let (done, _) = course.lib.run(step);
            course
                .h
                .run(course.cut + 1, step_call(step), course.cut + 2, done);
            course.cut += 2;
        }
        course
    }

    /// `restarts`: weight of the ends and starts against 100 for all others.
    fn next_step(&mut self, restarts: u64, hidden: Hidden) -> Step {
        let (s, o) = (1 + self.rng.below(2), 1 + self.rng.below(3));
        if self.rng.below(100 + restarts) >= 100 {
            return if self.lib.running {
                Step::Fin
            } else {
                Step::Init
            };
        }
        if !self.lib.running && self.rng.below(3) != 0 {
            return Step::Init;
        }
        match self.rng.below(10) {
            0 | 1 => Step::Open,
            2..=4 => Step::Create(s),
            // Without its creation nobody can tell a new object from the one
            // destroyed before it under the same number.
            5 if hidden != Hidden::Creations => Step::Destroy(s, o),
            _ => Step::Sign(s, o),
        }
    }

    /// The library does the step and nobody sees it.
    fn hide(&mut self, step: Step, hidden: Hidden) -> bool {
        let lost = match hidden {
            Hidden::Nothing => false,
            Hidden::CallsToldLost => self.rng.below(12) == 0,
            Hidden::Creations => matches!(step, Step::Create(_)) && self.rng.below(3) == 0,
        };
        if !lost {
            return false;
        }
        let _ = self.lib.run(step);
        self.log.push(format!("{} hidden {step:?}", self.cut));
        if hidden == Hidden::CallsToldLost {
            self.read(self.cut - 1);
            self.h.model.invalidate(
                AffectedScope::Capture,
                ObjectGap::OutcomeLost,
                &mut self.h.ledger,
            );
            self.h.rebootstrap(0, self.cut);
        }
        true
    }

    /// One thread goes on: it begins a call, the library does it, it returns.
    fn advance(&mut self, restarts: u64, hidden: Hidden) {
        let t = self.rng.below(self.open.len() as u64) as usize;
        self.cut += 1;
        match self.open[t].take() {
            None => {
                let step = self.next_step(restarts, hidden);
                if self.hide(step, hidden) {
                    return;
                }
                self.log.push(format!("{} t{t} begin {step:?}", self.cut));
                let call = step_call(step).thread((7 << 32) | (t as u64 + 1));
                let token = self.h.begin(self.cut, call);
                if matches!(step, Step::Sign(..)) {
                    self.uses.insert(token);
                }
                self.open[t] = Some((step, token, None));
            }
            Some((step, token, None)) => {
                self.cut -= 1;
                let done = self.effect(t, step, token);
                self.open[t] = Some((step, token, Some(done)));
            }
            Some((step, token, Some(done))) => {
                self.log.push(format!("{} t{t} end {step:?}", self.cut));
                self.h.done(token, self.cut, done);
            }
        }
    }

    fn effect(&mut self, t: usize, step: Step, token: CallToken) -> Done {
        let (done, key) = self.lib.run(step);
        self.log
            .push(format!("   t{t} effect {step:?} {:#x} {key:?}", done.rv));
        if let Some(key) = key {
            self.truth.insert(token, key);
        }
        done
    }

    fn close(&mut self) {
        for t in 0..self.open.len() {
            if let Some((step, token, done)) = self.open[t].take() {
                self.cut += 1;
                let done = done.unwrap_or_else(|| self.effect(t, step, token));
                self.h.done(token, self.cut, done);
            }
        }
        self.read(self.cut);
    }

    /// Each object of the model must stay one true key.
    fn read(&mut self, cut: u64) {
        for effect in self.h.settle(cut).effects {
            let (ObjectEffect::Created { call, object, .. }
            | ObjectEffect::Referenced { call, object, .. }) = effect
            else {
                continue;
            };
            let Some(key) = self.truth.get(&call) else {
                continue;
            };
            self.named.insert(call);
            self.wrong += usize::from(*self.of_model.entry(object).or_insert(*key) != *key);
        }
    }
}

fn run_course(
    seed: u64,
    (threads, restarts, hidden): (usize, u64, Hidden),
    tally: &mut CourseTally,
) {
    let mut course = Course::new(seed, threads);
    for _ in 0..160 {
        course.advance(restarts, hidden);
        if course.rng.below(9) == 0 {
            course.read(course.cut);
        }
    }
    course.close();
    let false_unseen = course.h.project().gap(ObjectGap::UnseenFinalize) as usize;
    let strange = course.wrong != 0 || (hidden == Hidden::Nothing && false_unseen != 0);
    if strange && tally.first.is_none() {
        tally.first = Some(format!("seed {seed}\n{}", course.log.join("\n")));
    }
    tally.wrong += course.wrong;
    tally.false_unseen += false_unseen;
    let used = course.uses.iter().filter(|c| course.truth.contains_key(c));
    let named = used
        .clone()
        .filter(|call| course.named.contains(call))
        .count();
    tally.named += named;
    tally.unnamed += used.count() - named;
}

/// No use is ever told with a key of another run or another object, and an end
/// that was seen is not called unseen.
#[test]
fn random_courses_with_restarts_give_no_wrong_key() {
    for kind in [
        (1, 0, Hidden::Nothing),
        (1, 15, Hidden::Nothing),
        (1, 15, Hidden::CallsToldLost),
        (1, 60, Hidden::CallsToldLost),
        (2, 0, Hidden::Nothing),
        (2, 15, Hidden::Nothing),
        (3, 15, Hidden::Nothing),
        (3, 60, Hidden::Nothing),
        (1, 0, Hidden::Creations),
        (1, 15, Hidden::Creations),
        (1, 60, Hidden::Creations),
        (2, 15, Hidden::Creations),
    ] {
        let mut tally = CourseTally::default();
        for seed in 1..=300 {
            run_course(seed, kind, &mut tally);
        }
        println!("{kind:?} {tally:?}");
        assert_eq!(
            tally.wrong,
            0,
            "{kind:?} {}",
            tally.first.unwrap_or_default()
        );
        assert!(tally.named > 0, "{kind:?}");
        if kind.2 == Hidden::Nothing {
            assert_eq!(tally.false_unseen, 0, "{kind:?}");
        }
    }
}

/// The same number before and after a restart: the old object ended with the
/// library, the new one lives, and the end is not called unseen.
fn two_runs_two_objects(h: &Hist, effects: &ObjectEffects, before: CallToken, after: CallToken) {
    let p = h.project();
    let old = created(effects, before, 0).unwrap();
    let new = created(effects, after, 0).unwrap();
    assert_ne!(old, new);
    let ended = Lifetime::AccessEnded(ObjectGap::Finalize);
    assert_eq!(view(&p, old).lifetime, ended);
    assert_eq!(view(&p, new).lifetime, Lifetime::Live);
    assert_eq!(p.gap(ObjectGap::UnseenFinalize), 0);
}

/// Two threads end the library; one of them also starts it again before the
/// other one has its answer.
#[test]
fn a_second_end_answers_after_the_restart() {
    let mut h = Hist::qualified();
    h.run(1, init_call(), 2, ok());
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SA));
    let x = h.run(5, create(SA), 6, ok().result(0, H1));
    let other = h.begin(7, call("C_Finalize"));
    h.run(8, call("C_Finalize"), 9, ok());
    h.run(10, init_call(), 11, ok());
    h.run(12, open_in(slot(SLOT1)), 13, ok().session_out(SA));
    let y = h.run(14, create(SA), 15, ok().result(0, H1));
    h.done(other, 16, rv(CkRv::CRYPTOKI_NOT_INITIALIZED));
    let used = h.run(17, sign_init(SA, H1), 18, ok());
    let effects = h.settle(18);
    two_runs_two_objects(&h, &effects, x, y);
    assert!(effects.effects.iter().any(
        |e| matches!(e, ObjectEffect::Referenced { call, object, .. }
            if *call == used && Some(*object) == created(&effects, y, 0))
    ));
}

/// After a loss: two threads start the library, one is told "already" first.
/// A call from between the end and the start answers "not initialized" last.
#[test]
fn a_start_told_already_before_the_ok_of_the_other() {
    let mut h = Hist::qualified();
    h.run(1, init_call(), 2, ok());
    h.settle(2);
    h.model.invalidate(
        AffectedScope::Capture,
        ObjectGap::OutcomeLost,
        &mut h.ledger,
    );
    h.rebootstrap(0, 3);
    h.run(4, call("C_Finalize"), 5, ok());
    let late = h.begin(6, get_size(SA, H1));
    let first = h.begin(7, init_call());
    h.run(8, init_call(), 9, rv(CkRv::CRYPTOKI_ALREADY_INITIALIZED));
    h.done(first, 10, ok());
    h.done(late, 11, rv(CkRv::CRYPTOKI_NOT_INITIALIZED));
    h.settle(11);
    assert_eq!(h.project().gap(ObjectGap::UnseenFinalize), 0);
}

/// A call answers "not initialized" while the `C_Finalize` of another thread
/// has not returned yet: every program with worker threads can do that.
#[test]
fn an_answer_while_the_end_is_still_running() {
    let mut h = Hist::qualified();
    h.run(1, init_call(), 2, ok());
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SA));
    let x = h.run(5, create(SA), 6, ok().result(0, H1));
    let end = h.begin(7, call("C_Finalize"));
    h.run(8, sign_init(SA, H1), 9, rv(CkRv::CRYPTOKI_NOT_INITIALIZED));
    h.done(end, 10, ok());
    h.run(11, init_call(), 12, ok());
    h.run(13, open_in(slot(SLOT1)), 14, ok().session_out(SA));
    let y = h.run(15, create(SA), 16, ok().result(0, H1));
    let effects = h.settle(16);
    two_runs_two_objects(&h, &effects, x, y);
}

/// After a loss: a call from between the end and the start answers "not
/// initialized" after the start. The end was seen, so this says nothing.
#[test]
fn a_late_refusal_after_a_restart_after_a_loss() {
    let mut h = Hist::qualified();
    h.run(1, init_call(), 2, ok());
    h.settle(2);
    h.model.invalidate(
        AffectedScope::Capture,
        ObjectGap::OutcomeLost,
        &mut h.ledger,
    );
    h.rebootstrap(0, 3);
    h.run(4, call("C_Finalize"), 5, ok());
    let late = h.begin(6, get_size(SA, H1));
    h.run(7, init_call(), 8, ok());
    h.done(late, 9, rv(CkRv::CRYPTOKI_NOT_INITIALIZED));
    h.settle(9);
    assert_eq!(h.project().gap(ObjectGap::UnseenFinalize), 0);
}

/// A call from before the end succeeds and returns after it. That is no sign
/// that the library runs, so "not initialized" stays the expected answer.
#[test]
fn a_late_success_from_before_the_end_is_no_sign_of_a_start() {
    let mut h = Hist::qualified();
    h.run(1, init_call(), 2, ok());
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SA));
    h.run(5, create(SA), 6, ok().result(0, H1));
    let late = h.begin(7, sign_init(SA, H1));
    h.run(8, call("C_Finalize"), 9, ok());
    h.done(late, 10, ok());
    h.run(11, get_size(SA, H1), 12, rv(CkRv::CRYPTOKI_NOT_INITIALIZED));
    h.settle(12);
    assert_eq!(h.project().gap(ObjectGap::UnseenFinalize), 0);
}

/// Two threads restart the library together: the start returns before the end
/// that came before it. Neither the end nor a worker told about it afterwards
/// touches the new run.
#[test]
fn a_start_returns_before_the_end_that_preceded_it() {
    let mut h = Hist::qualified();
    h.run(1, init_call(), 2, ok());
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SA));
    let x = h.run(5, create(SA), 6, ok().result(0, H1));
    let end = h.begin(7, call("C_Finalize"));
    let worker = h.begin(8, get_size(SA, H1));
    let creator = h.begin(9, create(SA));
    h.run(10, init_call(), 11, ok());
    h.run(12, open_in(slot(SLOT1)), 13, ok().session_out(SA));
    let y = h.run(14, create(SA), 15, ok().result(0, H1));
    h.done(end, 16, ok());
    h.done(worker, 17, rv(CkRv::CRYPTOKI_NOT_INITIALIZED));
    h.done(creator, 18, ok().result(0, H1));
    let effects = h.settle(18);
    two_runs_two_objects(&h, &effects, x, y);
    assert_eq!(created(&effects, creator, 0), None, "a key of the old run");
}

/// One end, one start: a worker is told "not initialized" while the start is
/// still open, after another worker could already open a session.
#[test]
fn a_worker_is_told_while_the_start_is_still_open() {
    let mut h = Hist::qualified();
    h.run(1, init_call(), 2, ok());
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SA));
    let x = h.run(5, create(SA), 6, ok().result(0, H1));
    h.run(7, call("C_Finalize"), 8, ok());
    let start = h.begin(9, init_call());
    let told = h.begin(10, get_size(SA, H1));
    h.run(11, open_in(slot(SLOT1)), 12, ok().session_out(SA));
    h.done(told, 13, rv(CkRv::CRYPTOKI_NOT_INITIALIZED));
    h.done(start, 14, ok());
    h.run(15, open_in(slot(SLOT1)), 16, ok().session_out(SB));
    let y = h.run(17, create(SB), 18, ok().result(0, H1));
    let effects = h.settle(18);
    two_runs_two_objects(&h, &effects, x, y);
}

/// The same in a capture that began when the library ran already: the start
/// before the end was never seen, and none is waited for.
#[test]
fn a_worker_is_told_during_the_first_start_that_was_seen() {
    let mut h = Hist::qualified();
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SA));
    let x = h.run(5, create(SA), 6, ok().result(0, H1));
    h.run(7, call("C_Finalize"), 8, ok());
    let start = h.begin(9, init_call());
    let told = h.begin(10, get_size(SA, H1));
    h.run(11, open_in(slot(SLOT1)), 12, ok().session_out(SA));
    h.done(told, 13, rv(CkRv::CRYPTOKI_NOT_INITIALIZED));
    h.done(start, 14, ok());
    h.run(15, open_in(slot(SLOT1)), 16, ok().session_out(SB));
    let y = h.run(17, create(SB), 18, ok().result(0, H1));
    let effects = h.settle(18);
    two_runs_two_objects(&h, &effects, x, y);
}

/// A library that counts its users is started twice and ended once. The end that
/// the second start seemed to follow never comes, and hides no later one.
#[test]
fn an_end_that_never_comes_hides_no_later_one() {
    let mut run = crate::library_run::LibraryRun::default();
    run.started(1, 2);
    run.started(3, 4);
    assert!(!run.an_end_runs(&[]));
    assert!(!run.an_end_runs(&[2]), "before the second start: the one owed");
    assert!(run.an_end_runs(&[2, 3]), "only one is owed");
    assert!(run.an_end_runs(&[5]), "after the second start");
}

/// Two ends are open when a start returns: only one of them came before it.
#[test]
fn two_ends_are_open_when_the_start_returns() {
    let mut h = Hist::qualified();
    h.run(1, init_call(), 2, ok());
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SA));
    let x = h.run(5, create(SA), 6, ok().result(0, H1));
    let first = h.begin(7, call("C_Finalize"));
    let start = h.begin(8, init_call());
    let second = h.begin(9, call("C_Finalize"));
    h.done(start, 10, ok());
    h.done(first, 11, ok());
    h.done(second, 12, ok());
    h.run(13, init_call(), 14, ok());
    h.run(15, open_in(slot(SLOT1)), 16, ok().session_out(SA));
    let y = h.run(17, create(SA), 18, ok().result(0, H1));
    let effects = h.settle(18);
    two_runs_two_objects(&h, &effects, x, y);
}
