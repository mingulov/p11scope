// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov
// Threads end and start a library while others are inside a call: courses
// against a small library that knows the truth. The same record goes through the
// model of the keys and through both reducers of the operations.

use crate::semantics_edge::{EffectOrigin, OperationEffect, OperationId, OperationOutcome};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SecondStart {
    ToldAlready,
    /// It is OK, and only the end of the last user ends the library.
    Counted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Deed {
    Init,
    Fin,
    Open,
    Close(u64),
    Create(u64),
    /// Finds one of the lasting keys of the token.
    Find(u64, u64),
    Sign(u64, u64),
    Final(u64),
}

impl Deed {
    fn session(self) -> Option<u64> {
        match self {
            Self::Init | Self::Fin | Self::Open => None,
            Self::Close(s)
            | Self::Create(s)
            | Self::Find(s, _)
            | Self::Sign(s, _)
            | Self::Final(s) => Some(s),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Init => "C_Initialize",
            Self::Fin => "C_Finalize",
            Self::Open => "C_OpenSession",
            Self::Close(_) => "C_CloseSession",
            Self::Create(_) => "C_CreateObject",
            Self::Find(..) => "C_FindObjects",
            Self::Sign(..) => "C_SignInit",
            Self::Final(_) => "C_SignFinal",
        }
    }
}

const DEED_NAMES: [&str; 8] = [
    "C_Initialize",
    "C_Finalize",
    "C_OpenSession",
    "C_CloseSession",
    "C_CreateObject",
    "C_FindObjects",
    "C_SignInit",
    "C_SignFinal",
];

struct SigningLibrary {
    second_start: SecondStart,
    users: u32,
    /// Session number to the signature open in it (index of its begin).
    sessions: BTreeMap<u64, Option<usize>>,
    /// Object number to true key.
    objects: BTreeMap<u64, u64>,
    made: u64,
    run: u32,
}

/// What the library did for one call.
#[derive(Clone, Debug, Default)]
struct Truth {
    rv: u64,
    session: Option<u64>,
    object: Option<u64>,
    key: Option<u64>,
    /// The begin of the signature that this call completed.
    completed: Option<usize>,
    run: u32,
}

impl SigningLibrary {
    fn start(&mut self, t: &mut Truth) {
        match (self.users, self.second_start) {
            (0, _) => {
                self.users = 1;
                self.run += 1;
            }
            (_, SecondStart::ToldAlready) => t.rv = CkRv::CRYPTOKI_ALREADY_INITIALIZED.0,
            (_, SecondStart::Counted) => self.users += 1,
        }
    }

    fn free_object(&self) -> u64 {
        (1..).find(|h| !self.objects.contains_key(h)).unwrap()
    }

    fn act(&mut self, index: usize, deed: Deed) -> Truth {
        let mut t = Truth::default();
        if deed == Deed::Init {
            self.start(&mut t);
        }
        t.run = self.run;
        if deed == Deed::Init {
            return t;
        }
        if self.users == 0 {
            t.rv = CkRv::CRYPTOKI_NOT_INITIALIZED.0;
            return t;
        }
        if deed
            .session()
            .is_some_and(|s| !self.sessions.contains_key(&s))
        {
            t.rv = CkRv::SESSION_HANDLE_INVALID.0;
            return t;
        }
        match deed {
            Deed::Init => unreachable!(),
            Deed::Fin => {
                self.users -= 1;
                if self.users == 0 {
                    self.sessions.clear();
                    self.objects.clear();
                }
            }
            Deed::Open => {
                let h = (1..).find(|h| !self.sessions.contains_key(h)).unwrap();
                self.sessions.insert(h, None);
                t.session = Some(h);
            }
            Deed::Close(s) => {
                self.sessions.remove(&s);
            }
            Deed::Create(_) => {
                self.made += 1;
                let h = self.free_object();
                self.objects.insert(h, self.made);
                (t.object, t.key) = (Some(h), Some(self.made));
            }
            Deed::Find(_, key) => {
                let known = self.objects.iter().find(|(_, k)| **k == key);
                let h = known.map(|(h, _)| *h).unwrap_or_else(|| self.free_object());
                self.objects.insert(h, key);
                (t.object, t.key) = (Some(h), Some(key));
            }
            Deed::Sign(s, o) => match (self.objects.get(&o), self.sessions[&s]) {
                (_, Some(_)) => t.rv = CkRv::OPERATION_ACTIVE.0,
                (None, _) => t.rv = CkRv::KEY_HANDLE_INVALID.0,
                (Some(key), None) => {
                    t.key = Some(*key);
                    self.sessions.insert(s, Some(index));
                }
            },
            Deed::Final(s) => match self.sessions.insert(s, None).unwrap() {
                Some(begin) => t.completed = Some(begin),
                None => t.rv = CkRv::OPERATION_NOT_INITIALIZED.0,
            },
        }
        t
    }
}

#[derive(Clone, Debug)]
struct SeenCall {
    thread: usize,
    deed: Deed,
    begin: u64,
    end: u64,
    truth: Truth,
    token: CallToken,
}

/// What was told wrong in all courses of one kind.
#[derive(Default, Debug, Clone, PartialEq, Eq)]
struct Untruths {
    /// A use under an object that was another key before.
    wrong_key: u64,
    /// An end that was seen is called unseen.
    false_unseen: u64,
    /// A signature completed by a call of another run.
    wrong_end: u64,
    /// A signature ended by a call of another run before its own end.
    early_end: u64,
    /// A signature that was never told, or twice.
    not_told: u64,
    /// `profile` and the library do not agree on the open sessions.
    sessions: u64,
}

#[derive(Default)]
struct SigningTally {
    named: u64,
    completed: u64,
    untrue: Untruths,
    /// The shortest course for each kind of untruth.
    first: BTreeMap<&'static str, (usize, String)>,
}

impl SigningTally {
    fn note(&mut self, what: &'static str, course: &SigningCourse, detail: String) {
        let count = match what {
            "wrong_key" => &mut self.untrue.wrong_key,
            "false_unseen" => &mut self.untrue.false_unseen,
            "wrong_end" => &mut self.untrue.wrong_end,
            "early_end" => &mut self.untrue.early_end,
            "not_told" => &mut self.untrue.not_told,
            "sessions" => &mut self.untrue.sessions,
            _ => unreachable!(),
        };
        *count += 1;
        let calls = course.calls.len();
        if self.first.get(what).is_none_or(|(known, _)| *known > calls) {
            let text = format!("{what}: {detail}\n{}", course.told());
            self.first.insert(what, (calls, text));
        }
    }

    fn print(&self, kind: &str) {
        println!(
            "{kind}: {} named, {} completed, {:?}",
            self.named, self.completed, self.untrue
        );
        for (_, text) in self.first.values() {
            println!("{text}\n");
        }
    }
}

/// One course as it runs: the library, the model, and the calls for the reducers.
struct SigningCourse {
    lib: SigningLibrary,
    h: Hist,
    calls: Vec<SeenCall>,
    cut: u64,
    /// Object of the model to its true key.
    of_model: BTreeMap<ObjectId, u64>,
    by_token: BTreeMap<CallToken, usize>,
    named: u64,
    wrong: Vec<usize>,
}

impl SigningCourse {
    fn new(second_start: SecondStart) -> Self {
        Self {
            lib: SigningLibrary {
                second_start,
                users: 0,
                sessions: BTreeMap::new(),
                objects: BTreeMap::new(),
                made: 100,
                run: 0,
            },
            h: Hist::qualified(),
            calls: Vec::new(),
            cut: 0,
            of_model: BTreeMap::new(),
            by_token: BTreeMap::new(),
            named: 0,
            wrong: Vec::new(),
        }
    }

    fn begin(&mut self, thread: usize, deed: Deed) -> usize {
        self.cut += 1;
        let mut c = match deed {
            Deed::Open => open_in(slot(SLOT1)),
            Deed::Sign(s, o) => sign_init(s, o),
            _ => call(deed.name()),
        };
        if let Some(s) = deed.session() {
            c = c.on(s);
        }
        let token = self
            .h
            .begin(self.cut, c.thread((7 << 32) | (thread as u64 + 1)));
        let index = self.calls.len();
        self.by_token.insert(token, index);
        self.calls.push(SeenCall {
            thread,
            deed,
            begin: self.cut,
            end: 0,
            truth: Truth::default(),
            token,
        });
        index
    }

    fn effect(&mut self, index: usize) {
        self.calls[index].truth = self.lib.act(index, self.calls[index].deed);
    }

    fn end(&mut self, index: usize) {
        self.cut += 1;
        let c = &mut self.calls[index];
        c.end = self.cut;
        let mut done = rv(CkRv(c.truth.rv));
        if let Some(session) = c.truth.session {
            done = done.session_out(session);
        }
        match (c.deed, c.truth.object) {
            (Deed::Create(_), Some(object)) => done = done.result(0, object),
            (Deed::Find(..), Some(object)) => done = done.found(&[object]),
            _ => {}
        }
        self.h.done(c.token, self.cut, done);
    }

    /// A whole call that nothing interrupts.
    fn one(&mut self, thread: usize, deed: Deed) -> Truth {
        let index = self.begin(thread, deed);
        self.effect(index);
        self.end(index);
        self.calls[index].truth.clone()
    }

    fn read(&mut self) {
        for effect in self.h.settle(self.cut).effects {
            let (ObjectEffect::Created { call, object, .. }
            | ObjectEffect::FirstObserved { call, object, .. }
            | ObjectEffect::Referenced { call, object, .. }) = effect
            else {
                continue;
            };
            let index = self.by_token[&call];
            let Some(key) = self.calls[index].truth.key else {
                continue;
            };
            self.named += u64::from(matches!(self.calls[index].deed, Deed::Sign(..)));
            if *self.of_model.entry(object).or_insert(key) != key {
                self.wrong.push(index);
            }
        }
    }

    fn told(&self) -> String {
        let mut events: Vec<(u64, String)> = Vec::new();
        for (at, c) in self.calls.iter().enumerate() {
            events.push((c.begin, format!("t{} begin #{at} {:?}", c.thread, c.deed)));
            events.push((c.end, format!("t{} end   #{at} {:?}", c.thread, c.truth)));
        }
        events.sort();
        let lines: Vec<String> = events.iter().map(|(at, e)| format!("{at} {e}")).collect();
        lines.join("\n")
    }

    /// The calls in the order in which the reducers get them.
    fn returned(&self) -> Vec<(usize, &SeenCall)> {
        let mut order: Vec<_> = self.calls.iter().enumerate().collect();
        order.sort_by_key(|(_, c)| c.end);
        order
    }

    /// All calls have returned.
    fn judge(mut self, tally: &mut SigningTally) {
        self.read();
        tally.named += self.named;
        for index in &self.wrong {
            tally.note("wrong_key", &self, format!("use #{index}"));
        }
        // For a library that counts its users the model takes a second OK for
        // the sign of an end it did not see.
        if self.lib.second_start == SecondStart::ToldAlready
            && self.h.project().gap(ObjectGap::UnseenFinalize) != 0
        {
            tally.note("false_unseen", &self, String::new());
        }
        self.judge_edge(tally);
        self.judge_state(tally);
    }

    /// The times do not say to which run a signature belongs when its session was
    /// opened during a restart, and not which one was ended by a call that began
    /// before it with a guessed number.
    fn is_unclear(&self, begin: usize, own_end: usize) -> bool {
        let sign = &self.calls[begin];
        let opened = self.calls.iter().rfind(|c| {
            c.truth.session.is_some() && c.truth.session == sign.deed.session() && c.end < sign.end
        });
        let restarted = opened.is_some_and(|open| {
            self.calls.iter().any(|c| {
                matches!(c.deed, Deed::Init | Deed::Fin)
                    && c.truth.rv == 0
                    && c.begin < open.end
                    && c.end > open.begin
            })
        });
        restarted || self.calls[own_end].begin < sign.end
    }

    fn judge_edge(&self, tally: &mut SigningTally) {
        let mut edge = EdgeSemantics::default();
        let mut effects: Vec<OperationEffect> = Vec::new();
        for (at, c) in self.returned() {
            let is_sign = matches!(c.deed, Deed::Sign(..));
            let session = c.truth.session.or(c.deed.session());
            let mechanism = if is_sign {
                capture::MECHANISM_VALUE
            } else {
                capture::MECHANISM_NONE
            };
            let call = SemanticCall {
                function: c.deed.name().into(),
                rv: c.truth.rv,
                session: session.unwrap_or(p11scope_ebpf_common::SESSION_NONE),
                mechanism: if is_sign { 0x40 } else { 0 },
                capture: mechanism | capture::OUTPUT_NONE,
                slot_id: SLOT1,
                ts_ns: c.end * 100,
                duration_ns: (c.end - c.begin) * 100,
                ..SemanticCall::default()
            };
            // The number of the call stands in for the session.
            let origin = EffectOrigin {
                function: c.deed.name().into(),
                session: at as u64,
                ts_ns: c.end * 100,
            };
            edge.observe_with_effects(&call, &origin, &mut effects);
        }
        let completer: BTreeMap<usize, usize> = self
            .calls
            .iter()
            .enumerate()
            .filter_map(|(at, c)| c.truth.completed.map(|begin| (begin, at)))
            .collect();
        let mut begun: BTreeMap<OperationId, usize> = BTreeMap::new();
        let mut told: BTreeMap<usize, u32> = BTreeMap::new();
        for effect in &effects {
            match effect {
                OperationEffect::Started { id, origin, .. } => {
                    begun.insert(*id, origin.session as usize);
                    *told.entry(origin.session as usize).or_default() += 1;
                }
                OperationEffect::Ended {
                    id,
                    outcome,
                    origin,
                    ..
                } => {
                    let (begin, by) = (begun[id], origin.session as usize);
                    let completed = *outcome == OperationOutcome::Completed;
                    tally.completed += u64::from(completed);
                    if self.calls[by].truth.run == self.calls[begin].truth.run {
                        continue;
                    }
                    let truly = completer.get(&begin).copied();
                    let detail = format!("#{begin} by #{by}, truly {truly:?}");
                    if completed && truly != Some(by) {
                        tally.note("wrong_end", self, detail);
                    } else if !completed && truly.is_some_and(|own| !self.is_unclear(begin, own)) {
                        tally.note("early_end", self, detail);
                    }
                }
                OperationEffect::DirectCompleted { .. } => {}
            }
        }
        for (at, c) in self.calls.iter().enumerate() {
            let begun = matches!(c.deed, Deed::Sign(..)) && c.truth.rv == 0;
            if told.get(&at).copied().unwrap_or(0) != u32::from(begun) {
                tally.note("not_told", self, format!("#{at}"));
            }
        }
    }

    /// Whether nobody can tell from the times to which run a session belongs, or
    /// which one of that number was closed.
    fn sessions_are_uncertain(&self) -> bool {
        let succeeded = |c: &&SeenCall| c.truth.rv == 0;
        let ends_sessions =
            |c: &&SeenCall| matches!(c.deed, Deed::Init | Deed::Fin | Deed::Close(_));
        self.calls
            .iter()
            .filter(succeeded)
            .filter(|c| c.deed == Deed::Open && c.truth.run + 1 >= self.lib.run)
            .any(|open| {
                let mut others = self.calls.iter().filter(succeeded).filter(ends_sessions);
                others.any(|c| c.begin < open.end && c.end > open.begin)
            })
    }

    fn judge_state(&self, tally: &mut SigningTally) {
        let slots = DEED_NAMES
            .iter()
            .enumerate()
            .map(|(index, name)| crate::plan::Slot {
                index: index as u32,
                descriptor_index: crate::kinds::function_id(name).unwrap() + 1,
                object: crate::plan::TEST_PINNED_OBJECT,
                object_path: "/opt/p11.so".into(),
                file_offset: index as u64 * 16,
                names: vec![(*name).into()],
                aliased: false,
                semantics: crate::kinds::descriptor(name).unwrap(),
                semantic_authorized: true,
                semantic_ambiguous: false,
                fork_safe: false,
                module_ids: vec![crate::plan::ModuleId(0)],
            });
        let mut state =
            crate::semantics::State::new(&crate::plan::AttachPlan::from_slots(slots.collect()));
        for (_, c) in self.returned() {
            let session = c.truth.session.or(c.deed.session());
            state.observe(&p11scope_ebpf_common::Event {
                ts_ns: c.end * 100,
                duration_ns: (c.end - c.begin) * 100,
                pid_tgid: 7 << 32,
                session: session.unwrap_or(p11scope_ebpf_common::SESSION_NONE),
                rv: c.truth.rv,
                slot: DEED_NAMES.iter().position(|n| *n == c.deed.name()).unwrap() as u32,
                slot_id: SLOT1,
                capture: capture::MECHANISM_NONE | capture::OUTPUT_NON_NULL,
                target_function: p11scope_ebpf_common::FUNCTION_NONE,
                ..p11scope_ebpf_common::Event::default()
            });
        }
        let sessions = state.sessions();
        let (shown, open) = (
            sessions.opened - sessions.closed,
            self.lib.sessions.len() as u64,
        );
        if shown != open && !self.sessions_are_uncertain() {
            tally.note("sessions", self, format!("{shown} shown, {open} open"));
        }
    }
}

fn random_signing_course(
    seed: u64,
    (threads, restarts, second_start): (usize, u64, SecondStart),
    tally: &mut SigningTally,
) {
    let mut rng = CourseRng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut c = SigningCourse::new(second_start);
    c.one(0, Deed::Init);
    c.one(0, Deed::Open);
    let mut open: Vec<Option<(usize, bool)>> = vec![None; threads];
    // The session and object that each thread got last, and whether it signs.
    let mut own = vec![(1u64, 1u64, false); threads];
    for _ in 0..260 {
        let t = rng.below(threads as u64) as usize;
        match open[t].take() {
            Some((index, false)) => {
                c.effect(index);
                open[t] = Some((index, true));
            }
            Some((index, true)) => {
                c.end(index);
                let truth = &c.calls[index].truth;
                own[t].0 = truth.session.unwrap_or(own[t].0);
                own[t].1 = truth.object.unwrap_or(own[t].1);
                match c.calls[index].deed {
                    Deed::Sign(..) => own[t].2 = truth.rv == 0,
                    Deed::Final(_) => own[t].2 = false,
                    _ => {}
                }
            }
            None => {
                let deed = next_deed(&mut rng, c.lib.users > 0, own[t], restarts);
                open[t] = Some((c.begin(t + 1, deed), false));
            }
        }
        if rng.below(9) == 0 {
            c.read();
        }
    }
    for (index, done) in open.into_iter().flatten() {
        if !done {
            c.effect(index);
        }
        c.end(index);
    }
    c.judge(tally);
}

/// `restarts`: weight of the ends and starts against 100 for all others.
fn next_deed(
    rng: &mut CourseRng,
    runs: bool,
    (mut s, mut o, signing): (u64, u64, bool),
    restarts: u64,
) -> Deed {
    if rng.below(6) == 0 {
        s = 1 + rng.below(3);
    }
    if rng.below(6) == 0 {
        o = 1 + rng.below(3);
    }
    if rng.below(100 + restarts) >= 100 {
        let ends = runs && rng.below(8) != 0;
        return if ends { Deed::Fin } else { Deed::Init };
    }
    if !runs && rng.below(3) != 0 {
        return Deed::Init;
    }
    if signing && rng.below(4) != 0 {
        return Deed::Final(s);
    }
    match rng.below(12) {
        0 | 1 => Deed::Open,
        2 => Deed::Close(s),
        3 | 4 => Deed::Create(s),
        5 | 6 => Deed::Find(s, 1 + rng.below(4)),
        7 => Deed::Final(s),
        _ => Deed::Sign(s, o),
    }
}

/// Each kind of course with `seeds` courses, in threads.
fn random_signing_courses(seeds: u64) {
    use SecondStart::{Counted, ToldAlready};
    let kinds = [
        (1, 15, ToldAlready),
        (2, 15, ToldAlready),
        (2, 60, ToldAlready),
        (3, 15, ToldAlready),
        (3, 60, ToldAlready),
        (4, 15, ToldAlready),
        (4, 60, ToldAlready),
        (2, 15, Counted),
        (3, 15, Counted),
    ];
    let tallies: Vec<SigningTally> = std::thread::scope(|scope| {
        let parts = kinds.map(|kind| {
            scope.spawn(move || {
                let mut tally = SigningTally::default();
                for seed in 1..=seeds {
                    random_signing_course(seed, kind, &mut tally);
                }
                tally
            })
        });
        parts.map(|part| part.join().unwrap()).into()
    });
    for (kind, tally) in kinds.iter().zip(&tallies) {
        tally.print(&format!("{kind:?}"));
    }
    assert!(tallies.iter().map(|tally| tally.named).sum::<u64>() > 0);
    for (kind, tally) in kinds.iter().zip(tallies) {
        assert!(tally.completed > 0, "{kind:?}");
        let mut untrue = tally.untrue;
        if kind.2 == Counted {
            // An end that is not the last one is taken for the end of the run.
            (untrue.early_end, untrue.sessions) = (0, 0);
        }
        assert_eq!(untrue, Untruths::default(), "{kind:?}");
    }
}

/// No key, end or session of one run is given to another one.
#[test]
fn random_courses_give_no_call_to_another_run() {
    random_signing_courses(30);
}

#[test]
#[ignore = "minutes; the short one above is in the ordinary run"]
fn many_random_courses_give_no_call_to_another_run() {
    random_signing_courses(2_000);
}

/// All ways to interleave threads with the given numbers of steps.
fn all_interleavings(left: &mut [usize], order: &mut Vec<usize>, each: &mut dyn FnMut(&[usize])) {
    if left.iter().all(|n| *n == 0) {
        each(order);
        return;
    }
    for t in 0..left.len() {
        if left[t] > 0 {
            left[t] -= 1;
            order.push(t);
            all_interleavings(left, order, each);
            order.pop();
            left[t] += 1;
        }
    }
}

/// Session 1 signs. Then the threads do their deeds in the given order, each in
/// three steps: begin, effect, return.
fn ordered_course(
    second_start: SecondStart,
    plan: &[Vec<Deed>],
    order: &[usize],
    tally: &mut SigningTally,
) {
    let mut c = SigningCourse::new(second_start);
    for deed in [Deed::Init, Deed::Open, Deed::Create(1), Deed::Sign(1, 1)] {
        c.one(0, deed);
    }
    let mut at = vec![(0usize, 0usize); plan.len()];
    let mut index = vec![0; plan.len()];
    for t in order.iter().copied() {
        let (step, phase) = at[t];
        match phase {
            0 => index[t] = c.begin(t + 1, plan[t][step]),
            1 => c.effect(index[t]),
            _ => c.end(index[t]),
        }
        at[t] = if phase == 2 {
            (step + 1, 0)
        } else {
            (step, phase + 1)
        };
    }
    if c.lib.users == 0 {
        c.one(0, Deed::Init);
    }
    let session = c.one(0, Deed::Open).session.unwrap();
    let object = c.one(0, Deed::Create(session)).object.unwrap();
    c.one(0, Deed::Sign(session, object));
    c.one(0, Deed::Final(session));
    c.judge(tally);
}

/// Two threads each end and start the library, a third one is inside a call.
#[test]
#[ignore = "minutes: 420,420 orders"]
fn no_order_of_two_ends_and_two_starts_gives_a_call_to_another_run() {
    for third in [Deed::Final(1), Deed::Open] {
        let restart = vec![Deed::Fin, Deed::Init];
        let plan = [restart.clone(), restart, vec![third]];
        let mut steps: Vec<usize> = plan.iter().map(|deeds| deeds.len() * 3).collect();
        let mut tally = SigningTally::default();
        all_interleavings(&mut steps, &mut Vec::new(), &mut |order| {
            ordered_course(SecondStart::ToldAlready, &plan, order, &mut tally);
        });
        tally.print(&format!("{third:?}"));
        assert_eq!(tally.untrue, Untruths::default(), "{third:?}");
    }
}
