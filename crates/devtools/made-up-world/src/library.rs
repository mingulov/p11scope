//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A small library that keeps the rules of PKCS#11 3.2 and knows what each of
//! its calls was: sessions, operations, calls that wait and errors. A program
//! uses it by name (`open`, `sign`, ...) or by chance (`step`).

use std::collections::BTreeMap;

/// The mechanisms of the random driver.
pub const MECHANISM: u64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rv {
    Ok,
    Pending,
    SessionHandleInvalid,
    GeneralError,
}

/// One call, as far as a report can say anything of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Call {
    pub function: &'static str,
    /// The function the call asks about, for one that asks about another.
    pub of: Option<&'static str>,
    pub session: Option<u64>,
    pub slot: Option<u64>,
    pub mechanism: Option<u64>,
    /// The number of a call that goes on apart from its session.
    pub id: Option<u64>,
    pub rv: Rv,
}

impl Call {
    fn new(function: &'static str, session: Option<u64>, rv: Rv) -> Self {
        Self {
            function,
            of: None,
            session,
            slot: None,
            mechanism: None,
            id: None,
            rv,
        }
    }
}

/// What the library counted for each mechanism: calls and errors.
pub type Rows = BTreeMap<u64, (u64, u64)>;

struct Dice(u64);

impl Dice {
    fn below(&mut self, most: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % most
    }

    fn one_in(&mut self, of: usize) -> bool {
        self.below(of) == 0
    }

    fn pick<T: Copy>(&mut self, of: &[T]) -> Option<T> {
        (!of.is_empty()).then(|| of[self.below(of.len())])
    }
}

/// A call that waits. The mechanism of an operation from before the capture
/// is not known.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Waiting {
    function: &'static str,
    mechanism: Option<u64>,
}

#[derive(Debug, Clone, Copy, Default)]
struct Session {
    slot: u64,
    /// It was open before the capture.
    early: bool,
    /// The library closed it, and the program does not know yet.
    gone: bool,
    signs: Option<Option<u64>>,
    waiting: Option<Waiting>,
}

/// One library as one program sees it.
pub struct Library {
    dice: Dice,
    sessions: BTreeMap<u64, Session>,
    /// By slot and number, which the library gives out again.
    ids: BTreeMap<(u64, &'static str, u64), Waiting>,
    /// What it counted for each mechanism.
    pub rows: Rows,
    pub calls: Vec<Call>,
    /// Sessions that were opened and keys that were made.
    pub opened: u64,
    pub keys: u64,
}

impl Library {
    /// A library with no session, for a program that uses it by name.
    pub fn empty() -> Self {
        Self {
            dice: Dice(1),
            sessions: BTreeMap::new(),
            ids: BTreeMap::new(),
            rows: Rows::new(),
            calls: Vec::new(),
            opened: 0,
            keys: 0,
        }
    }

    /// A library for the random driver, with sessions from before the capture.
    pub fn new(seed: u64) -> Self {
        let mut dice = Dice(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let early = (1..=dice.below(3) as u64).map(|session| {
            let signs = (session == 1).then_some(None);
            let slot = session % 2;
            (
                session,
                Session {
                    slot,
                    early: true,
                    signs,
                    ..Default::default()
                },
            )
        });
        let sessions = early.collect();
        Self {
            dice,
            sessions,
            ..Self::empty()
        }
    }

    /// The numbers of the sessions that are open.
    pub fn sessions(&self) -> Vec<u64> {
        self.sessions.keys().copied().collect()
    }

    fn count(&mut self, mechanism: Option<u64>, rv: Rv) {
        if let Some(mechanism) = mechanism {
            let row = self.rows.entry(mechanism).or_default();
            row.0 += 1;
            row.1 += u64::from(rv != Rv::Ok);
        }
    }

    /// The lowest free number, or nothing when the library has no room.
    pub fn open(&mut self, slot: u64) -> Option<u64> {
        let free = (1..).find(|number| !self.sessions.contains_key(number))?;
        if free > 4 {
            return None;
        }
        let of = Session {
            slot,
            ..Default::default()
        };
        self.sessions.insert(free, of);
        self.opened += 1;
        self.calls.push(Call {
            slot: Some(slot),
            ..Call::new("C_OpenSession", Some(free), Rv::Ok)
        });
        Some(free)
    }

    pub fn close(&mut self, session: u64) {
        let of = self.sessions.remove(&session);
        let rv = match of {
            Some(of) if !of.gone => Rv::Ok,
            _ => Rv::SessionHandleInvalid,
        };
        self.calls
            .push(Call::new("C_CloseSession", Some(session), rv));
    }

    pub fn close_all(&mut self, slot: u64) {
        self.sessions.retain(|_, of| of.slot != slot);
        self.calls.push(Call {
            slot: Some(slot),
            ..Call::new("C_CloseAllSessions", None, Rv::Ok)
        });
    }

    pub fn finalize(&mut self) {
        self.sessions.clear();
        self.ids.clear();
        self.calls.push(Call::new("C_Finalize", None, Rv::Ok));
    }

    /// A key that the library makes in this session.
    pub fn make_key(&mut self, session: u64, mechanism: u64) {
        let rv = self.rv_of(session);
        self.call_of("C_GenerateKey", session, Some(mechanism), rv);
        self.keys += u64::from(rv == Rv::Ok);
    }

    /// A whole signature in one session: two calls.
    pub fn sign(&mut self, session: u64, mechanism: u64) {
        let rv = self.rv_of(session);
        self.call_of("C_SignInit", session, Some(mechanism), rv);
        if rv == Rv::Ok {
            self.call_of("C_Sign", session, Some(mechanism), rv);
        }
    }

    fn rv_of(&self, session: u64) -> Rv {
        match self.sessions.get(&session) {
            Some(of) if !of.gone => Rv::Ok,
            _ => Rv::SessionHandleInvalid,
        }
    }

    /// One call of `function` in `session` with its answer, and what follows.
    fn call_of(&mut self, function: &'static str, session: u64, mechanism: Option<u64>, rv: Rv) {
        let names_mechanism = matches!(function, "C_SignInit" | "C_GenerateKey");
        self.calls.push(Call {
            mechanism: mechanism.filter(|_| names_mechanism),
            ..Call::new(function, Some(session), rv)
        });
        let Some(of) = self.sessions.get_mut(&session) else {
            return;
        };
        let waiting = Waiting {
            function,
            mechanism,
        };
        if of.gone {
            self.sessions.remove(&session);
        } else if rv == Rv::Pending {
            of.waiting = Some(waiting);
        } else {
            // A request that is refused at once is none.
            if rv == Rv::Ok || !names_mechanism {
                self.count(mechanism, rv);
            }
            self.finish(session, waiting, rv);
        }
    }

    /// Do one call of a program by chance, if it makes sense now.
    pub fn step(&mut self) {
        let all = self.sessions();
        let what = self.dice.below(16);
        if what < 2 || all.is_empty() {
            let slot = self.dice.below(2) as u64;
            self.open(slot);
            return;
        }
        let session = self.dice.pick(&all).expect("there is one");
        let of = self.sessions[&session];
        if self.dice.one_in(60) {
            self.sessions.get_mut(&session).expect("it is open").gone = true;
            return;
        }
        match what {
            2 if self.dice.one_in(3) => self.close(session),
            2 if self.dice.one_in(4) => {
                let slot = self.dice.below(2) as u64;
                self.close_all(slot);
            }
            2 if self.dice.one_in(6) => self.finalize(),
            3..=5 if of.waiting.is_some() => self.ask_for_id(session),
            6 | 7 if of.waiting.is_none() && !of.gone => self.join(session),
            _ if of.waiting.is_some() => self.ask_for_answer(session),
            _ => self.call(session),
        }
    }

    fn call(&mut self, session: u64) {
        let of = self.sessions[&session];
        let functions: &[_] = match of.signs {
            Some(_) => &["C_Sign", "C_SignUpdate", "C_SignFinal", "C_GenerateKey"],
            None => &[
                "C_SignInit",
                "C_SignInit",
                "C_GenerateKey",
                "C_GenerateRandom",
            ],
        };
        let function = self.dice.pick(functions).expect("there are some");
        let mechanism = match function {
            "C_SignInit" | "C_GenerateKey" => Some(MECHANISM + self.dice.below(3) as u64),
            "C_GenerateRandom" => None,
            _ => of.signs.flatten(),
        };
        let rv = match self.dice.below(12) {
            _ if of.gone => Rv::SessionHandleInvalid,
            0..=4 => Rv::Pending,
            5 => Rv::GeneralError,
            _ => Rv::Ok,
        };
        self.call_of(function, session, mechanism, rv);
    }

    /// What the end of a call does to the operation of the session.
    fn finish(&mut self, session: u64, call: Waiting, rv: Rv) {
        let Some(of) = self.sessions.get_mut(&session) else {
            return;
        };
        let signs = &mut of.signs;
        match call.function {
            "C_SignInit" if rv == Rv::Ok => *signs = Some(call.mechanism),
            "C_SignUpdate" if rv == Rv::Ok => *signs = Some(call.mechanism),
            "C_Sign" | "C_SignFinal" | "C_SignUpdate" => *signs = None,
            _ => {}
        }
    }

    fn ask_for_answer(&mut self, session: u64) {
        let of = self.sessions[&session];
        let waiting = of.waiting.expect("a call waits");
        let rv = match self.dice.below(8) {
            _ if of.gone => Rv::SessionHandleInvalid,
            0 | 1 => Rv::Pending,
            2 => Rv::GeneralError,
            _ => Rv::Ok,
        };
        self.calls.push(Call {
            of: Some(waiting.function),
            ..Call::new("C_AsyncComplete", Some(session), rv)
        });
        if rv == Rv::Pending {
            return;
        }
        self.count(waiting.mechanism, rv);
        if of.gone {
            self.sessions.remove(&session);
            return;
        }
        self.sessions.get_mut(&session).expect("it is open").waiting = None;
        self.finish(session, waiting, rv);
    }

    /// The call goes on apart from its session, and its operation with it.
    fn ask_for_id(&mut self, session: u64) {
        let of = self.sessions[&session];
        // Without the slot nobody knows which token gave the number.
        if of.early || of.gone {
            return;
        }
        let waiting = of.waiting.expect("a call waits");
        // The standard leaves open in which session a signature goes on.
        if waiting.function == "C_SignUpdate" {
            return;
        }
        let used = |id: &u64| self.ids.contains_key(&(of.slot, waiting.function, *id));
        let id = (40..).find(|id| !used(id)).expect("a free number");
        self.ids.insert((of.slot, waiting.function, id), waiting);
        let of = self.sessions.get_mut(&session).expect("it is open");
        of.waiting = None;
        if waiting.function.starts_with("C_Sign") {
            of.signs = None;
        }
        self.calls.push(Call {
            of: Some(waiting.function),
            id: Some(id),
            ..Call::new("C_AsyncGetID", Some(session), Rv::Ok)
        });
    }

    fn join(&mut self, session: u64) {
        let of = self.sessions[&session];
        let ids: Vec<_> = self.ids.keys().copied().collect();
        let fits = ids.into_iter().filter(|(slot, function, _)| {
            *slot == of.slot && (of.signs.is_none() || *function == "C_GenerateKey")
        });
        let fits: Vec<_> = fits.collect();
        let Some(id) = self.dice.pick(&fits) else {
            return;
        };
        if of.early {
            return;
        }
        let waiting = self.ids.remove(&id);
        self.sessions.get_mut(&session).expect("it is open").waiting = waiting;
        self.calls.push(Call {
            of: Some(id.1),
            id: Some(id.2),
            ..Call::new("C_AsyncJoin", Some(session), Rv::Ok)
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions_get_the_lowest_free_number_in_each_library() {
        let mut one = Library::empty();
        let mut other = Library::empty();
        assert_eq!((one.open(0), other.open(0)), (Some(1), Some(1)));
        assert_eq!(one.open(0), Some(2));
        one.close(1);
        assert_eq!(one.open(0), Some(1));
        assert_eq!(one.sessions(), [1, 2]);
        assert_eq!(other.sessions(), [1]);
    }

    #[test]
    fn a_call_in_a_closed_session_is_an_error_that_is_not_counted() {
        let mut library = Library::empty();
        let session = library.open(0).unwrap();
        library.sign(session, 251);
        library.close(session);
        library.sign(session, 251);
        assert_eq!(library.rows[&251], (2, 0));
        assert_eq!(library.calls.len(), 5);
        assert_eq!(library.calls[4].rv, Rv::SessionHandleInvalid);
    }

    #[test]
    fn a_course_by_chance_counts_no_more_than_its_calls() {
        for seed in 1..=2_000 {
            let mut library = Library::new(seed);
            for _ in 0..60 {
                library.step();
            }
            let calls: u64 = library.rows.values().map(|row| row.0).sum();
            assert!(calls <= library.calls.len() as u64, "course {seed}");
            assert!(library.rows.values().all(|row| row.1 <= row.0));
            assert!(library.sessions().len() <= 4);
        }
    }
}
