//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The programs of the world and what each did: which of them runs, what it has
//! loaded, which calls run, and what its library saw. A course goes through
//! here event by event; what an event is for the kernel is for the adapter.

use crate::course::{Event, LIBS, Lib, Thread, Who};
use crate::library::Library;
use std::collections::{BTreeMap, BTreeSet};

const LIBRARIES: usize = LIBS as usize;

/// One program in one process, from its start until its end or until the
/// process becomes another one.
pub struct Image {
    pub who: Who,
    /// Which program; one that starts itself anew keeps it.
    pub program: u64,
    pub mapped: [bool; LIBRARIES],
    /// What each library saw of it, since it loaded it.
    pub libraries: [Option<Library>; LIBRARIES],
    /// The calls of the threads that have not returned.
    pub running: BTreeMap<Thread, Lib>,
    /// How often it called into each library.
    pub entered: [u64; LIBRARIES],
    /// Calls that did not return and were left.
    pub jumped_out: u64,
}

impl Image {
    fn new(who: Who, program: u64) -> Self {
        Self {
            who,
            program,
            mapped: [false; LIBRARIES],
            libraries: [const { None }; LIBRARIES],
            running: BTreeMap::new(),
            entered: [0; LIBRARIES],
            jumped_out: 0,
        }
    }
}

/// What an event is in the world. The number is that of the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// Nothing that the outside can see, or an event that is not possible.
    Nothing,
    /// A process began, with a program of its own.
    Started(usize),
    /// A process began as a copy of another one.
    Forked {
        parent: usize,
        child: usize,
    },
    /// A process runs a program from its beginning.
    Replaced {
        old: usize,
        new: usize,
    },
    Ended(usize),
    /// A process runs a new program whose start is not recorded yet.
    Loading {
        old: usize,
        new: usize,
    },
    /// The start of that program is recorded.
    Announced(usize),
    /// So many calls began into a library.
    Called {
        image: usize,
        lib: usize,
        times: u64,
    },
}

#[derive(Default)]
pub struct Programs {
    pub images: Vec<Image>,
    live: BTreeMap<Who, usize>,
    programs: u64,
    /// The processes whose new program's start is not recorded yet.
    loading: BTreeSet<Who>,
}

impl Programs {
    /// The image of each process that runs.
    pub fn live(&self) -> &BTreeMap<Who, usize> {
        &self.live
    }

    pub fn image_of(&self, who: Who) -> Option<usize> {
        self.live.get(&who).copied()
    }

    /// Whether the start of the program that `who` runs is not recorded yet.
    pub fn loading(&self, who: Who) -> bool {
        self.loading.contains(&who)
    }

    /// Whether `event` is something the program of a process cannot do while it
    /// is being loaded.
    fn waits(&self, event: Event) -> bool {
        let actor = match event {
            Event::Loads(who, _)
            | Event::Unloads(who, _)
            | Event::Calls(who, ..)
            | Event::Enters(who, ..)
            | Event::Returns(who, _)
            | Event::JumpsOut(who, _)
            | Event::OpensSession(who, _)
            | Event::ClosesSession(who, ..)
            | Event::MakesKey(who, _)
            | Event::Signs(who, ..)
            | Event::Forks(who, _)
            | Event::Ends(who)
            | Event::Loading(who)
            | Event::StartsAnew(who) => who,
            _ => return false,
        };
        self.loading(actor)
    }

    fn add(&mut self, image: Image) -> usize {
        let who = image.who;
        self.images.push(image);
        self.live.insert(who, self.images.len() - 1);
        self.images.len() - 1
    }

    fn replace(&mut self, who: Who, program: u64) -> Change {
        let Some(old) = self.image_of(who) else {
            return Change::Nothing;
        };
        let new = self.add(Image::new(who, program));
        Change::Replaced { old, new }
    }

    /// Whether the event is something that can happen now. One that cannot is
    /// no event: a program that does not run cannot end. The kernel's and the
    /// user's events are always possible.
    pub fn possible(&self, event: Event) -> bool {
        let live = |who| self.live.get(&who).map(|at| &self.images[*at]);
        let mapped =
            |who, lib: Lib| live(who).is_some_and(|image| image.mapped[usize::from(lib.0)]);
        if self.waits(event) {
            return false;
        }
        match event {
            Event::Starts(who) => live(who).is_none(),
            Event::Forks(who, child) => live(who).is_some() && live(child).is_none(),
            Event::Becomes(who)
            | Event::Loading(who)
            | Event::StartsAnew(who)
            | Event::Ends(who) => live(who).is_some(),
            Event::Loads(who, lib) => live(who).is_some() && !mapped(who, lib),
            Event::Unloads(who, lib)
            | Event::Calls(who, lib, _)
            | Event::OpensSession(who, lib)
            | Event::ClosesSession(who, lib, _)
            | Event::MakesKey(who, lib)
            | Event::Signs(who, lib, _) => mapped(who, lib),
            Event::Enters(who, thread, lib) => {
                mapped(who, lib)
                    && live(who).is_some_and(|image| !image.running.contains_key(&thread))
            }
            Event::Returns(who, thread) | Event::JumpsOut(who, thread) => {
                live(who).is_some_and(|image| image.running.contains_key(&thread))
            }
            _ => true,
        }
    }

    /// The course goes on by one event.
    pub fn happens(&mut self, event: Event) -> Change {
        if self.waits(event) {
            return Change::Nothing;
        }
        match event {
            Event::Starts(who) if !self.live.contains_key(&who) => {
                self.programs += 1;
                Change::Started(self.add(Image::new(who, self.programs)))
            }
            Event::Forks(who, child) if !self.live.contains_key(&child) => {
                let Some(parent) = self.image_of(who) else {
                    return Change::Nothing;
                };
                // A copy has the same files mapped. PKCS#11 in it begins anew,
                // and the calls that run go on in the parent only.
                let mut image = Image::new(child, self.images[parent].program);
                image.mapped = self.images[parent].mapped;
                let child = self.add(image);
                Change::Forked { parent, child }
            }
            Event::Becomes(who) if self.loading.remove(&who) => self
                .image_of(who)
                .map_or(Change::Nothing, Change::Announced),
            Event::Becomes(who) if self.live.contains_key(&who) => {
                self.programs += 1;
                self.replace(who, self.programs)
            }
            Event::Loading(who) if self.live.contains_key(&who) => {
                self.programs += 1;
                self.loading.insert(who);
                match self.replace(who, self.programs) {
                    Change::Replaced { old, new } => Change::Loading { old, new },
                    other => other,
                }
            }
            Event::StartsAnew(who) => match self.image_of(who) {
                Some(image) => self.replace(who, self.images[image].program),
                None => Change::Nothing,
            },
            Event::Ends(who) => self
                .live
                .remove(&who)
                .map_or(Change::Nothing, Change::Ended),
            Event::Loads(who, lib) => self.maps(who, lib, true),
            Event::Unloads(who, lib) => self.maps(who, lib, false),
            Event::Calls(who, lib, times) => self.uses(who, lib, |library| {
                // What a plain call is does not matter to the outside.
                for _ in 0..times {
                    library.calls.push(crate::library::Call {
                        function: "C_GetSlotList",
                        of: None,
                        session: None,
                        slot: None,
                        mechanism: None,
                        id: None,
                        rv: crate::library::Rv::Ok,
                    });
                }
                times
            }),
            Event::Enters(who, thread, lib) => self.enters(who, thread, lib),
            Event::Returns(who, thread) => self.leaves(who, thread, false),
            Event::JumpsOut(who, thread) => self.leaves(who, thread, true),
            Event::OpensSession(who, lib) => {
                self.uses(who, lib, |library| u64::from(library.open(0).is_some()))
            }
            Event::ClosesSession(who, lib, session) => self.uses(who, lib, |library| {
                library.close(session);
                1
            }),
            Event::MakesKey(who, lib) => self.uses(who, lib, |library| {
                let session = library.sessions().last().copied().unwrap_or(0);
                library.make_key(session, crate::library::MECHANISM);
                1
            }),
            Event::Signs(who, lib, mechanism) => self.uses(who, lib, |library| {
                let session = library.sessions().last().copied().unwrap_or(0);
                let before = library.calls.len();
                library.sign(session, mechanism);
                (library.calls.len() - before) as u64
            }),
            _ => Change::Nothing,
        }
    }

    fn maps(&mut self, who: Who, lib: Lib, mapped: bool) -> Change {
        if let Some(image) = self.image_of(who) {
            self.images[image].mapped[usize::from(lib.0)] = mapped;
        }
        Change::Nothing
    }

    /// `who` uses the library, if it has loaded it: `use_it` says how often it
    /// called into it.
    fn uses(&mut self, who: Who, lib: Lib, use_it: impl FnOnce(&mut Library) -> u64) -> Change {
        let lib = usize::from(lib.0);
        let Some(image) = self.image_of(who).filter(|at| self.images[*at].mapped[lib]) else {
            return Change::Nothing;
        };
        let of = &mut self.images[image];
        let times = use_it(of.libraries[lib].get_or_insert_with(Library::empty));
        of.entered[lib] += times;
        match times {
            0 => Change::Nothing,
            times => Change::Called { image, lib, times },
        }
    }

    fn enters(&mut self, who: Who, thread: Thread, lib: Lib) -> Change {
        // A thread is in one call at a time.
        let busy = self
            .image_of(who)
            .is_none_or(|image| self.images[image].running.contains_key(&thread));
        if busy {
            return Change::Nothing;
        }
        let change = self.uses(who, lib, |_| 1);
        if let Change::Called { image, .. } = change {
            self.images[image].running.insert(thread, lib);
        }
        change
    }

    fn leaves(&mut self, who: Who, thread: Thread, jumps: bool) -> Change {
        if let Some(image) = self.image_of(who) {
            let image = &mut self.images[image];
            if image.running.remove(&thread).is_some() {
                image.jumped_out += u64::from(jumps);
            }
        }
        Change::Nothing
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::course::course;

    fn played(words: &str) -> Programs {
        let mut programs = Programs::default();
        for event in course(words) {
            programs.happens(event);
        }
        programs
    }

    #[test]
    fn two_threads_in_calls_at_once_are_two_calls() {
        let world = played(
            "A starts\nA loads x\nA enters x\nA thread 2 enters x\nA thread 2 enters x\n\
             A returns\nA thread 2 returns",
        );
        let image = &world.images[0];
        assert_eq!((image.entered[0], image.running.len()), (2, 0));
    }

    #[test]
    fn a_fork_and_a_new_program_leave_a_running_call_where_it_is() {
        let world = played(
            "A starts\nA loads x\nA enters x\nA forks C\nC calls x 1 times\nA becomes another \
             program\nA returns",
        );
        let entered: Vec<u64> = world.images.iter().map(|image| image.entered[0]).collect();
        assert_eq!(entered, [1, 1, 0]);
        assert_eq!(world.images[0].running.len(), 1);
        assert!(world.images[1].running.is_empty() && !world.images[2].mapped[0]);
    }

    #[test]
    fn two_programs_have_sessions_with_the_same_number() {
        let world = played(
            "A starts\nA loads x\nB starts\nB loads x\nA opens a session in x\n\
             B opens a session in x\nA signs with mechanism 251 in x\n\
             B closes session 1 in x",
        );
        let of = |image: usize| world.images[image].libraries[0].as_ref().unwrap();
        assert_eq!((of(0).opened, of(1).opened), (1, 1));
        assert_eq!((of(0).sessions(), of(1).sessions()), (vec![1], vec![]));
        assert_eq!(of(0).rows[&251], (2, 0));
        assert!(of(1).rows.is_empty());
    }

    #[test]
    fn a_call_that_never_returns_was_made() {
        let world = played("A starts\nA loads x\nA enters x\nA jumps out\nA calls x 2 times");
        let image = &world.images[0];
        assert_eq!((image.entered[0], image.jumped_out), (3, 1));
    }
}
