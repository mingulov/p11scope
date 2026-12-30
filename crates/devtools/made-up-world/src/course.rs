//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What happens in the made-up world, as text and made up by chance.

use crate::library;
use crate::programs::Programs;
use proptest::prelude::*;
use std::fmt;

/// What p11scope can have done when the next event happens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Moment {
    Looked,
    LookedAtOne,
    Opened,
    Hooked,
    ReadRecords,
    ReadOneCounter,
    ReadCounters,
    Published,
}

/// A thread of a program. The first one is not named in the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Thread(pub u8);

/// One of the few programs, each with a process number of its own. A program
/// that starts again after its end gets the same number again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Who(pub u8);

/// One of the two library files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Lib(pub u8);

pub const PROGRAMS: u8 = 3;
pub const LIBS: u8 = 2;

/// An event that is not possible when its turn comes does not happen: so a
/// course stays a course whatever is cut out of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Starts(Who),
    Loads(Who, Lib),
    Calls(Who, Lib, u64),
    /// Everything after it waits until p11scope has done this.
    P11scope(Moment),
    Ends(Who),
    /// The process goes on as another program.
    Becomes(Who),
    /// The kernel has begun to load the next program of the process: its name
    /// and its memory map are seen already, the record of the start comes with
    /// the `Becomes` that follows. The process does nothing in between.
    Loading(Who),
    /// The process starts its own program anew.
    StartsAnew(Who),
    Forks(Who, Who),
    Unloads(Who, Lib),
    /// The next look at the programs does not get to this one.
    Missed(Who),
    /// The next look refuses this library file: the programs that map it
    /// lose the proof that they were read completely, for that pass only.
    Refuses(Lib),
    /// The file of this library is touched: same file, new times.
    Touched(Lib),
    /// The file of this library gets a second name: same file, new link.
    Linked(Lib),
    /// A new file is at this library's path: new inode and bytes. Running
    /// programs keep the old one; new programs load the new one.
    Replaced(Lib),
    /// This library's file is written over in place: same inode, new bytes.
    Rewritten(Lib),
    /// The first name of this library's file goes; the second stays.
    LosesFirstName(Lib),
    /// This library's file is on an overlay: maps may show it under a
    /// device number of its own.
    OnOverlay(Lib),
    /// This library's file gets a second device number: the same file is
    /// reported under another number from now on.
    SecondDevice(Lib),
    /// The next look at this program does not come to its end.
    CutShort(Who),
    /// The kernel has no room for the next record.
    Lost,
    /// The next reading of the records finds one that is not finished yet.
    Late,
    GoesBy(u64),
    /// The limits of p11scope, from the beginning on.
    Room(usize),
    /// The user ends the capture.
    Stop,
    /// A call begins and does not return yet.
    Enters(Who, Thread, Lib),
    /// The call of the thread returns.
    Returns(Who, Thread),
    /// The thread leaves its call without returning from it.
    JumpsOut(Who, Thread),
    OpensSession(Who, Lib),
    ClosesSession(Who, Lib, u64),
    MakesKey(Who, Lib),
    /// A signature with this mechanism, in the newest session.
    Signs(Who, Lib, u64),
}

impl fmt::Display for Who {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}", char::from(b'A' + self.0))
    }
}

impl fmt::Display for Lib {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}", char::from(b'x' + self.0))
    }
}

/// "A" for the first thread, "A thread 2" for another one.
struct By(Who, Thread);

impl fmt::Display for By {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.1.0 {
            1 => write!(out, "{}", self.0),
            thread => write!(out, "{} thread {thread}", self.0),
        }
    }
}

/// Each moment with its words.
const MOMENTS: [(Moment, &str); 8] = [
    (Moment::Looked, "looked at the programs"),
    (Moment::LookedAtOne, "looked at one program"),
    (Moment::Opened, "opened a program"),
    (Moment::Hooked, "set its hooks"),
    (Moment::ReadRecords, "read the records"),
    (Moment::ReadOneCounter, "read one counter"),
    (Moment::ReadCounters, "read the counters"),
    (Moment::Published, "published"),
];

impl fmt::Display for Event {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Starts(who) => write!(out, "{who} starts"),
            Self::Loads(who, lib) => write!(out, "{who} loads {lib}"),
            Self::Calls(who, lib, times) => write!(out, "{who} calls {lib} {times} times"),
            Self::P11scope(moment) => {
                let words = MOMENTS.iter().find(|(one, _)| one == moment);
                write!(out, "p11scope has {}", words.expect("each has words").1)
            }
            Self::Ends(who) => write!(out, "{who} ends"),
            Self::Becomes(who) => write!(out, "{who} becomes another program"),
            Self::Loading(who) => write!(out, "{who} is about to become another program"),
            Self::StartsAnew(who) => write!(out, "{who} starts itself anew"),
            Self::Forks(who, child) => write!(out, "{who} forks {child}"),
            Self::Unloads(who, lib) => write!(out, "{who} unloads {lib}"),
            Self::Missed(who) => write!(out, "the next look misses {who}"),
            Self::Refuses(lib) => write!(out, "the next look refuses {lib}"),
            Self::Touched(lib) => write!(out, "{lib} is touched"),
            Self::Linked(lib) => write!(out, "{lib} is linked"),
            Self::Replaced(lib) => write!(out, "{lib} is replaced"),
            Self::Rewritten(lib) => write!(out, "{lib} is written over"),
            Self::LosesFirstName(lib) => write!(out, "{lib} loses its first name"),
            Self::OnOverlay(lib) => write!(out, "{lib} is on an overlay"),
            Self::SecondDevice(lib) => write!(out, "{lib} gets a second device number"),
            Self::CutShort(who) => write!(out, "the next look at {who} is cut short"),
            Self::Lost => write!(out, "the next record is lost"),
            Self::Late => write!(out, "the next records come late"),
            Self::Room(programs) => write!(out, "p11scope has room for {programs} programs"),
            Self::GoesBy(ms) => write!(out, "{ms} ms go by"),
            Self::Stop => write!(out, "the user stops p11scope"),
            Self::Enters(who, thread, lib) => write!(out, "{} enters {lib}", By(*who, *thread)),
            Self::Returns(who, thread) => write!(out, "{} returns", By(*who, *thread)),
            Self::JumpsOut(who, thread) => write!(out, "{} jumps out", By(*who, *thread)),
            Self::OpensSession(who, lib) => write!(out, "{who} opens a session in {lib}"),
            Self::ClosesSession(who, lib, session) => {
                write!(out, "{who} closes session {session} in {lib}")
            }
            Self::MakesKey(who, lib) => write!(out, "{who} makes a key in {lib}"),
            Self::Signs(who, lib, mechanism) => {
                write!(out, "{who} signs with mechanism {mechanism} in {lib}")
            }
        }
    }
}

/// The event that a line of text names.
fn event(line: &str) -> Event {
    let one = |text: &str, first: u8, count: u8| {
        let number = text.as_bytes()[0].wrapping_sub(first);
        assert!(text.len() == 1 && number < count, "no such name: {line}");
        number
    };
    let who = |text: &str| Who(one(text, b'A', PROGRAMS));
    let lib = |text: &str| Lib(one(text, b'x', LIBS));
    let number = |text: &str| text.parse::<u64>().expect("a number");
    let mut words: Vec<&str> = line.split_whitespace().collect();
    let mut thread = Thread(1);
    if words.get(1) == Some(&"thread") && words.len() > 3 {
        thread = Thread(u8::try_from(number(words[2])).expect("a small number"));
        words.drain(1..3);
    }
    match words[..] {
        [one, "enters", file] => Event::Enters(who(one), thread, lib(file)),
        [one, "returns"] => Event::Returns(who(one), thread),
        [one, "jumps", "out"] => Event::JumpsOut(who(one), thread),
        [one, "opens", "a", "session", "in", file] => Event::OpensSession(who(one), lib(file)),
        [one, "closes", "session", session, "in", file] => {
            Event::ClosesSession(who(one), lib(file), number(session))
        }
        [one, "makes", "a", "key", "in", file] => Event::MakesKey(who(one), lib(file)),
        [one, "signs", "with", "mechanism", mechanism, "in", file] => {
            Event::Signs(who(one), lib(file), number(mechanism))
        }
        ["the", "next", "record", "is", "lost"] => Event::Lost,
        ["the", "next", "records", "come", "late"] => Event::Late,
        ["the", "next", "look", "at", one, "is", "cut", "short"] => Event::CutShort(who(one)),
        ["the", "next", "look", "misses", one] => Event::Missed(who(one)),
        ["the", "next", "look", "refuses", file] => Event::Refuses(lib(file)),
        [file, "is", "touched"] => Event::Touched(lib(file)),
        [file, "is", "linked"] => Event::Linked(lib(file)),
        [file, "is", "replaced"] => Event::Replaced(lib(file)),
        [file, "is", "written", "over"] => Event::Rewritten(lib(file)),
        [file, "loses", "its", "first", "name"] => Event::LosesFirstName(lib(file)),
        [file, "is", "on", "an", "overlay"] => Event::OnOverlay(lib(file)),
        [file, "gets", "a", "second", "device", "number"] => Event::SecondDevice(lib(file)),
        ["the", "user", "stops", "p11scope"] => Event::Stop,
        ["p11scope", "has", "room", "for", programs, "programs"] => {
            Event::Room(usize::try_from(number(programs)).expect("a small number"))
        }
        ["p11scope", "has", ..] => {
            let words = words[2..].join(" ");
            let moment = MOMENTS.iter().find(|(_, text)| *text == words);
            Event::P11scope(moment.unwrap_or_else(|| panic!("no such moment: {line}")).0)
        }
        [ms, "ms", "go", "by"] => Event::GoesBy(number(ms)),
        [one, "starts"] => Event::Starts(who(one)),
        [one, "starts", "itself", "anew"] => Event::StartsAnew(who(one)),
        [one, "ends"] => Event::Ends(who(one)),
        [one, "becomes", "another", "program"] => Event::Becomes(who(one)),
        [one, "is", "about", "to", "become", "another", "program"] => Event::Loading(who(one)),
        [one, "forks", child] => Event::Forks(who(one), who(child)),
        [one, "loads", file] => Event::Loads(who(one), lib(file)),
        [one, "unloads", file] => Event::Unloads(who(one), lib(file)),
        [one, "calls", file, times, "times"] => Event::Calls(who(one), lib(file), number(times)),
        _ => panic!("no such event: {line}"),
    }
}

/// The course that a text tells, one event in each line.
pub fn course(text: &str) -> Vec<Event> {
    let lines = text.lines().map(str::trim);
    lines.filter(|line| !line.is_empty()).map(event).collect()
}

pub fn text(course: &[Event]) -> String {
    course.iter().map(|event| format!("{event}\n")).collect()
}

/// Courses of up to `longest` events. Which events come often is taken from
/// what programs do, not from any fault.
pub fn courses(longest: usize) -> impl Strategy<Value = Vec<Event>> {
    let who = || (0..PROGRAMS).prop_map(Who);
    // Most machines have one PKCS#11 library in use.
    let lib = || prop_oneof![4 => Just(Lib(0)), 1 => Just(Lib(1))];
    // Most programs have one thread that uses the library.
    let thread = || prop_oneof![3 => Just(Thread(1)), 2 => Just(Thread(2)), 1 => Just(Thread(3))];
    let moment = prop_oneof![
        6 => Just(Moment::Published),
        6 => Just(Moment::Looked),
        6 => Just(Moment::ReadCounters),
        3 => Just(Moment::ReadRecords),
        2 => Just(Moment::Hooked),
        1 => Just(Moment::LookedAtOne),
        1 => Just(Moment::Opened),
        1 => Just(Moment::ReadOneCounter),
    ];
    // A slow disk, a coffee, a night.
    let time = prop_oneof![Just(200u64), Just(200_000), Just(40_000_000)];
    let session = 1..3u64;
    let event = prop_oneof![
        60 => moment.prop_map(Event::P11scope),
        40 => (who(), lib(), 1..6u64).prop_map(|(who, lib, times)| Event::Calls(who, lib, times)),
        14 => (who(), thread(), lib())
            .prop_map(|(who, thread, lib)| Event::Enters(who, thread, lib)),
        11 => (who(), thread()).prop_map(|(who, thread)| Event::Returns(who, thread)),
        3 => (who(), thread()).prop_map(|(who, thread)| Event::JumpsOut(who, thread)),
        6 => (who(), lib()).prop_map(|(who, lib)| Event::OpensSession(who, lib)),
        4 => (who(), lib(), session)
            .prop_map(|(who, lib, session)| Event::ClosesSession(who, lib, session)),
        3 => (who(), lib()).prop_map(|(who, lib)| Event::MakesKey(who, lib)),
        7 => (who(), lib()).prop_map(|(who, lib)| Event::Signs(who, lib, library::MECHANISM)),
        // A library loaded by a program that p11scope may know already, one
        // that other programs may have too.
        7 => (who(), lib()).prop_map(|(who, lib)| Event::Loads(who, lib)),
        10 => who().prop_map(Event::Ends),
        5 => who().prop_map(Event::Becomes),
        3 => who().prop_map(Event::Loading),
        6 => (who(), who()).prop_map(|(who, child)| Event::Forks(who, child)),
        3 => who().prop_map(Event::StartsAnew),
        3 => (who(), lib()).prop_map(|(who, lib)| Event::Unloads(who, lib)),
        5 => who().prop_map(Event::Missed),
        3 => who().prop_map(Event::CutShort),
        1 => lib().prop_map(Event::Refuses),
        1 => lib().prop_map(Event::Touched),
        1 => lib().prop_map(Event::Linked),
        1 => lib().prop_map(Event::Replaced),
        1 => lib().prop_map(Event::Rewritten),
        1 => lib().prop_map(Event::LosesFirstName),
        // No overlay views here: they forge device numbers and need the
        // kernel's answer scripted per course, which random play cannot
        // give. The directed second-device courses cover them.
        3 => time.prop_map(Event::GoesBy),
        3 => Just(Event::Late),
        1 => Just(Event::Lost),
        1 => (1..4usize).prop_map(Event::Room),
        3 => Just(Event::Stop),
    ];
    // A program that is there for a very short time: all of it between two
    // things that p11scope does.
    let short = (who(), lib(), 1..4u64).prop_map(|(who, lib, times)| {
        vec![
            Event::Starts(who),
            Event::Loads(who, lib),
            Event::Calls(who, lib, times),
            Event::Ends(who),
        ]
    });
    let part = prop_oneof![60 => event.prop_map(|event| vec![event]), 1 => short];
    proptest::collection::vec(part, 1..=longest).prop_map(move |parts| {
        let mut course = parts.concat();
        course.truncate(longest);
        with_what_comes_first(course)
    })
}

/// In place of what a program cannot do yet, what it has to do first: start,
/// load the library, or begin a call.
fn with_what_comes_first(course: Vec<Event>) -> Vec<Event> {
    let mut programs = Programs::default();
    let first = |event| {
        let (who, lib) = match event {
            Event::Calls(who, lib, _)
            | Event::Unloads(who, lib)
            | Event::Enters(who, _, lib)
            | Event::OpensSession(who, lib)
            | Event::ClosesSession(who, lib, _)
            | Event::MakesKey(who, lib)
            | Event::Signs(who, lib, _) => (who, Some(lib)),
            Event::Returns(who, _) | Event::JumpsOut(who, _) => (who, Some(Lib(0))),
            Event::Loads(who, _)
            | Event::Ends(who)
            | Event::Becomes(who)
            | Event::Loading(who)
            | Event::StartsAnew(who)
            | Event::Forks(who, _)
            | Event::Missed(who)
            | Event::CutShort(who) => (who, None),
            _ => return event,
        };
        let event = if programs.possible(event) {
            event
        } else if programs.loading(who) {
            // It does nothing before its start is recorded.
            Event::Becomes(who)
        } else if programs.image_of(who).is_none() {
            Event::Starts(who)
        } else {
            match (event, lib) {
                (_, Some(lib)) if programs.possible(Event::Loads(who, lib)) => {
                    Event::Loads(who, lib)
                }
                (Event::Returns(_, thread) | Event::JumpsOut(_, thread), Some(lib)) => {
                    Event::Enters(who, thread, lib)
                }
                // A thread that is in a call cannot begin one: it returns.
                (Event::Enters(_, thread, _), _) => Event::Returns(who, thread),
                _ => event,
            }
        };
        programs.happens(event);
        event
    };
    course.into_iter().map(first).collect()
}

/// The course without the events that cannot happen at their turn: a course
/// that is shown has no end without a start.
pub fn without_impossible(course: &[Event]) -> Vec<Event> {
    let mut programs = Programs::default();
    let possible = course.iter().copied().filter(|event| {
        let possible = programs.possible(*event);
        programs.happens(*event);
        possible
    });
    possible.collect()
}

/// Certain, as near as proptest takes it.
const CERTAIN: f64 = 1.0 - 1e-9;

/// The same course, from which any event can be left out.
pub fn shorter(course: Vec<Event>) -> impl Strategy<Value = Vec<Event>> {
    let events = course.into_iter();
    let each: Vec<_> = events
        .map(|event| proptest::option::weighted(CERTAIN, Just(event)))
        .collect();
    each.prop_map(|events| events.into_iter().flatten().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a course is told as in a test is what is played.
    #[test]
    fn a_course_is_the_same_as_its_text() {
        let words = "A starts\nA loads x\nB starts\nA calls x 3 times\np11scope has published\n\
                     A forks C\nthe next look misses C\nthe next look refuses x\nx is touched\nx is replaced\nC becomes another program\nA unloads x\n\
                     the next record is lost\nB starts itself anew\n200 ms go by\nB ends\n\
                     A enters x\nA thread 2 enters x\nA returns\nA thread 2 jumps out\n\
                     A opens a session in x\nA closes session 1 in x\nA makes a key in x\n\
                     A signs with mechanism 251 in x\nthe user stops p11scope\n\
                     A is about to become another program\n";
        assert_eq!(text(&course(words)), words);
    }

    /// The search says all that the world can: each kind of event comes, as
    /// often as it can happen, and so does a program that is there only between
    /// two things that p11scope does. The two overlay views stay out: they
    /// need the kernel's answer scripted per course.
    #[test]
    fn made_up_courses_say_everything() {
        let mut kinds = std::collections::BTreeSet::new();
        let mut short = false;
        let plan = crate::search::Plan {
            seed: 1,
            longest: 40,
        };
        for number in 0..400 {
            let made_up = plan.made_up(number);
            let mut programs = Programs::default();
            for event in &made_up {
                if programs.possible(*event) {
                    kinds.insert(format!("{:?}", std::mem::discriminant(event)));
                }
                programs.happens(*event);
            }
            short |= made_up.windows(4).any(|four| {
                matches!(
                    four,
                    [
                        Event::Starts(_),
                        Event::Loads(..),
                        Event::Calls(..),
                        Event::Ends(_)
                    ]
                )
            });
        }
        assert!(short);
        // All the events that there are, but the two overlay views.
        assert_eq!(kinds.len(), 30);
    }

    #[test]
    fn a_course_that_is_shown_has_no_end_without_a_start() {
        let words =
            "A ends\nA starts\nA calls x 1 times\nA loads x\nA returns\nA calls x 1 times\n";
        assert_eq!(
            text(&without_impossible(&course(words))),
            "A starts\nA loads x\nA calls x 1 times\n"
        );
    }
}
