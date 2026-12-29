//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov

use super::*;
use scopekit_identity::file::Sameness;

const NOTHING: PassFacts = PassFacts {
    forged: false,
    one_name: false,
};

/// Nobody has the file open for writing.
fn choose<I: Copy>(held: &[Held<I>], facts: PassFacts) -> FileChoice<I> {
    super::choose(held, facts, || false)
}

fn held(id: u8, relation: Relation) -> Held<u8> {
    Held {
        id,
        relation,
        found_by: FoundBy::Number,
        hooks: Hooks::Count,
    }
}

/// One file is held under the number, or a library and its copy.
#[test]
fn every_relation_has_one_answer() {
    use FileChoice::*;
    use FileRefusal::*;
    let refused = |why| Refused::<u8>(why);
    let cases = [
        // What it is to the one held, alone, and beside a library and its copy.
        (Relation::Same, Known(1), Known(1)),
        (Relation::NewBytes, NewBytes(1), NewBytes(1)),
        (
            Relation::Changing,
            LookAgain(LookFor::Bytes),
            LookAgain(LookFor::Bytes),
        ),
        (Relation::Apart, Beside(1), refused(ThirdFile)),
        (
            Relation::PerhapsApart,
            LookAgain(LookFor::Proof),
            LookAgain(LookFor::Proof),
        ),
        (Relation::Untold, refused(NotProven), refused(NotProven)),
        (Relation::Other, refused(OtherFile), refused(ThirdFile)),
        (Relation::Contradicts, refused(Forged), refused(Forged)),
    ];
    for (relation, alone, beside_two) in cases {
        let one = held(1, relation);
        let copy = held(2, Relation::Apart);
        assert_eq!(choose(&[one], NOTHING), alone, "{relation:?}");
        assert_eq!(choose(&[one, copy], NOTHING), beside_two, "{relation:?}");
        assert_eq!(choose(&[copy, one], NOTHING), beside_two, "{relation:?}");
    }
    assert_eq!(choose::<u8>(&[], NOTHING), New);
}

/// A copy that would take the only name of the file before it waits until the
/// programs with that one were read again.
#[test]
fn a_copy_waits_for_a_name_of_its_own() {
    let facts = PassFacts {
        one_name: true,
        ..NOTHING
    };
    let copy = choose(&[held(1, Relation::Apart)], facts);
    assert_eq!(copy, FileChoice::LookAgain(LookFor::Users));
    let known = choose(&[held(1, Relation::Same)], facts);
    assert_eq!(known, FileChoice::Known(1));
}

/// A file whose writer is not done gets no new hooks. A program that has it with
/// the hooks that count goes on.
#[test]
fn a_file_that_is_being_written_waits() {
    for held in [&[][..], &[held(1, Relation::Apart)]] {
        let choice = super::choose(held, NOTHING, || true);
        assert_eq!(choice, FileChoice::LookAgain(LookFor::Writer));
    }
    // This one is the file that he writes: its hooks leave, whether he is done or
    // not.
    let written = super::choose(&[held(1, Relation::NewBytes)], NOTHING, || panic!("asked"));
    assert_eq!(written, FileChoice::NewBytes(1));
    // Nobody is asked where no hook is to be set.
    let known = super::choose(&[held(1, Relation::Same)], NOTHING, || panic!("asked"));
    assert_eq!(known, FileChoice::Known(1));
}

/// Nothing is hooked under a number that two files contradicted each other for.
#[test]
fn a_forged_number_stays_refused() {
    let facts = PassFacts {
        forged: true,
        ..NOTHING
    };
    let held = [held(1, Relation::Same)];
    for held in [&held[..], &[]] {
        let choice = choose(held, facts);
        assert_eq!(choice, FileChoice::Refused(FileRefusal::Forged));
    }
}

const ALL: [Relation; 8] = [
    Relation::Same,
    Relation::NewBytes,
    Relation::Changing,
    Relation::Apart,
    Relation::PerhapsApart,
    Relation::Untold,
    Relation::Other,
    Relation::Contradicts,
];

/// A file that was written over is as good as not held.
#[test]
fn an_ended_file_has_no_say() {
    for relation in ALL {
        let ended = Held {
            hooks: Hooks::Ended,
            ..held(1, relation)
        };
        assert_eq!(choose(&[ended], NOTHING), FileChoice::New, "{relation:?}");
        let now = held(2, Relation::Same);
        assert_eq!(choose(&[ended, now], NOTHING), FileChoice::Known(2));
    }
}

/// The seen file is the held one, but its hooks count nothing any more: it needs
/// new ones, unless another held file serves it. Else such a file has the same
/// say as any other.
#[test]
fn a_file_whose_hooks_stopped_is_hooked_anew() {
    for relation in ALL {
        for found_by in [FoundBy::Number, FoundBy::OldNumber, FoundBy::Bytes] {
            let counting = Held {
                found_by,
                ..held(1, relation)
            };
            let stopped = Held {
                hooks: Hooks::Stopped,
                ..counting
            };
            let expected = match relation {
                Relation::Same => FileChoice::NewBytes(1),
                _ => choose(&[counting], NOTHING),
            };
            assert_eq!(choose(&[stopped], NOTHING), expected, "{relation:?}");
            let now = held(2, Relation::Same);
            for both in [[stopped, now], [now, stopped]] {
                assert_eq!(choose(&both, NOTHING), FileChoice::Known(2));
            }
        }
    }
}

/// A file with another number is only asked whether it is the seen one. It comes
/// before a file under the number that was written over.
#[test]
fn a_file_with_another_number_is_known_or_has_no_say() {
    for relation in ALL {
        let elsewhere = |found_by| {
            let one = Held {
                found_by,
                ..held(1, relation)
            };
            choose(&[one], NOTHING)
        };
        let expected = match relation {
            Relation::Same => FileChoice::Known(1),
            _ => FileChoice::New,
        };
        assert_eq!(elsewhere(FoundBy::Bytes), expected, "{relation:?}");
        let expected = match relation {
            Relation::Apart | Relation::Other | Relation::Contradicts => FileChoice::New,
            _ => choose(&[held(1, relation)], NOTHING),
        };
        assert_eq!(elsewhere(FoundBy::OldNumber), expected, "{relation:?}");
    }
    let known = Held {
        found_by: FoundBy::Bytes,
        ..held(2, Relation::Same)
    };
    let choice = choose(&[held(1, Relation::NewBytes), known], NOTHING);
    assert_eq!(choice, FileChoice::Known(2));
}

#[test]
fn only_another_file_or_other_bytes_disprove_what_is_held() {
    let disproof = [
        Relation::NewBytes,
        Relation::Changing,
        Relation::Other,
        Relation::Contradicts,
    ];
    for relation in ALL {
        let expected = disproof.contains(&relation);
        assert_eq!(relation.disproves_the_held(), expected, "{relation:?}");
    }
}

/// A file on an overlay as the kernel sees it: its number, and what was read.
#[derive(Clone, Copy)]
struct Seen {
    file: u8,
    bytes: &'static str,
    below: bool,
    overlay: bool,
    /// Whether its number means anything.
    told: bool,
    /// Whether the kernel answers questions about it.
    asked: bool,
}

impl SeenFile for Seen {
    fn has_digest(&self) -> bool {
        !self.bytes.is_empty()
    }
    fn has_the_bytes_of(&self, other: &Self) -> bool {
        self.has_digest() && self.bytes == other.bytes
    }
    fn is_on_an_overlay(&self) -> bool {
        self.overlay
    }
    fn is_below_a_copy(&self) -> bool {
        self.below
    }
    fn stands(&self) -> bool {
        self.told
    }
    fn is_known_as(&self, other: &Self) -> bool {
        self.has_the_bytes_of(other) && self.sameness(other) == Sameness::Same
    }
    fn was_rewritten_as(&self, newer: &Self) -> bool {
        self.sameness(newer) == Sameness::Same && self.bytes == "old"
    }
    fn sameness(&self, other: &Self) -> Sameness {
        match (self.told && other.told, self.file == other.file) {
            (false, _) => Sameness::CannotTell,
            (true, true) => Sameness::Same,
            (true, false) => Sameness::Different,
        }
    }
    fn kernel_tells_apart(&self, other: &Self) -> bool {
        self.asked && other.asked && self.sameness(other) == Sameness::Different
    }
}

/// What two files are to each other, in both orders where that is one answer.
#[test]
fn two_files_have_one_relation() {
    const FILE: Seen = Seen {
        file: 1,
        bytes: "old",
        below: false,
        overlay: true,
        told: true,
        asked: true,
    };
    let copy = Seen { file: 2, ..FILE };
    let other_bytes = Seen {
        bytes: "new",
        ..FILE
    };
    let untold = |seen| Seen {
        told: false,
        ..seen
    };
    let plain = |seen| Seen {
        overlay: false,
        ..seen
    };
    let below = |seen| Seen {
        below: true,
        ..seen
    };
    let cases = [
        ("itself", FILE, FILE, Relation::Same),
        ("written over", FILE, other_bytes, Relation::NewBytes),
        ("half written", other_bytes, FILE, Relation::Changing),
        ("a copy", FILE, copy, Relation::Apart),
        ("the file below", copy, below(FILE), Relation::Apart),
        (
            "below, not told",
            untold(copy),
            below(FILE),
            Relation::PerhapsApart,
        ),
        ("not told", untold(FILE), copy, Relation::PerhapsApart),
        (
            "not told, no overlay",
            untold(plain(FILE)),
            plain(copy),
            Relation::Untold,
        ),
        (
            "below, other bytes, not told",
            untold(Seen {
                file: 2,
                ..other_bytes
            }),
            below(FILE),
            Relation::Apart,
        ),
        (
            "only the numbers differ",
            Seen {
                asked: false,
                ..FILE
            },
            copy,
            Relation::PerhapsApart,
        ),
        (
            "not told, other bytes",
            untold(FILE),
            other_bytes,
            Relation::Other,
        ),
        (
            "two plain files",
            plain(FILE),
            plain(copy),
            Relation::Contradicts,
        ),
        (
            "nothing was read",
            FILE,
            Seen { bytes: "", ..copy },
            Relation::Contradicts,
        ),
    ];
    for (case, held, seen, relation) in cases {
        assert_eq!(Relation::between(&held, &seen), relation, "{case}");
        if !matches!(relation, Relation::NewBytes | Relation::Changing) {
            assert_eq!(Relation::between(&seen, &held), relation, "{case}, turned");
        }
    }
}

/// Not for new times, not for a file nobody can read, and also when the bytes of
/// a file that was given up are right.
#[test]
fn hooks_leave_for_other_bytes_and_when_they_were_given_up() {
    use FileAnswer::{Changed, Proven, Reading, Unreadable};
    for bytes in [Proven, Reading, Unreadable] {
        assert!(!hooks_leave(bytes, Hooks::Count), "{bytes:?}");
        assert!(!hooks_leave(bytes, Hooks::Stopped), "{bytes:?}");
        assert!(hooks_leave(bytes, Hooks::Ended), "{bytes:?}");
    }
    for hooks in [Hooks::Count, Hooks::Stopped, Hooks::Ended] {
        assert!(hooks_leave(Changed, hooks), "{hooks:?}");
    }
}
