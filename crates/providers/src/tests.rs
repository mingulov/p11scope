//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov

use super::*;
use scopekit_identity::file::Sameness;

const NOTHING: PassFacts = PassFacts {
    forged: false,
    one_name: false,
};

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
        (Relation::Untold, refused(NotProven), refused(NotProven)),
        (Relation::Other, refused(OtherFile), refused(ThirdFile)),
        (Relation::Contradicts, refused(Forged), refused(Forged)),
    ];
    for (relation, alone, beside_two) in cases {
        let one = Held { id: 1u8, relation };
        let copy = Held {
            id: 2,
            relation: Relation::Apart,
        };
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
    let held = |relation| [Held { id: 1u8, relation }];
    let copy = choose(&held(Relation::Apart), facts);
    assert_eq!(copy, FileChoice::LookAgain(LookFor::Users));
    assert_eq!(choose(&held(Relation::Same), facts), FileChoice::Known(1));
}

/// Nothing is hooked under a number that two files contradicted each other for.
#[test]
fn a_forged_number_stays_refused() {
    let facts = PassFacts {
        forged: true,
        ..NOTHING
    };
    let held = [Held {
        id: 1u8,
        relation: Relation::Same,
    }];
    for held in [&held[..], &[]] {
        let choice = choose(held, facts);
        assert_eq!(choice, FileChoice::Refused(FileRefusal::Forged));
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
            Relation::Untold,
        ),
        ("not told", untold(FILE), copy, Relation::Untold),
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
            Relation::Untold,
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
