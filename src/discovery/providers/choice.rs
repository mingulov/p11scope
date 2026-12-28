//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What follows for a file that is seen now, given the files that are held under
//! its device and inode.
//!
//! One number can stand for two files: a change in a container (`chmod` and
//! `touch` are enough) makes a copy that shows the number of the file below it,
//! while programs that loaded the library before still use that one.

use super::FileRefusal;
use crate::discovery::identity::{Entry, Sameness};

/// What a file that is seen now is to one that is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Relation {
    /// The same file with the same bytes.
    Same,
    /// The held file, written over.
    NewBytes,
    /// The held file, and one of the two readings met it half written.
    Changing,
    /// One is the copy that a container made of the other.
    Apart,
    /// The same bytes, and nobody can say whether they are one file.
    Untold,
    /// Other bytes, and not the held file.
    Other,
    /// Two files, of which nothing can explain that they have one number.
    Contradicts,
}

impl Relation {
    pub(in crate::discovery) fn between(held: &Entry, seen: &Entry) -> Self {
        if held.is_known_as(seen) {
            return Self::Same;
        }
        if !held.has_digest() || !seen.has_digest() {
            return Self::Contradicts;
        }
        let same_bytes = held.has_the_bytes_of(seen);
        let can_be_a_copy = held.is_on_an_overlay() || seen.is_on_an_overlay();
        if held.is_below_a_copy() != seen.is_below_a_copy() {
            // The path does not lead to the file below any more. A plain file
            // that its path does not show either can be that same one.
            let plain = if held.is_below_a_copy() { seen } else { held };
            let one = same_bytes && !plain.own_stands() && !held.kernel_tells_apart(seen);
            return if one { Self::Untold } else { Self::Apart };
        }
        if can_be_a_copy && held.kernel_tells_apart(seen) {
            return Self::Apart;
        }
        if held.was_rewritten_as(seen) {
            return Self::NewBytes;
        }
        match held.sameness(seen) {
            Sameness::Same => Self::Changing,
            Sameness::CannotTell if same_bytes => Self::Untold,
            Sameness::Different if same_bytes && can_be_a_copy => Self::Untold,
            Sameness::Different if same_bytes => Self::Contradicts,
            Sameness::CannotTell | Sameness::Different => Self::Other,
        }
    }

    /// Whether both are one file, whatever its bytes.
    pub(crate) fn is_one_file(self) -> bool {
        matches!(self, Self::Same | Self::NewBytes | Self::Changing)
    }
}

/// A held file under the number of the one that is seen.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Held<I> {
    pub(crate) id: I,
    pub(crate) relation: Relation,
}

/// What else is known about the number.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PassFacts {
    /// It was refused before: two files contradicted each other under it.
    pub(crate) forged: bool,
    /// The held file would have no name left if the seen one took its own.
    pub(crate) one_name: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileChoice<I> {
    /// Its hooks serve this program, too.
    Known(I),
    New,
    /// The copy of this one, or the file below it: both get hooks.
    Beside(I),
    /// This one was written over: it ends, and the file is hooked anew.
    NewBytes(I),
    /// What is held stays, and an answer is missing.
    LookAgain(LookFor),
    Refused(FileRefusal),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LookFor {
    /// The programs that have a file with this number.
    Users,
    /// The bytes, once they rest.
    Bytes,
}

impl LookFor {
    /// What is said about the file until then.
    pub(crate) fn meanwhile(self) -> FileRefusal {
        match self {
            Self::Users => FileRefusal::CopyWaits,
            Self::Bytes => FileRefusal::StillChanging,
        }
    }
}

/// The rule. `held` is everything that is held under the number.
pub(crate) fn choose<I: Copy>(held: &[Held<I>], facts: PassFacts) -> FileChoice<I> {
    if facts.forged {
        return FileChoice::Refused(FileRefusal::Forged);
    }
    let one = |relation| held.iter().find(|it| it.relation == relation);
    if let Some(known) = one(Relation::Same) {
        FileChoice::Known(known.id)
    } else if let Some(old) = one(Relation::NewBytes) {
        FileChoice::NewBytes(old.id)
    } else if one(Relation::Changing).is_some() {
        FileChoice::LookAgain(LookFor::Bytes)
    } else if one(Relation::Contradicts).is_some() {
        FileChoice::Refused(FileRefusal::Forged)
    } else if one(Relation::Untold).is_some() {
        FileChoice::Refused(FileRefusal::NotProven)
    } else {
        match held {
            [] => FileChoice::New,
            [other] if other.relation == Relation::Other => {
                FileChoice::Refused(FileRefusal::OtherFile)
            }
            [_] if facts.one_name => FileChoice::LookAgain(LookFor::Users),
            [other] => FileChoice::Beside(other.id),
            _ => FileChoice::Refused(FileRefusal::ThirdFile),
        }
    }
}
