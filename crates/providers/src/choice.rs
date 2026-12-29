//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What follows for a file that is seen now, given the files that are held under
//! its device and inode.
//!
//! One number can stand for two files: a change in a container (`chmod` and
//! `touch` are enough) makes a copy that shows the number of the file below it,
//! while programs that loaded the library before still use that one.

use crate::{FileRefusal, SeenFile};
use scopekit_identity::file::Sameness;

/// What a file that is seen now is to one that is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relation {
    /// The same file with the same bytes.
    Same,
    /// The held file, written over.
    NewBytes,
    /// The held file, and one of the two readings met it half written.
    Changing,
    /// One is the copy that a container made of the other.
    Apart,
    /// The same bytes on an overlay, and the kernel did not say whether one is
    /// the copy of the other. A scan of the programs can still prove it.
    PerhapsApart,
    /// The same bytes, and nobody can say whether they are one file.
    Untold,
    /// Other bytes, and not the held file.
    Other,
    /// Two files, of which nothing can explain that they have one number.
    Contradicts,
}

impl Relation {
    pub fn between<F: SeenFile>(held: &F, seen: &F) -> Self {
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
            let one = same_bytes && !plain.stands() && !held.kernel_tells_apart(seen);
            return if one { Self::PerhapsApart } else { Self::Apart };
        }
        if can_be_a_copy && held.kernel_tells_apart(seen) {
            return Self::Apart;
        }
        if held.was_rewritten_as(seen) {
            return Self::NewBytes;
        }
        match held.sameness(seen) {
            Sameness::Same => Self::Changing,
            _ if same_bytes && can_be_a_copy => Self::PerhapsApart,
            Sameness::CannotTell if same_bytes => Self::Untold,
            Sameness::Different if same_bytes => Self::Contradicts,
            Sameness::CannotTell | Sameness::Different => Self::Other,
        }
    }

    /// Whether both are one file, whatever its bytes.
    pub fn is_one_file(self) -> bool {
        matches!(self, Self::Same | Self::NewBytes | Self::Changing)
    }

    /// Whether what was known about the held file is wrong for the seen one. A
    /// copy, or a file without an answer, says nothing against the held one.
    pub fn disproves_the_held(self) -> bool {
        matches!(
            self,
            Self::NewBytes | Self::Changing | Self::Other | Self::Contradicts
        )
    }
}

/// How a held file came up for the number of the seen one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoundBy {
    /// It has the number.
    Number,
    /// It has another number, and was seen under this one before. The system
    /// can have given this one to another file since.
    OldNumber,
    /// It has another number, and the same bytes.
    Bytes,
}

/// What the hooks of a held file are good for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hooks {
    Count,
    /// Somebody found the file changed, and what they see is left out since
    /// then. That stays, also when the file has its first bytes again.
    Stopped,
    /// The file was given up for its new bytes ([`FileChoice::NewBytes`]).
    Ended,
}

/// A held file that the seen one can be, or be a copy of.
#[derive(Debug, Clone, Copy)]
pub struct Held<I> {
    pub id: I,
    pub relation: Relation,
    pub found_by: FoundBy,
    pub hooks: Hooks,
}

impl<I> Held<I> {
    /// Whether the file has a say about the number.
    pub fn counts(&self) -> bool {
        let is_perhaps_one = matches!(self.relation, Relation::Untold | Relation::PerhapsApart);
        self.hooks != Hooks::Ended
            && match self.found_by {
                FoundBy::Number => true,
                FoundBy::OldNumber => self.relation.is_one_file() || is_perhaps_one,
                FoundBy::Bytes => self.relation == Relation::Same,
            }
    }

    /// Whether its hooks count the calls into the seen file.
    pub fn serves(&self) -> bool {
        self.counts() && self.relation == Relation::Same && self.hooks == Hooks::Count
    }
}

/// What else is known about the number.
#[derive(Debug, Clone, Copy, Default)]
pub struct PassFacts {
    /// It was refused before: two files contradicted each other under it.
    pub forged: bool,
    /// The held file would have no name left if the seen one took its own.
    pub one_name: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileChoice<I> {
    /// Its hooks serve this program, too.
    Known(I),
    New,
    /// The copy of this one, or the file below it: both get hooks.
    Beside(I),
    /// This one was written over, or its hooks count nothing any more: it ends,
    /// and the file is hooked anew.
    NewBytes(I),
    /// What is held stays, and an answer is missing.
    LookAgain(LookFor),
    Refused(FileRefusal),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookFor {
    /// The programs that have a file with this number.
    Users,
    /// The same, for the proof that these are two files.
    Proof,
    /// The bytes, once they rest.
    Bytes,
    /// The end of a writer who has the file open.
    Writer,
}

impl LookFor {
    /// What is said about the file until then.
    pub fn meanwhile(self) -> FileRefusal {
        match self {
            Self::Users => FileRefusal::CopyWaits,
            Self::Proof => FileRefusal::NotProven,
            Self::Bytes => FileRefusal::StillChanging,
            Self::Writer => FileRefusal::OpenForWriting,
        }
    }
}

/// The rule. `held` is every file that is held under the number or has the bytes
/// of the seen one. A file that would get hooks now is asked first whether
/// somebody has it open for writing ([`crate::guard::is_being_written`]). He keeps
/// hooks away only from that file: one that is held and is another stays as it
/// is. The held file that was written over ends in any case, and is asked when it
/// is seen the next time.
pub fn choose<I: Copy>(
    held: &[Held<I>],
    facts: PassFacts,
    is_being_written: impl FnOnce() -> bool,
) -> FileChoice<I> {
    let choice = choose_by_what_is_held(held, facts);
    let gets_hooks = matches!(choice, FileChoice::New | FileChoice::Beside(_));
    if gets_hooks && is_being_written() {
        return FileChoice::LookAgain(LookFor::Writer);
    }
    choice
}

fn choose_by_what_is_held<I: Copy>(held: &[Held<I>], facts: PassFacts) -> FileChoice<I> {
    if facts.forged {
        return FileChoice::Refused(FileRefusal::Forged);
    }
    let held: Vec<_> = held.iter().filter(|it| it.counts()).collect();
    let one = |relation| held.iter().find(|it| it.relation == relation);
    if let Some(known) = held.iter().find(|it| it.serves()) {
        FileChoice::Known(known.id)
    } else if let Some(old) = one(Relation::Same).or_else(|| one(Relation::NewBytes)) {
        FileChoice::NewBytes(old.id)
    } else if one(Relation::Changing).is_some() {
        FileChoice::LookAgain(LookFor::Bytes)
    } else if one(Relation::Contradicts).is_some() {
        FileChoice::Refused(FileRefusal::Forged)
    } else if one(Relation::PerhapsApart).is_some() {
        FileChoice::LookAgain(LookFor::Proof)
    } else if one(Relation::Untold).is_some() {
        FileChoice::Refused(FileRefusal::NotProven)
    } else {
        match held[..] {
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
