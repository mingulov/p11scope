//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The one owner of the rule "these files are one file for the kernel".
//!
//! Two containers of one image each have their own path, device and mount for a
//! library, but overlayfs maps the file of the shared layer for both. A hook
//! belongs to the kernel's file, so hooks through both paths report each call
//! twice. Bytes, sizes and times that agree only say which files to ask about;
//! the kernel says which of them are one. Without its answer the files stay
//! apart: a call reported twice is better than a file that is not watched.
//!
//! Files that are one become one object, which keeps every name it has. While
//! one name still shows the file as it was, the object is unchanged: a
//! container that changes its copy, or ends, takes only its own name along.
//!
//! `inventory` opens the files anew in every pass, and keeps the files that
//! were named to it apart from those that it found. The names of a file are
//! remembered while anybody uses it, so all of these come to one object, under
//! the name that was there first.
//!
//! An identity that was given out never changes ([`names`]). When the kernel says
//! only after both had one that two known files are one, they stay two for the
//! rest of the recording: each has its hooks, totals can count a call twice, and a
//! row of its own says so in every pass.

mod names;
mod question;
#[cfg(test)]
mod scripted;
mod value;

pub(super) use self::names::FirstSight;
use self::names::WeakNames;
pub(crate) use self::names::{Name, Names};
pub use self::value::KernelFileIdentity;

#[cfg(test)]
pub(super) use self::question::{KERNEL_NOT_ASKED, TRIES};
use self::question::{
    Question, Unanswered, about, again_at_once, first_of_each, may_be_one_file,
    numbers_leave_it_open, taken_for_one_row, told_late_row,
};
#[cfg(test)]
pub(crate) use self::scripted::*;
use super::hook_file::HooksLeft;
use super::*;
use crate::discovery::instances::MappedFileIdentity;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, Weak};
use std::time::{Duration, Instant};

/// How long files stay apart before the kernel is asked again after it could
/// not answer.
const ASK_AGAIN: Duration = Duration::from_secs(5);

/// By digest: rows about files that got no answer in time.
type Rows = BTreeMap<(String, Doubt), Skipped>;

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Doubt {
    KeptApart,
    TakenForOne,
    /// One row for each file, by its path.
    ToldLate(String),
}

/// How the row about files without an answer begins.
pub(crate) const NO_ANSWER: &str =
    "the kernel could not say whether the files with these bytes are one file";
/// How the row begins about a file that the kernel called one with another too late.
pub(crate) const TOLD_LATE: &str =
    "the kernel said only after both were in use that this is the same file as";

impl Entry {
    /// The best answer of all names, of which `own` is the one for the file that
    /// the object goes by: proven, else being read again, else `own`.
    pub(super) fn by_any_name(
        &self,
        own: FileAnswer,
        ask: impl Fn(&Name) -> Result<FileAnswer, String>,
    ) -> FileAnswer {
        if self.names.have_no_hooks() {
            return FileAnswer::Changed;
        }
        if own == FileAnswer::Proven || !self.has_names() {
            return own;
        }
        if self.other_standing().is_some() {
            return FileAnswer::Proven;
        }
        let me = Name::of(self);
        let names = self.names.list().clone();
        let mut best = own;
        for name in names.iter().filter(|name| !name.same_as(&me)) {
            match ask(name) {
                Ok(FileAnswer::Proven) => return FileAnswer::Proven,
                Ok(FileAnswer::Reading) => best = FileAnswer::Reading,
                // It says nothing about the other names.
                Ok(FileAnswer::Changed | FileAnswer::Unreadable) | Err(_) => {}
            }
        }
        best
    }

    /// Whether the file that the object goes by is as it was.
    pub(super) fn own_stands(&self) -> bool {
        self.proof.stands(&self.file)
    }

    /// Another name that still shows the file, when the own one does not.
    fn other_standing(&self) -> Option<Name> {
        // The own name is one of them.
        self.has_names()
            .then(|| self.names.first_standing())
            .flatten()
    }

    /// Whether the own file is as it was pinned, so that an answer about it is
    /// one about the object. Scripted answers are for files that tests make up.
    fn may_be_asked_about(&self) -> bool {
        #[cfg(test)]
        if with_seen(|seen| seen.script.is_some()) {
            return true;
        }
        self.own_stands()
    }

    /// The opened file that still is the pinned one, for whoever reads or hooks
    /// it: the same that makes [`Self::ask`] say proven. The own one if none is.
    pub(super) fn standing_file(&self) -> TableHandle {
        self.standing().file
    }

    /// The name whose file is [`Self::standing_file`]. When none stands, one that
    /// is read again is better than an own one that is another file for good.
    pub(super) fn standing(&self) -> Name {
        let own = Name::of(self);
        if !self.has_names() || self.own_stands() {
            return own;
        }
        if let Some(name) = self.other_standing() {
            return name;
        }
        if !own.proof.is_lost() {
            return own;
        }
        let names = self.names.list();
        let mut names = names.iter();
        let read_again = names.find(|name| name.readable_again() && !name.proof.is_lost());
        read_again.cloned().unwrap_or(own)
    }

    /// Whether the object has a name under `key` that still leads to its file.
    pub(super) fn has_standing_name(&self, key: ObjectKey) -> bool {
        let names = self.names.list();
        names
            .iter()
            .any(|name| name.raw.key == key && name.stands())
    }

    /// The name `raw`, or the one the object goes by when it has no such name
    /// any more.
    pub(super) fn named(&self, raw: &RawObjectInstance) -> Name {
        let names = self.names.list();
        let name = names.iter().find(|name| name.raw == *raw);
        name.cloned().unwrap_or_else(|| Name::of(self))
    }

    /// Whether both hold one kernel file, whatever its bytes: the one answer for
    /// two entries. What needs no question comes first; the kernel is asked once
    /// for two open files.
    pub(super) fn sameness(&self, other: &Entry) -> Sameness {
        if self.is_told_apart_from(other) {
            return Sameness::Different;
        }
        if self.names.are_of_one_file(&other.names) || ordinary_identity_equal(self, other) {
            return Sameness::Same;
        }
        let files = [self, other].map(|it| Candidate::of(it, None));
        let same_bytes = !self.sha256.is_empty() && self.sha256 == other.sha256;
        let (own, theirs) = (OpenedFile::of(&*self.file), OpenedFile::of(&*other.file));
        let by_numbers = own.sameness(&theirs);
        if by_numbers == Sameness::Same
            || !(same_bytes || own.numbers_agree(&theirs))
            || !numbers_leave_it_open(&files)
        {
            return by_numbers;
        }
        if with_seen(|seen| seen.are_apart(files.iter().map(Candidate::file))) {
            return Sameness::Different;
        }
        if same_bytes && self.has_another_identity(other) {
            // The answer would come too late. They are to each other what they
            // were while there was none.
            return Sameness::CannotTell;
        }
        let question = Question {
            sha256: self.sha256.clone(),
            path: self.path.clone(),
            files: files.into(),
            settled: 0,
        };
        match question.answer() {
            Err(row) => {
                if same_bytes {
                    with_seen(|seen| {
                        seen.untold
                            .insert((self.sha256.clone(), Doubt::KeptApart), row)
                    });
                }
                by_numbers
            }
            Ok((_, first)) if first[1] != 0 => Sameness::Different,
            Ok(_) => {
                if same_bytes {
                    self.take_names(other);
                    self.names.were_joined_by_kernel();
                }
                Sameness::Same
            }
        }
    }

    /// The kernel's own file behind this pin, where it was told.
    pub(super) fn kernel_file(&self) -> Option<KernelFile> {
        self.kernel.get(&self.file)
    }

    /// Whether a hook showed that the two are two files.
    pub(super) fn a_hook_told_apart(&self, other: &Entry) -> bool {
        let files = [self, other].map(|it| Candidate::of(it, None));
        with_seen(|seen| seen.are_apart(files.iter().map(Candidate::file)))
    }

    /// Whether `other` is this file with the same bytes, without a question to
    /// the kernel.
    pub(super) fn is_opened_like(&self, other: &Entry) -> bool {
        ordinary_identity_equal(self, other)
            || self.has_the_bytes_of(other)
                && !self.is_told_apart_from(other)
                && Opening::from(self).is_one_path(&Opening::from(other))
    }

    /// Whether the kernel named two files for the two pins.
    pub(super) fn is_told_apart_from(&self, other: &Entry) -> bool {
        are_apart(self.kernel_file(), other.kernel_file())
    }

    /// Whether `other`, under the same key and with the same bytes and times, is
    /// taken for the same file although the kernel could not say it. Two files
    /// like that are as good as unknown, and refusing both would lose the
    /// library.
    pub(super) fn passes_for(&self, other: &Entry) -> bool {
        let passes = !self.sha256.is_empty()
            && self.sha256 == other.sha256
            && self.raw.key == other.raw.key
            && self.proof.same_reading(&other.proof)
            && stat_names_the_bytes(&self.file)
            && stat_names_the_bytes(&other.file)
            && self.sameness(other) == Sameness::CannotTell;
        if passes {
            let row = taken_for_one_row(&other.path);
            with_seen(|seen| {
                seen.untold.remove(&(self.sha256.clone(), Doubt::KeptApart));
                seen.untold
                    .insert((self.sha256.clone(), Doubt::TakenForOne), row);
            });
        }
        passes
    }

    /// Asks the kernel whether `other` is the file of this object.
    pub(super) fn is_file_for_kernel(&self, other: &std::fs::File) -> Result<bool, String> {
        let told = self.kernel_file().zip(ask(other));
        if let Some(same) = told.and_then(|(own, other)| own.is_same(&other)) {
            return Ok(same);
        }
        let own = self.standing();
        let files = [own.file.arc(), other];
        let first = again_at_once(|_| {
            // A changed file can be looked at, not hooked.
            let settled = usize::from(!own.stands());
            first_of_each(&self.sha256, &files, settled, || {
                settled == 1 || own.stands()
            })
        })?;
        Ok(first[1] == 0)
    }

    /// Whether every one of `keys` belongs to a name of the object. Also a name
    /// that shows another file by now: a program that loaded the library before
    /// that still has the old file under it. This only selects; what a program
    /// has mapped is proven where it is bound.
    pub(super) fn is_named_by(&self, keys: &BTreeSet<ObjectKey>) -> bool {
        let names = self.names.list();
        keys.iter().all(|key| {
            *key == self.raw.key
                || self.probed_maps_key == Some(*key)
                || names.iter().any(|name| name.keys().any(|it| it == *key))
        })
    }

    /// Whether the file behind `other`, or one of its names, was opened through
    /// a name of this object.
    pub(super) fn shares_a_name(&self, other: &Entry) -> bool {
        if self.sha256.is_empty() || self.sha256 != other.sha256 {
            return false;
        }
        let known = |names: &Entry, entry: &Entry| {
            names.names.list().iter().any(|it| it.same_opening(entry))
        };
        if known(self, other) || known(other, self) {
            return true;
        }
        self.names.are_of_one_file(&other.names)
    }

    /// The mapping, device and pin that the file was first known by. This gives
    /// the identity out, and it stays, so a file that was never compared is
    /// compared with the known ones here: nobody can read an identity too early.
    /// After that it is a read of memory.
    pub(super) fn known_as(&self) -> FirstSight {
        if let Some(given) = self.names.given() {
            return given;
        }
        if self.can_have_names() {
            self.look_for_known();
        }
        self.settle()
    }

    /// Joins the known file that this one is, by its names or by the answer of the
    /// kernel. Without an answer the next pass has the row.
    fn look_for_known(&self) {
        self.names.add(Name::of(self));
        if let Some(known) = self.known_by_name() {
            self.names.go_into(&known);
            return;
        }
        let Some(question) = about(&[(None, self)]) else {
            return;
        };
        match question.answer() {
            Ok((files, first)) => {
                // This one is the last, after the known ones.
                let kept = &files[first[files.len() - 1]].names;
                if !kept.is(&self.names) && self.names.go_into(kept) {
                    kept.were_joined_by_kernel();
                }
            }
            Err(row) => {
                let key = (self.sha256.clone(), Doubt::KeptApart);
                with_seen(|seen| drop(seen.untold.insert(key, row)));
            }
        }
    }

    /// Gives out the identity of a file that was compared, and makes it a known one.
    fn settle(&self) -> FirstSight {
        let given = self.names.give(FirstSight::of(self));
        if self.can_have_names() {
            self.names.add(Name::of(self));
            with_seen(|seen| seen.remember(&self.sha256, &self.names));
        }
        given
    }

    pub(super) fn identity(&self) -> KernelFileIdentity {
        KernelFileIdentity::of(self.known_as())
    }

    /// The known file that this one was opened as, without a question.
    fn known_by_name(&self) -> Option<Names> {
        let known = with_seen(|seen| seen.known(&self.sha256));
        known.into_iter().find(|names| {
            names.list().iter().any(|name| name.same_opening(self))
                || names.are_of_one_file(&self.names)
        })
    }

    /// Whether this and `other`, which has the same bytes, were given different
    /// identities. Then nothing makes one object of them any more.
    pub(super) fn has_another_identity(&self, other: &Entry) -> bool {
        self.names.has_another_identity(&other.names)
    }

    /// Whether the object can be found to be the same as another one: not without
    /// its bytes, and not after its hooks had to leave.
    pub(super) fn can_have_names(&self) -> bool {
        !self.sha256.is_empty() && !self.names.have_no_hooks()
    }

    pub(super) fn has_names(&self) -> bool {
        self.names.are_several()
    }

    /// Makes one list of the names of both, which are the same file: the one with
    /// an identity has them, for all who hold the other. Two that have different
    /// identities stay apart.
    pub(super) fn take_names(&self, other: &Entry) {
        let can_have = self.can_have_names() && other.can_have_names();
        if !can_have || self.names.is(&other.names) {
            return;
        }
        let (kept, joins) = if self.names.given().is_none() && other.names.given().is_some() {
            (other, self)
        } else {
            (self, other)
        };
        kept.known_as();
        kept.names.add(Name::of(kept));
        joins.names.add(Name::of(joins));
        joins.names.go_into(&kept.names);
    }

    /// Goes on under another name that `may_stand` for the object. The hooks
    /// stay where they are: it is the same file. `false` when there is none.
    fn go_on_as(&mut self, may_stand: impl Fn(&Name) -> bool) -> bool {
        let next = {
            let names = self.names.list();
            names
                .iter()
                .find(|name| !name.same_as(&Name::of(self)) && may_stand(name) && name.stands())
                .cloned()
        };
        next.map(|next| self.become_name(next)).is_some()
    }

    fn become_name(&mut self, next: Name) {
        self.pre_copy_up = next.raw.pre_copy_up;
        self.raw = next.raw;
        self.mapping = next.mapping;
        self.fd_dev = next.fd_dev;
        self.file = next.file;
        self.kernel = next.kernel;
        self.pin = next.pin;
        self.proof = next.proof;
        self.mapped = next.mapped;
        self.path = next.path;
        self.overlay = next.overlay;
        self.probed_maps_unproven = next.probed_maps_unproven;
        self.probed_maps_key = next.probed_maps_key;
    }
}

impl PinnedObjects {
    /// The one identity of the object: fixed from its first sight, shared
    /// by every name the fold joined into it. `None` for an unknown id.
    pub(crate) fn identity(&self, id: PinnedObjectId) -> Option<KernelFileIdentity> {
        self.by_id.get(&id).map(Entry::identity)
    }

    /// Whether a path that still leads to the object shows this device and inode
    /// to `stat`.
    pub(crate) fn is_shown_as(&self, id: PinnedObjectId, identity: (u64, u64)) -> bool {
        let shown = |name: &Name| (name.fd_dev, name.pin.parts().0) == identity && name.stands();
        self.by_id
            .get(&id)
            .is_some_and(|entry| shown(&Name::of(entry)) || entry.names.list().iter().any(shown))
    }

    /// Whether `key` is one of the numbers of the object, by any name it had. A name
    /// can show another file by now, so this is for a mapping that was proved to be
    /// the held file already.
    pub(crate) fn is_known_under(&self, id: PinnedObjectId, key: ObjectKey) -> bool {
        let keys = BTreeSet::from([key]);
        self.by_id.get(&id).is_some_and(|it| it.is_named_by(&keys))
    }

    /// The numbers that programs have shown for the object, `key` among them.
    pub(crate) fn known_keys(&self, id: PinnedObjectId, key: ObjectKey) -> Vec<ObjectKey> {
        let names = self.by_id.get(&id).map(|it| it.names.maps_keys());
        let mut keys = names.unwrap_or_default();
        keys.push(key);
        keys
    }

    /// Whether a program that has `key` mapped has this object: one of its names has
    /// that number and still leads to it.
    pub(crate) fn is_shown_under(&self, id: PinnedObjectId, key: ObjectKey) -> bool {
        let shown = |name: &Name| name.keys().any(|it| it == key);
        self.by_id.get(&id).is_some_and(|entry| {
            shown(&Name::of(entry))
                || (entry.names.list().iter()).any(|name| shown(name) && name.stands())
        })
    }

    /// Whether the object is this file. Where the kernel named both, their keys
    /// decide, else a path that still leads to it.
    pub(crate) fn is_file(&self, id: PinnedObjectId, file: &FileId) -> bool {
        let told = self
            .by_id
            .get(&id)
            .and_then(Entry::kernel_file)
            .zip(file.kernel);
        let told = told.and_then(|(own, other)| own.is_same(&other));
        // Bare numbers: the entry holds its file, so no successor can
        // show its numbers.
        told.unwrap_or_else(|| self.is_shown_as(id, file.numbers.bare_numbers()))
    }

    /// The kernel's own file behind the object, where it was told.
    pub(crate) fn kernel_file(&self, id: PinnedObjectId) -> Option<KernelFile> {
        self.by_id.get(&id).and_then(Entry::kernel_file)
    }

    /// Whether a scan of all processes ever reported the object under a
    /// real maps rendering: false for pins no scan mapped (a held fd with
    /// nowhere to attach yet). Not an identity — only whether a rendering
    /// exists — so callers learn a bool, never numbers.
    #[expect(clippy::disallowed_methods, reason = "it asks whether there is one")]
    pub(crate) fn was_reported(&self, id: PinnedObjectId) -> bool {
        self.reported_key(id)
            .is_some_and(|key| key.device.major != 0 || key.device.minor != 0 || key.inode != 0)
    }

    /// The device and inode under which a scan of all processes reports the
    /// object. These pins may know fewer programs, and go by another name.
    pub(crate) fn reported_key(&self, id: PinnedObjectId) -> Option<ObjectKey> {
        let entry = self.by_id.get(&id)?;
        let first = entry
            .names
            .needed_the_kernel()
            .then(|| entry.names.first_standing());
        Some(
            first
                .flatten()
                .unwrap_or_else(|| Name::of(entry))
                .reported_key(),
        )
    }

    /// Takes `key` from the objects that have another name: another file, or a
    /// contradiction, is there now.
    pub(super) fn take_name_away(&mut self, key: ObjectKey) {
        for entry in self.by_id.values_mut() {
            if entry.raw.key == key {
                entry.go_on_as(|name| name.raw.key != key);
            }
            if entry.raw.key != key {
                entry.names.list().retain(|name| name.raw.key != key);
            }
        }
    }

    /// The object under `key` whose own file there was changed while another
    /// name still shows the old one: it leaves the key to the new file.
    pub(super) fn yield_changed_name(&mut self, key: ObjectKey) {
        for entry in self.by_id.values_mut() {
            if entry.raw.key == key && !entry.own_stands() {
                entry.go_on_as(|name| name.raw.key != key);
            }
        }
    }

    /// Goes on under a name that is in use and still shows the file, and drops
    /// the names no process and no input uses any more: a container that ended
    /// does not keep its files open here. The list is shared, so a name that
    /// other pins go by stays: they hold its file.
    fn drop_unused_names(&mut self) {
        let used = &self.raw_to_id;
        for (id, entry) in &mut self.by_id {
            if entry.names.list().is_empty() {
                continue;
            }
            let in_use = |raw: &RawObjectInstance| used.get(raw) == Some(id);
            let changed = !entry.own_stands();
            if changed || !in_use(&entry.raw) {
                entry.go_on_as(|name| in_use(&name.raw));
            }
            let own = Name::of(entry);
            entry
                .names
                .list()
                .retain(|name| name.same_as(&own) || in_use(&name.raw) || name.is_held_elsewhere());
        }
    }

    /// As [`Self::drop_unused_names`] for files that one pass opened: the name
    /// that was first stays, because the hooks and the report have it, and so do
    /// names that no pass found.
    fn go_on_as_before(&mut self) {
        let used = &self.raw_to_id;
        for (id, entry) in &mut self.by_id {
            if !entry.names.needed_the_kernel() {
                continue;
            }
            let mut first = true;
            entry.names.list().retain(|name| {
                std::mem::take(&mut first)
                    || name.raw.mount_namespace.is_none()
                    || used.get(&name.raw) == Some(id)
            });
            if let Some(before) = entry.names.first_standing()
                && !before.same_as(&Name::of(entry))
            {
                entry.become_name(before);
            }
        }
    }
}

/// What is known about files. A file is known by the opened file itself: a
/// device number goes to the next container when one has ended.
#[derive(Default)]
struct Seen {
    known: Vec<(String, WeakNames)>,
    apart: Vec<Vec<Weak<std::fs::File>>>,
    /// Known files that the kernel called one when both had an identity already:
    /// the one that was known first, and the other. Asking again changes nothing.
    told_late: Vec<[WeakNames; 2]>,
    /// By digest.
    unanswered: BTreeMap<String, Unanswered>,
    /// Those that no pass has taken yet. No object was lost with them, so they
    /// are not among the rows of [`PinnedObjects::absorb`].
    untold: Rows,
    /// The operator chose an identity backend that loads no BPF.
    must_not_ask: bool,
    #[cfg(test)]
    script: Option<ScriptedAnswer>,
    /// Scripted files under this key count as changed since they were opened.
    #[cfg(test)]
    scripted_change: Option<ObjectKey>,
    /// How often a script was asked.
    #[cfg(test)]
    questions: usize,
    /// Somebody changes this file at the next scripted failure.
    #[cfg(test)]
    touched_at_failure: Option<std::path::PathBuf>,
}

/// From now on files that may be one stay apart, and a row says so.
pub(crate) fn do_not_ask_kernel() {
    with_seen(|seen| seen.must_not_ask = true);
}

/// Passes run on more than one thread; tests must not see each other's files.
#[cfg(not(test))]
fn with_seen<R>(ask: impl FnOnce(&mut Seen) -> R) -> R {
    static SEEN: Mutex<Option<Seen>> = Mutex::new(None);
    let mut seen = SEEN.lock().unwrap_or_else(|poison| poison.into_inner());
    ask(seen.get_or_insert_default())
}

#[cfg(test)]
fn with_seen<R>(ask: impl FnOnce(&mut Seen) -> R) -> R {
    thread_local! {
        static SEEN: std::cell::RefCell<Seen> = std::cell::RefCell::default();
    }
    SEEN.with_borrow_mut(ask)
}

#[cfg(not(test))]
fn counts_as_changed(_: &Name) -> bool {
    false
}

#[cfg(test)]
fn counts_as_changed(name: &Name) -> bool {
    with_seen(|seen| seen.scripted_change == Some(name.raw.key))
}

/// A file to ask about: one that is known, or a new object.
struct Candidate {
    name: Name,
    /// Whether the open file still leads to the file that it was opened on.
    /// After a change in a container a hook would go into the changed copy; a
    /// mapping of the open file still shows the old one.
    stands: bool,
    names: Names,
    /// An object of the pins at hand that is not known yet.
    new: Option<PinnedObjectId>,
}

impl Candidate {
    fn of(entry: &Entry, new: Option<PinnedObjectId>) -> Self {
        let name = entry.standing();
        let stands = entry.may_be_asked_about() || name.stands();
        Self {
            stands: stands && !counts_as_changed(&name),
            name,
            names: entry.names.clone(),
            new,
        }
    }

    /// The known file by a name that stands, else by any.
    fn known(names: Names) -> Option<Self> {
        let standing = names.first_standing();
        let stands = standing.as_ref().is_some_and(|it| !counts_as_changed(it));
        let name = standing.or_else(|| names.list().first().cloned())?;
        Some(Self {
            name,
            stands,
            names,
            new: None,
        })
    }

    fn file(&self) -> &Arc<std::fs::File> {
        self.name.file.arc()
    }
}

impl Seen {
    /// The files with these bytes, but none that the hooks had to leave: when it
    /// is opened again it is a new file, also if nothing was written into it.
    fn known(&mut self, sha256: &str) -> Vec<Names> {
        self.known.retain(|(_, names)| names.is_held());
        self.known
            .iter()
            .filter(|(digest, _)| digest == sha256)
            .filter_map(|(_, names)| names.upgrade())
            .filter(|names| !names.have_no_hooks())
            .collect()
    }

    /// A list with an identity. It stays in here while anybody holds it.
    fn remember(&mut self, sha256: &str, names: &Names) {
        if !self.known.iter().any(|(_, known)| known.is(names)) {
            self.known.push((sha256.to_string(), names.downgrade()));
        }
    }

    fn note_told_late(&mut self, first: &Names, other: &Names) {
        let pairs = &mut self.told_late;
        pairs.retain(|pair| pair.iter().all(WeakNames::is_held));
        if !pairs
            .iter()
            .any(|pair| pair[0].is(first) && pair[1].is(other))
        {
            pairs.push([first.downgrade(), other.downgrade()]);
        }
    }

    /// The pairs with `names` at one of these places, of which both are in use.
    fn told_late(&self, names: &Names, places: &[usize]) -> Vec<[Names; 2]> {
        let in_use = |it: &WeakNames| it.upgrade().filter(|it| !it.have_no_hooks());
        self.told_late
            .iter()
            .filter(|pair| places.iter().any(|at| pair[*at].is(names)))
            .filter_map(|[first, other]| Some([in_use(first)?, in_use(other)?]))
            .collect()
    }

    fn are_apart<'a>(
        &self,
        files: impl IntoIterator<Item = &'a Arc<std::fs::File>, IntoIter: Clone>,
    ) -> bool {
        let files = files.into_iter();
        self.apart.iter().any(|known| {
            files.clone().all(|it| {
                known
                    .iter()
                    .any(|file| std::ptr::eq(file.as_ptr(), Arc::as_ptr(it)))
            })
        })
    }

    fn note_apart(&mut self, files: Vec<Weak<std::fs::File>>) {
        for known in &mut self.apart {
            known.retain(|file| file.strong_count() > 0);
        }
        self.apart.retain(|known| known.len() > 1);
        if files.len() > 1 {
            self.apart.push(files);
        }
    }
}

/// The member of `rep`'s group (`first[i] == rep`) with the least own
/// identity (then pin): the deterministic keeper for a group no known
/// file belongs to. It compares what the identity keeps — mount-resolved
/// device and inode plus held device, never the mount id — so the same
/// views mint the same identity in every order. All members are fresh
/// here; the fallback is today's keeper.
fn least_view(files: &[Candidate], first: &[usize], rep: usize, pinned: &PinnedObjects) -> usize {
    let own = |at: usize| {
        files[at].new.map(|id| {
            let entry = &pinned.by_id[&id];
            (KernelFileIdentity::of(FirstSight::of(entry)), entry.pin)
        })
    };
    (0..files.len())
        .filter(|at| first[*at] == rep && files[*at].new.is_some())
        .min_by_key(|at| own(*at))
        .unwrap_or(rep)
}

/// Gives every object the names of its file: those that are known by the
/// opened file, and those that the kernel says are the same.
fn name_objects(pinned: &PinnedObjects) -> Rows {
    let entries = || pinned.by_id.values().filter(|it| it.can_have_names());
    // One whose identity was read before it came here is known, too.
    for entry in entries() {
        if entry.names.given().is_some() {
            entry.names.add(Name::of(entry));
            with_seen(|seen| seen.remember(&entry.sha256, &entry.names));
        }
    }
    for entry in entries().filter(|it| it.names.given().is_none()) {
        if let Some(known) = entry.known_by_name() {
            entry.names.add(Name::of(entry));
            entry.names.go_into(&known);
        }
    }
    let mut rows = BTreeMap::new();
    for question in may_be_one_file(pinned) {
        let sha256 = question.sha256.clone();
        let (files, first) = match question.answer() {
            Ok(answer) => answer,
            Err(row) => {
                rows.insert((sha256, Doubt::KeptApart), row);
                continue;
            }
        };
        for (at, file) in files.iter().enumerate() {
            // Known files come before the new ones, so the first of a group is
            // new only when all are: then the least view is kept, and two sets
            // that saw the same views in other orders have one identity.
            let kept = match files[first[at]].new {
                Some(_) => least_view(&files, &first, first[at], pinned),
                None => first[at],
            };
            if kept == at {
                continue;
            }
            if let Some(id) = files[kept].new {
                pinned.by_id[&id].settle();
            }
            if let Some(id) = file.new {
                file.names.add(Name::of(&pinned.by_id[&id]));
            }
            let kept = &files[kept].names;
            if file.names.go_into(kept) {
                kept.were_joined_by_kernel();
            } else {
                with_seen(|seen| seen.note_told_late(kept, &file.names));
            }
        }
    }
    for entry in entries() {
        // All of them were compared above.
        entry.settle();
        for [first, other] in with_seen(|seen| seen.told_late(&entry.names, &[0, 1])) {
            let path = other.path();
            let row = told_late_row(path.clone(), &first.path());
            rows.insert((entry.sha256.clone(), Doubt::ToldLate(path)), row);
        }
    }
    rows
}

/// With the rows that came up since the last pass.
fn all_rows(rows: Rows) -> Vec<Skipped> {
    with_untold(rows).into_values().collect()
}

fn with_untold(rows: Rows) -> Rows {
    let mut all = with_seen(|seen| std::mem::take(&mut seen.untold));
    all.extend(rows);
    all
}

/// Makes one object of the files that are one for the kernel. The object that
/// is known longest stays, with its hooks. Returns how many were folded, and a
/// row when the kernel could not be asked. The kernel is asked here, once for all
/// files with the same bytes; what follows is the answer of `choose`.
pub fn fold_same_kernel_files(pinned: &mut PinnedObjects) -> (usize, Vec<Skipped>) {
    pinned.drop_unused_names();
    let rows = name_objects(pinned);
    (fold_by_names(pinned), all_rows(rows))
}

/// The same for files that were opened anew, beside objects that others hold:
/// the object also gets the name that it has there.
pub(crate) fn fold_newly_opened(pinned: &mut PinnedObjects) -> (usize, Vec<Skipped>) {
    let (folded, rows) = join(pinned);
    (folded, all_rows(rows))
}

/// The same, and each row has the digest of the files that it is about.
pub(crate) fn fold_newly_opened_by_bytes(
    pinned: &mut PinnedObjects,
) -> (usize, Vec<(String, Skipped)>) {
    let (folded, rows) = join(pinned);
    let rows = with_untold(rows).into_iter();
    (
        folded,
        rows.map(|((sha256, _), row)| (sha256, row)).collect(),
    )
}

/// The same for a caller that reports nothing: the next pass has the rows.
pub(crate) fn join_newly_opened(pinned: &mut PinnedObjects) {
    join(pinned);
}

fn join(pinned: &mut PinnedObjects) -> (usize, Rows) {
    let rows = name_objects(pinned);
    let folded = fold_by_names(pinned);
    pinned.go_on_as_before();
    (folded, rows)
}

fn fold_by_names(pinned: &mut PinnedObjects) -> usize {
    let mut folded: BTreeMap<PinnedObjectId, PinnedObjectId> = BTreeMap::new();
    let mut kept: Vec<(PinnedObjectId, Names)> = Vec::new();
    for (id, entry) in &pinned.by_id {
        if !entry.names.needed_the_kernel() {
            continue;
        }
        let known = kept.iter().find(|(_, names)| names.is(&entry.names));
        let held = known.map(|(first, _)| FileHeld {
            id: *first,
            relation: Relation::between(&pinned.by_id[first], entry),
            found_by: FoundBy::Bytes,
            hooks: Hooks::Count,
        });
        match choose(held.as_slice(), PassFacts::default(), || false) {
            FileChoice::Known(first) => {
                folded.insert(*id, first);
            }
            _ => kept.push((*id, entry.names.clone())),
        }
    }
    if folded.is_empty() {
        return 0;
    }
    for id in pinned.raw_to_id.values_mut() {
        if let Some(kept) = folded.get(id) {
            *id = *kept;
        }
    }
    for claims in pinned.ownership.values_mut() {
        claims.remap(&folded);
    }
    // What was proved about the offsets of a file is proved again for the kept
    // object by the next strict bind.
    pinned.scrub_proven_targets(folded.keys().copied());
    for id in folded.keys() {
        pinned.by_id.remove(id);
    }
    pinned.bump_revision();
    folded.len()
}
