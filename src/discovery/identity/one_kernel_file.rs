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

use super::*;
use crate::discovery::instances::MappedFileIdentity;
use scopekit_uprobe_multi::first_same_file;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, Weak};
use std::time::{Duration, Instant};

/// How long files stay apart before the kernel is asked again after it could
/// not answer.
const ASK_AGAIN: Duration = Duration::from_secs(5);

/// How the row about files without an answer begins.
pub(crate) const NO_ANSWER: &str =
    "the kernel could not say whether the files with these bytes are one file";

/// One path to the file of an object, with the file opened through it.
#[derive(Debug, Clone)]
pub(crate) struct Name {
    pub(super) raw: RawObjectInstance,
    mapping: MappingFileKey,
    pub(super) fd_dev: u64,
    pub(super) file: TableHandle,
    /// As it was pinned: tells names apart. Whether it still is that file is for
    /// `proof` to say.
    pub(super) pin: Pin,
    pub(super) proof: FileProof,
    mapped: Option<MappedFile>,
    path: String,
    pub(super) overlay: bool,
    probed_maps_unproven: bool,
    probed_maps_key: Option<ObjectKey>,
}

impl Name {
    fn of(entry: &Entry) -> Self {
        Self {
            raw: entry.raw.clone(),
            mapping: entry.mapping,
            fd_dev: entry.fd_dev,
            file: entry.file.clone(),
            pin: entry.pin,
            proof: entry.proof.clone(),
            mapped: entry.mapped,
            path: entry.path.clone(),
            overlay: entry.overlay,
            probed_maps_unproven: entry.probed_maps_unproven,
            probed_maps_key: entry.probed_maps_key,
        }
    }

    /// Whether the path still leads to the file it led to. A copy in the upper
    /// layer always has a new change time.
    fn stands(&self) -> bool {
        self.proof.stands(&self.file)
    }

    pub(super) fn ask_for(&self, digest: &str, time: Duration) -> Result<FileAnswer, String> {
        let again = self.readable_again();
        self.proof.ask_for(&self.file, digest, again, time)
    }

    pub(super) fn readable_again(&self) -> bool {
        !self.overlay && !self.raw.pre_copy_up
    }

    /// Whether anyone but the list of names has the file open.
    fn is_held_elsewhere(&self) -> bool {
        Arc::strong_count(self.file.arc()) > 1
    }

    fn same_as(&self, other: &Self) -> bool {
        self.raw == other.raw
            && self.mapping == other.mapping
            && self.pin == other.pin
            && self.fd_dev == other.fd_dev
    }

    fn same_opening(&self, entry: &Entry) -> bool {
        let opening = Opening {
            key: self.raw.key,
            mapping: self.mapping,
            fd_dev: self.fd_dev,
            path: &self.path,
            file: &self.file,
            proof: &self.proof,
        };
        opening.is_same_file(&Opening::from(entry))
    }

    fn keys(&self) -> impl Iterator<Item = ObjectKey> {
        [Some(self.raw.key), self.probed_maps_key]
            .into_iter()
            .flatten()
    }

    /// Whether the key of this name is the one that maps show. Kernels before
    /// 6.8 show the number of the file below an overlay there, so a path that
    /// was named to p11scope has another one, or one that is not proven.
    fn key_is_in_maps(&self) -> bool {
        !self.probed_maps_unproven && self.probed_maps_key.is_none_or(|key| key == self.raw.key)
    }

    /// The device and inode for reports, which name a file as maps do.
    fn reported_key(&self) -> ObjectKey {
        self.probed_maps_key.unwrap_or(self.raw.key)
    }
}

/// All names of an object that has more than one, its present one included.
/// Copies of an entry share them: that two paths are one file is a fact about
/// the kernel's files, not about one plan.
#[derive(Debug, Clone, Default)]
pub(crate) struct Names(Arc<Known>);

#[derive(Debug, Default)]
struct Known {
    /// The object goes by the first one that stands. Names with a key that maps
    /// show come before the others: reports and programs are matched by it.
    names: Mutex<Vec<Name>>,
    /// The name the file was first known by, also when nobody uses it any more.
    /// Module numbers, counts and hooks go by it, so they stay when the
    /// container ends that was there first.
    first: OnceLock<(MappingFileKey, u64, Pin)>,
    /// The kernel said that two of the names are one file.
    joined: AtomicBool,
}

impl Names {
    pub(super) fn list(&self) -> MutexGuard<'_, Vec<Name>> {
        self.0
            .names
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn is(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Whether both are names of one file. Two lists are not made one everywhere
    /// when a name is found to be in both.
    pub(crate) fn are_of_one_file(&self, other: &Self) -> bool {
        if self.is(other) {
            return !self.list().is_empty();
        }
        let theirs = other.list().clone();
        let ours = self.list();
        ours.iter().any(|name| {
            theirs
                .iter()
                .any(|other| name.same_as(other) && name.mapping == other.mapping)
        })
    }

    pub(crate) fn are_several(&self) -> bool {
        self.list().len() > 1
    }

    /// The keys under which maps show the file, by any of its names.
    pub(crate) fn maps_keys(&self) -> Vec<ObjectKey> {
        self.list().iter().flat_map(Name::keys).collect()
    }

    /// The device and inode that `stat` shows for the file when a program has it
    /// mapped, by any of its names. After a change in a container its name
    /// shows the same for the old file and for the new one: only for a question
    /// where the wrong file does no harm take `changed` ones too.
    pub(crate) fn mapped_as(&self, changed: bool) -> Vec<MappedFileIdentity> {
        let names = self.list();
        let names = names.iter().filter(|name| changed || name.stands());
        let shown = names.map(|name| MappedFileIdentity {
            dev: name.fd_dev,
            ino: name.pin.parts().0,
        });
        shown.collect()
    }

    fn first_standing(&self) -> Option<Name> {
        self.list().iter().find(|name| name.stands()).cloned()
    }

    /// Elsewhere one file has one device and inode, and is one object anyway.
    pub(super) fn needed_the_kernel(&self) -> bool {
        self.0.joined.load(Ordering::Relaxed) || self.list().iter().any(|name| name.overlay)
    }

    fn add(&self, name: Name) {
        let first = || (name.mapping, name.fd_dev, name.pin);
        self.0.first.get_or_init(first);
        let is_first = self.0.first.get() == Some(&first());
        let mut list = self.list();
        if !list.iter().any(|known| known.same_as(&name)) {
            let in_maps = list.iter().take_while(|it| it.key_is_in_maps()).count();
            let (start, end) = if name.key_is_in_maps() {
                (0, in_maps)
            } else {
                (in_maps, list.len())
            };
            // The first name was dropped in between, and is found again.
            list.insert(if is_first { start } else { end }, name);
        }
    }

    /// Never holds both lists: two threads can join the same two either way.
    fn add_all(&self, other: &Self) {
        let theirs = other.list().clone();
        for name in theirs {
            self.add(name);
        }
    }
}

impl Entry {
    /// The best answer of all names, of which `own` is the one for the file that
    /// the object goes by: proven, else being read again, else `own`.
    pub(super) fn by_any_name(
        &self,
        own: FileAnswer,
        ask: impl Fn(&Name) -> Result<FileAnswer, String>,
    ) -> FileAnswer {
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
        let question = Question {
            sha256: self.sha256.clone(),
            path: self.path.clone(),
            files: files.into(),
            settled: 0,
        };
        match question.answer() {
            Err(row) => {
                if same_bytes {
                    with_seen(|seen| seen.untold.insert((self.sha256.clone(), false), row));
                }
                by_numbers
            }
            Ok((_, first)) if first[1] != 0 => Sameness::Different,
            Ok(_) => {
                if same_bytes {
                    self.take_names(other);
                    self.names.0.joined.store(true, Ordering::Relaxed);
                }
                Sameness::Same
            }
        }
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
                seen.untold.remove(&(self.sha256.clone(), false));
                seen.untold.insert((self.sha256.clone(), true), row);
            });
        }
        passes
    }

    /// Asks the kernel whether `other` is the file of this object.
    pub(super) fn is_file_for_kernel(&self, other: &std::fs::File) -> Result<bool, String> {
        if with_seen(|seen| seen.must_not_ask) {
            return Err(KERNEL_NOT_ASKED.into());
        }
        #[cfg(test)]
        if let Some(answer) = with_seen(|seen| seen.script) {
            return match answer {
                ScriptedAnswer::OneFile => Ok(true),
                ScriptedAnswer::Apart => Ok(false),
                ScriptedAnswer::Unavailable(sha256) if sha256 == self.sha256 => {
                    Err("scripted".into())
                }
                ScriptedAnswer::Unavailable(_) => Ok(true),
            };
        }
        let file = self.standing_file();
        let first = first_same_file(&[file.arc().as_ref(), other], 0);
        first
            .map(|first| first[1] == 0)
            .map_err(|error| error.to_string())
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

    /// The mapping, device and pin the object goes by as long as it is known.
    pub(super) fn known_as(&self) -> (MappingFileKey, u64, Pin) {
        let own = (self.mapping, self.fd_dev, self.pin);
        self.names.0.first.get().copied().unwrap_or(own)
    }

    pub(super) fn has_names(&self) -> bool {
        self.names.are_several()
    }

    /// Takes over every name of `other`, which is the same file.
    pub(super) fn take_names(&self, other: &Entry) {
        if self.names.is(&other.names) {
            return;
        }
        self.names.add(Name::of(self));
        self.names.add(Name::of(other));
        self.names.add_all(&other.names);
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
    /// Whether a path that still leads to the object shows this device and inode
    /// to `stat`.
    pub(crate) fn is_shown_as(&self, id: PinnedObjectId, identity: (u64, u64)) -> bool {
        let shown = |name: &Name| (name.fd_dev, name.pin.parts().0) == identity && name.stands();
        self.by_id
            .get(&id)
            .is_some_and(|entry| shown(&Name::of(entry)) || entry.names.list().iter().any(shown))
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
    known: Vec<(String, Weak<Known>)>,
    apart: Vec<Vec<Weak<std::fs::File>>>,
    /// By digest: why the kernel did not answer, and when it is asked again.
    unanswered: BTreeMap<String, (String, Instant)>,
    /// By digest, and whether they were taken for one: the row about files that
    /// got no answer, until a pass takes it. No object was lost with it, so it
    /// is not among the rows of [`PinnedObjects::absorb`].
    untold: BTreeMap<(String, bool), Skipped>,
    /// The operator chose an identity backend that loads no BPF.
    must_not_ask: bool,
    #[cfg(test)]
    script: Option<ScriptedAnswer>,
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

/// What a test lets the kernel say about files with the same bytes.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScriptedAnswer {
    OneFile,
    Apart,
    /// No answer for the files with this digest; the others are one file.
    Unavailable(&'static str),
}

#[cfg(test)]
pub(crate) fn let_kernel_say_for_test(answer: ScriptedAnswer) {
    with_seen(|seen| {
        *seen = Seen {
            script: Some(answer),
            ..Seen::default()
        }
    });
}

/// The kernel answers differently from now on; what it said is still known.
#[cfg(test)]
pub(super) fn with_seen_script(answer: ScriptedAnswer) {
    with_seen(|seen| seen.script = Some(answer));
}

#[cfg(test)]
pub(crate) fn let_files_be_on_an_overlay_for_test(pinned: &mut PinnedObjects) {
    for entry in pinned.by_id.values_mut() {
        entry.overlay = true;
        for name in entry.names.list().iter_mut() {
            name.overlay = true;
        }
    }
}

/// Maps shows the files under `key`, `stat` under the number they have.
#[cfg(test)]
pub(crate) fn let_maps_show_for_test(pinned: &mut PinnedObjects, key: ObjectKey) {
    for entry in pinned.by_id.values_mut() {
        entry.probed_maps_key = Some(key);
    }
}

/// The open files can be asked for their metadata, not read.
#[cfg(test)]
pub(crate) fn let_files_be_unreadable_for_test(pinned: &mut PinnedObjects) {
    for entry in pinned.by_id.values_mut() {
        if let Ok(file) = std::fs::OpenOptions::new().write(true).open(&entry.path) {
            entry.file = TableHandle::for_test(Arc::new(file));
        }
    }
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
        Self {
            stands: entry.may_be_asked_about() || name.stands(),
            name,
            names: entry.names.clone(),
            new,
        }
    }

    /// The known file by a name that stands, else by any.
    fn known(names: Names) -> Option<Self> {
        let standing = names.first_standing();
        let stands = standing.is_some();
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
    fn known(&mut self, sha256: &str) -> Vec<Names> {
        self.known.retain(|(_, names)| names.strong_count() > 0);
        self.known
            .iter()
            .filter(|(digest, _)| digest == sha256)
            .filter_map(|(_, names)| names.upgrade().map(Names))
            .collect()
    }

    fn remember(&mut self, sha256: &str, names: &Names) {
        self.known
            .push((sha256.to_string(), Arc::downgrade(&names.0)));
    }

    fn forget(&mut self, names: &Names) {
        self.known
            .retain(|(_, known)| !std::ptr::eq(known.as_ptr(), Arc::as_ptr(&names.0)));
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

/// Files with the same bytes to ask about. The known ones come first.
struct Question {
    sha256: String,
    path: String,
    files: Vec<Candidate>,
    /// How many of the known ones, all or none, were told apart before.
    settled: usize,
}

impl Question {
    /// The files, and for each the index of the first one that is the same file;
    /// else the row that it is not known.
    fn answer(mut self) -> Result<(Vec<Candidate>, Vec<usize>), Skipped> {
        let mut looked_at = 0;
        if self.settled == 0 {
            // A changed file can be looked at, not hooked.
            self.files.sort_by_key(|it| it.stands);
            looked_at = self.files.iter().filter(|it| !it.stands).count();
            self.settled = looked_at;
        }
        // Two that are only looked at are not compared with each other.
        let answer = if looked_at > 1 || self.settled == self.files.len() {
            Err("more than one of them was changed since".into())
        } else {
            ask_kernel(&self)
        };
        match answer {
            Ok(first) => {
                let files = self.files.iter().enumerate();
                let apart = files.filter(|(at, _)| first[*at] == *at);
                let apart = apart.map(|(_, it)| Arc::downgrade(it.file())).collect();
                with_seen(|seen| seen.note_apart(apart));
                Ok((self.files, first))
            }
            Err(why) => Err(no_answer_row(self.path, &why)),
        }
    }
}

/// Whether the numbers leave it open that two of the files are one. Where the
/// numbers repeat, no maps row names one file, so files stay apart there.
fn numbers_leave_it_open(candidates: &[Candidate]) -> bool {
    if candidates.iter().any(|it| it.name.overlay) {
        return true;
    }
    let files = candidates.iter().map(|it| OpenedFile::of(&**it.file()));
    let files: Vec<_> = files.collect();
    files.iter().enumerate().any(|(at, one)| {
        files[at + 1..]
            .iter()
            .any(|other| one.numbers_agree(other) && one.sameness(other) == Sameness::CannotTell)
    }) && candidates.iter().all(|it| stat_names_the_bytes(it.file()))
}

/// Files with the same bytes, of which at least one is in `pinned`, whose numbers
/// do not say whether they are one, and that are not known to be apart.
fn may_be_one_file(pinned: &PinnedObjects) -> Vec<Question> {
    let mut by_digest: BTreeMap<&str, Vec<PinnedObjectId>> = BTreeMap::new();
    for (id, entry) in &pinned.by_id {
        if !entry.sha256.is_empty() {
            by_digest.entry(&entry.sha256).or_default().push(*id);
        }
    }
    let mut questions = Vec::new();
    for (sha256, ids) in by_digest {
        let known = with_seen(|seen| seen.known(sha256));
        let mut files: Vec<_> = known
            .iter()
            .filter_map(|names| Candidate::known(names.clone()))
            .collect();
        let apart =
            files.len() < 2 || with_seen(|seen| seen.are_apart(files.iter().map(Candidate::file)));
        let settled = if apart { files.len() } else { 0 };
        files.extend(ids.iter().filter_map(|id| {
            let entry = &pinned.by_id[id];
            let is_known = known.iter().any(|names| names.is(&entry.names));
            (!is_known).then(|| Candidate::of(entry, Some(*id)))
        }));
        if files.len() >= 2 && files.len() > settled && numbers_leave_it_open(&files) {
            questions.push(Question {
                sha256: sha256.to_string(),
                path: pinned.by_id[&ids[0]].path.clone(),
                files,
                settled,
            });
        }
    }
    questions
}

/// For every file the index of the first one that is the same file. Files that
/// got no answer are not asked about again at once.
fn ask_kernel(question: &Question) -> Result<Vec<usize>, String> {
    if with_seen(|seen| seen.must_not_ask) {
        return Err(KERNEL_NOT_ASKED.into());
    }
    let now = crate::clock::now();
    let waiting = with_seen(|seen| seen.unanswered.get(&question.sha256).cloned());
    if let Some((why, until)) = waiting
        && now < until
    {
        return Err(why);
    }
    let answer = answer_of_kernel(question);
    with_seen(|seen| match &answer {
        Ok(_) => drop(seen.unanswered.remove(&question.sha256)),
        Err(why) => {
            let until = now + ASK_AGAIN;
            let unanswered = &mut seen.unanswered;
            unanswered.retain(|_, (_, until)| now < *until);
            unanswered.insert(question.sha256.clone(), (why.clone(), until));
        }
    });
    answer
}

fn answer_of_kernel(question: &Question) -> Result<Vec<usize>, String> {
    let files = &question.files;
    #[cfg(test)]
    if let Some(answer) = with_seen(|seen| seen.script) {
        return match answer {
            ScriptedAnswer::OneFile => Ok(vec![0; files.len()]),
            ScriptedAnswer::Apart => Ok((0..files.len()).collect()),
            ScriptedAnswer::Unavailable(sha256) if sha256 == question.sha256 => {
                Err("scripted".into())
            }
            ScriptedAnswer::Unavailable(_) => Ok(vec![0; files.len()]),
        };
    }
    let opened: Vec<&std::fs::File> = files.iter().map(|it| it.file().as_ref()).collect();
    let first = first_same_file(&opened, question.settled).map_err(|error| error.to_string())?;
    let is_one = first.iter().all(|at| *at == 0);
    if !is_one && files[question.settled..].iter().any(|it| !it.name.stands()) {
        // Its hook may have gone into a changed copy, which proves nothing.
        return Err("one of them changed just now".into());
    }
    Ok(first)
}

pub(super) const KERNEL_NOT_ASKED: &str = "--identity-backend userspace does not ask it";

fn no_answer_row(path: String, why: &str) -> Skipped {
    Skipped {
        subject: path,
        reason: format!(
            "{NO_ANSWER} ({why}); each is watched on its own, and a call may be counted at more \
             than one of them"
        ),
    }
}

/// The row about a file that passes for another one.
fn taken_for_one_row(path: &str) -> Skipped {
    Skipped {
        subject: path.into(),
        reason: format!(
            "{NO_ANSWER}; they are taken for one, and a call through the other one is missing if \
             they are two"
        ),
    }
}

/// Gives every object the names of its file: those that are known by the
/// opened file, and those that the kernel says are the same.
fn name_objects(pinned: &mut PinnedObjects) -> Vec<Skipped> {
    for entry in pinned.by_id.values_mut() {
        if entry.sha256.is_empty() {
            continue;
        }
        let known = with_seen(|seen| seen.known(&entry.sha256));
        if known.iter().any(|names| names.is(&entry.names)) {
            continue;
        }
        // Another copy of the entry may have been joined to a file since, and
        // left this one a list that is not known any more.
        let same = |names: &Names| {
            names.list().iter().any(|name| name.same_opening(entry))
                || names.are_of_one_file(&entry.names)
        };
        if let Some(names) = known.into_iter().find(same) {
            names.add(Name::of(entry));
            names.add_all(&entry.names);
            entry.names = names;
        }
    }
    let mut rows = with_seen(|seen| std::mem::take(&mut seen.untold));
    for question in may_be_one_file(pinned) {
        let sha256 = question.sha256.clone();
        let (files, first) = match question.answer() {
            Ok(answer) => answer,
            Err(row) => {
                rows.insert((sha256, false), row);
                continue;
            }
        };
        for (at, file) in files.iter().enumerate() {
            if let Some(id) = file.new {
                file.names.add(Name::of(&pinned.by_id[&id]));
            }
            if first[at] == at {
                continue;
            }
            let kept = &files[first[at]].names;
            kept.add_all(&file.names);
            kept.0.joined.store(true, Ordering::Relaxed);
            with_seen(|seen| seen.forget(&file.names));
            for entry in pinned.by_id.values_mut() {
                if entry.names.is(&file.names) {
                    entry.names = kept.clone();
                }
            }
        }
    }
    for entry in pinned.by_id.values() {
        if entry.sha256.is_empty() {
            continue;
        }
        if entry.names.list().is_empty() {
            entry.names.add(Name::of(entry));
        }
        with_seen(|seen| {
            if !seen
                .known(&entry.sha256)
                .iter()
                .any(|it| it.is(&entry.names))
            {
                seen.remember(&entry.sha256, &entry.names);
            }
        });
    }
    rows.into_values().collect()
}

/// Makes one object of the files that are one for the kernel. The object that
/// is known longest stays, with its hooks. Returns how many were folded, and a
/// row when the kernel could not be asked.
pub fn fold_same_kernel_files(pinned: &mut PinnedObjects) -> (usize, Vec<Skipped>) {
    pinned.drop_unused_names();
    let rows = name_objects(pinned);
    (fold_by_names(pinned), rows)
}

/// The same for files that were opened anew, beside objects that others hold:
/// the object also gets the name that it has there.
pub(crate) fn fold_newly_opened(pinned: &mut PinnedObjects) -> (usize, Vec<Skipped>) {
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
        match kept.iter().find(|(_, names)| names.is(&entry.names)) {
            Some((first, _)) => {
                folded.insert(*id, *first);
            }
            None => kept.push((*id, entry.names.clone())),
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
