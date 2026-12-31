//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! size-reason: one owner module: the rule, its pins and the identity value stay together.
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
//! `inventory` opens the files anew in every pass, and keeps files that were
//! named to it apart from those it found. The names of a file are remembered
//! while anybody uses it, so all of these are one object, with the first name.

mod question;

#[cfg(test)]
pub(super) use self::question::KERNEL_NOT_ASKED;
use self::question::{
    Question, first_of_each, may_be_one_file, numbers_leave_it_open, taken_for_one_row,
};
use super::hook_file::HooksLeft;
use super::*;
use crate::discovery::instances::MappedFileIdentity;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, Weak};
use std::time::{Duration, Instant};

/// How long files stay apart before the kernel is asked again after it could
/// not answer.
const ASK_AGAIN: Duration = Duration::from_secs(5);

/// By digest, and whether the files were taken for one: rows about files that
/// got no answer.
type Rows = BTreeMap<(String, bool), Skipped>;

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
    pub(super) kernel: KernelKey,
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
            kernel: entry.kernel.clone(),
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
    pub(super) fn stands(&self) -> bool {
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
            && !are_apart(self.kernel.get(&self.file), other.kernel.get(&other.file))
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
        // A file whose times were read after a touch has those of the copy.
        !are_apart(self.kernel.get(&self.file), entry.kernel_file())
            && opening.is_same_file(&Opening::from(entry))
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
    left: HooksLeft,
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

    pub(super) fn left(&self) -> &HooksLeft {
        &self.0.left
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
                seen.untold.remove(&(self.sha256.clone(), false));
                seen.untold.insert((self.sha256.clone(), true), row);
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
        // A changed file can be looked at, not hooked.
        let settled = usize::from(!own.stands());
        let files = [own.file.arc(), other];
        let first = first_of_each(&self.sha256, &files, settled, || {
            settled == 1 || own.stands()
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

    /// The mapping, device and pin the object goes by as long as it is known.
    pub(super) fn known_as(&self) -> (MappingFileKey, u64, Pin) {
        let own = (self.mapping, self.fd_dev, self.pin);
        self.names.0.first.get().copied().unwrap_or(own)
    }

    /// Whether the object can be found to be the same as another one: not without
    /// its bytes, and not after its hooks had to leave.
    pub(super) fn can_have_names(&self) -> bool {
        !self.sha256.is_empty() && !self.names.have_no_hooks()
    }

    pub(super) fn has_names(&self) -> bool {
        self.names.are_several()
    }

    /// Takes over every name of `other`, which is the same file.
    pub(super) fn take_names(&self, other: &Entry) {
        let can_have = self.can_have_names() && other.can_have_names();
        if !can_have || self.names.is(&other.names) {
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

/// The one identity of one kernel file, fixed from its first sight to the
/// end of the recording: the mount-resolved mapping and stat device the
/// object went by when it was first seen. Every name of the file shares
/// it. A group of views the kernel joins all at once, with none known
/// before, mints the least of them, so two sets that saw the same views
/// in different orders still mint one identity. Only which file the kept
/// sight names says which file it is — never its size or ctime, so a
/// touched file keeps its identity and a changed one is told apart by its
/// digest, not by a new identity. Like device-plus-inode
/// before it, a number used again for another file after a delete reads
/// as the same identity; the digest and the pin-change watch tell the
/// swap apart, exactly as they did for numbers. Only
/// this module mints it, from the kept triple it remembers; the content
/// stays private so no other place can rebuild it from numbers or take it
/// apart. Numbers render for showing only.
///
/// Code outside this module cannot build one from numbers:
///
/// ```compile_fail,E0560
/// use p11scope::discovery::identity::KernelFileIdentity;
/// let _ = KernelFileIdentity { dev_major: 0, dev_minor: 35, ino: 45598 };
/// ```
///
/// ```compile_fail,E0599
/// use p11scope::discovery::identity::KernelFileIdentity;
/// let _ = KernelFileIdentity::from_numbers(0, 35, 45598);
/// ```
/// What the identity keeps of the kept sight: the mount-resolved device
/// and inode it renders, plus the stat device that tells same-numbered
/// files on different mounts apart. No mount id (the kept mount varies
/// across sets), no size or ctime (a touched file keeps its identity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct KnownFile {
    device_major: u64,
    device_minor: u64,
    inode: u64,
    fd_dev: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelFileIdentity {
    known: KnownFile,
}

impl KernelFileIdentity {
    pub(super) fn of(known: (MappingFileKey, u64, Pin)) -> Self {
        Self {
            known: KnownFile {
                device_major: known.0.device_major,
                device_minor: known.0.device_minor,
                inode: known.0.inode,
                fd_dev: known.1,
            },
        }
    }

    /// Test-only identity from numbers: production mints only from the
    /// first-seen triple through [`PinnedObjects::identity`]. Distinct
    /// numbers give distinct identities; equal numbers the same one.
    #[cfg(test)]
    pub(crate) fn scripted(device_major: u64, device_minor: u64, ino: u64) -> Self {
        Self {
            known: KnownFile {
                device_major,
                device_minor,
                inode: ino,
                fd_dev: device_major,
            },
        }
    }
}

impl std::fmt::Display for KernelFileIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let known = self.known;
        write!(
            f,
            "dev {}:{} inode {}",
            known.device_major, known.device_minor, known.inode
        )
    }
}

impl KernelFileIdentity {
    /// The brief rendering for disambiguation suffixes: `dev M:m ino I`.
    /// Showing only, like [`Self`]'s display.
    pub(crate) fn short(&self) -> String {
        let known = self.known;
        format!(
            "dev {}:{} ino {}",
            known.device_major, known.device_minor, known.inode
        )
    }

    /// Whether the file this identity was fixed from carries this inode
    /// number: the operator-exclude tiebreak, answered with a bool so no
    /// numbers leave the identity.
    pub(crate) fn same_pin_ino(&self, ino: u64) -> bool {
        self.known.inode == ino
    }

    /// The `{"device": {"major", "minor"}, "inode"}` output fragment:
    /// reports show the identity's rendering; the numbers never leave it
    /// as values.
    pub(crate) fn json_device_inode(&self) -> serde_json::Value {
        let known = self.known;
        serde_json::json!({
            "device": {"major": known.device_major, "minor": known.device_minor},
            "inode": known.inode,
        })
    }

    /// The flat `{"device_major", "device_minor", "inode"}` output
    /// fragment, for event rows. Same showing-only rule as
    /// [`Self::json_device_inode`].
    pub(crate) fn json_flat_numbers(&self) -> serde_json::Value {
        let known = self.known;
        serde_json::json!({
            "device_major": known.device_major,
            "device_minor": known.device_minor,
            "inode": known.inode,
        })
    }
}

impl PinnedObjects {
    /// The one identity of the object: fixed from its first sight, shared
    /// by every name the fold joined into it. `None` for an unknown id.
    pub(crate) fn identity(&self, id: PinnedObjectId) -> Option<KernelFileIdentity> {
        self.by_id
            .get(&id)
            .map(|entry| KernelFileIdentity::of(entry.known_as()))
    }

    /// Whether a path that still leads to the object shows this device and inode
    /// to `stat`.
    pub(crate) fn is_shown_as(&self, id: PinnedObjectId, identity: (u64, u64)) -> bool {
        let shown = |name: &Name| (name.fd_dev, name.pin.parts().0) == identity && name.stands();
        self.by_id
            .get(&id)
            .is_some_and(|entry| shown(&Name::of(entry)) || entry.names.list().iter().any(shown))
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
        told.unwrap_or_else(|| self.is_shown_as(id, file.numbers))
    }

    /// The kernel's own file behind the object, where it was told.
    pub(crate) fn kernel_file(&self, id: PinnedObjectId) -> Option<KernelFile> {
        self.by_id.get(&id).and_then(Entry::kernel_file)
    }

    /// Whether a scan of all processes ever reported the object under a
    /// real maps rendering: false for pins no scan mapped (a held fd with
    /// nowhere to attach yet). Not an identity — only whether a rendering
    /// exists — so callers learn a bool, never numbers.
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
    known: Vec<(String, Weak<Known>)>,
    apart: Vec<Vec<Weak<std::fs::File>>>,
    /// By digest: why the kernel did not answer, and when it is asked again.
    unanswered: BTreeMap<String, (String, Instant)>,
    /// Those that no pass has taken yet. No object was lost with them, so they
    /// are not among the rows of [`PinnedObjects::absorb`].
    untold: Rows,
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
    /// The files with these bytes, but none that the hooks had to leave: when it
    /// is opened again it is a new file, also if nothing was written into it.
    fn known(&mut self, sha256: &str) -> Vec<Names> {
        self.known.retain(|(_, names)| names.strong_count() > 0);
        self.known
            .iter()
            .filter(|(digest, _)| digest == sha256)
            .filter_map(|(_, names)| names.upgrade().map(Names))
            .filter(|names| !names.have_no_hooks())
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
            let triple = (entry.mapping, entry.fd_dev, entry.pin);
            (KernelFileIdentity::of(triple), entry.pin)
        })
    };
    (0..files.len())
        .filter(|at| first[*at] == rep && files[*at].new.is_some())
        .min_by_key(|at| own(*at))
        .unwrap_or(rep)
}

/// Gives every object the names of its file: those that are known by the
/// opened file, and those that the kernel says are the same.
fn name_objects(pinned: &mut PinnedObjects) -> Rows {
    for entry in pinned.by_id.values_mut() {
        if !entry.can_have_names() {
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
    let mut rows = BTreeMap::new();
    for question in may_be_one_file(pinned) {
        let sha256 = question.sha256.clone();
        let (files, first) = match question.answer() {
            Ok(answer) => answer,
            Err(row) => {
                rows.insert((sha256, false), row);
                continue;
            }
        };
        for file in files.iter() {
            if let Some(id) = file.new {
                file.names.add(Name::of(&pinned.by_id[&id]));
            }
        }
        for (at, file) in files.iter().enumerate() {
            let rep = first[at];
            // A known member owns the lowest index of its group, so a fresh
            // representative means the whole group is fresh: keep the least
            // view, not the first inserted, so two sets that saw the same
            // views in different orders mint one identity. A known group
            // keeps its known names, whatever the order.
            let kept_at = if files[rep].new.is_some() {
                least_view(&files, &first, rep, pinned)
            } else {
                rep
            };
            if kept_at == at {
                continue;
            }
            let kept = &files[kept_at].names;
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
        if !entry.can_have_names() {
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
