//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! All names of one file, and the identity that they share. The identity is given
//! out once and never changes: only [`Known::given`] holds it, only this module
//! writes that, and a cell that is written once cannot be written again.

use super::*;

/// One path to the file of an object, with the file opened through it.
#[derive(Debug, Clone)]
pub(crate) struct Name {
    pub(in crate::discovery::identity) raw: RawObjectInstance,
    pub(super) mapping: MappingFileKey,
    pub(in crate::discovery::identity) fd_dev: u64,
    pub(in crate::discovery::identity) file: TableHandle,
    pub(in crate::discovery::identity) kernel: KernelKey,
    /// As it was pinned: tells names apart. Whether it still is that file is for
    /// `proof` to say.
    pub(in crate::discovery::identity) pin: Pin,
    pub(in crate::discovery::identity) proof: FileProof,
    pub(super) mapped: Option<MappedFile>,
    pub(super) path: String,
    pub(in crate::discovery::identity) overlay: bool,
    pub(super) probed_maps_unproven: bool,
    pub(super) probed_maps_key: Option<ObjectKey>,
}

impl Name {
    pub(super) fn of(entry: &Entry) -> Self {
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
    pub(in crate::discovery::identity) fn stands(&self) -> bool {
        self.proof.stands(&self.file)
    }

    pub(in crate::discovery::identity) fn ask_for(
        &self,
        digest: &str,
        time: Duration,
    ) -> Result<FileAnswer, String> {
        let again = self.readable_again();
        self.proof.ask_for(&self.file, digest, again, time)
    }

    pub(in crate::discovery::identity) fn readable_again(&self) -> bool {
        !self.overlay && !self.raw.pre_copy_up
    }

    /// Whether anyone but the list of names has the file open.
    pub(super) fn is_held_elsewhere(&self) -> bool {
        Arc::strong_count(self.file.arc()) > 1
    }

    pub(super) fn same_as(&self, other: &Self) -> bool {
        self.raw == other.raw
            && self.mapping == other.mapping
            && self.pin == other.pin
            && self.fd_dev == other.fd_dev
            && !are_apart(self.kernel.get(&self.file), other.kernel.get(&other.file))
    }

    pub(super) fn same_opening(&self, entry: &Entry) -> bool {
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

    pub(super) fn keys(&self) -> impl Iterator<Item = ObjectKey> {
        [Some(self.raw.key), self.probed_maps_key]
            .into_iter()
            .flatten()
    }

    /// Whether the key of this name is the one that maps show. Kernels before
    /// 6.8 show the number of the file below an overlay there, so a path that
    /// was named to p11scope has another one, or one that is not proven.
    pub(super) fn key_is_in_maps(&self) -> bool {
        !self.probed_maps_unproven && self.probed_maps_key.is_none_or(|key| key == self.raw.key)
    }

    /// The device and inode for reports, which name a file as maps do.
    pub(super) fn reported_key(&self) -> ObjectKey {
        self.probed_maps_key.unwrap_or(self.raw.key)
    }
}

/// How a file was first seen: the mapping, the device and the pin of a name, and
/// the device and inode that maps showed for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::discovery::identity) struct FirstSight {
    pub(in crate::discovery::identity) mapping: MappingFileKey,
    pub(in crate::discovery::identity) fd_dev: u64,
    pub(in crate::discovery::identity) pin: Pin,
    pub(super) shown: ObjectKey,
}

impl FirstSight {
    pub(super) fn of(entry: &Entry) -> Self {
        Self {
            mapping: entry.mapping,
            fd_dev: entry.fd_dev,
            pin: entry.pin,
            shown: Name::of(entry).reported_key(),
        }
    }

    /// Whether the file was first seen by this name.
    fn is_of(&self, name: &Name) -> bool {
        (self.mapping, self.fd_dev, self.pin) == (name.mapping, name.fd_dev, name.pin)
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
    /// The identity, from the moment when it is given out. Module numbers, counts
    /// and hooks go by it, so it stays when the container ends that was there
    /// first, and when the kernel says later that two known files are one.
    given: OnceLock<Given>,
    /// The kernel said that two of the names are one file.
    joined: AtomicBool,
    left: HooksLeft,
}

#[derive(Debug)]
enum Given {
    /// The first sight of the file itself.
    Own(FirstSight),
    /// The names went into this list before anybody was told an identity. That
    /// one has an own identity, so there is never a chain.
    Of(Names),
}

impl Names {
    /// The list that has the names: this one, or the one that it went into.
    fn now(&self) -> &Self {
        match self.0.given.get() {
            Some(Given::Of(kept)) => kept,
            _ => self,
        }
    }

    pub(in crate::discovery::identity) fn list(&self) -> MutexGuard<'_, Vec<Name>> {
        loop {
            let now = self.now();
            let names = now.0.names.lock();
            let names = names.unwrap_or_else(|poison| poison.into_inner());
            // They can have gone into another list while this waited.
            if !matches!(now.0.given.get(), Some(Given::Of(_))) {
                return names;
            }
        }
    }

    /// The identity, if anybody was told it.
    pub(super) fn given(&self) -> Option<FirstSight> {
        match self.now().0.given.get() {
            Some(Given::Own(sight)) => Some(*sight),
            _ => None,
        }
    }

    /// Gives the identity out. `own` is taken when nobody was told one before.
    pub(super) fn give(&self, own: FirstSight) -> FirstSight {
        match self.now().0.given.get_or_init(|| Given::Own(own)) {
            Given::Own(sight) => *sight,
            Given::Of(kept) => kept.give(own),
        }
    }

    /// Moves the names into `kept`, which gives its identity to all who have
    /// this list. `false` when they are two lists for good: somebody was told
    /// another identity for this one, or nobody was told one for `kept` yet.
    pub(super) fn go_into(&self, kept: &Self) -> bool {
        if self.is(kept) {
            return true;
        }
        let kept = kept.now();
        if kept.given().is_none() {
            return false;
        }
        let mut names = self.list();
        if self.0.given.set(Given::Of(kept.clone())).is_err() {
            return false;
        }
        let moved = std::mem::take(&mut *names);
        // Never holds both lists: two threads can join the same two either way.
        drop(names);
        for name in moved {
            kept.add(name);
        }
        if self.0.joined.load(Ordering::Relaxed) {
            kept.were_joined_by_kernel();
        }
        true
    }

    /// The kernel said that two of the names are one file. One that was only
    /// opened again under its name is not asked about its other names.
    pub(super) fn were_joined_by_kernel(&self) {
        self.now().0.joined.store(true, Ordering::Relaxed);
    }

    pub(super) fn is(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.now().0, &other.now().0)
    }

    /// Whether two different identities were given out: then they are two files
    /// for the rest of the recording, whatever the kernel says later.
    pub(super) fn has_another_identity(&self, other: &Self) -> bool {
        let given = self.given().zip(other.given());
        given.is_some_and(|(own, other)| {
            KernelFileIdentity::of(own) != KernelFileIdentity::of(other)
        })
    }

    pub(super) fn downgrade(&self) -> WeakNames {
        WeakNames(Arc::downgrade(&self.now().0))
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

    pub(in crate::discovery::identity) fn left(&self) -> &HooksLeft {
        &self.now().0.left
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

    /// The path of the name that it goes by, for messages only.
    pub(super) fn path(&self) -> String {
        let names = self.list();
        let name = names.iter().find(|it| it.stands()).or(names.first());
        name.map(|it| it.path.clone()).unwrap_or_default()
    }

    pub(super) fn first_standing(&self) -> Option<Name> {
        self.list().iter().find(|name| name.stands()).cloned()
    }

    /// Elsewhere one file has one device and inode, and is one object anyway.
    pub(in crate::discovery::identity) fn needed_the_kernel(&self) -> bool {
        self.now().0.joined.load(Ordering::Relaxed) || self.list().iter().any(|name| name.overlay)
    }

    pub(super) fn add(&self, name: Name) {
        let is_first = self.given().is_some_and(|first| first.is_of(&name));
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
}

/// A list of names that somebody else has to hold.
#[derive(Debug, Clone)]
pub(super) struct WeakNames(Weak<Known>);

impl WeakNames {
    pub(super) fn upgrade(&self) -> Option<Names> {
        self.0.upgrade().map(Names)
    }

    pub(super) fn is_held(&self) -> bool {
        self.0.strong_count() > 0
    }

    pub(super) fn is(&self, names: &Names) -> bool {
        std::ptr::eq(self.0.as_ptr(), Arc::as_ptr(&names.now().0))
    }
}
