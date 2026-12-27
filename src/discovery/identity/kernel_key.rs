//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The kernel's own key of an opened file.
//!
//! On an overlay the numbers that `stat` shows do not say which file is there:
//! a touch in a container makes a copy with the same numbers, and the programs
//! that loaded the library before keep the file from before. An opened file is
//! one of the two for ever, whatever happens to its path later. So the kernel is
//! asked once for each file that is pinned, and the answer stays with the pin.
//!
//! Who can ask is the hook that stops the programs of a `run`. Without it no
//! file has a key, and the files are told apart as far as their numbers allow.

use p11scope_ebpf_common::MemberFileKey;
use scopekit_identity::Stamp;
use scopekit_identity::file::allowlist::{BTRFS_SUPER_MAGIC, InodeNumbers, inode_numbers};
use std::fs::File;
use std::sync::{Arc, OnceLock};

/// The file below all overlays, by the device and inode the kernel has for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct KernelFile {
    key: MemberFileKey,
    /// Two living files there never have the same key. Not so on btrfs, where
    /// all subvolumes show one device in the kernel.
    is_unique: bool,
}

impl KernelFile {
    pub(crate) fn new(key: MemberFileKey, fs_magic: u64) -> Self {
        let numbers = inode_numbers(fs_magic);
        Self {
            key,
            // A tmpfs repeats a number only after four billion new files.
            is_unique: fs_magic != BTRFS_SUPER_MAGIC
                && matches!(numbers, InodeNumbers::Unique | InodeNumbers::ByMount),
        }
    }

    pub(crate) fn key(&self) -> MemberFileKey {
        self.key
    }

    /// Whether both are one file; none when equal keys do not prove it.
    pub(crate) fn is_same(&self, other: &Self) -> Option<bool> {
        if self.key != other.key {
            return Some(false);
        }
        (self.is_unique && other.is_unique).then_some(true)
    }
}

/// Whether two answers are about two files. No answer tells nothing apart.
pub(crate) fn are_apart(one: Option<KernelFile>, other: Option<KernelFile>) -> bool {
    one.zip(other)
        .is_some_and(|(one, other)| one.key != other.key)
}

/// A file as the lists of learned files know it: the device and inode that
/// `stat` shows, and the file of the kernel where it was told.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct FileId {
    pub(crate) numbers: (u64, u64),
    pub(crate) kernel: Option<KernelFile>,
}

impl From<(u64, u64)> for FileId {
    fn from(numbers: (u64, u64)) -> Self {
        Self {
            numbers,
            kernel: None,
        }
    }
}

impl FileId {
    /// Whether both can be one file, as far as is known.
    pub(crate) fn may_be(&self, other: &Self) -> bool {
        self.numbers == other.numbers && !are_apart(self.kernel, other.kernel)
    }
}

/// What was seen of a learned file when it was opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct OpenedAs {
    pub(crate) stamp: Stamp,
    pub(crate) kernel: Option<KernelFile>,
}

impl OpenedAs {
    pub(crate) fn id(&self) -> FileId {
        FileId {
            numbers: self.stamp.numbers(),
            kernel: self.kernel,
        }
    }
}

impl From<Stamp> for OpenedAs {
    fn from(stamp: Stamp) -> Self {
        Self {
            stamp,
            kernel: None,
        }
    }
}

/// What a pin knows about its file. The copies of a pin share it.
#[derive(Debug, Clone, Default)]
pub(crate) struct KernelKey(Arc<OnceLock<KernelFile>>);

impl KernelKey {
    pub(super) fn of(file: &File) -> Self {
        let key = Self::default();
        key.get(file);
        key
    }

    /// `file` is the one of the pin. A pin from before the hook was there has no
    /// answer yet and gets it now: its file is still the same.
    pub(super) fn get(&self, file: &File) -> Option<KernelFile> {
        if self.0.get().is_none()
            && let Some(answer) = ask(file)
        {
            let _ = self.0.set(answer);
        }
        self.0.get().copied()
    }
}

/// Whoever can ask the kernel which file it has behind an opened one.
pub(crate) trait AsksKernel: Send {
    /// Whether the hook is still in place.
    fn is_on(&self) -> bool;
    fn kernel_file(&mut self, file: &File) -> Option<KernelFile>;
}

#[cfg(test)]
pub(crate) use asker::let_kernel_name_files;
pub(crate) use asker::{answers_come_from, ask, can_ask};

#[cfg(not(test))]
mod asker {
    use super::*;
    use std::sync::{Mutex, MutexGuard, Weak};

    type Shared = Mutex<dyn AsksKernel>;

    fn asker() -> MutexGuard<'static, Option<Weak<Shared>>> {
        static ASKER: Mutex<Option<Weak<Shared>>> = Mutex::new(None);
        ASKER.lock().unwrap_or_else(|poison| poison.into_inner())
    }

    /// From now on, for as long as `asks` lives.
    pub(crate) fn answers_come_from(asks: &Arc<Shared>) {
        *asker() = Some(Arc::downgrade(asks));
    }

    fn living() -> Option<Arc<Shared>> {
        asker().as_ref().and_then(Weak::upgrade)
    }

    pub(crate) fn can_ask() -> bool {
        living().is_some_and(|asker| {
            let asker = asker.lock().unwrap_or_else(|poison| poison.into_inner());
            asker.is_on()
        })
    }

    pub(crate) fn ask(file: &File) -> Option<KernelFile> {
        let asker = living()?;
        let mut asker = asker.lock().unwrap_or_else(|poison| poison.into_inner());
        asker.kernel_file(file)
    }
}

/// Tests run side by side and must not see each other's files.
#[cfg(test)]
mod asker {
    use super::*;
    use std::cell::RefCell;
    use std::sync::{Mutex, Weak};

    type Shared = Mutex<dyn AsksKernel>;
    type Script = Box<dyn FnMut(&File) -> Option<KernelFile>>;

    thread_local! {
        static ASKER: RefCell<Option<Weak<Shared>>> = const { RefCell::new(None) };
        static SCRIPT: RefCell<Option<Script>> = const { RefCell::new(None) };
    }

    pub(crate) fn answers_come_from(asks: &Arc<Shared>) {
        ASKER.set(Some(Arc::downgrade(asks)));
    }

    fn living() -> Option<Arc<Shared>> {
        ASKER.with_borrow(|asker| asker.as_ref().and_then(Weak::upgrade))
    }

    pub(crate) fn can_ask() -> bool {
        SCRIPT.with_borrow(Option::is_some)
            || living().is_some_and(|asker| asker.lock().unwrap().is_on())
    }

    pub(crate) fn ask(file: &File) -> Option<KernelFile> {
        if SCRIPT.with_borrow(Option::is_some) {
            return SCRIPT.with_borrow_mut(|script| script.as_mut().and_then(|it| it(file)));
        }
        let asker = living()?;
        let mut asker = asker.lock().unwrap();
        asker.kernel_file(file)
    }

    /// The kernel answers so until the guard drops.
    pub(crate) fn let_kernel_name_files(
        script: impl FnMut(&File) -> Option<KernelFile> + 'static,
    ) -> impl Drop {
        struct Guard;
        impl Drop for Guard {
            fn drop(&mut self) {
                SCRIPT.set(None);
            }
        }
        SCRIPT.set(Some(Box::new(script)));
        Guard
    }
}
