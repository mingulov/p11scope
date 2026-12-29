//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! Are two opened files one file? [`OpenedFile`], the one answer.
//!
//! The numbers of `fstat` name one file only where the file system never gives
//! one pair to two living files. Which file systems do is in one table
//! ([`allowlist`](crate::file::allowlist)); on tmpfs the mount decides.
//!
//! These are numbers of `fstat`. A maps row and a `map_files` entry can show
//! others for the same file (btrfs, overlayfs), so nothing here takes them.

use crate::dev::StatDev;
use crate::file::allowlist::{
    InodeNumbers, OVERLAYFS_SUPER_MAGIC, TMPFS_SUPER_MAGIC, inode_numbers, repeating_file_system,
};
use scopekit_procfs::fdinfo::fdinfo_mnt_id_text;
use scopekit_procfs::metered;
use scopekit_procfs::mountinfo::{mount_super_options, mount_super_options_for_tmpfs_device};
use std::cell::OnceCell;
use std::fs::File;
use std::ops::Deref;
use std::os::fd::{AsRawFd as _, RawFd};
use std::os::unix::fs::MetadataExt as _;

/// One file, or two?
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Sameness {
    /// One file.
    Same,
    /// Equal numbers prove nothing here, or different ones do not.
    CannotTell,
    /// Two files.
    Different,
}

/// A file held open and its numbers, read once. What is asked about its file
/// system is read once too, and only when a comparison needs it.
#[derive(Debug, Clone)]
pub struct OpenedFile<F> {
    file: F,
    /// `None`: `fstat` failed.
    numbers: Option<(u64, u64)>,
    /// `None`: `fstatfs` failed.
    file_system: OnceCell<Option<u64>>,
    unique: OnceCell<bool>,
}

impl<F: Deref<Target = File>> OpenedFile<F> {
    /// Reads the numbers of `file` now.
    pub fn of(file: F) -> Self {
        crate::file::change::note_fstat();
        let numbers = file.metadata().ok().map(|meta| (meta.dev(), meta.ino()));
        #[cfg(any(test, feature = "test-hook"))]
        let numbers = fake::repeated_numbers().or(numbers);
        Self {
            file,
            numbers,
            file_system: OnceCell::new(),
            unique: OnceCell::new(),
        }
    }

    fn file_system(&self) -> Option<u64> {
        *self
            .file_system
            .get_or_init(|| file_system_magic(&self.file).ok())
    }

    fn numbers_are_unique(&self) -> bool {
        #[cfg(any(test, feature = "test-hook"))]
        if let Some(verdict) = fake::numbers_are_unique() {
            return verdict;
        }
        *self
            .unique
            .get_or_init(|| match self.file_system().map(inode_numbers) {
                Some(InodeNumbers::Unique) => true,
                Some(InodeNumbers::ByMount) => {
                    let options = tmpfs_options_metered(self.file.as_raw_fd(), &mut || true);
                    matches!(options, Some(Ok(Some(it))) if has_option(&it, "inode64"))
                }
                Some(InodeNumbers::ByLayer | InodeNumbers::Repeat | InodeNumbers::Unknown)
                | None => false,
            })
    }

    /// Whether one file can have other numbers when it is opened by another
    /// path: two overlay mounts can show one file below them.
    fn numbers_depend_on_the_path(&self) -> bool {
        self.file_system().is_none_or(|magic| {
            magic == OVERLAYFS_SUPER_MAGIC || inode_numbers(magic) == InodeNumbers::Unknown
        })
    }

    /// Whether both show the same numbers. That alone proves nothing.
    pub fn numbers_agree<G: Deref<Target = File>>(&self, other: &OpenedFile<G>) -> bool {
        self.numbers.is_some() && self.numbers == other.numbers
    }

    /// Both are held open, so neither number can go to another file meanwhile.
    /// Device 0 is no device: btrfs gives it to every deleted subvolume.
    pub fn sameness<G: Deref<Target = File>>(&self, other: &OpenedFile<G>) -> Sameness {
        // One open description is one file wherever it is.
        if std::ptr::eq::<File>(&*self.file, &*other.file) {
            return Sameness::Same;
        }
        let (Some(numbers), Some(others)) = (self.numbers, other.numbers) else {
            return Sameness::CannotTell;
        };
        if numbers == others {
            if numbers.0 != 0 && self.numbers_are_unique() && other.numbers_are_unique() {
                Sameness::Same
            } else {
                Sameness::CannotTell
            }
        } else if self.numbers_depend_on_the_path() || other.numbers_depend_on_the_path() {
            Sameness::CannotTell
        } else {
            Sameness::Different
        }
    }
}

/// The `fstatfs` magic of the file system `file` was opened on, as the 32-bit
/// value of `<linux/magic.h>`.
pub fn file_system_magic(file: &File) -> std::io::Result<u64> {
    #[cfg(any(test, feature = "test-hook"))]
    if fake::is_on_an_overlay(file) {
        return Ok(OVERLAYFS_SUPER_MAGIC);
    }
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `fstatfs` fills the buffer on success; the descriptor is open.
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the successful call above initialized `stat`.
    Ok(magic_of(&unsafe { stat.assume_init() }))
}

/// [`file_system_magic`] of what `path` leads to, links followed. For entries
/// that are not opened, such as those of `map_files`.
pub fn file_system_magic_at(path: &std::path::Path) -> std::io::Result<u64> {
    use std::os::unix::ffi::OsStrExt as _;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `statfs` fills the buffer on success; the path is a C string.
    if unsafe { libc::statfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the successful call above initialized `stat`.
    Ok(magic_of(&unsafe { stat.assume_init() }))
}

/// Whether the file was opened on the file system with this magic; through an
/// overlay mount that is always overlayfs. `Err` when it could not be asked.
pub fn is_on(file: &File, fs_magic: u64) -> Result<bool, String> {
    file_system_magic(file)
        .map(|magic| magic == fs_magic)
        .map_err(|error| format!("fstatfs failed: {error}"))
}

/// `f_type` is signed on glibc and unsigned on musl.
#[allow(clippy::unnecessary_cast)]
fn magic_of(stat: &libc::statfs) -> u64 {
    stat.f_type as u64 & 0xffff_ffff
}

/// The name for a tmpfs whose mount options could not be read.
pub const TMPFS_UNRESOLVED_KIND: &str = "tmpfs-unresolved";

/// The name for a tmpfs mount with these super-options (`None` when the mount
/// table has no row for it) whose inode numbers can repeat, or `None` when they
/// name one file. With `inode32` the 32-bit counter wraps. A row with neither
/// `inode32` nor `inode64` (a kernel without CONFIG_TMPFS_INODE64) is not known
/// to repeat: refusing it would drop every tmpfs object there. It proves
/// nothing for [`OpenedFile::sameness`] either.
pub fn tmpfs_repeating_kind(super_options: Option<&str>) -> Option<&'static str> {
    match super_options {
        None => Some(TMPFS_UNRESOLVED_KIND),
        Some(options) if has_option(options, "inode32") => Some("tmpfs-inode32"),
        Some(_) => None,
    }
}

fn has_option(options: &str, name: &str) -> bool {
    options.split(',').any(|token| token == name)
}

/// The name of the file system if its inode numbers are known to repeat, else
/// `None`. `Err` when that could not be read.
pub fn repeating_inode_numbers(fd: RawFd) -> Result<Option<&'static str>, String> {
    repeating_inode_numbers_metered(fd, &mut || true)
        .expect("an unmetered classification admits every step")
}

/// [`repeating_inode_numbers`] with every syscall admitted first: `admit()` is
/// asked before the `fstatfs` and, on tmpfs, by the bounded readers of fdinfo
/// and the mount table. `None` is a refusal.
pub fn repeating_inode_numbers_metered(
    fd: RawFd,
    admit: &mut dyn FnMut() -> bool,
) -> Option<Result<Option<&'static str>, String>> {
    #[cfg(any(test, feature = "test-hook"))]
    if fake::repeated_numbers().is_some() {
        return Some(Ok(tmpfs_repeating_kind(Some("inode32"))));
    }
    let magic = match metered::fstatfs(fd, admit)? {
        Ok(stat) => magic_of(&stat),
        Err(error) => {
            return Some(Err(format!(
                "fstatfs failed while classifying inode uniqueness: {error}"
            )));
        }
    };
    if magic != TMPFS_SUPER_MAGIC {
        return Some(Ok(repeating_file_system(magic)));
    }
    let options = tmpfs_options_metered(fd, admit)?;
    Some(options.map(|options| tmpfs_repeating_kind(options.as_deref())))
}

/// The super-options of the tmpfs that `fd` is on; `None` in the middle when the
/// mount table has no row for it.
fn tmpfs_options_metered(
    fd: RawFd,
    admit: &mut dyn FnMut() -> bool,
) -> Option<Result<Option<String>, String>> {
    let mount_id = match metered::find_line(&format!("/proc/self/fdinfo/{fd}"), admit, |line| {
        fdinfo_mnt_id_text(line).ok().map(str::to_owned)
    })? {
        Ok(Some(mount_id)) => mount_id,
        Ok(None) => return Some(Err("fd mount identity is missing".to_string())),
        Err(error) => return Some(Err(format!("reading fd mount identity failed: {error}"))),
    };
    let Ok(mount_id) = mount_id.parse::<u64>() else {
        return Some(Err(format!("invalid fd mount identity {mount_id:?}")));
    };
    let mut options = match metered::find_line("/proc/self/mountinfo", admit, |line| {
        mount_super_options(line, mount_id).map(str::to_owned)
    })? {
        Ok(options) => options,
        Err(error) => return Some(Err(format!("reading mount table failed: {error}"))),
    };
    if options.is_none() {
        // The mount belongs to another mount namespace. A mount of the same
        // superblock that we do see has the same inode numbers and options; a
        // superblock that we do not see at all stays unresolved.
        let stat = match metered::fstat(fd, admit)? {
            Ok(stat) => stat,
            Err(error) => {
                return Some(Err(format!(
                    "fstat failed while resolving a foreign mount's superblock: {error}"
                )));
            }
        };
        let device = StatDev::from_word(stat.st_dev).decode();
        options = match metered::find_line("/proc/self/mountinfo", admit, |line| {
            mount_super_options_for_tmpfs_device(line, device.major, device.minor)
                .map(str::to_owned)
        })? {
            Ok(options) => options,
            Err(error) => return Some(Err(format!("reading mount table failed: {error}"))),
        };
    }
    Some(Ok(options))
}

/// Whether equal numbers, size and change time mean equal bytes here, so that a
/// file need not be read twice. False where the numbers repeat and where that
/// could not be read. It does not say that two opened files are one, which is
/// for [`OpenedFile::sameness`]: two snapshots have the same bytes under the
/// same numbers.
pub fn stat_names_the_bytes(file: &File) -> bool {
    repeating_inode_numbers(file.as_raw_fd()) == Ok(None)
}

/// [`stat_names_the_bytes`] with every syscall admitted first; `None` when an
/// admission was refused.
pub fn stat_names_the_bytes_metered(file: &File, admit: &mut dyn FnMut() -> bool) -> Option<bool> {
    repeating_inode_numbers_metered(file.as_raw_fd(), admit).map(|kind| kind == Ok(None))
}

/// Lets a test have a file system without unique inode numbers, or an overlay.
#[cfg(any(test, feature = "test-hook"))]
pub mod fake {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::path::{Path, PathBuf};

    thread_local! {
        static UNIQUE: Cell<Option<bool>> = const { Cell::new(None) };
        static OVERLAY: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
        static REPEATED: Cell<Option<(u64, u64)>> = const { Cell::new(None) };
    }

    /// Every file is on a tmpfs with `inode32` whose counter gave all of them
    /// this device and inode, for this thread. A real one repeats a number only
    /// after four billion files.
    pub fn let_numbers_repeat(numbers: (u64, u64)) {
        REPEATED.set(Some(numbers));
        UNIQUE.set(Some(false));
    }

    pub(super) fn repeated_numbers() -> Option<(u64, u64)> {
        REPEATED.get()
    }

    /// The files below this folder are on an overlay, for this thread.
    pub fn let_folder_be_an_overlay(folder: &Path) {
        OVERLAY.set(Some(folder.to_path_buf()));
    }

    pub(super) fn is_on_an_overlay(file: &File) -> bool {
        OVERLAY.with_borrow(|folder| {
            folder.as_ref().is_some_and(|folder| {
                std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
                    .is_ok_and(|path| path.starts_with(folder))
            })
        })
    }

    /// Puts the former answer back when it drops.
    pub struct Guard(Option<bool>);

    impl Drop for Guard {
        fn drop(&mut self) {
            UNIQUE.set(self.0);
        }
    }

    /// Holds for this thread until the guard drops.
    #[must_use]
    pub fn set_numbers_are_unique(verdict: bool) -> Guard {
        Guard(UNIQUE.replace(Some(verdict)))
    }

    pub(super) fn numbers_are_unique() -> Option<bool> {
        UNIQUE.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opened(file: &File, numbers: (u64, u64), magic: u64) -> OpenedFile<&File> {
        OpenedFile {
            file,
            numbers: Some(numbers),
            file_system: OnceCell::from(Some(magic)),
            unique: OnceCell::new(),
        }
    }

    #[test]
    fn numbers_decide_only_where_the_file_system_is_known() {
        let one = File::open("/proc/self/exe").unwrap();
        let two = File::open("/proc/self/exe").unwrap();
        const EXT4: u64 = 0xef53;
        const BTRFS: u64 = 0x9123_683e;
        const FUSE: u64 = 0x6573_5546;
        const BCACHEFS: u64 = 0xca45_1a4e;
        let (equal, other) = (((1, 7), (1, 7)), ((1, 7), (2, 7)));
        for (magic, (left, right), expected) in [
            (EXT4, equal, Sameness::Same),
            (EXT4, other, Sameness::Different),
            (BTRFS, equal, Sameness::Same),
            (BTRFS, other, Sameness::Different),
            // A file of a deleted subvolume.
            (BTRFS, ((0, 7), (0, 7)), Sameness::CannotTell),
            // Two layers, or a file and its copy in the upper one.
            (OVERLAYFS_SUPER_MAGIC, equal, Sameness::CannotTell),
            // Two containers of one image.
            (OVERLAYFS_SUPER_MAGIC, other, Sameness::CannotTell),
            (FUSE, equal, Sameness::CannotTell),
            (FUSE, other, Sameness::Different),
            // Not in the table.
            (BCACHEFS, equal, Sameness::CannotTell),
            (BCACHEFS, other, Sameness::CannotTell),
        ] {
            let (left, right) = (opened(&one, left, magic), opened(&two, right, magic));
            assert_eq!(left.sameness(&right), expected, "{magic:#x}");
            assert_eq!(right.sameness(&left), expected, "{magic:#x}");
        }
    }

    #[test]
    fn one_open_description_is_one_file_on_any_file_system() {
        let file = File::open("/proc/self/exe").unwrap();
        let unreadable = OpenedFile {
            file: &file,
            numbers: None,
            file_system: OnceCell::from(None),
            unique: OnceCell::new(),
        };
        assert_eq!(unreadable.sameness(&unreadable.clone()), Sameness::Same);
        let again = File::open("/proc/self/exe").unwrap();
        let read = OpenedFile::of(&again);
        assert_eq!(unreadable.sameness(&read), Sameness::CannotTell);
    }

    /// The kernel's own tmpfs has no row in the mount table, so nobody knows
    /// whether its numbers repeat.
    #[test]
    fn a_tmpfs_that_does_not_say_inode64_proves_nothing() {
        use std::os::fd::FromRawFd as _;
        // SAFETY: the name is a C string and the new descriptor is owned here.
        let one = unsafe { File::from_raw_fd(libc::memfd_create(c"opened".as_ptr(), 0)) };
        let two = File::open(format!("/proc/self/fd/{}", one.as_raw_fd())).unwrap();
        let (one, two) = (OpenedFile::of(&one), OpenedFile::of(&two));
        assert!(one.numbers_agree(&two));
        assert_eq!(one.sameness(&two), Sameness::CannotTell);
    }

    #[test]
    fn a_hard_link_is_the_same_file_and_a_copy_is_not() {
        let dir = std::env::temp_dir().join(format!("opened-file-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let paths = ["file", "link", "copy"].map(|name| dir.join(name));
        std::fs::write(&paths[0], b"bytes").unwrap();
        if !paths[1].exists() {
            std::fs::hard_link(&paths[0], &paths[1]).unwrap();
        }
        std::fs::copy(&paths[0], &paths[2]).unwrap();
        let files = paths.map(|path| File::open(path).unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
        let [file, link, copy] = files.each_ref().map(OpenedFile::of);
        assert_eq!(file.sameness(&link), Sameness::Same);
        assert_eq!(file.sameness(&copy), Sameness::Different);
    }
}
