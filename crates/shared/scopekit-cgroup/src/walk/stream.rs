//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Membership byte streams and retained-root opens.
//!
//! Port of the stream section of `src/scope/inventory_cgroup.rs`.

use super::control::CollectionControl;
use super::limits::CgroupWalkBudget;
use super::outcome::{CgroupIncomplete, CollectionOutcome, MemberLocator, checkpoint, incomplete};
use std::ffi::CString;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

pub(crate) const CHUNK: usize = 4096;
const DIRECTORY_FLAGS: u64 = (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64;

#[derive(Clone, Copy)]
pub(crate) enum Record {
    Pid(u32),
    Malformed,
    Eof,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct ContentStamp {
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl ContentStamp {
    fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        Self {
            size: metadata.len(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }
}

pub(crate) struct MemberStream {
    file: File,
    stamp: ContentStamp,
    buffer: [u8; CHUNK],
    available: usize,
    cursor: usize,
    number: u32,
    digits: usize,
    bad: bool,
    eof: bool,
    pending: Option<Record>,
}

pub(crate) struct ReadContext<'a> {
    pub(crate) root: &'a File,
    pub(crate) locator: &'a MemberLocator,
    pub(crate) budget: &'a mut CgroupWalkBudget,
    pub(crate) control: &'a CollectionControl,
    pub(crate) live_fds: usize,
}

impl MemberStream {
    pub(crate) fn new(file: File, stamp: ContentStamp) -> Self {
        Self {
            file,
            stamp,
            buffer: [0; CHUNK],
            available: 0,
            cursor: 0,
            number: 0,
            digits: 0,
            bad: false,
            eof: false,
            pending: None,
        }
    }

    fn finish_line(&mut self) -> Record {
        let result = if self.digits != 0 && !self.bad && self.number != 0 {
            Record::Pid(self.number)
        } else {
            Record::Malformed
        };
        self.number = 0;
        self.digits = 0;
        self.bad = false;
        result
    }

    pub(crate) fn peek(
        &mut self,
        context: &mut ReadContext<'_>,
    ) -> Result<Record, CollectionOutcome> {
        checkpoint(context.control)?;
        if let Some(record) = self.pending {
            return Ok(record);
        }
        loop {
            if self.cursor == self.available {
                if self.eof {
                    let record = if self.digits != 0 || self.bad {
                        self.finish_line()
                    } else {
                        Record::Eof
                    };
                    self.pending = Some(record);
                    return Ok(record);
                }
                context.budget.charge_work(context.control, 1)?;
                let metadata = self
                    .file
                    .metadata()
                    .map_err(|_| incomplete(CgroupIncomplete::UnreadableMembership))?;
                checkpoint(context.control)?;
                // Not a freshness proof. Detectable rewrites invalidate the
                // stream before new bytes can be stitched onto old parser state.
                if ContentStamp::from_metadata(&metadata) != self.stamp {
                    return Err(incomplete(CgroupIncomplete::ChangedMembership));
                }
                let len = context.budget.read_len(context.locator.key())?;
                // Sequential read retains the kernel's seq_file iterator. No
                // lseek/pread or reopened nonzero offset can replay its prefix.
                // SAFETY: file and fixed writable buffer are valid, len bounded.
                let amount = unsafe {
                    libc::read(self.file.as_raw_fd(), self.buffer.as_mut_ptr().cast(), len)
                };
                if amount < 0 {
                    let why = unreadable(&self.file);
                    checkpoint(context.control)?;
                    return Err(why);
                }
                self.available = amount as usize;
                self.cursor = 0;
                self.eof = amount == 0;
                context
                    .budget
                    .read_bytes(context.locator.key(), self.available);
                checkpoint(context.control)?;
                validate(
                    context.root,
                    context.locator,
                    context.budget,
                    context.control,
                    context.live_fds,
                )?;
                continue;
            }
            context.budget.charge_work(context.control, 1)?;
            let byte = self.buffer[self.cursor];
            self.cursor += 1;
            if byte == b'\n' {
                let record = self.finish_line();
                self.pending = Some(record);
                return Ok(record);
            }
            if byte.is_ascii_digit() {
                self.digits = self.digits.saturating_add(1);
                if let Some(next) = self
                    .number
                    .checked_mul(10)
                    .and_then(|value| value.checked_add(u32::from(byte - b'0')))
                {
                    self.number = next;
                } else {
                    self.bad = true;
                }
                if self.digits > 10 {
                    self.bad = true;
                }
            } else {
                self.bad = true;
            }
        }
    }

    pub(crate) fn accept(&mut self) {
        self.pending = None;
    }
}

/// Opens only paths relative to the retained root. NO_XDEV also refuses a bind
/// mount that would make an outside cgroup appear beneath this path. If the
/// kernel/security policy refuses constrained lookup, discovery fails closed.
pub(crate) fn open_relative(
    root: &File,
    relative: &Path,
    budget: &mut CgroupWalkBudget,
    control: &CollectionControl,
    live_fds: usize,
) -> Result<File, CollectionOutcome> {
    budget.charge_work(control, 1)?;
    budget.fds(live_fds + 1)?;
    let bytes = if relative.as_os_str().is_empty() {
        b".".as_slice()
    } else {
        relative.as_os_str().as_bytes()
    };
    let path =
        CString::new(bytes).map_err(|_| incomplete(CgroupIncomplete::UnreadableDirectory))?;
    // SAFETY: zero initializes every current/future field of this plain kernel
    // input structure; libc marks it non-exhaustive.
    let mut how = unsafe { std::mem::zeroed::<libc::open_how>() };
    how.flags = DIRECTORY_FLAGS;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
    // SAFETY: root is retained, path is NUL-terminated, and how is a complete
    // kernel input structure with the specified length.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            path.as_ptr(),
            &how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        // Only this answer says that it is gone. The root itself is never
        // looked up by a name, so of it this proves nothing.
        let removed = std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT)
            && !relative.as_os_str().is_empty();
        checkpoint(control)?;
        return Err(incomplete(if removed {
            CgroupIncomplete::RemovedDirectory
        } else {
            CgroupIncomplete::UnreadableDirectory
        }));
    }
    // SAFETY: a successful openat2 returned a new, owned descriptor.
    let directory = unsafe { File::from_raw_fd(fd as _) };
    checkpoint(control)?;
    Ok(directory)
}

pub(crate) fn locator(
    directory: &File,
    relative: std::path::PathBuf,
    budget: &mut CgroupWalkBudget,
    control: &CollectionControl,
) -> Result<MemberLocator, CollectionOutcome> {
    budget.charge_work(control, 1)?;
    let metadata = directory
        .metadata()
        .map_err(|_| incomplete(CgroupIncomplete::UnreadableDirectory))?;
    checkpoint(control)?;
    if !metadata.is_dir() {
        return Err(incomplete(CgroupIncomplete::UnreadableDirectory));
    }
    Ok(MemberLocator::from_parts(
        relative,
        metadata.dev(),
        metadata.ino(),
    ))
}

pub(crate) fn validate(
    root: &File,
    member: &MemberLocator,
    budget: &mut CgroupWalkBudget,
    control: &CollectionControl,
    live_fds: usize,
) -> Result<(), CollectionOutcome> {
    let directory =
        open_relative(root, member.relative(), budget, control, live_fds).map_err(|outcome| {
            if outcome == incomplete(CgroupIncomplete::UnreadableDirectory) {
                incomplete(CgroupIncomplete::ReplacedDirectory)
            } else {
                outcome
            }
        })?;
    budget.charge_work(control, 1)?;
    let metadata = directory
        .metadata()
        .map_err(|_| incomplete(CgroupIncomplete::ReplacedDirectory))?;
    checkpoint(control)?;
    // Another group has the name by now, so the known one is gone.
    if (metadata.dev(), metadata.ino()) != member.key() {
        return Err(incomplete(CgroupIncomplete::RemovedDirectory));
    }
    Ok(())
}

/// What to say of a group that could not be read because of `issue`: that it
/// was removed if this is proven, else the issue.
pub(crate) fn removed_or(
    issue: CollectionOutcome,
    root: &File,
    member: &MemberLocator,
    budget: &mut CgroupWalkBudget,
    control: &CollectionControl,
    live_fds: usize,
) -> CollectionOutcome {
    match validate(root, member, budget, control, live_fds) {
        Ok(()) => issue,
        Err(outcome) if outcome == incomplete(CgroupIncomplete::ReplacedDirectory) => issue,
        Err(outcome) => outcome,
    }
}

/// Whether an error of the member list proves that the group is on its way
/// out: a cgroup has the list from its first moment, and its removal takes the
/// list away some moments before the directory.
fn being_removed(error: &std::io::Error, on_cgroup2: bool) -> bool {
    on_cgroup2 && matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENODEV))
}

// `f_type` is signed on glibc and unsigned on musl.
#[allow(clippy::unnecessary_cast)]
fn on_cgroup2(file: &File) -> bool {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs fills the structure on success; the descriptor is owned.
    unsafe {
        libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) == 0
            && stat.assume_init().f_type as u64 == libc::CGROUP2_SUPER_MAGIC as u64
    }
}

/// What a failed open or read of a member list, of a file on `file`'s file
/// system, says. Asks for the last OS error first.
fn unreadable(file: &File) -> CollectionOutcome {
    let error = std::io::Error::last_os_error();
    incomplete(if being_removed(&error, on_cgroup2(file)) {
        CgroupIncomplete::RemovedDirectory
    } else {
        CgroupIncomplete::UnreadableMembership
    })
}

pub(crate) fn open_members(
    directory: &File,
    budget: &mut CgroupWalkBudget,
    control: &CollectionControl,
    live_fds: usize,
) -> Result<(File, ContentStamp), CollectionOutcome> {
    budget.charge_work(control, 1)?;
    budget.fds(live_fds + 1)?;
    let path = c"cgroup.procs";
    // SAFETY: open_how is a plain kernel input; initialize future fields too.
    let mut how = unsafe { std::mem::zeroed::<libc::open_how>() };
    how.flags = (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
    // SAFETY: the retained directory and terminated constant path are valid.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            directory.as_raw_fd(),
            path.as_ptr(),
            &how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        let why = unreadable(directory);
        checkpoint(control)?;
        return Err(why);
    }
    // SAFETY: successful openat2 returned a new owned descriptor.
    let file = unsafe { File::from_raw_fd(fd as _) };
    budget.charge_work(control, 1)?;
    let metadata = file
        .metadata()
        .map_err(|_| incomplete(CgroupIncomplete::UnreadableMembership))?;
    checkpoint(control)?;
    if !metadata.is_file() {
        return Err(incomplete(CgroupIncomplete::UnsupportedMembership));
    }
    let stamp = ContentStamp::from_metadata(&metadata);
    Ok((file, stamp))
}

#[cfg(test)]
mod tests {
    use super::super::limits::CgroupWalkLimits;
    use super::*;

    #[test]
    fn only_a_missing_list_on_the_cgroup_file_system_says_removed() {
        let error = std::io::Error::from_raw_os_error;
        for (code, removed) in [
            (libc::ENOENT, true),
            (libc::ENODEV, true),
            (libc::EACCES, false),
            (libc::EOPNOTSUPP, false),
            (libc::EMFILE, false),
        ] {
            assert_eq!(being_removed(&error(code), true), removed, "{code}");
            assert!(!being_removed(&error(code), false), "{code}");
        }
        let temp = tempfile::tempdir().expect("tempdir");
        assert!(!on_cgroup2(&File::open(temp.path()).expect("open")));
        if let Ok(root) = File::open("/sys/fs/cgroup/cgroup.controllers") {
            assert!(on_cgroup2(&root));
        }
    }

    /// The list of a group could not be read: was the group removed?
    #[test]
    fn a_list_that_cannot_be_read_is_of_a_removed_group_only_when_that_is_proven() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = File::open(temp.path()).expect("open root");
        let control = CollectionControl::new(None);
        let mut budget = CgroupWalkBudget::new(CgroupWalkLimits::default());
        let group = temp.path().join("group");
        std::fs::create_dir(&group).expect("mkdir");
        let member = locator(
            &File::open(&group).unwrap(),
            "group".into(),
            &mut budget,
            &control,
        )
        .expect("the group is there");
        let issue = incomplete(CgroupIncomplete::UnreadableMembership);
        let mut asked = || removed_or(issue, &root, &member, &mut budget, &control, 1);
        assert_eq!(asked(), issue, "it is there");
        std::fs::rename(&group, temp.path().join("kept")).expect("rename");
        let removed = incomplete(CgroupIncomplete::RemovedDirectory);
        assert_eq!(asked(), removed, "nothing has the name");
        std::fs::create_dir(&group).expect("mkdir");
        assert_eq!(asked(), removed, "another one has the name");
    }

    #[test]
    fn open_relative_refuses_symlink_components() {
        // RESOLVE_NO_SYMLINKS is pinned directly: a symlink below the
        // retained root is refused, never followed. Kills M27 (dropped
        // flag) with no race: the mutant opens the link target. The
        // control keeps the test honest — if constrained lookup itself
        // is unavailable, the suite REDs instead of passing vacuously.
        let temp = tempfile::tempdir().expect("tempdir");
        let target = temp.path().join("target");
        std::fs::create_dir(&target).expect("mkdir target");
        // Relative target: an absolute-target link would stay beneath
        // only by path content, and RESOLVE_BENEATH alone would refuse
        // it — the test would pass vacuously under the mutant. The
        // relative link resolves beneath, so only NO_SYMLINKS refuses.
        std::os::unix::fs::symlink("target", temp.path().join("link")).expect("symlink");
        let root = File::open(temp.path()).expect("open root");
        let control = CollectionControl::new(None);
        let mut budget = CgroupWalkBudget::new(CgroupWalkLimits::default());
        open_relative(&root, Path::new("target"), &mut budget, &control, 1)
            .expect("real directory opens");
        let refused = open_relative(&root, Path::new("link"), &mut budget, &control, 1);
        assert!(
            matches!(refused, Err(outcome) if outcome == incomplete(CgroupIncomplete::UnreadableDirectory)),
            "symlink must be refused, got {refused:?}"
        );
    }
}
