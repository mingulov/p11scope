//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! The numbers the kernel records for the file of a started program.
//!
//! A record holds `i_sb->s_dev` and `i_ino` of the executed file. On btrfs
//! `fstat` shows another device; on overlayfs the maps may name the layer's
//! file (before Linux 6.8) and `stat` may show another inode number. So the
//! numbers of a file are never read from `stat` alone: [`KernelExeId::of`]
//! asks the kernel how it renders this very file.

use crate::dev::KernelDev;
use crate::file::allowlist::OVERLAYFS_SUPER_MAGIC;
use crate::file::mount_key::mapping_file_key_in_mountinfo;
use crate::file::probe::{fd_fstatfs_type, kernel_maps_key_for};
use scopekit_heldfile::UnboundedProbeBudget;
use scopekit_procfs::maps::{Device, ObjectKey};
use std::os::unix::fs::MetadataExt as _;

/// The kernel's numbers of a program file. On overlayfs these are the
/// overlay's own, not those of the layer below.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelExeId {
    dev: KernelDev,
    ino: u64,
}

impl KernelExeId {
    /// The two words of the record of a started program.
    pub fn from_record(dev: u64, ino: u64) -> Self {
        Self {
            dev: KernelDev::from_word(dev),
            ino,
        }
    }

    /// The numbers the record of `file` holds. `file` is the one a process
    /// runs, opened through its `/proc/<pid>/exe`, or the caller refuses
    /// numbers that two files share. `mounts` reads the mount
    /// table of the namespace it was opened in, asked for only on overlayfs.
    /// `None` for what cannot be mapped: no regular file, an empty one.
    pub fn of<T: AsRef<str>>(
        file: &std::fs::File,
        mounts: impl FnOnce() -> Option<T>,
    ) -> Option<Self> {
        Self::of_opened(file, mounts, false)
    }

    /// [`Self::of`] for a file opened by its path. A path stands for the file
    /// only while it is its one name: an overlay that breaks a hard link on
    /// copy-up leaves two inodes with one number, and `stat` shows another
    /// for the changed one.
    pub fn of_path<T: AsRef<str>>(
        file: &std::fs::File,
        mounts: impl FnOnce() -> Option<T>,
    ) -> Option<Self> {
        Self::of_opened(file, mounts, true)
    }

    fn of_opened<T: AsRef<str>>(
        file: &std::fs::File,
        mounts: impl FnOnce() -> Option<T>,
        by_path: bool,
    ) -> Option<Self> {
        let meta = file.metadata().ok()?;
        if !meta.is_file() || meta.len() == 0 {
            return None;
        }
        let row = kernel_maps_key_for(file, &mut UnboundedProbeBudget)?;
        let overlay = OverlayFile::of(file, &meta, mounts);
        Some(Self::of_row(row, overlay, by_path))
    }

    /// Before Linux 6.8 the maps of an overlay file name the layer's file
    /// instead; from 6.8 the mapped pair is the kernel's and stands. The
    /// record's inode number is the one `fdinfo` gives, which `stat` need not
    /// show. The device is proven only where `fstat` gives the overlay's own
    /// (layers on one file system, or xino); layers in two btrfs subvolumes
    /// can still share a number there (docs/known-limitations.md).
    fn of_row(row: ObjectKey, overlay: Option<OverlayFile>, by_path: bool) -> Self {
        let mapped = Self {
            dev: KernelDev::of_pair(row.device),
            ino: row.inode,
        };
        let Some(file) = overlay else {
            return mapped;
        };
        let dev = KernelDev::of_pair(file.mount_dev);
        if mapped.dev == dev || file.stat_dev != file.mount_dev {
            return mapped;
        }
        match file.kernel_ino {
            Some(ino) if !by_path || (file.links == 1 && file.stat_ino == ino) => Self { dev, ino },
            _ => mapped,
        }
    }

    /// Whether the kernel recorded nothing: an old producer, or a failed read
    /// in the kernel. Such a pair names no file.
    pub fn is_absent(self) -> bool {
        self == Self::from_record(0, 0)
    }

    /// The device as `major:minor`, as reports show it.
    pub fn device(self) -> Device {
        self.dev.decode()
    }

    /// The inode number.
    pub const fn ino(self) -> u64 {
        self.ino
    }

    /// The two words as the record holds them.
    pub fn words(self) -> (u64, u64) {
        (self.dev.word(), self.ino)
    }
}

/// An opened overlay file: what `fstat` and `fdinfo` call it, and the device
/// of the mount it was opened through.
struct OverlayFile {
    stat_dev: Device,
    mount_dev: Device,
    stat_ino: u64,
    /// `i_ino`, the number the kernel's records hold.
    kernel_ino: Option<u64>,
    links: u64,
}

impl OverlayFile {
    fn of<T: AsRef<str>>(
        file: &std::fs::File,
        meta: &std::fs::Metadata,
        mounts: impl FnOnce() -> Option<T>,
    ) -> Option<Self> {
        if fd_fstatfs_type(file).ok()? != OVERLAYFS_SUPER_MAGIC {
            return None;
        }
        let mounts = mounts()?;
        let mount = mapping_file_key_in_mountinfo(file, mounts.as_ref()).ok()?;
        Some(Self {
            stat_dev: crate::dev::StatDev::from_word(meta.dev()).decode(),
            mount_dev: mount.row_key().device,
            stat_ino: meta.ino(),
            kernel_ino: fdinfo_ino(file),
            links: meta.nlink(),
        })
    }
}

/// The inode number the kernel holds for an open file (`i_ino`).
fn fdinfo_ino(file: &std::fs::File) -> Option<u64> {
    let fd = std::os::fd::AsRawFd::as_raw_fd(file);
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).ok()?;
    let line = info.lines().find_map(|line| line.strip_prefix("ino:"))?;
    line.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Before 6.8 the maps of an overlay file name the layer's file, while the
    /// kernel records the overlay's inode. The opened file proves that pair only
    /// where `fstat` gives the overlay's own device.
    #[test]
    fn an_overlay_file_is_named_by_the_pair_the_kernel_records_only_when_proven() {
        let anon = |minor| Device { major: 0, minor };
        let id = |minor| KernelExeId::from_record(KernelDev::of_pair(anon(minor)).word(), 149_700);
        let (kernel, mapped) = (id(42), id(22));
        let row = ObjectKey::from_row(0, 22, 149_700);
        let sole = |stat, mount| OverlayFile {
            stat_dev: anon(stat),
            mount_dev: anon(mount),
            stat_ino: 149_700,
            kernel_ino: Some(149_700),
            links: 1,
        };
        let own = || sole(42, 42);
        let pair = |file, by_path| KernelExeId::of_row(row, Some(file), by_path);

        assert_eq!(pair(own(), true), kernel);
        assert_eq!(pair(own(), false), kernel);
        // Another file of that number: on another overlay, on a plain file
        // system, and on a second layer of an overlay that cannot tell them apart.
        assert_ne!(pair(sole(51, 51), true), kernel);
        assert_eq!(KernelExeId::of_row(row, None, true), mapped);
        assert_eq!(pair(sole(44, 42), false), mapped);
        // No `ino:` line proves no number.
        let unread = OverlayFile {
            kernel_ino: None,
            ..own()
        };
        assert_eq!(pair(unread, false), mapped);
        // A path with a second name, or a changed hard link, may share its
        // number with another file; the process's own file is the kernel's.
        let linked = || OverlayFile { links: 2, ..own() };
        assert_eq!(pair(linked(), true), mapped);
        assert_eq!(pair(linked(), false), kernel);
        let broken = || OverlayFile {
            stat_ino: 149_701,
            ..own()
        };
        assert_eq!(pair(broken(), true), mapped);
        assert_eq!(pair(broken(), false), kernel);
        // From 6.8 the maps name the overlay's inode and stand, whatever `stat`
        // says of the file.
        let new_row = ObjectKey::from_row(0, 42, 149_700);
        for file in [broken(), sole(44, 42)] {
            assert_eq!(KernelExeId::of_row(new_row, Some(file), true), kernel);
        }
    }

    /// The program that runs this test has the numbers its own maps show, on
    /// btrfs too, where `fstat` shows another device.
    #[test]
    fn a_running_program_has_the_numbers_of_its_maps_row() {
        let file = std::fs::File::open("/proc/self/exe").unwrap();
        if fd_fstatfs_type(&file) == Ok(OVERLAYFS_SUPER_MAGIC) {
            return;
        }
        let program = std::fs::read_link("/proc/self/exe").unwrap();
        let maps = std::fs::read("/proc/self/maps").unwrap();
        let rows = scopekit_procfs::maps::parse_maps(&maps).unwrap();
        let named = |row: &&scopekit_procfs::maps::MapEntry| {
            use std::os::unix::ffi::OsStrExt as _;
            row.raw_path.as_deref() == Some(program.as_os_str().as_bytes())
        };
        let row = ObjectKey::of(rows.iter().find(named).expect("the program is mapped"));
        let id = KernelExeId::of(&file, || None::<&str>).unwrap();
        assert_eq!((id.device(), id.ino()), (row.device, row.inode));
        assert_eq!(KernelExeId::from_record(id.words().0, id.words().1), id);
        assert!(!id.is_absent());
    }

    #[test]
    fn what_cannot_be_mapped_has_no_numbers() {
        let none = || None::<&str>;
        let dir = std::fs::File::open("/").unwrap();
        assert_eq!(KernelExeId::of(&dir, none), None);
        let empty = tempfile_empty();
        assert_eq!(KernelExeId::of_path(&empty, none), None);
        assert!(KernelExeId::from_record(0, 0).is_absent());
        assert!(!KernelExeId::from_record(0, 7).is_absent());
    }

    fn tempfile_empty() -> std::fs::File {
        let path = std::env::temp_dir().join(format!("kernel-exe-empty-{}", std::process::id()));
        std::fs::write(&path, "").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        file
    }
}
