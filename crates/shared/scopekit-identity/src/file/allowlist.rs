//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! What is known about file systems, in one table: whether the numbers of
//! `fstat` name one file, and what a maps row shows. A file system that is
//! missing here proves nothing.

/// Overlayfs `f_type`: `ovl_statfs` reports the underlying
/// filesystem's numbers but overrides `f_type` with this magic, so it
/// answers "was this file reached *through* an overlay mount".
pub const OVERLAYFS_SUPER_MAGIC: u64 = 0x794c_7630;

/// Btrfs `f_type`: files reached directly (not through overlay) whose
/// mount-table device can differ from the maps-rendered device, like
/// the overlay split, so the same self-mapping proof applies.
pub const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;

/// Tmpfs `f_type`.
pub const TMPFS_SUPER_MAGIC: u64 = 0x0102_1994;

/// 9p `f_type`: the root file system of the test guests.
pub const NINE_P_MAGIC: u64 = 0x0102_1997;

/// Can two living files have the same `(device, inode)` from `fstat`?
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InodeNumbers {
    /// No: the pair is one file as long as somebody holds it open.
    Unique,
    /// Yes: a daemon or a server chooses the numbers, or they are folded.
    Repeat,
    /// The mount options decide.
    ByMount,
    /// Hardly: one path leads to one file at a time, but two files below the
    /// mount can show the same pair.
    ByLayer,
    /// The table does not name the file system.
    Unknown,
}

/// Does a file keep its number when the kernel has forgotten its inode?
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Number {
    /// Yes, or it is not known to change.
    Kept,
    /// No: it is made up in memory, so a changed number is no sign of another
    /// file.
    Renewed,
}

/// What a maps row shows for a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Row {
    /// The numbers of `fstat`, and they are one file.
    IsTheFile,
    /// The numbers of `fstat`, but they can repeat.
    ShowsFstat,
    /// Other numbers, or it is not known.
    Other,
}

/// - ext2/3/4: the number is the inode's slot in the on-disk inode table. A
///   slot is freed only when the last reference to the inode (a mapping holds
///   one) is dropped, so a mapped file's number is not used again.
/// - XFS: the number encodes the inode's place on the disk, also with
///   `inode32`; freed only as for ext4.
/// - squashfs, EROFS: read-only, the numbers are fixed in the image.
/// - f2fs, NTFS: the number of the on-disk node or record, freed as for ext4.
/// - vfat, exFAT: made up in memory, but never one that a living file has.
/// - FAT, exFAT, FUSE and SMB (when the client numbers files itself) give a
///   file another number once the kernel has forgotten it.
/// - ZFS: the object number, one device for each dataset.
/// - btrfs: unique under the device of the subvolume, which `fstat` shows and
///   a maps row does not (one device for all subvolumes there). A deleted
///   subvolume has device 0, which says nothing.
/// - overlayfs: the layers are told apart by their superblock only, so the
///   files of two btrfs subvolumes below can share a pair, and a file keeps its
///   pair when a change copies it to the upper layer. Two mounts show one file
///   below them under different numbers, and a row before Linux 6.8 shows the
///   file below.
/// - tmpfs: a 32-bit counter that wraps, unless mounted with `inode64`.
///
/// Missing on purpose: bcachefs, where the files of two snapshots share device
/// and number.
///
/// The device half: a compared file is held open, and that keeps its superblock
/// alive, so its device cannot be given to another one meanwhile.
const FILE_SYSTEMS: &[(u64, &str, InodeNumbers, Row, Number)] = {
    use InodeNumbers::{ByLayer, ByMount, Repeat, Unique};
    use Number::{Kept, Renewed};
    use Row::{IsTheFile, Other, ShowsFstat};
    &[
        (0xef53, "ext2/ext3/ext4", Unique, IsTheFile, Kept),
        (0x5846_5342, "xfs", Unique, IsTheFile, Kept),
        (0x7371_7368, "squashfs", Unique, IsTheFile, Kept),
        (0xe0f5_e1e2, "erofs", Unique, IsTheFile, Kept),
        (TMPFS_SUPER_MAGIC, "tmpfs", ByMount, ShowsFstat, Kept),
        (BTRFS_SUPER_MAGIC, "btrfs", Unique, Other, Kept),
        (OVERLAYFS_SUPER_MAGIC, "overlay", ByLayer, Other, Kept),
        (0xf2f5_2010, "f2fs", Unique, Other, Kept),
        (0x2fc1_2fc1, "zfs", Unique, Other, Kept),
        (0x4d44, "vfat", Unique, Other, Renewed),
        (0x2011_bab0, "exfat", Unique, Other, Renewed),
        (0x7366_746e, "ntfs3", Unique, Other, Kept),
        (0x6573_5546, "fuse", Repeat, Other, Renewed),
        (0x6969, "nfs", Repeat, Other, Kept),
        (0x517b, "smb", Repeat, Other, Kept),
        (0xff53_4d42, "cifs", Repeat, Other, Renewed),
        (0xfe53_4d42, "smb2", Repeat, Other, Renewed),
        (NINE_P_MAGIC, "9p", Repeat, Other, Kept),
        (0x00c3_6400, "ceph", Repeat, Other, Kept),
        (0x5346_414f, "afs", Repeat, Other, Kept),
        (0x7375_7245, "coda", Repeat, Other, Kept),
    ]
};

fn known(fs_magic: u64) -> Option<(&'static str, InodeNumbers, Row, Number)> {
    FILE_SYSTEMS
        .iter()
        .find(|(magic, ..)| *magic == fs_magic)
        .map(|&(_, name, numbers, row, number)| (name, numbers, row, number))
}

/// What is known about the inode numbers of the file system with this magic.
pub fn inode_numbers(fs_magic: u64) -> InodeNumbers {
    known(fs_magic).map_or(InodeNumbers::Unknown, |(_, numbers, ..)| numbers)
}

/// The name of the file system if its inode numbers always can repeat.
pub fn repeating_file_system(fs_magic: u64) -> Option<&'static str> {
    known(fs_magic)
        .filter(|(_, numbers, ..)| *numbers == InodeNumbers::Repeat)
        .map(|(name, ..)| name)
}

/// Whether a file there can show another number after the kernel forgot it.
pub fn renumbers(fs_magic: u64) -> bool {
    known(fs_magic).is_some_and(|(.., number)| number == Number::Renewed)
}

/// Whether a maps key on this file system is one file. Everywhere else each
/// range is proved through a held descriptor.
pub fn maps_key_is_identity(fs_magic: u64) -> bool {
    known(fs_magic).is_some_and(|(_, _, row, _)| row == Row::IsTheFile)
}

/// Whether a maps row shows the numbers `fstat` gives for the same file. There
/// a row with other numbers is another file, and the kernel need not be asked.
pub fn row_shows_fstat_numbers(fs_magic: u64) -> bool {
    known(fs_magic).is_some_and(|(_, _, row, _)| row != Row::Other)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_allowlist_is_exactly_the_four() {
        let named = FILE_SYSTEMS
            .iter()
            .filter(|(_, _, _, row, _)| *row == Row::IsTheFile);
        assert_eq!(named.count(), 4);
        for magic in [0xef53, 0x5846_5342, 0x7371_7368, 0xe0f5_e1e2] {
            assert!(maps_key_is_identity(magic), "{magic:#x}");
        }
    }

    #[test]
    fn rows_show_fstat_numbers_only_where_that_is_known() {
        for magic in [0xef53, 0x5846_5342, TMPFS_SUPER_MAGIC] {
            assert!(row_shows_fstat_numbers(magic), "{magic:#x}");
        }
        // The last one is bcachefs, which this table does not know.
        for magic in [BTRFS_SUPER_MAGIC, OVERLAYFS_SUPER_MAGIC, 0xca45_1a4e] {
            assert!(!row_shows_fstat_numbers(magic), "{magic:#x}");
        }
    }

    /// Where inode numbers change, another number proves nothing and the
    /// retention of the event log goes on deleting.
    #[test]
    fn only_these_file_systems_renew_their_numbers() {
        for magic in [0x4d44, 0x2011_bab0, 0x6573_5546, 0xff53_4d42, 0xfe53_4d42] {
            assert!(renumbers(magic), "{magic:#x}");
        }
        for magic in [0xef53, TMPFS_SUPER_MAGIC, 0xca45_1a4e] {
            assert!(!renumbers(magic), "{magic:#x}");
        }
    }

    #[test]
    fn tmpfs_btrfs_and_overlayfs_always_prove_per_range() {
        for magic in [TMPFS_SUPER_MAGIC, BTRFS_SUPER_MAGIC, OVERLAYFS_SUPER_MAGIC] {
            assert!(!maps_key_is_identity(magic), "{magic:#x}");
        }
    }
}
