//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! The filesystem allowlist on which a maps key is one file.
//!
//! Ports `KEY_IS_IDENTITY_FILESYSTEMS`
//! (`src/discovery/identity/file_proofs_keys.rs`): ext2/3/4, XFS, squashfs and EROFS —
//! the filesystems where one superblock renders one device in maps and
//! `stat` alike and no two simultaneously live inodes share a number.
//! Everything else (tmpfs, btrfs, overlayfs, bcachefs, FUSE, network
//! filesystems) always proves per range through a held fd.
//!
//! This module also owns the two filesystem magics the file proofs
//! compare: [`OVERLAYFS_SUPER_MAGIC`] and [`BTRFS_SUPER_MAGIC`],
//! consolidated from `p11scope_manifest::identity` (the manifest copies
//! stay until the 0.8.3 repoint deletes the generic files; a
//! differential test asserts the values agree with the live manifest
//! constants, so the consolidation cannot drift).

/// Overlayfs `f_type`: `ovl_statfs` reports the underlying
/// filesystem's numbers but overrides `f_type` with this magic, so it
/// answers "was this file reached *through* an overlay mount".
pub const OVERLAYFS_SUPER_MAGIC: u64 = 0x794c_7630;

/// Btrfs `f_type`: files reached directly (not through overlay) whose
/// mount-table device can differ from the maps-rendered device, like
/// the overlay split, so the same self-mapping proof applies.
pub const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;

/// Tmpfs `f_type`: absent from [`KEY_IS_IDENTITY_FILESYSTEMS`] (wrapping
/// 32-bit inode numbers without `inode64`), while its maps rows do show the
/// numbers of `fstat` ([`row_shows_fstat_numbers`]).
pub const TMPFS_SUPER_MAGIC: u64 = 0x0102_1994;

/// Filesystems on which a maps key is one file: one superblock renders
/// one device in maps and `stat` alike, and no two simultaneously live
/// inodes of the superblock share an inode number. A positive
/// allowlist; the question for each entry is "can two live inodes in
/// one superblock share a number?":
///
/// - ext2/3/4: the number is the inode's slot in the on-disk inode
///   table. A slot is freed only when the last reference to the inode
///   (a mapping holds one) is dropped, so a mapped file's number is not
///   reused.
/// - XFS: the number encodes the inode's on-disk location (AG, block,
///   offset), also with `inode32`; freed only as for ext4.
/// - squashfs: read-only; numbers are fixed in the image by mksquashfs.
/// - EROFS: read-only; the number is the on-disk nid (on 64-bit `ino_t`
///   it is not folded; this project is x86-64-first).
///
/// Absent, so always proving per range: tmpfs (without `inode64`, the
/// default, numbers come from a wrapping 32-bit counter — global
/// `get_next_ino` before 5.9, per superblock after — so after ~4G
/// allocations a new file can take a live file's number), btrfs (one
/// maps device for every subvolume), overlayfs as rendered from 6.8
/// on, bcachefs, FUSE and network filesystems.
///
/// The device half: a matched key is checked against an object whose
/// fd this pass holds, and the held fd keeps its superblock alive, so
/// its device (a block device, or an anonymous one) cannot be released
/// and reused by another superblock meanwhile; at any instant one live
/// superblock owns a device.
pub const KEY_IS_IDENTITY_FILESYSTEMS: &[(u64, &str)] = &[
    (0xef53, "ext2/ext3/ext4"),
    (0x5846_5342, "xfs"),
    (0x7371_7368, "squashfs"),
    (0xe0f5_e1e2, "erofs"),
];

/// Whether a maps key on a filesystem with magic `fs_magic` is one
/// file: the [`KEY_IS_IDENTITY_FILESYSTEMS`] gate as a named function.
/// Additive (the in-tree gate is inline in `key_is_identity` and
/// `may_retain`): the bridge calls this so the gate stays visibly
/// separate from the `makedev` direction.
pub fn maps_key_is_identity(fs_magic: u64) -> bool {
    KEY_IS_IDENTITY_FILESYSTEMS
        .iter()
        .any(|(allowed, _)| *allowed == fs_magic)
}

/// Whether a maps row shows the numbers `fstat` gives for the same file:
/// ext2/3/4, XFS, squashfs, EROFS and tmpfs. There a row with other numbers
/// is another file, and the kernel need not be asked. Btrfs and overlayfs
/// show others; what a file system not named here does is not known.
pub fn row_shows_fstat_numbers(fs_magic: u64) -> bool {
    fs_magic == TMPFS_SUPER_MAGIC || maps_key_is_identity(fs_magic)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_allowlist_is_exactly_the_four() {
        assert_eq!(KEY_IS_IDENTITY_FILESYSTEMS.len(), 4);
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

    #[test]
    fn tmpfs_btrfs_and_overlayfs_always_prove_per_range() {
        for magic in [TMPFS_SUPER_MAGIC, BTRFS_SUPER_MAGIC, OVERLAYFS_SUPER_MAGIC] {
            assert!(!maps_key_is_identity(magic), "{magic:#x}");
        }
    }
}
