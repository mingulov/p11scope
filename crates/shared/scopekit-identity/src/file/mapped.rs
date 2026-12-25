//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! A held fd's self-mapped `vm_file` and the maps-key bridge.
//!
//! Ports `MappedFile` (`may_retain`, `is_overlay_or_unproven`,
//! `key_is_identity`) and `check_same_scanned_file`
//! (`src/discovery/identity/file_proofs_keys.rs`): the identity plus filesystem magic
//! of the same `map_files` entry, and the proof that a maps key names
//! this file (the `makedev` bridge via
//! [`StatDev::of_pair`], visibly gated on
//! the [`allowlist`](crate::file::allowlist)).

use crate::dev::StatDev;
use crate::file::allowlist::{
    BTRFS_SUPER_MAGIC, KEY_IS_IDENTITY_FILESYSTEMS, OVERLAYFS_SUPER_MAGIC, maps_key_is_identity,
};
use crate::file::keys::StatFileId;
use scopekit_procfs::maps::ObjectKey;

/// A held fd's self-mapped `vm_file`: its identity and the filesystem
/// magic of the same `map_files` entry (`statfs`, `None` if unreadable).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappedFile {
    /// The `vm_file` identity (like-for-like with every range's
    /// `map_files` stat).
    pub identity: StatFileId,
    /// The entry's filesystem magic, `None` when `statfs` failed.
    pub fs_magic: Option<u64>,
}

impl MappedFile {
    /// These filesystems preserve the mapping behind a held, unchanged
    /// file. Btrfs is included here because fstat-to-fstat includes the
    /// subvolume device; it still requires every target range's
    /// map_files proof below. Overlay backing switches, wrapping
    /// (`inode32`) tmpfs inode numbers and unknown filesystems keep the
    /// ordinary fresh self-mapping probe; a caller that can prove a
    /// tmpfs mount's inode numbers unique may retain there too.
    pub fn may_retain(&self) -> bool {
        self.fs_magic.is_some_and(|magic| {
            magic == BTRFS_SUPER_MAGIC
                || KEY_IS_IDENTITY_FILESYSTEMS
                    .iter()
                    .any(|(allowed, _)| *allowed == magic)
        })
    }

    /// Whether userspace identity cannot prove this file: it sits on
    /// overlayfs, where a stale lower mapping keeps the fresh upper
    /// `(dev, ino)` across a copy-up, or its filesystem is unproven
    /// (`statfs` unreadable — fail closed). Such keys need the kernel
    /// proof; the sweep never falls back to userspace identity for them.
    pub fn is_overlay_or_unproven(&self) -> bool {
        self.fs_magic
            .is_none_or(|magic| magic == OVERLAYFS_SUPER_MAGIC)
    }

    /// Whether the maps key `key` is this file's identity, so a range
    /// rendered under it in any process is this file: the identity
    /// equals `(makedev(key.device), key.inode)` AND the filesystem is
    /// on [`KEY_IS_IDENTITY_FILESYSTEMS`]. Either failing keeps the
    /// per-range `map_files` proof.
    ///
    /// The `makedev` direction runs through
    /// [`StatDev::of_pair`]: a pair too
    /// wide for `u32` refuses here (major checked first), exactly as
    /// the in-tree narrowing arms do.
    pub fn key_is_identity(&self, key: ObjectKey) -> bool {
        let Ok(dev) = StatDev::of_pair(key.device) else {
            return false;
        };
        self.identity
            == (StatFileId {
                dev,
                ino: key.inode,
            })
            && self.fs_magic.is_some_and(maps_key_is_identity)
    }
}

/// The pin reopens the scanned object by path, and on btrfs a path
/// swapped between the scan and the pin to another subvolume's file
/// with the same inode number keeps the maps key. When both `vm_file`
/// identities were readable they must be equal; an unreadable pin side
/// keeps the key check as the proof, exactly as before.
pub fn check_same_scanned_file(
    scanned: StatFileId,
    pinned: Result<StatFileId, String>,
) -> Result<(), String> {
    match pinned {
        Ok(pinned) if pinned != scanned => Err(format!(
            "identity_mismatch: the pinned file (st_dev {} st_ino {}) is not the file the scan \
             read (st_dev {} st_ino {})",
            pinned.dev.word(),
            pinned.ino,
            scanned.dev.word(),
            scanned.ino
        )),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mapped(dev: u64, ino: u64, magic: Option<u64>) -> MappedFile {
        MappedFile {
            identity: StatFileId::from_word(dev, ino),
            fs_magic: magic,
        }
    }

    #[test]
    fn retainable_filesystems_keep_the_probe() {
        assert!(mapped(37, 9, Some(BTRFS_SUPER_MAGIC)).may_retain());
        assert!(mapped(37, 9, Some(0xef53)).may_retain());
        assert!(!mapped(37, 9, Some(OVERLAYFS_SUPER_MAGIC)).may_retain());
        assert!(!mapped(37, 9, Some(0x0102_1994)).may_retain());
        assert!(!mapped(37, 9, None).may_retain());
    }

    #[test]
    fn overlay_and_unproven_need_the_kernel_proof() {
        assert!(mapped(37, 9, Some(OVERLAYFS_SUPER_MAGIC)).is_overlay_or_unproven());
        assert!(mapped(37, 9, None).is_overlay_or_unproven());
        assert!(!mapped(37, 9, Some(0xef53)).is_overlay_or_unproven());
        assert!(!mapped(37, 9, Some(BTRFS_SUPER_MAGIC)).is_overlay_or_unproven());
    }

    #[test]
    fn a_wide_pair_never_bridges() {
        let held = mapped(libc::makedev(8, 1), 42, Some(0xef53));
        assert!(!held.key_is_identity(ObjectKey::from_row(1 << 32, 1, 42)));
        assert!(!held.key_is_identity(ObjectKey::from_row(8, 1 << 32, 42)));
        assert!(!held.key_is_identity(ObjectKey::from_row(u64::MAX, u64::MAX, 42)));
    }
}
