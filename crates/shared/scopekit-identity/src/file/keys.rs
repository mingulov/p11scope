//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Typed file keys: [`StatFileId`], [`KernelFileId`], [`MapsFileKey`].
//!
//! Ports the three in-app `(device, inode)` shapes — the fstat
//! `FileIdentity` structs
//! (`src/discovery/identity/file_proofs_keys.rs`, `src/output.rs`,
//! `src/run/launch_exec.rs`), the kernel-word BPF keys
//! (`MemberFileKey`, `InstanceFileKey`), and the maps-rendered
//! `ObjectKey` — as three types with no equality across them. Each
//! bundles its domain's device type from [`crate::dev`] with an inode
//! number. See `CALLERS.md` for the per-copy difference log.
//!
//! The btrfs trap as a type error: the same numbers in two domains
//! must not compare. There is no `PartialEq` across domains, so each
//! of these fails to compile with a type mismatch (E0308):
//!
//! ```compile_fail,E0308
//! use scopekit_identity::file::keys::{KernelFileId, StatFileId};
//! let stat = StatFileId::from_word(37, 9);
//! let kernel = KernelFileId::from_word(37, 9);
//! let _ = stat == kernel;
//! ```
//!
//! ```compile_fail,E0308
//! use scopekit_identity::file::keys::{MapsFileKey, StatFileId};
//! let stat = StatFileId::from_word(37, 9);
//! let maps = MapsFileKey::from_row(0, 37, 9);
//! let _ = stat == maps;
//! ```
//!
//! ```compile_fail,E0308
//! use scopekit_identity::file::keys::{KernelFileId, MapsFileKey};
//! let kernel = KernelFileId::from_word(37, 9);
//! let maps = MapsFileKey::from_row(0, 37, 9);
//! let _ = kernel == maps;
//! ```

use crate::dev::{KernelDev, MapsDev, StatDev};
use std::os::unix::fs::MetadataExt as _;

/// A file's fstat identity: the userspace `st_dev` word plus inode.
///
/// From `fstat`/`statx` (`metadata.dev()`, `metadata.ino()`), and from
/// `map_files` stats (which render the same domain on both sides of
/// the 6.8 overlay change). Never compare with [`KernelFileId`] or
/// [`MapsFileKey`].
///
/// The identity of the file the kernel installed in one mapping (the VMA's
/// `vm_file`), read by following `/proc/<pid>/map_files/<start>-<end>`:
/// `(st_dev, st_ino)` of exactly that file.
///
/// Which identity each side of a C1b comparison uses, and why — this is
/// the fourth time this project has had to get it right:
///
/// - A maps key `(device, inode)` is NOT one file. Maps renders
///   `i_sb->s_dev`: on btrfs one device for every subvolume, while inode
///   numbers repeat across subvolumes (observed here: two unrelated files
///   both rendered `00:23 45598`).
/// - `fstat` of an opened fd is NOT comparable with maps either (1786658:
///   btrfs `st_dev` is the subvolume's anonymous device, 0:37, never the
///   maps device). And since 4.19 (stacked file operations) overlayfs
///   `mmap` installs the BACKING file in the VMA (in v6.6 `ovl_mmap`
///   calls `vma_set_file(vma, realfile)` directly; the
///   `backing_file_mmap` step appears only in v6.8 `fs/backing-file.c`);
///   what changed around 6.8 is only what procfs renders for maps
///   lines. Before, maps shows the backing file itself (observed on
///   6.1 and 6.6, 5498046); from then on it renders the user-visible
///   overlay file (`file_user_inode` in `show_map_vma`; read in the
///   6.17 source). `map_files` stat is the overlay identity on BOTH
///   sides of 6.8, never the backing file: probed on 6.6.157 and
///   7.0.14 (upper-only, lower-layer and second-mount files,
///   xino=off), the `map_files` stat always equals `fstat` of the
///   same path — when the layers are on different filesystems, with
///   xino=off both even share the layer's pseudo `st_dev` (upper
///   `(49, *)`, lower `(50, *)` while the mount itself is `0:48` on
///   6.6), never the backing device maps shows pre-6.8.
/// - So both sides compare like-for-like by construction: the candidate
///   side stats the target's `map_files` range; the pinned side mmaps
///   the held fd itself (one private read-only page, like
///   `KernelSelfMappingProbe`) and stats `/proc/self/map_files` for
///   that mapping. That the `map_files` stat equals `fstat` of the
///   same path is observed (probed on both sides of 6.8) but not
///   relied on. The same kernel path installs both VMAs and the same
///   procfs code renders both
///   (overlay or not, before or after 6.8), so equal identities are the
///   same kernel file: on btrfs the subvolume's `(anon dev, ino)`, unique;
///   on overlay both render this mount's view of the file, which is also
///   why a second mount of the same lower file compares unequal (probed
///   `(66, 11)` vs `(68, 11)` on 6.6).
/// - Following a `map_files` link needs `CAP_SYS_ADMIN` or
///   `CAP_CHECKPOINT_RESTORE` in the initial user namespace (`EPERM`
///   otherwise), for `/proc/self` too. Without it nothing is proven and
///   C1b fails closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StatFileId {
    /// The fstat device word.
    pub dev: StatDev,
    /// The inode number.
    pub ino: u64,
}

impl StatFileId {
    /// Build from opened-file metadata: `(st_dev, st_ino)`.
    ///
    /// Ports `FileIdentity::of`
    /// (`src/discovery/identity/file_proofs_keys.rs`) and
    /// `FileIdentity::from_metadata` (`src/output.rs`) exactly: both
    /// read `metadata.dev()` and `metadata.ino()`. The only difference
    /// between the two copies is the field names (`dev`/`ino` vs
    /// `device`/`inode`); this constructor is that shape with the word
    /// wrapped in [`StatDev`].
    pub fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        Self {
            dev: StatDev::from_word(metadata.dev()),
            ino: metadata.ino(),
        }
    }

    /// Build from a raw `stat` buffer: `(st_dev, st_ino)`.
    ///
    /// Ports the `MapFilesDir::identity` construction
    /// (`src/discovery/identity/file_proofs_keys.rs`), which reads
    /// `stat.st_dev` and `stat.st_ino` from its `fstatat` buffer instead
    /// of going through [`std::fs::Metadata`].
    pub fn from_stat(stat: &libc::stat) -> Self {
        Self {
            dev: StatDev::from_word(stat.st_dev),
            ino: stat.st_ino,
        }
    }

    /// Build from a raw `st_dev` word and inode number.
    ///
    /// The word-constructor for recorded corpora and for call sites
    /// that already hold the word (never a maps or kernel word: wrap
    /// those in [`KernelDev`] and build a [`KernelFileId`] instead).
    pub const fn from_word(dev: u64, ino: u64) -> Self {
        Self {
            dev: StatDev::from_word(dev),
            ino,
        }
    }
}

/// A file's kernel identity: the raw kernel `dev_t` word plus inode.
///
/// From BPF records (`InstanceFileKey`, `MemberFileKey`) and
/// kernel-side identity. Ports those carriers with the word wrapped
/// in [`KernelDev`]. The `repr(C)` BPF layouts stay in `ebpf-common`
/// (BPF ABI, never moved); this is the host-side proof type, built at
/// the record boundary. Never compare with [`StatFileId`] or
/// [`MapsFileKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelFileId {
    /// The kernel device word.
    pub dev: KernelDev,
    /// The inode number.
    pub ino: u64,
}

impl KernelFileId {
    /// Build from a kernel-recorded device word and inode number.
    ///
    /// Ports the `InstanceFileKey`/`MemberFileKey` carrier shape
    /// (`crates/ebpf-common/src/lib.rs`): `{ dev, ino }` with the word
    /// wrapped in [`KernelDev`].
    pub fn from_word(dev: u64, ino: u64) -> Self {
        Self {
            dev: KernelDev::from_word(dev),
            ino,
        }
    }
}

/// A file's maps-rendered key: the `(major, minor)` pair plus inode.
///
/// From a `/proc/<pid>/maps` row (`ObjectKey`) or a mount-resolved
/// mapping key. Identifies a mapping, never a physical file: only the
/// [`crate::file::mapped`] bridge turns one into an identity proof.
/// Never compare with [`StatFileId`] or [`KernelFileId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MapsFileKey {
    /// The rendered device pair.
    pub dev: MapsDev,
    /// The inode number.
    pub ino: u64,
}

impl MapsFileKey {
    /// Build from a maps row's rendered pair and inode number.
    ///
    /// Ports the `ObjectKey { device, inode }` construction
    /// (`crates/shared/scopekit-procfs/src/maps.rs`): the pair is carried as
    /// [`MapsDev`] with the in-tree `u64` range.
    pub fn from_row(major: u64, minor: u64, ino: u64) -> Self {
        Self {
            dev: MapsDev { major, minor },
            ino,
        }
    }

    /// Build from a userspace `st_dev` word and inode number.
    ///
    /// Ports the fstat-derived key construction shared by
    /// `restated_fd_key` (`src/discovery/scan/acquire.rs`) and the derived leg
    /// of `learned_retry_maps_key` (`src/discovery/identity/file_proofs_open.rs`):
    /// decode the word with [`StatDev::decode`] (never
    /// [`KernelDev::decode`](crate::dev::KernelDev::decode)) and bundle
    /// the pair with the inode. Exact on ordinary filesystems; on
    /// btrfs the pair names the subvolume device, not the mapped
    /// device, so callers treat it as a routing hint (safe miss) or
    /// re-prove through the mount table (module `mount`).
    pub fn from_stat(dev: StatDev, ino: u64) -> Self {
        Self {
            dev: dev.decode(),
            ino,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_key_round_trips_through_its_word() {
        let key = StatFileId::from_word(37, 9);
        assert_eq!((key.dev.word(), key.ino), (37, 9));
    }

    #[test]
    fn kernel_key_round_trips_through_its_word() {
        let key = KernelFileId::from_word((8 << 20) | 1, 42);
        assert_eq!((key.dev.word(), key.ino), ((8 << 20) | 1, 42));
    }

    #[test]
    fn maps_key_round_trips_through_its_row() {
        let key = MapsFileKey::from_row(8, 1, 42);
        assert_eq!((key.dev.major, key.dev.minor, key.ino), (8, 1, 42));
    }

    #[test]
    fn same_domain_keys_compare_by_value() {
        // Positive half: equality holds within each domain (the
        // negative half — no cross-domain `PartialEq` — is pinned by
        // the module's `compile_fail` doctests).
        assert_eq!(StatFileId::from_word(37, 9), StatFileId::from_word(37, 9));
        assert_ne!(StatFileId::from_word(37, 9), StatFileId::from_word(37, 10));
        assert_eq!(
            KernelFileId::from_word(37, 9),
            KernelFileId::from_word(37, 9)
        );
        assert_eq!(
            MapsFileKey::from_row(0, 37, 9),
            MapsFileKey::from_row(0, 37, 9)
        );
    }
}
