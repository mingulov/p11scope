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
/// the 6.8 overlay change). Ports the `FileIdentity::{of,from_metadata}`
/// constructors. Never compare with [`KernelFileId`] or [`MapsFileKey`].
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
    pub fn from_word(dev: u64, ino: u64) -> Self {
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
