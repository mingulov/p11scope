//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! Typed file keys: [`StatFileId`] and [`KernelFileId`], beside the
//! key of a maps row ([`ObjectKey`], owned by the maps parser).
//!
//! Ports the three in-app `(device, inode)` shapes — the fstat
//! `FileIdentity` structs
//! (`src/discovery/identity/file_proofs_keys.rs`, `src/output.rs`,
//! `src/run/launch_exec.rs`), the kernel-word BPF keys
//! (`MemberFileKey`, `InstanceFileKey`), and the maps-rendered
//! `ObjectKey` — as three types with no equality across them.
//!
//! The btrfs trap as a type error: the same numbers in two domains
//! must not compare. There is no `PartialEq` across domains, so each
//! of these fails to compile with a type mismatch (E0308):
//!
//! ```compile_fail,E0308
//! use scopekit_identity::file::keys::{KernelFileId, StatFileId};
//! let stat = StatFileId::from_word(37, 9, None);
//! let kernel = KernelFileId::from_word(37, 9);
//! let _ = stat == kernel;
//! ```
//!
//! ```compile_fail,E0308
//! use scopekit_identity::file::keys::StatFileId;
//! use scopekit_procfs::maps::ObjectKey;
//! let stat = StatFileId::from_word(37, 9, None);
//! let maps = ObjectKey::from_row(0, 37, 9);
//! let _ = stat == maps;
//! ```
//!
//! ```compile_fail,E0308
//! use scopekit_identity::file::keys::KernelFileId;
//! use scopekit_procfs::maps::ObjectKey;
//! let kernel = KernelFileId::from_word(37, 9);
//! let maps = ObjectKey::from_row(0, 37, 9);
//! let _ = kernel == maps;
//! ```
//!
//! No identity without a named birth: the word constructor takes the
//! birth, so a forgotten one fails to compile (E0061):
//!
//! ```compile_fail,E0061
//! use scopekit_identity::file::keys::StatFileId;
//! let _ = StatFileId::from_word(37, 9);
//! ```

use crate::dev::{KernelDev, StatDev};
#[cfg(doc)]
use scopekit_procfs::maps::ObjectKey;
use std::os::unix::fs::MetadataExt as _;

/// A file's fstat identity: the userspace `st_dev` word plus inode,
/// plus the birth the filesystem gave the file at creation.
///
/// From `fstat`/`statx` (`metadata.dev()`, `metadata.ino()`), and from
/// `map_files` stats (which render the same domain on both sides of
/// the 6.8 overlay change). Never compare with [`KernelFileId`] or
/// [`ObjectKey`].
///
/// The birth tells a file from a successor under reused numbers: ext4
/// and xfs give a deleted file's numbers to the next new file at once,
/// so a remembered answer about the old one must not count for the new
/// one. It is read from the same [`std::fs::Metadata`] as the numbers
/// (one stat call; a write never changes it), so no caller holds the
/// one without the other. Equality, order and hash include it.
///
/// What an unknown birth means, decided here once: a filesystem
/// without a birth time reads as today (two unknown births with equal
/// numbers are equal). A known birth never equals an unknown one:
/// without a second proof nothing is "equal to every file"; the miss
/// re-proves instead, which is the safe direction. The only way to
/// make one without reading is [`StatFileId::from_word`], which names
/// the birth explicitly, and [`StatFileId::from_stat`], whose buffer
/// carries none.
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
    /// When the filesystem made the file, `None` where it tells none.
    /// Private: outside this module nothing pairs numbers with a birth.
    born: Option<std::time::SystemTime>,
}

impl StatFileId {
    /// Build from opened-file metadata: `(st_dev, st_ino)` and the birth
    /// from the same reading.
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
            born: metadata.created().ok(),
        }
    }

    /// Build from a raw `stat` buffer: `(st_dev, st_ino)`.
    ///
    /// Ports the `MapFilesDir::identity` construction
    /// (`src/discovery/identity/file_proofs_keys.rs`), which reads
    /// `stat.st_dev` and `stat.st_ino` from its `fstatat` buffer instead
    /// of going through [`std::fs::Metadata`]. A `stat` buffer carries
    /// no birth, so the birth is unknown, named here once.
    pub fn from_stat(stat: &libc::stat) -> Self {
        Self {
            dev: StatDev::from_word(stat.st_dev),
            ino: stat.st_ino,
            born: None,
        }
    }

    /// Build from a raw `st_dev` word, inode number and birth.
    ///
    /// The word-constructor for recorded corpora and for call sites
    /// that already hold the word (never a maps or kernel word: wrap
    /// those in [`KernelDev`] and build a [`KernelFileId`] instead).
    /// The birth is named explicitly: pass what the recording says, or
    /// `None` where the source has none — a filesystem without birth
    /// time then reads as today.
    pub const fn from_word(dev: u64, ino: u64, born: Option<std::time::SystemTime>) -> Self {
        Self {
            dev: StatDev::from_word(dev),
            ino,
            born,
        }
    }

    /// Build from a raw [`Statx`] buffer: device, inode and birth.
    ///
    /// The numbers and the birth of one `statx` call. The birth is
    /// unknown where the filesystem tells none (the `BTIME` bit
    /// clear, or a zero stamp).
    pub(crate) fn from_statx(statx: &Statx) -> Self {
        let (major, minor) = statx.device();
        Self {
            dev: StatDev::from_word(libc::makedev(major, minor)),
            ino: statx.ino(),
            born: Self::birth_of_statx(statx),
        }
    }

    /// The birth one `statx` buffer names, `None` where the filesystem
    /// tells none. The single decider: [`StatFileId::from_statx`] and
    /// the [`crate::file::reading`] owner both read it here.
    pub(crate) fn birth_of_statx(statx: &Statx) -> Option<std::time::SystemTime> {
        let (sec, nsec) = statx.birth();
        (statx.mask() & STATX_BTIME != 0 && (sec != 0 || nsec != 0))
            .then(|| {
                u64::try_from(sec).ok().and_then(|secs| {
                    std::time::UNIX_EPOCH.checked_add(std::time::Duration::new(secs, nsec))
                })
            })
            .flatten()
    }

    /// The bare `(st_dev, ino)` numbers, ignoring the birth. Only for a
    /// file held open, which pins its numbers so no successor can take
    /// them, and for building keys in domains without a birth (a maps
    /// row, a kernel record — other types by design). Every remembered
    /// comparison across unheld observations uses `==`.
    pub const fn bare_numbers(self) -> (u64, u64) {
        (self.dev.word(), self.ino)
    }
}

/// The `statx` mask asking for the basic stats and the birth.
pub(crate) const STATX_WANT_BIRTH: u32 = 0x07ff | 0x0800;
/// The `BTIME` bit of a returned `statx` mask.
const STATX_BTIME: u32 = 0x0800;

/// One kernel timestamp of `struct statx`: seconds and nanoseconds.
#[repr(C)]
#[derive(Clone, Copy)]
struct StatxTimestamp {
    tv_sec: i64,
    tv_nsec: u32,
    reserved: i32,
}

/// The kernel's `struct statx` (uapi `linux/stat.h`, 256 bytes), read
/// through the raw syscall: not every libc target binds `statx` (musl's
/// `libc` crate does not), so the layout is the kernel's own. Field
/// order follows the uapi header (`rdev` before `dev`); the size
/// assert pins it.
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(
    dead_code,
    reason = "the kernel layout: unread fields keep the offsets"
)]
pub(crate) struct Statx {
    mask: u32,
    blksize: u32,
    attributes: u64,
    nlink: u32,
    uid: u32,
    gid: u32,
    mode: u16,
    spare0: u16,
    ino: u64,
    size: u64,
    blocks: u64,
    attributes_mask: u64,
    times: [StatxTimestamp; 4],
    rdev_major: u32,
    rdev_minor: u32,
    dev_major: u32,
    dev_minor: u32,
    mnt_id: u64,
    spare: [u64; 13],
}

const _: () = assert!(std::mem::size_of::<Statx>() == 256);
const _: () = assert!(std::mem::size_of::<StatxTimestamp>() == 16);

impl Statx {
    /// The returned mask: which fields the kernel filled.
    fn mask(self) -> u32 {
        self.mask
    }

    /// The inode number.
    fn ino(self) -> u64 {
        self.ino
    }

    /// The device as the `(major, minor)` pair.
    fn device(self) -> (u32, u32) {
        (self.dev_major, self.dev_minor)
    }

    /// The birth stamp as `(seconds, nanoseconds)`; meaningful only
    /// where the returned mask carries `BTIME`.
    fn birth(self) -> (i64, u32) {
        let birth = self.times[1];
        (birth.tv_sec, birth.tv_nsec)
    }

    /// The size in bytes.
    pub(crate) fn size(self) -> u64 {
        self.size
    }

    /// The change time as `(seconds, nanoseconds)`.
    pub(crate) fn ctime(self) -> (i64, i64) {
        let ctime = self.times[2];
        (ctime.tv_sec, i64::from(ctime.tv_nsec))
    }

    /// The modification time as `(seconds, nanoseconds)`.
    pub(crate) fn mtime(self) -> (i64, i64) {
        let mtime = self.times[3];
        (mtime.tv_sec, i64::from(mtime.tv_nsec))
    }

    /// The raw mode bits.
    pub(crate) fn mode(self) -> u32 {
        u32::from(self.mode)
    }

    /// The link count.
    pub(crate) fn links(self) -> u64 {
        u64::from(self.nlink)
    }
}

/// A file's kernel identity: the raw kernel `dev_t` word plus inode.
///
/// From BPF records (`InstanceFileKey`, `MemberFileKey`) and
/// kernel-side identity. Ports those carriers with the word wrapped
/// in [`KernelDev`]. The `repr(C)` BPF layouts stay in `ebpf-common`
/// (BPF ABI, never moved); this is the host-side proof type, built at
/// the record boundary. Never compare with [`StatFileId`] or
/// [`ObjectKey`].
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

    /// The key of a maps row that shows these numbers.
    pub fn row_key(self) -> scopekit_procfs::maps::ObjectKey {
        scopekit_procfs::maps::ObjectKey {
            device: self.dev.decode(),
            inode: self.ino,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_key_round_trips_through_its_word() {
        let key = StatFileId::from_word(37, 9, None);
        assert_eq!((key.dev.word(), key.ino), (37, 9));
        assert_eq!(key.bare_numbers(), (37, 9));
    }

    #[test]
    fn kernel_key_round_trips_through_its_word() {
        let key = KernelFileId::from_word((8 << 20) | 1, 42);
        assert_eq!((key.dev.word(), key.ino), ((8 << 20) | 1, 42));
    }

    #[test]
    fn same_domain_keys_compare_by_value() {
        // Positive half: equality holds within each domain (the
        // negative half — no cross-domain `PartialEq` — is pinned by
        // the module's `compile_fail` doctests).
        let id = |ino| StatFileId::from_word(37, ino, None);
        assert_eq!(id(9), id(9));
        assert_ne!(id(9), id(10));
        assert_eq!(
            KernelFileId::from_word(37, 9),
            KernelFileId::from_word(37, 9)
        );
    }

    #[test]
    fn the_birth_tells_a_successor_from_the_deleted_file() {
        let born = |secs| Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs));
        let old = StatFileId::from_word(37, 9, born(100));
        let successor = StatFileId::from_word(37, 9, born(200));
        assert_ne!(old, successor);
        let hash = |id: StatFileId| {
            use std::hash::{Hash, Hasher as _};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            id.hash(&mut hasher);
            hasher.finish()
        };
        assert_ne!(hash(old), hash(successor));
        assert_eq!(old, StatFileId::from_word(37, 9, born(100)));
        // A filesystem without a birth time reads as today: two
        // unknown births with equal numbers are equal, but a known
        // birth never equals an unknown one.
        assert_eq!(
            StatFileId::from_word(37, 9, None),
            StatFileId::from_word(37, 9, None)
        );
        assert_ne!(old, StatFileId::from_word(37, 9, None));
        // The bare numbers still name the file for its holder.
        assert_eq!(old.bare_numbers(), successor.bare_numbers());
    }

    #[test]
    fn metadata_reads_the_birth_with_the_numbers() {
        let path = std::env::temp_dir().join(format!("stat-id-born-{}", std::process::id()));
        std::fs::write(&path, b"bytes").unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        let id = StatFileId::from_metadata(&meta);
        assert_eq!((id.dev.word(), id.ino), (meta.dev(), meta.ino()));
        assert_eq!(id.bare_numbers(), (meta.dev(), meta.ino()));
        match meta.created().ok() {
            Some(born) => assert_eq!(
                id,
                StatFileId::from_word(meta.dev(), meta.ino(), Some(born))
            ),
            None => assert_eq!(id, StatFileId::from_word(meta.dev(), meta.ino(), None)),
        }
        std::fs::remove_file(&path).unwrap();
    }
}
