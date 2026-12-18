//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Differential tests: `scopekit_identity::file::{allowlist, mapped,
//! map_files, guard}` against the in-tree logic on the same inputs.
//! Frozen oracles (verbatim copies of the file-identity homes at v0.8.1
//! (`dev/v0.8.2` base `aa0b9aaf8`), pinned by `MIRRORS.toml`), the live
//! manifest constants where reachable, and the recorded bridge corpus
//! (`corpus/file_bridge.txt`: the allowlist matrix, retain/overlay gates,
//! single-range verdicts, triggers).
//!
//! Two `crate::` stubs at this file's root exist only so the verbatim
//! oracle bodies compile: `caps` (the capability note is a no-op here;
//! the crate's `note_caps` callback is asserted directly) and
//! `discovery::scan` (the replaced-file reason, transcribed from four
//! agreeing in-tree witnesses, plus re-exports of the oracle proof
//! items the pin oracle names by its in-tree paths).

use scopekit_identity::dev::StatDev;
use scopekit_identity::file::allowlist::{
    BTRFS_SUPER_MAGIC, KEY_IS_IDENTITY_FILESYSTEMS, OVERLAYFS_SUPER_MAGIC, TMPFS_SUPER_MAGIC,
    maps_key_is_identity,
};
use scopekit_identity::file::guard::{
    GuardOutcome, GuardRange, PinProofRange, PinRaw, RangeProofVerdict, mapped_guard_outcome,
    original_file_witness_required, path_is_deleted_marker, pin_proof_assembly, pin_proof_outcome,
    range_path_is_deleted_marker, range_proof_verdict,
};
use scopekit_identity::file::keys::{MapsFileKey, StatFileId};
use scopekit_identity::file::map_files::{
    MAP_FILES_NAME_LEN, MapFilesDir, MapFilesRefusal, map_files_entry_file,
    map_files_entry_identity, map_files_fallback_triggered, map_files_identity, restated_fd_key,
    self_mapped_file, self_mapped_identity, write_map_files_name,
};
use scopekit_identity::file::mapped::{MappedFile, check_same_scanned_file};

/// No-op capability note so the verbatim oracle bodies (which name
/// `crate::caps::note_lacking(&crate::caps::MAP_FILES_BITS)`) compile.
/// The crate takes a `note_caps` callback instead; tests assert that
/// callback directly, so this stub records nothing.
mod caps {
    pub const MAP_FILES_BITS: [u32; 1] = [0];
    pub fn note_lacking(_bits: &[u32]) {}
}

/// In-tree paths the pin oracle names: the replaced-file reason
/// (transcribed; agreeing in-tree witnesses at
/// `src/discovery/scan/decode.rs:63`,
/// `src/inventory/present/coverage.rs:410` and the `present_tests` rows)
/// plus the oracle proof items under their in-tree paths.
mod discovery {
    pub mod scan {
        pub const REPLACED_PROVIDER_REASON: &str =
            "replaced on disk while running; not examined, calls not counted";
        pub use crate::oracle::{RangeProofVerdict, range_proof_verdict};
    }
}

/// Frozen copies of the ported bridge items (see `MIRRORS.toml`).
/// Verbatim: token-identical to the old items ignoring visibility,
/// comments and whitespace, except `is_caller_range`, which is a
/// scripted stand-in for the parser-side predicate (OUT by design: the
/// crate takes the `is_caller` bit, and the differential tests drive
/// both values).
mod oracle {
    use p11scope_manifest::identity::OVERLAYFS_SUPER_MAGIC;
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::MetadataExt as _;

    /// Copy of `Device` (`crates/manifest/src/maps.rs:11`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Device {
        pub major: u64,
        pub minor: u64,
    }

    /// Copy of `ObjectKey` (`crates/manifest/src/maps.rs:55`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct ObjectKey {
        pub device: Device,
        pub inode: u64,
    }

    /// Copy of `FileIdentity` (`src/discovery/identity/file_proofs_keys.rs:54`).
    /// Supporting shape for the bridge signatures; the `of`
    /// constructor's frozen copy lives in `differential_file_keys.rs`
    /// (the `MIRRORS.toml` row points there, not here).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct FileIdentity {
        pub dev: u64,
        pub ino: u64,
    }

    /// Transcribed copy of `KEY_IS_IDENTITY_FILESYSTEMS`
    /// (`src/discovery/identity/file_proofs_keys.rs:122`). Not a mirror row (consts
    /// are not mirrorable items); pinned by the length assert and the
    /// bridge matrix, which names every entry and every refusal from
    /// the in-tree allowlist test.
    pub const KEY_IS_IDENTITY_FILESYSTEMS: &[(u64, &str)] = &[
        (0xef53, "ext2/ext3/ext4"),
        (0x5846_5342, "xfs"),
        (0x7371_7368, "squashfs"),
        (0xe0f5_e1e2, "erofs"),
    ];

    /// Copy of `MappedFile` (`src/discovery/identity/file_proofs_keys.rs:132`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MappedFile {
        pub identity: FileIdentity,
        pub fs_magic: Option<u64>,
    }

    impl MappedFile {
        /// Copy of `MappedFile::may_retain` (`src/discovery/identity/file_proofs_keys.rs:143`).
        pub fn may_retain(&self) -> bool {
            self.fs_magic.is_some_and(|magic| {
                magic == 0x9123_683e
                    || KEY_IS_IDENTITY_FILESYSTEMS
                        .iter()
                        .any(|(allowed, _)| *allowed == magic)
            })
        }

        /// Copy of `MappedFile::is_overlay_or_unproven`
        /// (`src/discovery/identity/file_proofs_keys.rs:157`).
        pub fn is_overlay_or_unproven(&self) -> bool {
            self.fs_magic
                .is_none_or(|magic| magic == p11scope_manifest::identity::OVERLAYFS_SUPER_MAGIC)
        }

        /// Copy of `MappedFile::key_is_identity`
        /// (`src/discovery/identity/file_proofs_keys.rs:167`).
        pub fn key_is_identity(&self, key: ObjectKey) -> bool {
            let (Ok(major), Ok(minor)) = (
                u32::try_from(key.device.major),
                u32::try_from(key.device.minor),
            ) else {
                return false;
            };
            let device = libc::makedev(major, minor);
            self.identity
                == (FileIdentity {
                    dev: device,
                    ino: key.inode,
                })
                && self.fs_magic.is_some_and(|magic| {
                    KEY_IS_IDENTITY_FILESYSTEMS
                        .iter()
                        .any(|(allowed, _)| *allowed == magic)
                })
        }
    }

    /// Copy of `MapFilesDir` (`src/discovery/identity/file_proofs_keys.rs:200`).
    pub struct MapFilesDir {
        dir: std::fs::File,
    }

    impl MapFilesDir {
        /// Copy of `MapFilesDir::open` (`src/discovery/identity/file_proofs_keys.rs:205`).
        pub fn open(pid: u32) -> std::io::Result<Self> {
            use std::os::unix::fs::OpenOptionsExt as _;
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY)
                .open(format!("/proc/{pid}/map_files"))
                .map(|dir| Self { dir })
        }

        /// Copy of `MapFilesDir::directory_metadata`
        /// (`src/discovery/identity/file_proofs_keys.rs:216`), `#[cfg(test)]` kept: it
        /// compiles in this test crate and keeps the copy verbatim.
        #[cfg(test)]
        pub fn directory_metadata(&self) -> std::io::Result<std::fs::Metadata> {
            self.dir.metadata()
        }

        /// Copy of `MapFilesDir::identity` (`src/discovery/identity/file_proofs_keys.rs:223`).
        pub fn identity(&self, start: u64, end: u64) -> std::io::Result<FileIdentity> {
            let mut name = [0u8; MAP_FILES_NAME_LEN];
            write_map_files_name(start, end, &mut name);
            let mut buf = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: a valid directory fd, a writable stat buffer read only on
            // success, and `name`, which holds `{hex}-{hex}` plus its NUL
            // terminator with no interior NUL, so its pointer is a valid
            // NUL-terminated relative name for the call.
            if unsafe {
                libc::fstatat(
                    self.dir.as_raw_fd(),
                    name.as_ptr() as *const libc::c_char,
                    buf.as_mut_ptr(),
                    0,
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: initialized by the successful `fstatat`.
            let stat = unsafe { buf.assume_init() };
            Ok(FileIdentity {
                dev: stat.st_dev,
                ino: stat.st_ino,
            })
        }
    }

    /// Copy of `MAP_FILES_NAME_LEN` (`src/discovery/identity/file_proofs_keys.rs:252`).
    /// Supporting shape for the `write_map_files_name` copy.
    const MAP_FILES_NAME_LEN: usize = 16 + 1 + 16 + 1;

    /// Copy of `write_map_files_name` (`src/discovery/identity/file_proofs_keys.rs:257`).
    // `rustfmt::skip`: the in-app signature is multi-line (its longer
    // visibility prefix exceeds the width); the skip keeps this copy
    // token-identical to it, trailing comma included.
    #[rustfmt::skip]
    pub fn write_map_files_name(
        start: u64,
        end: u64,
        out: &mut [u8; MAP_FILES_NAME_LEN],
    ) -> usize {
        fn write_hex(value: u64, out: &mut [u8], mut index: usize) -> usize {
            let digits = if value == 0 {
                1
            } else {
                u32::div_ceil(u64::BITS - value.leading_zeros(), 4) as usize
            };
            for shift in (0..digits).rev() {
                let digit = ((value >> (4 * shift)) & 0xf) as u8;
                out[index] = if digit < 10 {
                    b'0' + digit
                } else {
                    b'a' + digit - 10
                };
                index += 1;
            }
            index
        }

        let mut len = write_hex(start, out, 0);
        out[len] = b'-';
        len = write_hex(end, out, len + 1);
        out[len] = 0;
        len
    }

    /// Copy of `map_files_identity` (`src/discovery/identity/file_proofs_keys.rs:190`).
    pub fn map_files_identity(pid: u32, start: u64, end: u64) -> std::io::Result<FileIdentity> {
        map_files_entry_identity(&format!("/proc/{pid}/map_files/{start:x}-{end:x}"))
    }

    /// Copy of `map_files_entry_identity`
    /// (`src/discovery/identity/file_proofs_keys.rs:287`).
    pub fn map_files_entry_identity(entry: &str) -> std::io::Result<FileIdentity> {
        let metadata = std::fs::metadata(entry)?;
        Ok(FileIdentity {
            dev: metadata.dev(),
            ino: metadata.ino(),
        })
    }

    /// Copy of `map_files_entry_file` (`src/discovery/identity/file_proofs_keys.rs:297`).
    pub fn map_files_entry_file(entry: &str) -> std::io::Result<MappedFile> {
        let identity = map_files_entry_identity(entry)?;
        let fs_magic = std::ffi::CString::new(entry).ok().and_then(|path| {
            let mut buf = std::mem::MaybeUninit::<libc::statfs>::uninit();
            // SAFETY: `statfs` fills `buf` for a valid C path; read only on success.
            (unsafe { libc::statfs(path.as_ptr(), buf.as_mut_ptr()) } == 0).then(|| {
                // SAFETY: initialized by the successful `statfs`. `f_type` is
                // signed on some ABIs; the magic numbers are 32-bit values.
                #[allow(clippy::unnecessary_cast)]
                let magic = (unsafe { buf.assume_init().f_type }) as u64 & 0xffff_ffff;
                magic
            })
        });
        Ok(MappedFile { identity, fs_magic })
    }

    /// Copy of `SelfMapping` (`src/discovery/identity/file_proofs_keys.rs:397`).
    /// Supporting shape for the `self_mapped_file` copy.
    struct SelfMapping {
        base: *mut libc::c_void,
        len: usize,
    }

    impl Drop for SelfMapping {
        fn drop(&mut self) {
            // SAFETY: exactly this range was mapped with mmap, is owned here
            // exclusively, and Drop runs once.
            unsafe {
                libc::munmap(self.base, self.len);
            }
        }
    }

    /// Copy of `self_mapped_identity` (`src/discovery/identity.rs:530`),
    /// `#[cfg(test)]` kept like the original.
    #[cfg(test)]
    pub fn self_mapped_identity(file: &std::fs::File) -> Result<FileIdentity, String> {
        self_mapped_file(file).map(|mapped| mapped.identity)
    }

    /// Copy of `self_mapped_file` (`src/discovery/identity/file_proofs_keys.rs:318`).
    /// The `crate::caps` paths resolve to this file's no-op stub.
    pub fn self_mapped_file(file: &std::fs::File) -> Result<MappedFile, String> {
        if file.metadata().map_err(|e| e.to_string())?.len() == 0 {
            return Err("an empty file cannot be mapped".into());
        }
        // SAFETY: sysconf has no preconditions.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let len = usize::try_from(page).unwrap_or(4096).max(1);
        // SAFETY: one private read-only page of a borrowed valid fd at offset
        // 0; never PROT_EXEC; unmapped by the guard below.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if base == libc::MAP_FAILED {
            return Err(format!(
                "mapping the held object failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let _mapping = SelfMapping { base, len };
        let start = base as u64;
        let end = start + len as u64;
        match map_files_entry_file(&format!("/proc/self/map_files/{start:x}-{end:x}")) {
            Ok(mapped) => Ok(mapped),
            // The kernel merged the page into a neighbouring VMA: find the
            // VMA that contains it and stat that entry instead.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let maps = std::fs::read_to_string("/proc/self/maps").map_err(|e| e.to_string())?;
                let range = maps
                    .lines()
                    .filter_map(|line| line.split_ascii_whitespace().next())
                    .find(|range| {
                        range.split_once('-').is_some_and(|(low, high)| {
                            u64::from_str_radix(low, 16).is_ok_and(|low| low <= start)
                                && u64::from_str_radix(high, 16).is_ok_and(|high| end <= high)
                        })
                    })
                    .ok_or("the held object's self-mapping was not found")?;
                map_files_entry_file(&format!("/proc/self/map_files/{range}"))
                    .map_err(|e| format!("map_files of the held object: {e}"))
            }
            Err(error) => {
                // Without CAP_CHECKPOINT_RESTORE (or CAP_SYS_ADMIN) the
                // self-mapping proof is unavailable: name the capability
                // once, then fail exactly as before.
                if matches!(error.raw_os_error(), Some(libc::EACCES | libc::EPERM)) {
                    crate::caps::note_lacking(&crate::caps::MAP_FILES_BITS);
                }
                Err(format!("map_files of the held object: {error}"))
            }
        }
    }

    /// Copy of `check_same_scanned_file`
    /// (`src/discovery/identity/file_proofs_keys.rs:382`).
    pub fn check_same_scanned_file(
        scanned: FileIdentity,
        pinned: Result<FileIdentity, String>,
    ) -> Result<(), String> {
        match pinned {
            Ok(pinned) if pinned != scanned => Err(format!(
                "identity_mismatch: the pinned file (st_dev {} st_ino {}) is not the file the scan \
             read (st_dev {} st_ino {})",
                pinned.dev, pinned.ino, scanned.dev, scanned.ino
            )),
            _ => Ok(()),
        }
    }

    /// Stub of `MappedOpenError` (`src/process/view_filesystem.rs:511`):
    /// only the two fields the trigger copies read.
    pub struct MappedOpenError {
        pub foreign_target_root: Option<String>,
        pub errno: Option<i32>,
    }

    /// Copy of `map_files_fallback_triggered`
    /// (`src/discovery/scan/witness.rs:474`).
    pub fn map_files_fallback_triggered(failure: &MappedOpenError) -> bool {
        failure.errno == Some(libc::ESRCH)
            || (failure.errno == Some(libc::ENOENT) && failure.foreign_target_root.is_some())
    }

    /// Copy of `pin_map_files_fallback_triggered`
    /// (`src/discovery/identity/file_proofs_keys.rs:461`).
    pub fn pin_map_files_fallback_triggered(failure: &MappedOpenError) -> bool {
        failure.errno == Some(libc::ESRCH)
            || (failure.errno == Some(libc::ENOENT) && failure.foreign_target_root.is_some())
    }

    /// Copy of `original_file_witness_required`
    /// (`src/discovery/overlay_witness.rs:191`).
    pub fn original_file_witness_required(held: &MappedFile, target: &FileIdentity) -> bool {
        held.fs_magic
            .is_none_or(|magic| magic == OVERLAYFS_SUPER_MAGIC)
            && target == &held.identity
    }

    /// Stub of `MapEntry`: the ranges the proof messages name, the
    /// pathname bytes the deleted-marker copy reads, and the scripted
    /// `is_caller_range` answer (the real predicate is parser-side).
    pub struct MapEntry {
        pub start: u64,
        pub end: u64,
        pub raw_path: Option<Vec<u8>>,
        pub caller: bool,
    }

    /// Scripted stand-in for `is_caller_range`
    /// (`src/discovery/sweep_attribution.rs:1139`): the parser-side
    /// predicate is OUT by design (the crate takes the bit), so the
    /// oracle reads it off the stub entry. NOT verbatim, NOT mirrored.
    pub fn is_caller_range(entry: &MapEntry) -> bool {
        entry.caller
    }

    /// Copy of `RangeProofVerdict` (`src/discovery/scan/witness.rs:850`).
    /// Supporting shape for the `range_proof_verdict` copy.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RangeProofVerdict {
        Proven,
        NeedsWitness,
        Stranger(FileIdentity),
        Skipped,
    }

    /// Copy of `range_proof_verdict` (`src/discovery/scan/witness.rs:870`).
    /// The `is_caller_range` call resolves to the scripted stub above.
    pub fn range_proof_verdict(
        held: &MappedFile,
        entry: &MapEntry,
        mapped: &std::io::Result<FileIdentity>,
    ) -> RangeProofVerdict {
        match mapped {
            Ok(identity) if *identity == held.identity => {
                if is_caller_range(entry) && original_file_witness_required(held, identity) {
                    RangeProofVerdict::NeedsWitness
                } else {
                    RangeProofVerdict::Proven
                }
            }
            Ok(identity) => RangeProofVerdict::Stranger(*identity),
            Err(error) if matches!(error.raw_os_error(), Some(libc::EACCES | libc::EPERM)) => {
                crate::caps::note_lacking(&crate::caps::MAP_FILES_BITS);
                RangeProofVerdict::Skipped
            }
            Err(_) => RangeProofVerdict::Skipped,
        }
    }

    /// Copy of `path_is_deleted_marker`
    /// (`src/discovery/identity/file_proofs_keys.rs:488`).
    pub fn path_is_deleted_marker(path: &str) -> bool {
        path.ends_with(" (deleted)")
    }

    /// Copy of `entry_is_deleted_marker`
    /// (`src/discovery/identity/file_proofs_keys.rs:493`).
    pub fn entry_is_deleted_marker(entry: &MapEntry) -> bool {
        entry
            .raw_path
            .as_deref()
            .is_some_and(|path| path.ends_with(b" (deleted)".as_slice()))
    }

    /// Stub of `RawObjectInstance`: the path and key the pin proof
    /// reads. Only these two fields exist on the stub.
    pub struct RawObjectInstance {
        pub path: String,
        pub key: ObjectKey,
    }

    /// Copy of `PinMapFilesRefusal` (`src/discovery/identity/file_proofs_keys.rs:476`).
    /// Supporting shape for the `pin_proof_outcome` copy.
    #[derive(Debug, PartialEq, Eq)]
    pub enum PinMapFilesRefusal {
        Unproven(String),
        Refused(String),
        /// Handle exhaustion at the pin open (constructed by the
        /// app-side driver, never by the proof): kept for the shape.
        #[allow(dead_code)]
        Wait(String),
    }

    /// Copy of `pin_proof_outcome` (`src/discovery/identity/file_proofs_keys.rs:553`).
    /// The `crate::discovery::scan` paths resolve to this file's stub
    /// module (re-exports plus the transcribed reason).
    pub fn pin_proof_outcome(
        held_file: &MappedFile,
        proof: &[(&MapEntry, std::io::Result<FileIdentity>)],
        opened: usize,
        raw: &RawObjectInstance,
    ) -> Result<(), PinMapFilesRefusal> {
        use crate::discovery::scan::RangeProofVerdict;
        use PinMapFilesRefusal::{Refused, Unproven};
        // A replaced file never proves here, however equal its still-
        // mapped copy reads: a deleted marker on the scanned path or on
        // any same-key proof range (kept in the set above) refuses with
        // the scan's named replaced-file gap.
        if path_is_deleted_marker(&raw.path)
            || proof
                .iter()
                .any(|(entry, _)| entry_is_deleted_marker(entry))
        {
            return Err(Refused(
                crate::discovery::scan::REPLACED_PROVIDER_REASON.into(),
            ));
        }
        let Some((first, ranged)) = proof.get(opened) else {
            return Err(Unproven("the group has no VMA range to open".into()));
        };
        let ranged = match ranged {
            Ok(ranged) => ranged,
            Err(error) => {
                return Err(Unproven(format!("VMA identity unreadable: {error}")));
            }
        };
        if held_file.identity != *ranged {
            return Err(Refused(format!(
                "map_files range {:x}-{:x} is another file (st_dev {} st_ino {}) than the \
             opened VMA file (st_dev {} st_ino {}): maps key {}:{} inode {} was refused \
             without a proven file",
                first.start,
                first.end,
                ranged.dev,
                ranged.ino,
                held_file.identity.dev,
                held_file.identity.ino,
                raw.key.device.major,
                raw.key.device.minor,
                raw.key.inode
            )));
        }
        for (entry, mapped) in proof {
            match crate::discovery::scan::range_proof_verdict(held_file, entry, mapped) {
                RangeProofVerdict::Proven | RangeProofVerdict::Skipped => {}
                RangeProofVerdict::NeedsWitness => {
                    return Err(Unproven(format!(
                        "map_files range {:x}-{:x} needs the original-file witness; the pin cannot spend it",
                        entry.start, entry.end
                    )));
                }
                RangeProofVerdict::Stranger(identity) => {
                    return Err(Refused(format!(
                        "mapped range {:x}-{:x} is another file (st_dev {} st_ino {}) than the opened \
                     object (st_dev {} st_ino {}): maps key {}:{} inode {} names more than one file",
                        entry.start,
                        entry.end,
                        identity.dev,
                        identity.ino,
                        held_file.identity.dev,
                        held_file.identity.ino,
                        raw.key.device.major,
                        raw.key.device.minor,
                        raw.key.inode
                    )));
                }
            }
        }
        Ok(())
    }

    /// Copy of `PinProof` (`src/discovery/identity/file_proofs_keys.rs:630`).
    /// Supporting shape for the `pin_proof_assembly` copy.
    type PinProof<'a> = Vec<(&'a MapEntry, std::io::Result<FileIdentity>)>;

    /// Copy of `pin_proof_assembly` (`src/discovery/identity/file_proofs_keys.rs:641`).
    pub fn pin_proof_assembly<'a>(
        group: &[&'a MapEntry],
        opened: usize,
        first: &'a MapEntry,
        ranged: std::io::Result<FileIdentity>,
        siblings: PinProof<'a>,
    ) -> Option<(PinProof<'a>, usize)> {
        if !group
            .get(opened)
            .is_some_and(|entry| std::ptr::eq(*entry, first))
        {
            return None;
        }
        if siblings.len() != group.len().saturating_sub(1) {
            return None;
        }
        let mut rest = siblings.iter();
        for (index, entry) in group.iter().enumerate() {
            if index == opened {
                continue;
            }
            match rest.next() {
                Some((sibling, _)) if std::ptr::eq(*sibling, *entry) => {}
                _ => return None,
            }
        }
        let mut proof = siblings;
        proof.insert(opened, (first, ranged));
        Some((proof, opened))
    }
}

/// A real file for bridge fixtures (same `TMPDIR`-aware pattern as the
/// keys tests). Returns the path and the opened file.
fn bridge_tempfile(name: &str) -> (std::path::PathBuf, std::fs::File) {
    let dir = std::env::temp_dir().join(format!(
        "p11scope-identity-bridge-{}-{name}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("bridged.so");
    std::fs::write(&path, "p11scope-file-bridge:page-one").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    (path, file)
}

fn parse_magic(word: &str) -> Option<u64> {
    if word == "none" {
        return None;
    }
    let digits = word.strip_prefix("0x").unwrap_or(word);
    Some(u64::from_str_radix(digits, 16).unwrap())
}

fn parse_bool(word: &str) -> bool {
    match word {
        "true" | "1" => true,
        "false" | "0" => false,
        _ => panic!("not a bool: {word:?}"),
    }
}

fn parse_errno(word: &str) -> Option<i32> {
    match word {
        "none" => None,
        "ESRCH" => Some(libc::ESRCH),
        "ENOENT" => Some(libc::ENOENT),
        "EACCES" => Some(libc::EACCES),
        "EPERM" => Some(libc::EPERM),
        "EIO" => Some(libc::EIO),
        _ => panic!("not an errno: {word:?}"),
    }
}

fn corpus_lines() -> Vec<Vec<String>> {
    include_str!("corpus/file_bridge.txt")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.split_whitespace().map(str::to_string).collect())
        .collect()
}

#[test]
fn allowlist_const_matches_the_transcribed_matrix() {
    assert_eq!(KEY_IS_IDENTITY_FILESYSTEMS.len(), 4);
    assert_eq!(
        KEY_IS_IDENTITY_FILESYSTEMS,
        oracle::KEY_IS_IDENTITY_FILESYSTEMS
    );
    for (magic, name) in KEY_IS_IDENTITY_FILESYSTEMS {
        assert!(maps_key_is_identity(*magic), "{name}");
    }
    // The gate refusals are pinned by the `retain` rows (same list).
}

#[test]
fn overlay_btrfs_and_tmpfs_magics_match_live_values() {
    assert_eq!(
        OVERLAYFS_SUPER_MAGIC,
        p11scope_manifest::identity::OVERLAYFS_SUPER_MAGIC
    );
    assert_eq!(
        BTRFS_SUPER_MAGIC,
        p11scope_manifest::identity::BTRFS_SUPER_MAGIC
    );
    // Tmpfs has no in-tree const to compare against; the value is the
    // kernel's `TMPFS_MAGIC`, used by the bridge corpus as a refusal.
    assert_eq!(TMPFS_SUPER_MAGIC, 0x0102_1994);
}

#[test]
fn bridge_matrix_matches_oracle_and_expectation() {
    let mut rows = 0;
    for words in corpus_lines() {
        if words[0] != "bridge" {
            continue;
        }
        rows += 1;
        // bridge kmajor kminor kino KIND a b sino magic expected prov...
        let (kmajor, kminor, kino) = (
            words[1].parse::<u64>().unwrap(),
            words[2].parse::<u64>().unwrap(),
            words[3].parse::<u64>().unwrap(),
        );
        let dev = match words[4].as_str() {
            "makedev" => libc::makedev(
                words[5].parse::<u32>().unwrap(),
                words[6].parse::<u32>().unwrap(),
            ),
            "word" => {
                assert_eq!(words[6], "-", "word rows pad [6] with `-`");
                words[5].parse::<u64>().unwrap()
            }
            kind => panic!("unknown dev kind {kind:?}"),
        };
        let sino = words[7].parse::<u64>().unwrap();
        let magic = parse_magic(&words[8]);
        let expected = parse_bool(&words[9]);
        let provenance = words[10..].join(" ");
        assert!(!provenance.is_empty());

        let held = MappedFile {
            identity: StatFileId::from_word(dev, sino),
            fs_magic: magic,
        };
        let key = MapsFileKey::from_row(kmajor, kminor, kino);
        let oracle_held = oracle::MappedFile {
            identity: oracle::FileIdentity { dev, ino: sino },
            fs_magic: magic,
        };
        let oracle_key = oracle::ObjectKey {
            device: oracle::Device {
                major: kmajor,
                minor: kminor,
            },
            inode: kino,
        };
        assert_eq!(
            held.key_is_identity(key),
            oracle_held.key_is_identity(oracle_key),
            "{provenance}: crate vs oracle"
        );
        assert_eq!(
            held.key_is_identity(key),
            expected,
            "{provenance}: expected"
        );
    }
    assert!(rows > 0, "the bridge corpus must hold bridge rows");
}

#[test]
fn retain_and_overlay_gates_match_oracle() {
    let mut retains = 0;
    let mut unprovens = 0;
    for words in corpus_lines() {
        if words[0] != "retain" && words[0] != "unproven" {
            continue;
        }
        let (kind, magic_word, expected_word) =
            (words[0].as_str(), words[1].as_str(), words[2].as_str());
        let magic = parse_magic(magic_word);
        let expected = parse_bool(expected_word);
        let provenance = words[3..].join(" ");
        let held = MappedFile {
            identity: StatFileId::from_word(37, 9),
            fs_magic: magic,
        };
        let oracle_held = oracle::MappedFile {
            identity: oracle::FileIdentity { dev: 37, ino: 9 },
            fs_magic: magic,
        };
        match kind {
            "retain" => {
                retains += 1;
                assert_eq!(held.may_retain(), oracle_held.may_retain(), "{provenance}");
                assert_eq!(held.may_retain(), expected, "{provenance}");
            }
            "unproven" => {
                unprovens += 1;
                assert_eq!(
                    held.is_overlay_or_unproven(),
                    oracle_held.is_overlay_or_unproven(),
                    "{provenance}"
                );
                assert_eq!(held.is_overlay_or_unproven(), expected, "{provenance}");
            }
            _ => {}
        }
    }
    assert!(retains > 0 && unprovens > 0);
}

fn verdict_of(word: &str, dev: u64, ino: u64) -> RangeProofVerdict {
    match word {
        "proven" => RangeProofVerdict::Proven,
        "needs" => RangeProofVerdict::NeedsWitness,
        "stranger" => RangeProofVerdict::Stranger(StatFileId::from_word(dev, ino)),
        "skipped" => RangeProofVerdict::Skipped,
        _ => panic!("unknown verdict {word:?}"),
    }
}

#[test]
fn verdict_matrix_matches_oracle_and_names_caps_once() {
    let mut rows = 0;
    let mut notes = 0;
    let mut note = || notes += 1;
    for words in corpus_lines() {
        if words[0] != "verdict" {
            continue;
        }
        rows += 1;
        // verdict hdev hino hmagic caller mok|merr mdev|merrno mino|- expected prov...
        let held = MappedFile {
            identity: StatFileId::from_word(
                words[1].parse::<u64>().unwrap(),
                words[2].parse::<u64>().unwrap(),
            ),
            fs_magic: parse_magic(&words[3]),
        };
        let oracle_held = oracle::MappedFile {
            identity: oracle::FileIdentity {
                dev: words[1].parse::<u64>().unwrap(),
                ino: words[2].parse::<u64>().unwrap(),
            },
            fs_magic: parse_magic(&words[3]),
        };
        let caller = parse_bool(&words[4]);
        let entry = oracle::MapEntry {
            start: 0x1000,
            end: 0x2000,
            raw_path: None,
            caller,
        };
        let (mapped, oracle_mapped) = match words[5].as_str() {
            "mok" => {
                let (dev, ino) = (
                    words[6].parse::<u64>().unwrap(),
                    words[7].parse::<u64>().unwrap(),
                );
                (
                    Ok(StatFileId::from_word(dev, ino)),
                    Ok(oracle::FileIdentity { dev, ino }),
                )
            }
            "merr" => {
                let errno = parse_errno(&words[6]).unwrap();
                (
                    Err(std::io::Error::from_raw_os_error(errno)),
                    Err(std::io::Error::from_raw_os_error(errno)),
                )
            }
            kind => panic!("unknown mapped kind {kind:?}"),
        };
        let expected = &words[8];
        let provenance = words[9..].join(" ");
        let got = range_proof_verdict(&held, caller, &mapped, &mut note);
        let want_oracle = oracle::range_proof_verdict(&oracle_held, &entry, &oracle_mapped);
        let oracle_verdict = match want_oracle {
            oracle::RangeProofVerdict::Proven => RangeProofVerdict::Proven,
            oracle::RangeProofVerdict::NeedsWitness => RangeProofVerdict::NeedsWitness,
            oracle::RangeProofVerdict::Stranger(id) => {
                RangeProofVerdict::Stranger(StatFileId::from_word(id.dev, id.ino))
            }
            oracle::RangeProofVerdict::Skipped => RangeProofVerdict::Skipped,
        };
        assert_eq!(got, oracle_verdict, "{provenance}: crate vs oracle");
        let (mdev, mino) = match &mapped {
            Ok(id) => (id.dev.word(), id.ino),
            Err(_) => (0, 0),
        };
        assert_eq!(
            got,
            verdict_of(expected, mdev, mino),
            "{provenance}: expected"
        );
    }
    assert!(rows > 0);
    // Exactly the EACCES/EPERM rows note the capability (2 in corpus).
    assert_eq!(notes, 2, "the caps note must fire once per denied row");
}

#[test]
fn witness_predicate_matches_oracle() {
    for (magic, target, expected) in [
        (Some(OVERLAYFS_SUPER_MAGIC), (37u64, 9u64), true),
        (Some(OVERLAYFS_SUPER_MAGIC), (47, 9), false),
        (Some(0xef53), (37, 9), false),
        (None, (37, 9), true),
        (None, (47, 9), false),
    ] {
        let held = MappedFile {
            identity: StatFileId::from_word(37, 9),
            fs_magic: magic,
        };
        let oracle_held = oracle::MappedFile {
            identity: oracle::FileIdentity { dev: 37, ino: 9 },
            fs_magic: magic,
        };
        let target_id = StatFileId::from_word(target.0, target.1);
        let oracle_target = oracle::FileIdentity {
            dev: target.0,
            ino: target.1,
        };
        assert_eq!(
            original_file_witness_required(&held, &target_id),
            oracle::original_file_witness_required(&oracle_held, &oracle_target),
            "{magic:?}/{target:?}"
        );
        assert_eq!(
            original_file_witness_required(&held, &target_id),
            expected,
            "{magic:?}/{target:?}"
        );
    }
}

#[test]
fn trigger_matrix_matches_both_copies() {
    let mut rows = 0;
    for words in corpus_lines() {
        if words[0] != "trigger" {
            continue;
        }
        rows += 1;
        let errno = parse_errno(&words[1]);
        let foreign = parse_bool(&words[2]);
        let expected = parse_bool(&words[3]);
        let provenance = words[4..].join(" ");
        let failure = oracle::MappedOpenError {
            foreign_target_root: foreign.then(|| "/foreign".to_string()),
            errno,
        };
        // The two in-tree copies are token identical; both agree here.
        assert_eq!(
            oracle::map_files_fallback_triggered(&failure),
            oracle::pin_map_files_fallback_triggered(&failure),
            "{provenance}: the two copies"
        );
        assert_eq!(
            map_files_fallback_triggered(errno, foreign),
            oracle::map_files_fallback_triggered(&failure),
            "{provenance}: crate vs oracle"
        );
        assert_eq!(
            map_files_fallback_triggered(errno, foreign),
            expected,
            "{provenance}"
        );
    }
    assert!(rows > 0);
}

#[test]
fn name_rendering_matches_format_and_oracle() {
    for (start, end) in [
        (0, 0),
        (0, 1),
        (1, 0),
        (0x1000, 0x2000),
        (0x7f00_0000_0000, 0x7f00_0000_1000),
        (0xabcdef01, 0x12345678),
        (u64::MAX, u64::MAX),
        (u64::MAX, 0),
    ] {
        let mut got = [0u8; MAP_FILES_NAME_LEN];
        let mut want = [0u8; MAP_FILES_NAME_LEN];
        let got_len = write_map_files_name(start, end, &mut got);
        let want_len = oracle::write_map_files_name(start, end, &mut want);
        assert_eq!(
            (got_len, &got[..]),
            (want_len, &want[..]),
            "{start:x}-{end:x}"
        );
        let text = format!("{start:x}-{end:x}");
        assert_eq!(&got[..got_len], text.as_bytes());
        assert_eq!(got[got_len], 0);
    }
}

#[test]
fn entry_identity_reads_any_path_like_metadata() {
    let (path, file) = bridge_tempfile("entry-ident");
    let path_text = path.to_str().unwrap().to_string();
    let got = map_files_entry_identity(&path_text).unwrap();
    let want = oracle::map_files_entry_identity(&path_text).unwrap();
    assert_eq!((got.dev.word(), got.ino), (want.dev, want.ino));
    let md = file.metadata().unwrap();
    use std::os::unix::fs::MetadataExt as _;
    assert_eq!((got.dev.word(), got.ino), (md.dev(), md.ino()));
    // The entry-file twin adds the same magic both sides read.
    let got_file = map_files_entry_file(&path_text).unwrap();
    let want_file = oracle::map_files_entry_file(&path_text).unwrap();
    assert_eq!(got_file.identity, got);
    assert_eq!(got_file.fs_magic, want_file.fs_magic);
    assert!(got_file.fs_magic.is_some());
    std::fs::remove_file(&path).ok();
}

#[test]
fn held_dir_opens_and_names_its_process() {
    let dir = MapFilesDir::open(std::process::id()).expect("self map_files must open");
    let oracle_dir =
        oracle::MapFilesDir::open(std::process::id()).expect("oracle self map_files must open");
    let meta = dir.directory_metadata().unwrap();
    let oracle_meta = oracle_dir.directory_metadata().unwrap();
    use std::os::unix::fs::MetadataExt as _;
    assert_eq!(
        (meta.dev(), meta.ino()),
        (oracle_meta.dev(), oracle_meta.ino())
    );
    // A bogus pid never opens.
    assert!(MapFilesDir::open(u32::MAX).is_err());
    assert!(oracle::MapFilesDir::open(u32::MAX).is_err());
}

#[test]
fn self_mapping_proves_or_refuses_with_the_oracle_message() {
    let (path, file) = bridge_tempfile("self-map");
    let mut notes = 0;
    let got = self_mapped_file(&file, &mut || notes += 1);
    let want = oracle::self_mapped_file(&file);
    // The identity-only twin agrees with its own parent on both sides.
    let mut twin_notes = 0;
    assert_eq!(
        self_mapped_identity(&file, &mut || twin_notes += 1).map(|id| (id.dev.word(), id.ino)),
        oracle::self_mapped_identity(&file).map(|id| (id.dev, id.ino))
    );
    match (got, want) {
        (Ok(got), Ok(want)) => {
            assert_eq!(
                (got.identity.dev.word(), got.identity.ino),
                (want.identity.dev, want.identity.ino)
            );
            assert_eq!(got.fs_magic, want.fs_magic);
            assert_eq!(notes, 0, "a proof notes no capability");
        }
        (Err(got), Err(want)) => {
            assert_eq!(got, want, "refusal messages must match exactly");
            assert!(
                got.starts_with("map_files of the held object: "),
                "the mmap must have succeeded, the stat refused: {got:?}"
            );
            assert_eq!(notes, 1, "a denied stat notes the capability once");
        }
        (got, want) => panic!("crate and oracle diverged: {got:?} vs {want:?}"),
    }
    // No lingering mapping whatever the outcome: the temp path is
    // mapped only by the probe, so its absence afterwards proves the
    // guard unmapped. Match the full path: parallel tests map
    // same-named files in their own dirs.
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let path_text = path.to_str().unwrap().to_string();
    assert!(
        !maps.lines().any(|line| line.contains(&path_text)),
        "the probe mapping must not linger"
    );
    // An empty file cannot be mapped, on both sides with one message.
    let empty_path = path.with_extension("empty");
    std::fs::write(&empty_path, b"").unwrap();
    let empty = std::fs::File::open(&empty_path).unwrap();
    assert_eq!(
        self_mapped_file(&empty, &mut || notes += 1),
        Err("an empty file cannot be mapped".to_string())
    );
    assert_eq!(
        oracle::self_mapped_file(&empty),
        Err("an empty file cannot be mapped".to_string())
    );
    std::fs::remove_file(&path).ok();
    std::fs::remove_file(&empty_path).ok();
}

#[test]
fn same_scanned_file_names_the_stranger() {
    let scanned = StatFileId::from_word(37, 9);
    let oracle_scanned = oracle::FileIdentity { dev: 37, ino: 9 };
    // Equal joins.
    assert_eq!(check_same_scanned_file(scanned, Ok(scanned)), Ok(()));
    // An unreadable pin side keeps the key check as the proof.
    assert_eq!(
        check_same_scanned_file(scanned, Err("gone".to_string())),
        Ok(())
    );
    // A readable stranger refuses with the exact message, both sides.
    let stranger = StatFileId::from_word(47, 9);
    let oracle_stranger = oracle::FileIdentity { dev: 47, ino: 9 };
    let got = check_same_scanned_file(scanned, Ok(stranger)).unwrap_err();
    let want = oracle::check_same_scanned_file(oracle_scanned, Ok(oracle_stranger)).unwrap_err();
    assert_eq!(got, want);
    assert!(
        got.starts_with("identity_mismatch: the pinned file (st_dev 47 st_ino 9)"),
        "{got:?}"
    );
}

#[test]
fn deleted_markers_match_oracle_on_suffix_edges() {
    for path in [
        "/lib/x.so (deleted)",
        "/lib/x.so",
        "/lib/x.so (deleted) ",
        "(deleted)",
        "",
    ] {
        assert_eq!(
            path_is_deleted_marker(path),
            oracle::path_is_deleted_marker(path),
            "{path:?}"
        );
    }
    for raw in [
        Some(b"/lib/x.so (deleted)".as_slice()),
        Some(b"/lib/x.so".as_slice()),
        Some(b"".as_slice()),
        None,
    ] {
        let entry = oracle::MapEntry {
            start: 0,
            end: 0,
            raw_path: raw.map(|bytes| bytes.to_vec()),
            caller: false,
        };
        assert_eq!(
            range_path_is_deleted_marker(raw),
            oracle::entry_is_deleted_marker(&entry)
        );
    }
}

#[test]
fn pin_proof_outcome_matches_oracle_case_by_case() {
    let held = MappedFile {
        identity: StatFileId::from_word(37, 9),
        fs_magic: Some(0xef53),
    };
    let oracle_held = oracle::MappedFile {
        identity: oracle::FileIdentity { dev: 37, ino: 9 },
        fs_magic: Some(0xef53),
    };
    let key = MapsFileKey::from_row(8, 1, 42);
    let oracle_key = oracle::ObjectKey {
        device: oracle::Device { major: 8, minor: 1 },
        inode: 42,
    };
    let raw = PinRaw {
        path_deleted: false,
        key,
    };
    let oracle_raw = oracle::RawObjectInstance {
        path: "/lib/x.so".to_string(),
        key: oracle_key,
    };
    let ok =
        |dev: u64, ino: u64| -> std::io::Result<StatFileId> { Ok(StatFileId::from_word(dev, ino)) };
    let oracle_ok = |dev: u64, ino: u64| -> std::io::Result<oracle::FileIdentity> {
        Ok(oracle::FileIdentity { dev, ino })
    };
    let entry = |start: u64, end: u64| oracle::MapEntry {
        start,
        end,
        raw_path: Some(b"/lib/x.so".to_vec()),
        caller: false,
    };
    // one-entry group, proven.
    {
        let entries = [entry(0x1000, 0x2000)];
        let proof = [PinProofRange {
            start: 0x1000,
            end: 0x2000,
            is_caller: false,
            deleted_marker: false,
            identity: ok(37, 9),
        }];
        let oracle_proof = [(&entries[0], oracle_ok(37, 9))];
        let mut notes = 0;
        assert_eq!(
            pin_proof_outcome(
                &held,
                &proof,
                0,
                &raw,
                crate::discovery::scan::REPLACED_PROVIDER_REASON,
                &mut || notes += 1
            ),
            Ok(())
        );
        assert_eq!(
            oracle::pin_proof_outcome(&oracle_held, &oracle_proof, 0, &oracle_raw),
            Ok(())
        );
    }
    // Opened range is another file: the VMA refusal, same text.
    {
        let entries = [entry(0x1000, 0x2000)];
        let proof = [PinProofRange {
            start: 0x1000,
            end: 0x2000,
            is_caller: false,
            deleted_marker: false,
            identity: ok(47, 9),
        }];
        let oracle_proof = [(&entries[0], oracle_ok(47, 9))];
        let mut notes = 0;
        let got = pin_proof_outcome(
            &held,
            &proof,
            0,
            &raw,
            crate::discovery::scan::REPLACED_PROVIDER_REASON,
            &mut || notes += 1,
        )
        .unwrap_err();
        let want =
            oracle::pin_proof_outcome(&oracle_held, &oracle_proof, 0, &oracle_raw).unwrap_err();
        assert_eq!(format!("{got:?}"), format!("{want:?}"));
        assert!(matches!(got, MapFilesRefusal::Refused(_)));
    }
    // Sibling stranger after a proven open: the stranger refusal.
    {
        let entries = [entry(0x1000, 0x2000), entry(0x3000, 0x4000)];
        let proof = [
            PinProofRange {
                start: 0x1000,
                end: 0x2000,
                is_caller: false,
                deleted_marker: false,
                identity: ok(37, 9),
            },
            PinProofRange {
                start: 0x3000,
                end: 0x4000,
                is_caller: false,
                deleted_marker: false,
                identity: ok(47, 9),
            },
        ];
        let oracle_proof = [
            (&entries[0], oracle_ok(37, 9)),
            (&entries[1], oracle_ok(47, 9)),
        ];
        let mut notes = 0;
        let got = pin_proof_outcome(
            &held,
            &proof,
            0,
            &raw,
            crate::discovery::scan::REPLACED_PROVIDER_REASON,
            &mut || notes += 1,
        )
        .unwrap_err();
        let want =
            oracle::pin_proof_outcome(&oracle_held, &oracle_proof, 0, &oracle_raw).unwrap_err();
        assert_eq!(format!("{got:?}"), format!("{want:?}"));
    }
    // Caller range needing the witness: unproven, both sides.
    {
        let overlay = MappedFile {
            identity: StatFileId::from_word(37, 9),
            fs_magic: Some(OVERLAYFS_SUPER_MAGIC),
        };
        let oracle_overlay = oracle::MappedFile {
            identity: oracle::FileIdentity { dev: 37, ino: 9 },
            fs_magic: Some(OVERLAYFS_SUPER_MAGIC),
        };
        let entries = [oracle::MapEntry {
            start: 0x1000,
            end: 0x2000,
            raw_path: Some(b"/lib/x.so".to_vec()),
            caller: true,
        }];
        let proof = [PinProofRange {
            start: 0x1000,
            end: 0x2000,
            is_caller: true,
            deleted_marker: false,
            identity: ok(37, 9),
        }];
        let oracle_proof = [(&entries[0], oracle_ok(37, 9))];
        let mut notes = 0;
        let got = pin_proof_outcome(
            &overlay,
            &proof,
            0,
            &raw,
            crate::discovery::scan::REPLACED_PROVIDER_REASON,
            &mut || notes += 1,
        )
        .unwrap_err();
        let want =
            oracle::pin_proof_outcome(&oracle_overlay, &oracle_proof, 0, &oracle_raw).unwrap_err();
        assert_eq!(format!("{got:?}"), format!("{want:?}"));
        assert!(matches!(got, MapFilesRefusal::Unproven(_)));
    }
    // Deleted markers refuse with the named gap, on path or range.
    for (path_deleted, range_deleted) in [(true, false), (false, true)] {
        let raw = PinRaw { path_deleted, key };
        let oracle_raw = oracle::RawObjectInstance {
            path: if path_deleted {
                "/lib/x.so (deleted)".to_string()
            } else {
                "/lib/x.so".to_string()
            },
            key: oracle_key,
        };
        let entries = [oracle::MapEntry {
            start: 0x1000,
            end: 0x2000,
            raw_path: Some(if range_deleted {
                b"/lib/x.so (deleted)".to_vec()
            } else {
                b"/lib/x.so".to_vec()
            }),
            caller: false,
        }];
        let proof = [PinProofRange {
            start: 0x1000,
            end: 0x2000,
            is_caller: false,
            deleted_marker: range_deleted,
            identity: ok(37, 9),
        }];
        let oracle_proof = [(&entries[0], oracle_ok(37, 9))];
        let mut notes = 0;
        let got = pin_proof_outcome(
            &held,
            &proof,
            0,
            &raw,
            crate::discovery::scan::REPLACED_PROVIDER_REASON,
            &mut || notes += 1,
        )
        .unwrap_err();
        let want =
            oracle::pin_proof_outcome(&oracle_held, &oracle_proof, 0, &oracle_raw).unwrap_err();
        assert_eq!(
            got,
            MapFilesRefusal::Refused(crate::discovery::scan::REPLACED_PROVIDER_REASON.to_string())
        );
        assert_eq!(format!("{got:?}"), format!("{want:?}"));
    }
    // Empty group and unreadable opened range: unproven texts.
    {
        let mut notes = 0;
        let empty: [PinProofRange; 0] = [];
        let oracle_empty: [(&oracle::MapEntry, std::io::Result<oracle::FileIdentity>); 0] = [];
        assert_eq!(
            format!(
                "{:?}",
                pin_proof_outcome(
                    &held,
                    &empty,
                    0,
                    &raw,
                    crate::discovery::scan::REPLACED_PROVIDER_REASON,
                    &mut || notes += 1
                )
                .unwrap_err()
            ),
            format!(
                "{:?}",
                oracle::pin_proof_outcome(&oracle_held, &oracle_empty, 0, &oracle_raw).unwrap_err()
            )
        );
        let entries = [entry(0x1000, 0x2000)];
        let err = std::io::Error::from_raw_os_error(libc::EIO);
        let proof = [PinProofRange {
            start: 0x1000,
            end: 0x2000,
            is_caller: false,
            deleted_marker: false,
            identity: Err(std::io::Error::from_raw_os_error(libc::EIO)),
        }];
        let oracle_proof = [(&entries[0], Err(err))];
        assert_eq!(
            format!(
                "{:?}",
                pin_proof_outcome(
                    &held,
                    &proof,
                    0,
                    &raw,
                    crate::discovery::scan::REPLACED_PROVIDER_REASON,
                    &mut || notes += 1
                )
                .unwrap_err()
            ),
            format!(
                "{:?}",
                oracle::pin_proof_outcome(&oracle_held, &oracle_proof, 0, &oracle_raw).unwrap_err()
            )
        );
    }
}

#[test]
fn pin_proof_assembly_matches_oracle() {
    let (a, b, c) = (
        oracle::MapEntry {
            start: 0x1000,
            end: 0x2000,
            raw_path: None,
            caller: false,
        },
        oracle::MapEntry {
            start: 0x3000,
            end: 0x4000,
            raw_path: None,
            caller: false,
        },
        oracle::MapEntry {
            start: 0x5000,
            end: 0x6000,
            raw_path: None,
            caller: false,
        },
    );
    let group = [&a, &b, &c];
    // Every position carries a distinct identity so a misordered or
    // mislabeled proof cannot hide behind equal payloads.
    let ids = [
        StatFileId::from_word(37, 9),
        StatFileId::from_word(37, 10),
        StatFileId::from_word(37, 11),
    ];
    let oracle_ids = [
        oracle::FileIdentity { dev: 37, ino: 9 },
        oracle::FileIdentity { dev: 37, ino: 10 },
        oracle::FileIdentity { dev: 37, ino: 11 },
    ];
    // Happy path at every position: first, middle, last. The proof
    // must run in maps (group) order with the opened range spliced at
    // `opened` — position, pointer and payload, not just length.
    for opened in 0..3 {
        let mut siblings = Vec::new();
        let mut oracle_siblings = Vec::new();
        for (index, entry) in group.iter().enumerate() {
            if index == opened {
                continue;
            }
            siblings.push((*entry, Ok(ids[index])));
            oracle_siblings.push((*entry, Ok(oracle_ids[index])));
        }
        let got = pin_proof_assembly(&group, opened, group[opened], Ok(ids[opened]), siblings);
        let want = oracle::pin_proof_assembly(
            &group,
            opened,
            group[opened],
            Ok(oracle_ids[opened]),
            oracle_siblings,
        );
        assert_eq!(got.is_some(), want.is_some(), "opened {opened}");
        let (got_proof, got_opened) = got.unwrap();
        let (want_proof, want_opened) = want.unwrap();
        assert_eq!(got_opened, opened, "opened {opened}");
        assert_eq!(want_opened, opened, "opened {opened}: oracle");
        assert_eq!(got_proof.len(), group.len(), "opened {opened}");
        assert_eq!(want_proof.len(), group.len(), "opened {opened}: oracle");
        for (index, entry) in group.iter().enumerate() {
            assert!(
                std::ptr::eq(got_proof[index].0, *entry),
                "opened {opened}: crate position {index} names the wrong range"
            );
            assert!(
                std::ptr::eq(want_proof[index].0, *entry),
                "opened {opened}: oracle position {index} names the wrong range"
            );
            assert_eq!(
                got_proof[index]
                    .1
                    .as_ref()
                    .ok()
                    .map(|id| (id.dev.word(), id.ino)),
                Some((ids[index].dev.word(), ids[index].ino)),
                "opened {opened}: crate position {index} carries the wrong identity"
            );
            assert_eq!(
                want_proof[index].1.as_ref().ok().map(|id| (id.dev, id.ino)),
                Some((oracle_ids[index].dev, oracle_ids[index].ino)),
                "opened {opened}: oracle position {index} carries the wrong identity"
            );
        }
    }
    // A failed sibling read rides through at its own position.
    let failed: std::io::Result<StatFileId> = Err(std::io::Error::other("boom"));
    let got = pin_proof_assembly(
        &group,
        0,
        &a,
        Ok(ids[0]),
        vec![(&b, failed), (&c, Ok(ids[2]))],
    );
    let (proof, _) = got.expect("a failed sibling read still assembles");
    assert!(proof[1].1.is_err(), "the error stays at the middle range");
    assert!(std::ptr::eq(proof[1].0, &b));
    // Racing shapes refuse on both sides.
    let id = ids[0];
    let oracle_id = oracle_ids[0];
    assert!(
        pin_proof_assembly(&group, 1, &a, Ok(id), vec![(&b, Ok(id)), (&c, Ok(ids[2]))]).is_none()
    );
    assert!(
        oracle::pin_proof_assembly(
            &group,
            1,
            &a,
            Ok(oracle_id),
            vec![(&b, Ok(oracle_id)), (&c, Ok(oracle_ids[2]))]
        )
        .is_none()
    );
    assert!(pin_proof_assembly(&group, 0, &a, Ok(id), vec![]).is_none());
    assert!(oracle::pin_proof_assembly(&group, 0, &a, Ok(oracle_id), vec![]).is_none());
    // Misordered siblings refuse even at the right length.
    assert!(
        pin_proof_assembly(
            &group,
            0,
            &a,
            Ok(ids[0]),
            vec![(&c, Ok(ids[2])), (&b, Ok(ids[1]))]
        )
        .is_none()
    );
    assert!(
        oracle::pin_proof_assembly(
            &group,
            0,
            &a,
            Ok(oracle_ids[0]),
            vec![(&c, Ok(oracle_ids[2])), (&b, Ok(oracle_ids[1]))]
        )
        .is_none()
    );
}

#[test]
fn guard_outcomes_cover_none_stranger_and_witness() {
    let held = MappedFile {
        identity: StatFileId::from_word(37, 9),
        fs_magic: Some(0xef53),
    };
    let key = MapsFileKey::from_row(8, 1, 42);
    let mut notes = 0;
    // No held proof proves vacuously.
    assert_eq!(
        mapped_guard_outcome(None, key, &[], &mut || notes += 1),
        Ok(GuardOutcome::Proven)
    );
    // Equal ranges prove.
    let ranges = [GuardRange {
        start: 0x1000,
        end: 0x2000,
        is_caller: false,
        identity: Ok(StatFileId::from_word(37, 9)),
    }];
    assert_eq!(
        mapped_guard_outcome(Some(held), key, &ranges, &mut || notes += 1),
        Ok(GuardOutcome::Proven)
    );
    // A stranger refuses with the shared stranger text (pinned
    // absolutely via the pin oracle's identical arm above).
    let ranges = [GuardRange {
        start: 0x3000,
        end: 0x4000,
        is_caller: false,
        identity: Ok(StatFileId::from_word(47, 9)),
    }];
    let message = mapped_guard_outcome(Some(held), key, &ranges, &mut || notes += 1).unwrap_err();
    assert!(
        message.starts_with("mapped range 3000-4000 is another file (st_dev 47 st_ino 9)"),
        "{message:?}"
    );
    // The first witness-requiring range latches; later ones keep it.
    let overlay = MappedFile {
        identity: StatFileId::from_word(37, 9),
        fs_magic: Some(OVERLAYFS_SUPER_MAGIC),
    };
    let ranges = [
        GuardRange {
            start: 0x1000,
            end: 0x2000,
            is_caller: true,
            identity: Ok(StatFileId::from_word(37, 9)),
        },
        GuardRange {
            start: 0x3000,
            end: 0x4000,
            is_caller: true,
            identity: Ok(StatFileId::from_word(37, 9)),
        },
    ];
    assert_eq!(
        mapped_guard_outcome(Some(overlay), key, &ranges, &mut || notes += 1),
        Ok(GuardOutcome::UnprovenOverlay {
            range: (0x1000, 0x2000)
        })
    );
    // Unreadable ranges skip best-effort.
    let ranges = [GuardRange {
        start: 0x1000,
        end: 0x2000,
        is_caller: true,
        identity: Err(std::io::Error::from_raw_os_error(libc::EIO)),
    }];
    assert_eq!(
        mapped_guard_outcome(Some(overlay), key, &ranges, &mut || notes += 1),
        Ok(GuardOutcome::Proven)
    );
}

#[test]
fn restated_fd_key_matches_the_manual_construction() {
    let (path, file) = bridge_tempfile("restated");
    let got = restated_fd_key(&file).unwrap();
    let md = file.metadata().unwrap();
    use std::os::unix::fs::MetadataExt as _;
    // The transcribed body: major/minor decode plus the inode.
    assert_eq!(
        (got.dev.major, got.dev.minor, got.ino),
        (
            u64::from(libc::major(md.dev())),
            u64::from(libc::minor(md.dev())),
            md.ino()
        )
    );
    assert_eq!(
        got,
        MapsFileKey::from_stat(StatDev::from_word(md.dev()), md.ino())
    );
    std::fs::remove_file(&path).ok();
}

#[test]
fn map_files_identity_names_a_live_mapping_or_refuses() {
    // Read our own mappings, pick the first file-backed range, and
    // prove the bridge reads it like-for-like with a direct stat when
    // privileged, or refuses EACCES/EPERM when not. Either arm asserts
    // the outcome shape; the corpus pins the identities.
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let mut picked = None;
    for line in maps.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 || fields[4] == "0" {
            continue;
        }
        let Some((low, high)) = fields[0].split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (u64::from_str_radix(low, 16), u64::from_str_radix(high, 16))
        else {
            continue;
        };
        picked = Some((start, end));
        break;
    }
    let (start, end) = picked.expect("the test process must map a file");
    let pid = std::process::id();
    match map_files_identity(pid, start, end) {
        Ok(got) => {
            let want = oracle::map_files_identity(pid, start, end).unwrap();
            assert_eq!((got.dev.word(), got.ino), (want.dev, want.ino));
            // The held-dir twin reads the same entry, both sides.
            let dir = MapFilesDir::open(pid).unwrap();
            let oracle_dir = oracle::MapFilesDir::open(pid).unwrap();
            let dir_got = dir.identity(start, end).unwrap();
            let dir_want = oracle_dir.identity(start, end).unwrap();
            assert_eq!(dir_got, got);
            assert_eq!(
                (dir_got.dev.word(), dir_got.ino),
                (dir_want.dev, dir_want.ino)
            );
        }
        Err(error) => {
            assert!(
                matches!(error.raw_os_error(), Some(libc::EACCES | libc::EPERM)),
                "unprivileged map_files must refuse EACCES/EPERM, got {error:?}"
            );
            assert!(oracle::map_files_identity(pid, start, end).is_err());
        }
    }
    // A bogus range never stats.
    assert!(map_files_identity(pid, u64::MAX - 0x1000, u64::MAX).is_err());
}
