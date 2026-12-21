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
    include_str!("../corpus/file_bridge.txt")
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
