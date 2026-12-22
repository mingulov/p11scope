use scopekit_heldfile::{MAX_CONSECUTIVE_INTERRUPTED_READS, UnboundedProbeBudget};
use scopekit_identity::file::probe::{
    SelfMappedFallback, fd_is_on_btrfs,
    fd_is_on_overlayfs, has_mappable_bytes, kernel_maps_key_for, opened_file_matches_maps,
    read_self_maps_key_for, read_self_maps_key_for_reader, self_mapped_fallback_detailed,
    self_mapped_fallback_key, unresolved_fd_matches_maps,
};

/// Frozen copies of the ported probe items (see `MIRRORS.toml`).
/// Verbatim: token-identical to the old items ignoring visibility,
/// comments and whitespace. The mapped guard and the fallback enum
/// are supporting shapes (not mirror rows); the probe traits, kernel
/// probe and budget adapter live in the fixtures module (see the
/// re-export note below).
mod oracle {
    use scopekit_identity::file::allowlist::{BTRFS_SUPER_MAGIC, OVERLAYFS_SUPER_MAGIC};
    // The probe traits, kernel probe and budget adapter live in the
    // fixtures module: redeclaring them here would collide with the
    // free-function copies in file-wide whole-item resolution (the
    // trait, its impls and the copy each spell `fn fd_is_on_*`).
    // Re-exported so tests keep the `oracle::` paths; imports sit
    // outside the compared bodies and keep them token-identical.
    pub use crate::probe_fixtures::{
        BudgetAdapter, CaptureWorkBudget, KernelSelfMappingProbe, ProbeBudget, SelfMappingProbe,
        UnboundedProbeBudget,
    };
    use std::os::fd::AsRawFd as _;

    /// Copy of `Device` (`crates/shared/scopekit-procfs/src/maps.rs`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Device {
        pub major: u64,
        pub minor: u64,
    }

    /// Copy of `ObjectKey` (`crates/shared/scopekit-procfs/src/maps.rs`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct ObjectKey {
        pub device: Device,
        pub inode: u64,
    }

    /// Copy of `fd_fstatfs_type` (`crates/manifest/src/identity/mapping.rs:23`).
    pub fn fd_fstatfs_type(file: &std::fs::File) -> Result<u64, String> {
        let mut buf = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: `fstatfs` fills `buf` for a valid fd and is only read on success.
        if unsafe { libc::fstatfs(file.as_raw_fd(), buf.as_mut_ptr()) } != 0 {
            return Err(format!(
                "fstatfs failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: the successful `fstatfs` above initialized `buf`.
        // `f_type` is signed on glibc and unsigned on musl; the magic fits both.
        #[allow(clippy::unnecessary_cast)]
        Ok(unsafe { buf.assume_init().f_type as u64 })
    }

    /// Copy of `fd_is_on_overlayfs` (`crates/manifest/src/identity/mapping.rs:44`).
    pub fn fd_is_on_overlayfs(file: &std::fs::File) -> bool {
        fd_fstatfs_type(file).is_ok_and(|magic| magic == OVERLAYFS_SUPER_MAGIC)
    }

    /// Copy of `fd_is_on_btrfs` (`crates/manifest/src/identity/mapping.rs:52`).
    pub fn fd_is_on_btrfs(file: &std::fs::File) -> bool {
        fd_fstatfs_type(file).is_ok_and(|magic| magic & 0xffff_ffff == BTRFS_SUPER_MAGIC)
    }

    /// Copy of `has_mappable_bytes` (`crates/manifest/src/identity/mapping.rs:57`).
    pub fn has_mappable_bytes(file: &std::fs::File) -> bool {
        file.metadata().is_ok_and(|metadata| metadata.len() != 0)
    }

    /// Copy of `kernel_maps_key_for` (`crates/manifest/src/identity/mapping.rs:66`).
    pub fn kernel_maps_key_for(
        file: &std::fs::File,
        budget: &mut dyn ProbeBudget,
    ) -> Option<ObjectKey> {
        if !has_mappable_bytes(file) {
            return None;
        }
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let len = usize::try_from(page).unwrap_or(4096).max(1);
        // SAFETY: one private read-only page of a borrowed valid fd at
        // offset 0; never PROT_EXEC; unmapped by the guard below.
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
            return None;
        }
        let _mapping = MappedProbe { base, len };
        read_self_maps_key_for(base as u64, budget)
    }

    /// Copy of `MappedProbe` (`crates/manifest/src/identity/mapping.rs:97`). Supporting shape.
    struct MappedProbe {
        base: *mut libc::c_void,
        len: usize,
    }

    impl Drop for MappedProbe {
        fn drop(&mut self) {
            // SAFETY: the probe mapped exactly this range with mmap, owns it
            // exclusively, and Drop runs once.
            unsafe {
                libc::munmap(self.base, self.len);
            }
        }
    }

    /// Copy of `read_self_maps_key_for` (`crates/manifest/src/identity/mapping.rs:117`).
    pub fn read_self_maps_key_for(addr: u64, budget: &mut dyn ProbeBudget) -> Option<ObjectKey> {
        let mut reader = std::fs::File::open("/proc/self/maps").ok()?;
        read_self_maps_key_for_reader(addr, budget, &mut reader)
    }

    /// Transcribed copy of `MAX_CONSECUTIVE_INTERRUPTED_READS`
    /// (`crates/manifest/src/io_capped.rs:14`). Not a mirror row (consts
    /// are not mirrorable items); pinned by the bound-equality test
    /// against the live manifest constant below.
    pub const MAX_CONSECUTIVE_INTERRUPTED_READS: u32 = 100;

    /// Copy of `read_self_maps_key_for_reader` (`crates/manifest/src/identity/mapping.rs:127`).
    pub fn read_self_maps_key_for_reader(
        addr: u64,
        budget: &mut dyn ProbeBudget,
        reader: &mut dyn std::io::Read,
    ) -> Option<ObjectKey> {
        let mut operation_bytes = 0u64;
        let mut pending = Vec::new();
        let mut chunk = vec![0u8; 4096];
        let mut interrupted = 0u32;
        loop {
            if budget.probe_expired() {
                return None;
            }
            let allowed = budget.probe_allowed_io(operation_bytes, chunk.len());
            if allowed == 0 {
                return None;
            }
            if !budget.probe_spend() {
                return None;
            }
            let read = match reader.read(&mut chunk[..allowed]) {
                Ok(read) => read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                    // A signal storm (or a hostile reader) reports EINTR
                    // forever; stop after the same bound as every
                    // positional read loop instead of spinning.
                    interrupted = interrupted.saturating_add(1);
                    if interrupted > MAX_CONSECUTIVE_INTERRUPTED_READS {
                        return None;
                    }
                    continue;
                }
                Err(_) => return None,
            };
            interrupted = 0;
            // A hostile reader may report past the offered slice: clamp
            // to the bytes actually offered, never panic the slice below.
            let read = read.min(allowed);
            budget.probe_record_io(read);
            operation_bytes = operation_bytes.saturating_add(read as u64);
            if read == 0 {
                if pending.is_empty() {
                    return None;
                }
                return parse_probed_maps_line(&pending, addr).ok().flatten();
            }
            pending.extend_from_slice(&chunk[..read]);
            while let Some(end) = pending.iter().position(|byte| *byte == b'\n') {
                let line: Vec<u8> = pending.drain(..=end).collect();
                if !budget.probe_spend() {
                    return None;
                }
                match parse_probed_maps_line(&line[..line.len() - 1], addr) {
                    Ok(Some(key)) => return Some(key),
                    Ok(None) => {}
                    Err(()) => return None,
                }
            }
            // A real maps line is hundreds of bytes; a megabyte without a
            // newline is not one. Fail closed instead of buffering on.
            if pending.len() > 1024 * 1024 {
                return None;
            }
        }
    }

    /// Copy of `opened_file_matches_maps` (`crates/manifest/src/identity/mapping.rs:197`).
    pub fn opened_file_matches_maps(
        file: &std::fs::File,
        fd_key: ObjectKey,
        maps_key: ObjectKey,
        budget: &mut dyn ProbeBudget,
        probe: &impl SelfMappingProbe,
    ) -> bool {
        if fd_key == maps_key {
            return true;
        }
        if !probe.fd_is_on_overlayfs(file) && !probe.fd_is_on_btrfs(file) {
            return false;
        }
        if !has_mappable_bytes(file) {
            return false;
        }
        probe
            .kernel_maps_key(file, budget)
            .is_some_and(|probed| probed == maps_key)
    }

    /// Copy of `SelfMappedFallback` (`crates/manifest/src/identity/mapping.rs:224`). Supporting shape.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SelfMappedFallback {
        Split(ObjectKey),
        Agrees,
        Inconclusive,
    }

    /// Copy of `fstatfs_failed` (`crates/manifest/src/identity/mapping.rs:242`). Supporting shape.
    fn fstatfs_failed(file: &std::fs::File) -> bool {
        let mut buf = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: `fstatfs` fills `buf` for a valid fd; only the status is read.
        unsafe { libc::fstatfs(file.as_raw_fd(), buf.as_mut_ptr()) != 0 }
    }

    /// Copy of `self_mapped_fallback_detailed` (`crates/manifest/src/identity/mapping.rs:256`).
    pub fn self_mapped_fallback_detailed(
        file: &std::fs::File,
        fd_key: ObjectKey,
        budget: &mut dyn ProbeBudget,
        probe: &impl SelfMappingProbe,
    ) -> SelfMappedFallback {
        if file.metadata().is_err() || fstatfs_failed(file) {
            return SelfMappedFallback::Inconclusive;
        }
        if !probe.fd_is_on_overlayfs(file) && !probe.fd_is_on_btrfs(file) {
            return SelfMappedFallback::Agrees;
        }
        if !has_mappable_bytes(file) {
            return SelfMappedFallback::Agrees;
        }
        match probe.kernel_maps_key(file, budget) {
            None => SelfMappedFallback::Inconclusive,
            Some(probed) if probed != fd_key => SelfMappedFallback::Split(probed),
            Some(_) => SelfMappedFallback::Agrees,
        }
    }

    /// Copy of `self_mapped_fallback_key` (`crates/manifest/src/identity/mapping.rs:282`).
    pub fn self_mapped_fallback_key(
        file: &std::fs::File,
        fd_key: ObjectKey,
        budget: &mut dyn ProbeBudget,
        probe: &impl SelfMappingProbe,
    ) -> Option<ObjectKey> {
        match self_mapped_fallback_detailed(file, fd_key, budget, probe) {
            SelfMappedFallback::Split(probed) => Some(probed),
            SelfMappedFallback::Agrees | SelfMappedFallback::Inconclusive => None,
        }
    }

    /// Copy of `split_field` (`crates/manifest/src/identity/mapping.rs:295`).
    fn split_field(field: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
        let position = field.iter().position(|byte| *byte == separator)?;
        Some((&field[..position], &field[position + 1..]))
    }

    /// Copy of `parse_hex_field` (`crates/manifest/src/identity/mapping.rs:301`).
    fn parse_hex_field(field: &[u8]) -> Option<u64> {
        if field.is_empty() || !field.iter().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        std::str::from_utf8(field)
            .ok()
            .and_then(|text| u64::from_str_radix(text, 16).ok())
    }

    /// Copy of `parse_decimal_field` (`crates/manifest/src/identity/mapping.rs:311`).
    fn parse_decimal_field(field: &[u8]) -> Option<u64> {
        if field.is_empty() || !field.iter().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        // The digit pre-check above already rejected `+`, which `parse` accepts.
        std::str::from_utf8(field)
            .ok()
            .and_then(|text| text.parse().ok())
    }

    /// Copy of `parse_probed_maps_line` (`crates/manifest/src/identity/mapping.rs:327`).
    fn parse_probed_maps_line(line: &[u8], addr: u64) -> Result<Option<ObjectKey>, ()> {
        // <start>-<end> <perms> <offset> <major:minor hex> <inode decimal> [path]
        let mut fields = line
            .split(u8::is_ascii_whitespace)
            .filter(|field| !field.is_empty());
        let range = fields.next().ok_or(())?;
        fields.next().ok_or(())?;
        fields.next().ok_or(())?;
        let device = fields.next().ok_or(())?;
        let inode = fields.next().ok_or(())?;
        let (start, end) = split_field(range, b'-').ok_or(())?;
        let (major, minor) = split_field(device, b':').ok_or(())?;
        let start = parse_hex_field(start).ok_or(())?;
        let end = parse_hex_field(end).ok_or(())?;
        if start >= end {
            return Err(());
        }
        let major = parse_hex_field(major).ok_or(())?;
        let minor = parse_hex_field(minor).ok_or(())?;
        let inode = parse_decimal_field(inode).ok_or(())?;
        if start <= addr && addr < end {
            Ok(Some(ObjectKey {
                device: Device { major, minor },
                inode,
            }))
        } else {
            Ok(None)
        }
    }

    /// Copy of `unresolved_fd_matches_maps`
    /// (`src/discovery/identity/file_proofs_identity.rs:349`).
    pub fn unresolved_fd_matches_maps(
        file: &std::fs::File,
        fd_key: ObjectKey,
        maps_key: ObjectKey,
        budget: &mut CaptureWorkBudget,
    ) -> bool {
        if fd_key == maps_key {
            return true;
        }
        KernelSelfMappingProbe
            .kernel_maps_key(file, &mut BudgetAdapter(budget))
            .is_some_and(|probed| probed == maps_key)
    }

    /// Copy of `opened_key_mismatch` (`src/discovery/scan/witness.rs:832`).
    pub fn opened_key_mismatch(actual: ObjectKey, expected: ObjectKey) -> String {
        format!(
            "opened object identity {}:{} inode {} does not match mapped object {}:{} inode {}",
            actual.device.major,
            actual.device.minor,
            actual.inode,
            expected.device.major,
            expected.device.minor,
            expected.inode
        )
    }
}

/// A real file for probe fixtures (same `TMPDIR`-aware pattern).
fn probe_tempfile(name: &str) -> (std::path::PathBuf, std::fs::File) {
    let dir = std::env::temp_dir().join(format!(
        "p11scope-identity-probe-{}-{name}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("probed.so");
    std::fs::write(&path, "p11scope-self-mapping-probe:page-one").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    (path, file)
}
