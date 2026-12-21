//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Pre-arm mapping-instant witness (WU-13 P-C phase 2): short-lived startup
//! object proving no scope member had the pinned provider mapped between
//! scope start and attach-complete.

pub(crate) static WITNESS_OBJECT: &[u8] =
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/p11scope-ebpf-prearm-witness"));

pub(crate) const PROGRAM_UNMAP: &str = "p11_pw_unmap";
pub(crate) const PROGRAM_DEPART_EXIT: &str = "p11_pw_depart_exit";
pub(crate) const PROGRAM_DEPART_EXEC: &str = "p11_pw_depart_exec";
pub(crate) const PROGRAM_DEPART: &str = "p11_pw_depart";
pub(crate) const PROGRAM_TORN: &str = "p11_pw_torn";
pub(crate) const PROGRAM_MIGRATE: &str = "p11_pw_migrate";
pub(crate) const PROGRAM_WALK: &str = "p11_pw_walk";

/// ABI mirrors of `crates/ebpf/native/prearm_witness.h`. Sizes are pinned by
/// the object-shape test below; change both together.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PwCfg {
    pub active: u32,
    pub scope_kind: u32,
    pub target_tgid: u32,
    pub calib_tid: u32,
    pub cgroup_id: u64,
    pub calib_index: u32,
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PwWatchedKey {
    pub s_dev: u64,
    pub i_ino: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PwCalibSlot {
    pub hits: u64,
    pub s_dev: u64,
    pub i_ino: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PwState {
    pub busy: u64,
    pub seq: u64,
    pub latch_slots: u64,
    pub torn_slots: u64,
    pub found_slots: u64,
    pub migrations: u64,
    pub pending_in: u64,
    pub pending_out: u64,
    pub faults: u64,
    pub stuck: u64,
    pub walk_end: u64,
    pub walk_runs: u64,
    pub walk_vmas: u64,
}

const _: () = assert!(size_of::<PwCfg>() == 32);
const _: () = assert!(size_of::<PwWatchedKey>() == 16);
const _: () = assert!(size_of::<PwCalibSlot>() == 24);
const _: () = assert!(size_of::<PwState>() == 104);

// SAFETY: repr(C) with only integer fields; all bit patterns valid.
unsafe impl aya::Pod for PwCfg {}
unsafe impl aya::Pod for PwWatchedKey {}
unsafe impl aya::Pod for PwCalibSlot {}
unsafe impl aya::Pod for PwState {}

/// Load error for the witness object.
#[derive(Debug)]
pub(crate) enum LoadError {
    /// A required program is missing from the object.
    MissingProgram(&'static str),
    /// aya failed to load (includes unparseable bytes).
    Aya(String),
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoadError::MissingProgram(name) => write!(f, "witness program missing: {name}"),
            LoadError::Aya(detail) => write!(f, "witness load failed: {detail}"),
        }
    }
}

impl std::error::Error for LoadError {}

/// A loaded witness object with verified programs. The departure family
/// (exit/exec pair vs single) is resolved by the caller (P2-3); this loader
/// verifies the five family-independent programs plus whichever depart
/// programs the caller names.
pub(crate) struct StrictWitness {
    pub ebpf: aya::Ebpf,
}

/// Programs to verify at load: the family-independent set plus the
/// caller's departure programs. The migrate program loads only for
/// `--cgroup` (spec §4.4).
pub(crate) fn witness_load_names(
    depart_programs: &[&'static str],
    need_migrate: bool,
) -> Vec<&'static str> {
    let mut names = vec![PROGRAM_UNMAP, PROGRAM_TORN, PROGRAM_WALK];
    if need_migrate {
        names.push(PROGRAM_MIGRATE);
    }
    names.extend(depart_programs.iter().copied());
    names
}

/// Strict load: maps plus the named programs, with CO-RE relocated against
/// readable `btf`. Every named program must verify; a missing target fails
/// here (no silent skip).
pub(crate) fn load_witness_programs(
    btf: &aya::Btf,
    depart_programs: &[&'static str],
    need_migrate: bool,
) -> Result<StrictWitness, LoadError> {
    let mut loader = aya::EbpfLoader::new();
    loader.btf(Some(btf));
    let mut ebpf = loader
        .load(WITNESS_OBJECT)
        .map_err(|error| LoadError::Aya(format!("{error:#}")))?;
    for name in witness_load_names(depart_programs, need_migrate) {
        let program = ebpf
            .program_mut(name)
            .ok_or(LoadError::MissingProgram(name))?;
        match name {
            PROGRAM_WALK => {
                let program: &mut aya::programs::Iter =
                    program
                        .try_into()
                        .map_err(|error: aya::programs::ProgramError| {
                            LoadError::Aya(format!("{error:#}"))
                        })?;
                program
                    .load(crate::attach::identity_iter::ITER_TYPE_TASK_VMA, btf)
                    .map_err(|error| LoadError::Aya(format!("{error:#}")))?;
            }
            PROGRAM_TORN => {
                let program: &mut aya::programs::FExit =
                    program
                        .try_into()
                        .map_err(|error: aya::programs::ProgramError| {
                            LoadError::Aya(format!("{error:#}"))
                        })?;
                program
                    .load("exit_mmap", btf)
                    .map_err(|error| LoadError::Aya(format!("{error:#}")))?;
            }
            PROGRAM_UNMAP => {
                let program: &mut aya::programs::FEntry =
                    program
                        .try_into()
                        .map_err(|error: aya::programs::ProgramError| {
                            LoadError::Aya(format!("{error:#}"))
                        })?;
                program
                    .load("uprobe_munmap", btf)
                    .map_err(|error| LoadError::Aya(format!("{error:#}")))?;
            }
            PROGRAM_MIGRATE => {
                let program: &mut aya::programs::FEntry =
                    program
                        .try_into()
                        .map_err(|error: aya::programs::ProgramError| {
                            LoadError::Aya(format!("{error:#}"))
                        })?;
                program
                    .load("cgroup_migrate", btf)
                    .map_err(|error| LoadError::Aya(format!("{error:#}")))?;
            }
            PROGRAM_DEPART_EXIT => {
                let program: &mut aya::programs::FEntry =
                    program
                        .try_into()
                        .map_err(|error: aya::programs::ProgramError| {
                            LoadError::Aya(format!("{error:#}"))
                        })?;
                program
                    .load("exit_mm_release", btf)
                    .map_err(|error| LoadError::Aya(format!("{error:#}")))?;
            }
            PROGRAM_DEPART_EXEC => {
                let program: &mut aya::programs::FEntry =
                    program
                        .try_into()
                        .map_err(|error: aya::programs::ProgramError| {
                            LoadError::Aya(format!("{error:#}"))
                        })?;
                program
                    .load("exec_mm_release", btf)
                    .map_err(|error| LoadError::Aya(format!("{error:#}")))?;
            }
            PROGRAM_DEPART => {
                let program: &mut aya::programs::FEntry =
                    program
                        .try_into()
                        .map_err(|error: aya::programs::ProgramError| {
                            LoadError::Aya(format!("{error:#}"))
                        })?;
                program
                    .load("mm_exit_exec_release", btf)
                    .map_err(|error| LoadError::Aya(format!("{error:#}")))?;
            }
            _ => return Err(LoadError::MissingProgram(name)),
        }
    }
    Ok(StrictWitness { ebpf })
}

/// Departure family resolved from kernel BTF.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DepartFamily {
    /// Linux 6.6-7.2: `exit_mm_release` + `exec_mm_release`.
    Pair,
    /// Linux 7.3+: `mm_exit_exec_release`.
    Single,
}

/// Why the witness is unavailable (keeps today's output).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Unavailable {
    Btf(String),
    Lto(String),
    Ftrace(String),
    Pidns(String),
    TooManyFiles,
    /// A calibration step refused: per-file calibration (mmap, calib
    /// slot read, identity match) or the departure calibration. Kept
    /// separate from BTF problems so the diagnostic names the step —
    /// an observer in its own mount namespace fails here when its
    /// mount table cannot resolve the layer files, fail closed.
    Calibration(String),
}

impl Unavailable {
    /// Reason class for the §6.1 diagnostic line (no values).
    pub(crate) fn class(&self) -> &'static str {
        match self {
            Unavailable::Btf(_) => "btf",
            Unavailable::Lto(_) => "lto",
            Unavailable::Ftrace(_) => "ftrace",
            Unavailable::Pidns(_) => "pidns",
            Unavailable::TooManyFiles => "too-many-files",
            Unavailable::Calibration(_) => "calibration",
        }
    }
}

/// Raw BTF prototype checker following the `instance.rs` precedent: exact
/// FUNC name (exactly one), arity, return void/int, and for pointer params
/// the pointee struct name; scalar params must be integers (typedefs
/// resolved, so `bool` passes as Int).
fn btf_proto_is_exact(raw: &[u8], func: &[u8], ret_int: bool, params: &[Param]) -> bool {
    let word = |bytes: &[u8], at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(
            bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
        ))
    };
    let checked = || -> Option<bool> {
        if raw.get(..4)? != [0x9f, 0xeb, 1, 0] {
            return Some(false);
        }
        let header = word(raw, 4)? as usize;
        if header < 24 {
            return Some(false);
        }
        let type_start = header.checked_add(word(raw, 8)? as usize)?;
        let type_end = type_start.checked_add(word(raw, 12)? as usize)?;
        let string_start = header.checked_add(word(raw, 16)? as usize)?;
        let string_end = string_start.checked_add(word(raw, 20)? as usize)?;
        let types = raw.get(type_start..type_end)?;
        let strings = raw.get(string_start..string_end)?;
        let name = |offset: u32| -> Option<&[u8]> {
            let tail = strings.get(offset as usize..)?;
            Some(&tail[..tail.iter().position(|byte| *byte == 0)?])
        };
        let mut nodes = vec![&[][..]];
        let mut cursor = 0usize;
        while cursor < types.len() {
            let record = types.get(cursor..)?;
            let info = word(record, 4)?;
            let kind = (info >> 24) & 31;
            let count = (info & 65535) as usize;
            let extra = match kind {
                0 | 2 | 7 | 8 | 9 | 10 | 11 | 12 | 16 | 18 => 0,
                1 | 14 | 17 => 4,
                3 => 12,
                4 | 5 | 15 | 19 => count.checked_mul(12)?,
                6 | 13 => count.checked_mul(8)?,
                _ => return Some(false),
            };
            let length = 12usize.checked_add(extra)?;
            nodes.push(record.get(..length)?);
            cursor = cursor.checked_add(length)?;
        }
        let resolve = |mut id: u32| -> Option<&[u8]> {
            for _ in 0..32 {
                let node = *nodes.get(id as usize)?;
                let kind = (word(node, 4)? >> 24) & 31;
                if !matches!(kind, 8 | 9 | 10 | 11 | 18) {
                    return Some(node);
                }
                id = word(node, 8)?;
            }
            None
        };
        let node_kind = |node: &[u8]| -> Option<u32> { Some((word(node, 4)? >> 24) & 31) };
        let mut functions = nodes.iter().skip(1).filter(|node| {
            word(node, 4).is_some_and(|info| (info >> 24) & 31 == 12)
                && word(node, 0).and_then(name) == Some(func)
        });
        let function = functions.next()?;
        if functions.next().is_some() {
            return Some(false);
        }
        let proto = resolve(word(function, 8)?)?;
        if node_kind(proto)? != 13 {
            return Some(false);
        }
        let vlen = (word(proto, 4)? & 65535) as usize;
        if vlen != params.len() {
            return Some(false);
        }
        let ret_id = word(proto, 8)?;
        if ret_int {
            let ret = resolve(ret_id)?;
            if node_kind(ret)? != 1 {
                return Some(false);
            }
        } else if ret_id != 0 {
            return Some(false);
        }
        for (index, want) in params.iter().enumerate() {
            let param_id = word(proto, 16 + index * 8)?;
            match want {
                Param::Int => {
                    let param = resolve(param_id)?;
                    if node_kind(param)? != 1 {
                        return Some(false);
                    }
                }
                Param::Ptr(struct_name) => {
                    let pointer = resolve(param_id)?;
                    if node_kind(pointer)? != 2 {
                        return Some(false);
                    }
                    let target = resolve(word(pointer, 8)?)?;
                    if node_kind(target)? != 4 {
                        return Some(false);
                    }
                    if name(word(target, 0)?)? != struct_name.as_bytes() {
                        return Some(false);
                    }
                }
            }
        }
        Some(true)
    };
    checked().unwrap_or(false)
}

#[derive(Clone, Copy)]
enum Param {
    Int,
    Ptr(&'static str),
}

fn exit_mm_proto_is_exact(raw: &[u8]) -> bool {
    btf_proto_is_exact(
        raw,
        b"exit_mm_release",
        false,
        &[Param::Ptr("task_struct"), Param::Ptr("mm_struct")],
    )
}

fn mm_exit_exec_proto_is_exact(raw: &[u8]) -> bool {
    btf_proto_is_exact(
        raw,
        b"mm_exit_exec_release",
        false,
        &[Param::Ptr("task_struct"), Param::Ptr("mm_struct")],
    )
}

fn unmap_proto_is_exact(raw: &[u8]) -> bool {
    btf_proto_is_exact(
        raw,
        b"uprobe_munmap",
        false,
        &[Param::Ptr("vm_area_struct"), Param::Int, Param::Int],
    )
}

fn exit_mmap_proto_is_exact(raw: &[u8]) -> bool {
    btf_proto_is_exact(raw, b"exit_mmap", false, &[Param::Ptr("mm_struct")])
}

fn migrate_proto_is_exact(raw: &[u8]) -> bool {
    btf_proto_is_exact(
        raw,
        b"cgroup_migrate",
        true,
        &[
            Param::Ptr("task_struct"),
            Param::Int,
            Param::Ptr("cgroup_mgctx"),
        ],
    )
}

/// Resolve the departure family from raw host BTF: exactly one of the
/// 6.6-7.2 pair or the 7.3+ single, each with an exact prototype.
pub(crate) fn resolve_depart_family(raw_btf: &[u8]) -> Result<DepartFamily, Unavailable> {
    let pair =
        exit_mm_proto_is_exact(raw_btf) && super::instance::exec_release_proto_is_exact(raw_btf);
    let single = mm_exit_exec_proto_is_exact(raw_btf);
    match (pair, single) {
        (true, false) => Ok(DepartFamily::Pair),
        (false, true) => Ok(DepartFamily::Single),
        _ => Err(Unavailable::Btf(
            "no exact departure family: need the exit/exec pair or the single".into(),
        )),
    }
}

/// Check every witness target prototype; `need_migrate` is true for
/// `--cgroup` only. The departure family must resolve exactly.
pub(crate) fn check_target_protos(raw_btf: &[u8], need_migrate: bool) -> Result<(), Unavailable> {
    if !unmap_proto_is_exact(raw_btf) {
        return Err(Unavailable::Btf(
            "no exact uprobe_munmap hook: void(vm_area_struct *, start, end)".into(),
        ));
    }
    if !exit_mmap_proto_is_exact(raw_btf) {
        return Err(Unavailable::Btf(
            "no exact exit_mmap hook: void(mm_struct *)".into(),
        ));
    }
    if need_migrate && !migrate_proto_is_exact(raw_btf) {
        return Err(Unavailable::Btf(
            "no exact cgroup_migrate hook: int(task_struct *, threadgroup, cgroup_mgctx *)".into(),
        ));
    }
    resolve_depart_family(raw_btf).map(|_| ())
}

/// Startup gates: file count, PID namespace, ftrace, LTO (addendum §8.1).
pub(crate) fn gate_startup(
    paths_len: usize,
    pidns_initial: bool,
    ftrace_enabled: Option<String>,
    lto_refusal: Option<String>,
) -> Result<(), Unavailable> {
    if !(1..=64).contains(&paths_len) {
        return Err(Unavailable::TooManyFiles);
    }
    if !pidns_initial {
        return Err(Unavailable::Pidns(
            "witness needs the initial PID namespace".into(),
        ));
    }
    match ftrace_enabled.as_deref().map(str::trim) {
        Some("1") => {}
        _ => {
            return Err(Unavailable::Ftrace(
                "witness needs /proc/sys/kernel/ftrace_enabled = 1".into(),
            ));
        }
    }
    if let Some(reason) = lto_refusal {
        return Err(Unavailable::Lto(reason));
    }
    Ok(())
}

// P2-4 startup driver seam (RED stubs).

/// Scriptable kernel backend for `start_with`: map writes/reads, attach.
/// Production uses live aya maps; tests script every return.
pub(crate) trait WitnessBackend {
    type Error: std::fmt::Debug;
    fn write_cfg(&mut self, cfg: &PwCfg) -> Result<(), Self::Error>;
    fn attach(&mut self, family: DepartFamily, need_migrate: bool) -> Result<(), Self::Error>;
    fn read_calib(&mut self, index: u32) -> Result<PwCalibSlot, Self::Error>;
    fn read_self_departs(&mut self) -> Result<u64, Self::Error>;
    fn insert_watched(&mut self, key: &PwWatchedKey, slot: u32) -> Result<(), Self::Error>;
}

/// One calibrated pre-arm file: held fd, fstat identity, kernel key.
pub(crate) struct WitnessFile {
    #[allow(dead_code)]
    pub fd: std::os::fd::OwnedFd,
    /// fstat identity for the P2-6 pin comparison (kernel key above is for BPF).
    #[allow(dead_code)]
    pub dev: u64,
    #[allow(dead_code)]
    pub ino: u64,
    /// The witness fd's open-time `(ino, size, ctime)`: condition 4
    /// requires it to equal the pre-arm pin's held baseline (a copy-up
    /// between the witness start and the pin rewrites ctime — size is
    /// preserved — while the overlay `(dev, ino)` stays stable, so the
    /// proof relies on ctime), and finalize re-checks it.
    pub pin: crate::discovery::identity::Pin,
    pub key: PwWatchedKey,
}

/// Started witness awaiting finalize (P2-5 owns the walk/close).
pub(crate) struct StartupWitness<B> {
    #[allow(dead_code)]
    pub backend: B,
    pub files: Vec<WitnessFile>,
    pub active_ns: u64,
    /// The scope-start stamp the witness precedes, recorded by the engine
    /// right after `set_scope_start_ns` (§6.2). `None` until recorded.
    pub scope_start_ns: Option<u64>,
}

impl<B: FinalizeBackend> StartupWitness<B> {
    /// Driver finalize (§6.1): `owned` drops the witness and yields no
    /// verdict; otherwise stamp the walk start, run the walk and close,
    /// and assemble per-slot verdicts with their fd identities.
    pub(crate) fn finalize(mut self, owned: bool) -> Option<WitnessVerdict> {
        if owned {
            return None;
        }
        let walk_started_ns = crate::attach::monotonic_ns().unwrap_or(0);
        let ftrace = std::fs::read_to_string("/proc/sys/kernel/ftrace_enabled").ok();
        let verdicts = finalize_with(&mut self.backend, self.files.len(), ftrace);
        let slots = verdicts
            .into_iter()
            .zip(self.files.iter())
            .map(|(verdict, file)| {
                // The witness fd's own pin re-check: a change between
                // startup and finalize (a copy-up rewrites ctime; size is
                // preserved) voids the calibration-time key, so the slot
                // keeps its window even when the walk was clean.
                use std::os::unix::io::AsFd as _;
                let unchanged = crate::discovery::identity::pin_of_fd(file.fd.as_fd())
                    .is_ok_and(|current| current == file.pin);
                WitnessSlot {
                    verdict: if unchanged {
                        verdict
                    } else {
                        FileVerdict::Keep(KeepReason::Calibration)
                    },
                    fd_dev: file.dev,
                    fd_ino: file.ino,
                    pin: file.pin,
                }
            })
            .collect();
        let verdict = WitnessVerdict {
            active_ns: self.active_ns,
            scope_start_ns: self.scope_start_ns,
            walk_started_ns,
            slots,
        };
        // Diagnostics twin of the start-time "witness unavailable" line:
        // names each watched file's finalize verdict (by fd identity, as
        // the evidence JSON renders it), so an operator can tell a voided
        // witness (Keep) from a later proof-condition failure (Clear with
        // a window still emitted). Diagnostics-gated; tests stay silent.
        if crate::run::capture_diagnostics_on() {
            for slot in &verdict.slots {
                eprintln!(
                    "p11scope: pre-arm witness: watched file (dev {} ino {}): {:?}",
                    slot.fd_dev, slot.fd_ino, slot.verdict
                );
            }
        }
        Some(verdict)
    }
}

/// `stat()` of one `map_files` entry while the range is still mapped.
fn map_file_identity(start: u64, end: u64) -> std::result::Result<(u64, u64), String> {
    use std::os::unix::fs::MetadataExt as _;
    let link = std::path::PathBuf::from(format!("/proc/self/map_files/{start:x}-{end:x}"));
    let metadata = std::fs::metadata(&link)
        .map_err(|error| format!("identity of mapped range {start:x}-{end:x}: {error}"))?;
    Ok((metadata.dev(), metadata.ino()))
}

/// Whether the upper layer file is a metadata-only copy-up: the kernel
/// marks those with the `trusted.overlay.metacopy` xattr. Presence is
/// the marker — the value is empty on current kernels (measured
/// 7.0.0-38: the xattr lists, reads 0 bytes, and the file serves the
/// lower data), or 4 bytes plus the digest with verity; the probe reads
/// presence only, so both forms report true. Any probe failure
/// (unprivileged `trusted.*` reads, no xattr) reports false — the
/// fallback then refuses a lower match, fail closed.
pub(crate) fn upper_is_metacopy(upper: &std::path::Path) -> bool {
    upper_is_metacopy_with(upper, |path, name| {
        // SAFETY: path and name are NUL-terminated; a NULL value with
        // size 0 probes presence (returns the value size, 0 for the
        // empty marker). lgetxattr never follows a trailing symlink.
        unsafe { libc::lgetxattr(path.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0) }
    })
}

/// [`upper_is_metacopy`] with an injectable presence probe (unprivileged
/// unit tests cannot fabricate a `trusted.*` xattr).
fn upper_is_metacopy_with(
    upper: &std::path::Path,
    probe: impl Fn(&std::ffi::CStr, &std::ffi::CStr) -> libc::ssize_t,
) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let path = match std::ffi::CString::new(upper.as_os_str().as_bytes()) {
        Ok(path) => path,
        Err(_) => return false,
    };
    let name = c"trusted.overlay.metacopy";
    probe(path.as_c_str(), name) >= 0
}

/// Backing-vs-backing acceptance for an overlay split: the BPF slot
/// carries the backing inode while the mapped-range identity carries
/// the overlay (xino) inode, so direct equality can never hold there.
/// Only the topmost existing layer entry selects the backing file —
/// the upper when it exists, else the first lower that has the path —
/// so a stale lower inode under a live upper copy refuses. A lower
/// match under an existing upper is allowed only for a metacopy
/// upper, which still backs reads from the lower file. Layer files
/// are read with `symlink_metadata` and must be regular files.
/// `table` is the observer mount table, read once per start through
/// the capture budget by the caller. Fail closed: unreadable tables,
/// unstatable candidates, escapes and non-overlay paths all refuse.
fn calibration_backing_accepted(merged: &std::path::Path, slot_ino: u64, table: &str) -> bool {
    calibration_backing_accepted_with(merged, slot_ino, table, upper_is_metacopy)
}

/// [`calibration_backing_accepted`] with an injectable metacopy probe
/// (the live `trusted.overlay.metacopy` read needs a real metacopy
/// upper, which unprivileged unit tests cannot fabricate).
fn calibration_backing_accepted_with(
    merged: &std::path::Path,
    slot_ino: u64,
    table: &str,
    is_metacopy: impl Fn(&std::path::Path) -> bool,
) -> bool {
    let merged = std::fs::canonicalize(merged).unwrap_or_else(|_| merged.to_path_buf());
    // One layer entry's backing inode: `Ok(None)` when the layer holds
    // no entry at all, `Ok(Some)` for a regular file, `Err` for a
    // non-regular entry (whiteout, symlink, directory) — the topmost
    // existing entry selects the backing file, so a non-regular topmost
    // entry refuses instead of falling through. Only `NotFound` reads
    // as "no entry", and only after the layer root stats as a
    // directory: any other stat failure (an unreadable or missing
    // layer, a looping or blocked entry path) refuses instead of
    // falling through to a lower layer. Read with
    // `symlink_metadata`, which only skips the last path component;
    // intermediate symlinks are still followed.
    fn layer_entry(root: &std::path::Path, path: &std::path::Path) -> Result<Option<u64>, ()> {
        use std::os::unix::fs::MetadataExt as _;
        if !std::fs::metadata(root).is_ok_and(|meta| meta.is_dir()) {
            return Err(());
        }
        let meta = match std::fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(()),
        };
        if meta.file_type().is_file() {
            Ok(Some(meta.ino()))
        } else {
            Err(())
        }
    }
    let upper = crate::discovery::scan::upper_rooted_candidate_from_mountinfo(table, &merged);
    let upper_ino = match upper
        .as_ref()
        .map(|(root, candidate)| layer_entry(root, candidate))
    {
        None | Some(Ok(None)) => None,
        Some(Ok(Some(ino))) => Some(ino),
        Some(Err(())) => return false,
    };
    let mut lower_ino = None;
    for (root, candidate) in
        crate::discovery::scan::lower_rooted_candidates_from_mountinfo(table, &merged)
    {
        match layer_entry(&root, &candidate) {
            Ok(None) => continue,
            Ok(Some(ino)) => {
                lower_ino = Some(ino);
                break;
            }
            Err(()) => return false,
        }
    }
    match (upper_ino, lower_ino) {
        // The topmost existing entry selects the backing file.
        (Some(upper), _) if slot_ino == upper => true,
        (None, Some(lower)) if slot_ino == lower => true,
        // A metadata-only upper still backs reads from the lower file.
        (Some(_), Some(lower))
            if upper
                .as_ref()
                .is_some_and(|(_, candidate)| is_metacopy(candidate))
                && slot_ino == lower =>
        {
            true
        }
        _ => false,
    }
}

/// Test seam: an observer fired between the witness `open()` and its
/// fstat in `start_with`, so unprivileged twins can mutate the file in
/// that window (the live copy-up the pre-open pin refuses). Production
/// builds fire nothing.
#[cfg(test)]
pub(crate) mod open_race_test {
    use std::cell::RefCell;

    type Observer = Box<dyn FnMut(&std::path::Path)>;
    thread_local! {
        static OBSERVER: RefCell<Option<Observer>> = RefCell::new(None);
    }

    struct Restore(Option<Observer>);
    impl Drop for Restore {
        fn drop(&mut self) {
            OBSERVER.with(|observer| observer.replace(self.0.take()));
        }
    }

    pub(crate) fn observe<T>(
        observer: impl FnMut(&std::path::Path) + 'static,
        run: impl FnOnce() -> T,
    ) -> T {
        let previous = OBSERVER.with(|current| current.replace(Some(Box::new(observer))));
        let _restore = Restore(previous);
        run()
    }

    pub(super) fn fired(path: &std::path::Path) {
        OBSERVER.with(|observer| {
            if let Some(observer) = observer.borrow_mut().as_mut() {
                observer(path);
            }
        });
    }
}

/// Start the witness: open + calibrate each file, departure calibration,
/// insert keys, activate. Pure over the backend seam; file syscalls are
/// real (temp files in tests, provider paths in production).
#[allow(clippy::too_many_arguments)]
pub(crate) fn start_with<B: WitnessBackend>(
    paths: &[std::path::PathBuf],
    scope_kind: u32,
    target_tgid: u32,
    cgroup_id: u64,
    need_migrate: bool,
    family: DepartFamily,
    mut backend: B,
    clock: impl Fn() -> u64,
    budget: &mut crate::discovery::scan::CaptureWorkBudget,
) -> Result<StartupWitness<B>, Unavailable> {
    if paths.is_empty() || paths.len() > 64 {
        return Err(Unavailable::TooManyFiles);
    }
    // Open each path, require a regular file, keep fd + fstat.
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut opened: Vec<(
        std::path::PathBuf,
        std::os::fd::OwnedFd,
        u64,
        u64,
        crate::discovery::identity::Pin,
    )> = Vec::new();
    for path in paths {
        // The pre-open pin: a copy-up landing between open() and the
        // open-time pin below would leave the calibration mmap on the
        // lower file while the recorded pin reads post-copy-up state.
        // Copy-up is one-way and sets ctime to the copy-up time, so
        // equal pins across the stat→fstat span mean the held fd has
        // the recorded state — unless the lower's ctime falls in the
        // same timestamp tick (the granularity limit the known
        // limitations name).
        let pre = crate::discovery::identity::pin_from_metadata(&std::fs::metadata(path).map_err(
            |_| Unavailable::Calibration(format!("witness cannot stat {}", path.display())),
        )?);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| {
                Unavailable::Calibration(format!("witness cannot open {}", path.display()))
            })?;
        #[cfg(test)]
        open_race_test::fired(path);
        let meta = file
            .metadata()
            .map_err(|_| Unavailable::Calibration("witness fstat failed".into()))?;
        if !meta.file_type().is_file() {
            return Err(Unavailable::Btf(format!(
                "witness needs regular files: {}",
                path.display()
            )));
        }
        // The open-time pin condition 4 joins against the pre-arm pin's
        // held baseline: recorded here, and required to equal the
        // pre-open pin, so a copy-up inside the open window refuses.
        let open_pin = crate::discovery::identity::pin_of(&file)
            .map_err(|_| Unavailable::Calibration("witness fstat failed".into()))?;
        if open_pin != pre {
            return Err(Unavailable::Calibration(
                "witness file changed while opening".into(),
            ));
        }
        use std::os::unix::fs::MetadataExt as _;
        use std::os::unix::io::{FromRawFd as _, IntoRawFd as _};
        let (dev, ino) = (meta.dev(), meta.ino());
        let raw = file.into_raw_fd();
        // SAFETY: owned fd from an open File.
        let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
        opened.push((path.clone(), fd, dev, ino, open_pin));
    }
    // Inactive cfg, then attach.
    let mut cfg = PwCfg {
        active: 0,
        scope_kind,
        target_tgid,
        calib_tid: 0,
        cgroup_id,
        calib_index: 0,
        pad: 0,
    };
    backend
        .write_cfg(&cfg)
        .map_err(|error| Unavailable::Btf(format!("witness cfg write: {error:?}")))?;
    backend
        .attach(family, need_migrate)
        .map_err(|error| Unavailable::Btf(format!("witness attach: {error:?}")))?;
    // Per-file unmap calibration.
    // SAFETY: gettid has no preconditions.
    let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
    // The observer mount table, read once and lazily through the bounded
    // reader: only a direct calibration mismatch needs it, and one read
    // serves every file of this start. A failed read refuses (fail
    // closed) without retrying per file.
    let mut mountinfo_cache: Option<Option<String>> = None;
    let mut files: Vec<WitnessFile> = Vec::new();
    for (index, (path, fd, dev, ino, open_pin)) in opened.into_iter().enumerate() {
        cfg.calib_tid = tid;
        cfg.calib_index = index as u32;
        backend
            .write_cfg(&cfg)
            .map_err(|error| Unavailable::Calibration(format!("witness calib cfg: {error:?}")))?;
        use std::os::unix::io::AsRawFd as _;
        // SAFETY: fresh private read-only mapping of an open regular file.
        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                fd.as_raw_fd(),
                0,
            )
        };
        if addr == libc::MAP_FAILED {
            return Err(Unavailable::Calibration(
                "witness calibration mmap failed".into(),
            ));
        }
        let start = addr as u64;
        // Prefer the mapped-range identity (as instance calibrate does);
        // fall back to the held fd's fstat when map_files is unreadable
        // (unprivileged unit tests; same file either way).
        let identity = map_file_identity(start, start + 4096).unwrap_or((dev, ino));
        // SAFETY: exactly the mapping created above.
        unsafe { libc::munmap(addr, 4096) };
        let slot = backend
            .read_calib(index as u32)
            .map_err(|error| Unavailable::Calibration(format!("witness calib read: {error:?}")))?;
        if slot.hits != 1 || slot.i_ino == 0 {
            return Err(Unavailable::Calibration(
                "witness calibration mismatch".into(),
            ));
        }
        // Note: s_dev is not compared (Btrfs st_dev differs from the
        // mapped s_dev); the inode plus the held fd identify the file,
        // and the kernel key below carries the true s_dev for BPF.
        // On xino overlay files the slot carries the backing inode
        // while the mapped-range identity carries the overlay inode,
        // so a direct mismatch falls back to backing-vs-backing
        // through the layer candidates — never fstat against maps.
        if slot.i_ino != identity.1 {
            let cached = mountinfo_cache.get_or_insert_with(|| {
                std::fs::File::open("/proc/self/mountinfo")
                    .ok()
                    .and_then(|table| crate::discovery::scan::read_mountinfo(table, budget).ok())
            });
            let accepted = cached
                .as_deref()
                .is_some_and(|table| calibration_backing_accepted(&path, slot.i_ino, table));
            if !accepted {
                return Err(Unavailable::Calibration(
                    "witness calibration mismatch".into(),
                ));
            }
        }
        files.push(WitnessFile {
            fd,
            dev,
            ino,
            pin: open_pin,
            key: PwWatchedKey {
                s_dev: slot.s_dev,
                i_ino: slot.i_ino,
            },
        });
    }
    // Departure calibration: one thread exit must self-depart.
    let departed = std::thread::spawn(|| {}).join().is_ok();
    if !departed {
        return Err(Unavailable::Calibration(
            "witness departure thread failed".into(),
        ));
    }
    let self_departs = backend
        .read_self_departs()
        .map_err(|error| Unavailable::Calibration(format!("witness departs read: {error:?}")))?;
    if self_departs < 1 {
        return Err(Unavailable::Calibration(
            "witness departure calibration missed".into(),
        ));
    }
    // Insert keys, then activate; stamp after the write.
    for (slot, file) in files.iter().enumerate() {
        backend
            .insert_watched(&file.key, slot as u32)
            .map_err(|error| Unavailable::Btf(format!("witness key insert: {error:?}")))?;
    }
    cfg.active = 1;
    cfg.calib_tid = 0;
    backend
        .write_cfg(&cfg)
        .map_err(|error| Unavailable::Btf(format!("witness activate: {error:?}")))?;
    let active_ns = clock();
    Ok(StartupWitness {
        backend,
        files,
        active_ns,
        scope_start_ns: None,
    })
}

/// Live kernel backend: real aya maps + held attach links.
/// Presence-walk deadline (§4.5, §9.3): 10 s, fails closed. An
/// engineering limit to raise when measured.
pub(crate) const WITNESS_WALK_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

pub(crate) struct LiveBackend {
    ebpf: aya::Ebpf,
    #[allow(dead_code)]
    links: Vec<Box<dyn std::any::Any>>,
    last_cfg: PwCfg,
    pidfd: Option<std::os::fd::OwnedFd>,
    #[cfg(test)]
    last_active: u32,
    /// Last walk's `EAGAIN` resumptions and wall time (P2-7 scale cell).
    #[cfg(test)]
    last_walk_resumptions: u64,
    #[cfg(test)]
    last_walk_ns: u64,
}

impl LiveBackend {
    pub(crate) fn from_loaded(ebpf: aya::Ebpf) -> Self {
        Self {
            ebpf,
            links: Vec::new(),
            last_cfg: PwCfg::default(),
            pidfd: None,
            #[cfg(test)]
            last_active: 0,
            #[cfg(test)]
            last_walk_resumptions: 0,
            #[cfg(test)]
            last_walk_ns: 0,
        }
    }

    /// Last walk's measurement: (`EAGAIN` resumptions, wall nanoseconds).
    #[cfg(test)]
    pub(crate) fn last_walk_measurement(&self) -> (u64, u64) {
        (self.last_walk_resumptions, self.last_walk_ns)
    }

    pub(crate) fn set_pidfd(&mut self, pidfd: Option<std::os::fd::OwnedFd>) {
        self.pidfd = pidfd;
    }

    /// Last written `active` (privileged twin check; avoids a CFG map read
    /// so the STATE/CALIB-only contract holds).
    #[cfg(test)]
    pub(crate) fn read_active(&self) -> Result<u32, String> {
        Ok(self.last_active)
    }
}

impl WitnessBackend for LiveBackend {
    type Error = String;
    fn write_cfg(&mut self, cfg: &PwCfg) -> Result<(), String> {
        use aya::maps::{Array, MapData};
        let mut map: Array<&mut MapData, PwCfg> = Array::try_from(
            self.ebpf
                .map_mut("PW_CFG")
                .ok_or_else(|| "missing PW_CFG map".to_string())?,
        )
        .map_err(|e| format!("{e:?}"))?;
        map.set(0, *cfg, 0).map_err(|e| format!("{e:?}"))?;
        self.last_cfg = *cfg;
        #[cfg(test)]
        {
            self.last_active = cfg.active;
        }
        Ok(())
    }
    fn attach(&mut self, family: DepartFamily, need_migrate: bool) -> Result<(), String> {
        let mut names = vec![PROGRAM_UNMAP, PROGRAM_TORN];
        if need_migrate {
            names.push(PROGRAM_MIGRATE);
        }
        match family {
            DepartFamily::Pair => {
                names.push(PROGRAM_DEPART_EXIT);
                names.push(PROGRAM_DEPART_EXEC);
            }
            DepartFamily::Single => names.push(PROGRAM_DEPART),
        }
        for name in names {
            if name == PROGRAM_TORN {
                let program: &mut aya::programs::FExit = self
                    .ebpf
                    .program_mut(name)
                    .ok_or_else(|| format!("missing program {name}"))?
                    .try_into()
                    .map_err(|e: aya::programs::ProgramError| format!("{e:?}"))?;
                let link = program.attach().map_err(|e| format!("{e:?}"))?;
                self.links.push(Box::new(link));
                continue;
            }
            let program: &mut aya::programs::FEntry = self
                .ebpf
                .program_mut(name)
                .ok_or_else(|| format!("missing program {name}"))?
                .try_into()
                .map_err(|e: aya::programs::ProgramError| format!("{e:?}"))?;
            let link = program.attach().map_err(|e| format!("{e:?}"))?;
            self.links.push(Box::new(link));
        }
        Ok(())
    }
    fn read_calib(&mut self, index: u32) -> Result<PwCalibSlot, String> {
        use aya::maps::{Array, MapData};
        let map: Array<&MapData, PwCalibSlot> = Array::try_from(
            self.ebpf
                .map("PW_CALIB")
                .ok_or_else(|| "missing PW_CALIB map".to_string())?,
        )
        .map_err(|e| format!("{e:?}"))?;
        map.get(&index, 0).map_err(|e| format!("{e:?}"))
    }
    fn read_self_departs(&mut self) -> Result<u64, String> {
        use aya::maps::{Array, MapData};
        let map: Array<&MapData, PwCalibSlot> = Array::try_from(
            self.ebpf
                .map("PW_CALIB")
                .ok_or_else(|| "missing PW_CALIB map".to_string())?,
        )
        .map_err(|e| format!("{e:?}"))?;
        map.get(&64, 0)
            .map(|slot| slot.hits)
            .map_err(|e| format!("{e:?}"))
    }
    fn insert_watched(&mut self, key: &PwWatchedKey, slot: u32) -> Result<(), String> {
        use aya::maps::HashMap;
        let mut map: HashMap<_, PwWatchedKey, u32> = HashMap::try_from(
            self.ebpf
                .map_mut("PW_WATCHED")
                .ok_or_else(|| "missing PW_WATCHED map".to_string())?,
        )
        .map_err(|e| format!("{e:?}"))?;
        map.insert(key, slot, 0).map_err(|e| format!("{e:?}"))
    }
}

/// `bpf_prog_info` prefix through `recursion_misses` (mirrors instance.rs).
#[repr(C)]
struct WitnessProgInfo {
    head: [u8; 192],
    run_time_ns: u64,
    run_cnt: u64,
    recursion_misses: u64,
}

fn witness_prog_misses(fd: std::os::fd::BorrowedFd<'_>) -> std::result::Result<u64, String> {
    use std::os::unix::io::AsRawFd as _;
    #[repr(C)]
    #[derive(Default)]
    struct Attr {
        bpf_fd: u32,
        info_len: u32,
        info: u64,
    }
    let mut info = WitnessProgInfo {
        head: [0; 192],
        run_time_ns: 0,
        run_cnt: 0,
        recursion_misses: 0,
    };
    let mut attr = Attr {
        bpf_fd: fd.as_raw_fd() as u32,
        info_len: size_of_val(&info) as u32,
        info: (&mut info as *mut WitnessProgInfo) as u64,
    };
    // SAFETY: BPF_OBJ_GET_INFO_BY_FD (15) with a live attr and buffer.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            15u32,
            &mut attr as *mut Attr,
            size_of_val(&attr),
        )
    };
    if rc == -1 {
        return Err(format!("prog info: {}", std::io::Error::last_os_error()));
    }
    if attr.info_len < 216 {
        return Err("prog info omits recursion misses".into());
    }
    Ok(info.recursion_misses)
}

impl FinalizeBackend for LiveBackend {
    type Error = String;
    fn run_walk(&mut self) -> Result<WalkOutcome, String> {
        use std::os::fd::AsFd as _;
        let prog_fd = self
            .ebpf
            .program(PROGRAM_WALK)
            .ok_or_else(|| "missing walk program".to_string())?
            .fd()
            .map_err(|e| format!("{e:?}"))?
            .as_fd()
            .try_clone_to_owned()
            .map_err(|e| format!("{e:?}"))?;
        let link = crate::attach::identity_iter::link_create_task_vma(
            prog_fd.as_fd(),
            self.pidfd.as_ref().map(|fd| fd.as_fd()),
        )
        .map_err(|e| format!("link: {e:?}"))?;
        let iter = crate::attach::identity_iter::iter_create(link.as_fd())
            .map_err(|e| format!("iter: {e:?}"))?;
        // The walk program writes no bytes: cap 0 fails closed on any
        // output. EAGAIN resumes the same iterator (§4.5); the deadline
        // and any read error fail the walk.
        let started = std::time::Instant::now();
        let (result, _resumptions) = crate::attach::identity_iter::read_run_counted(
            iter.as_fd(),
            started + WITNESS_WALK_DEADLINE,
            0,
        );
        #[cfg(test)]
        {
            self.last_walk_resumptions = _resumptions;
            self.last_walk_ns = started.elapsed().as_nanos() as u64;
        }
        match result {
            Ok(_) => Ok(WalkOutcome::Done),
            Err(error) => Ok(WalkOutcome::Fatal(format!("{error:?}"))),
        }
    }
    fn read_state(&mut self) -> Result<PwState, String> {
        use aya::maps::{Array, MapData};
        let map: Array<&MapData, PwState> = Array::try_from(
            self.ebpf
                .map("PW_STATE")
                .ok_or_else(|| "missing PW_STATE map".to_string())?,
        )
        .map_err(|e| format!("{e:?}"))?;
        map.get(&0, 0).map_err(|e| format!("{e:?}"))
    }
    fn deactivate(&mut self) -> Result<(), String> {
        // Rewrite the cached cfg with active = 0 (no CFG map read).
        let mut cfg = self.last_cfg;
        cfg.active = 0;
        cfg.calib_tid = 0;
        self.write_cfg(&cfg).map(|_| ())
    }
    fn settle_busy(&mut self, max_flips: u32) -> Result<bool, String> {
        for _ in 0..=max_flips {
            if self.read_state()?.busy == 0 {
                return Ok(true);
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        Ok(self.read_state()?.busy == 0)
    }
    fn settle_balanced(&mut self, max_flips: u32) -> Result<bool, String> {
        Ok(settle_balance_with(
            || {
                self.read_state()
                    .ok()
                    .map(|state| (state.busy, state.pending_in, state.pending_out))
            },
            max_flips,
            || std::thread::sleep(std::time::Duration::from_millis(1)),
        ))
    }
    fn release(&mut self) -> Result<(), String> {
        self.links.clear();
        Ok(())
    }
    fn recursion_misses(&mut self, program: &str) -> Result<u64, String> {
        use std::os::fd::AsFd as _;
        let Some(prog) = self.ebpf.program(program) else {
            return Ok(0);
        };
        let Ok(fd) = prog.fd() else {
            return Ok(0);
        };
        witness_prog_misses(fd.as_fd())
    }
}

// P2-5 finalize seam (RED stubs).

/// One walk attempt outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum WalkOutcome {
    /// Walk reached END cleanly (EAGAIN resumptions included).
    Done,
    /// Walk failure (create, read error, deadline, output): keep windows.
    Fatal(String),
}

/// Per-file finalize verdict (P-C phase 2, §6.1: clean or a reason).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FileVerdict {
    /// All conditions hold: the engine may clear the window.
    Clear,
    /// Keep today's window, for the named reason.
    Keep(KeepReason),
}

/// Why a slot keeps today's window: the §6.1 vocabulary over §8 groups 3-5.
/// Global reasons (walk, close, evidence) apply to every slot; per-slot
/// latch/torn/found apply to their slot only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeepReason {
    /// `latch_slots` has this slot's bit (§8 group 5).
    Latched,
    /// `torn_slots` has this slot's bit (§8 group 5).
    Torn,
    /// `found_slots` has this slot's bit (§8 group 5).
    Found,
    /// A scope member migrated out while active (§8 group 5).
    Migration,
    /// Departures still unresolved at close (§8 group 5).
    Pending,
    /// Kernel faults, or an unreadable close-time state (§8 groups 4-5).
    Fault,
    /// A stuck iterator or hook at close (§8 group 5).
    Stuck,
    /// Verifier recursion misses on a witness program (§8 group 4).
    Recursion,
    /// `ftrace_enabled` dropped before close (§8 group 4).
    Ftrace,
    /// Walk failure: link/iterator, read error, deadline, or END count
    /// (§8 group 3).
    Walk,
    /// The close never quiesced (§8 group 4).
    Quiesce,
    /// The witness fd's own pin changed between startup and finalize
    /// (a copy-up rewrites ctime): the slot keeps its window even when
    /// the walk was clean. `start_with` calibration failures abort with
    /// `Unavailable` before any verdict exists; only `finalize` emits
    /// this reason.
    Calibration,
}

impl KeepReason {
    /// The exact §6.1 lowercase spelling, for twin assertions.
    #[cfg(test)]
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Latched => "latched",
            Self::Torn => "torn",
            Self::Found => "found",
            Self::Migration => "migration",
            Self::Pending => "pending",
            Self::Fault => "fault",
            Self::Stuck => "stuck",
            Self::Recursion => "recursion",
            Self::Ftrace => "ftrace",
            Self::Walk => "walk",
            Self::Quiesce => "quiesce",
            Self::Calibration => "calibration",
        }
    }

    /// Every §6.1 reason, for exhaustive twin coverage.
    #[cfg(test)]
    pub(crate) fn all() -> [Self; 12] {
        [
            Self::Latched,
            Self::Torn,
            Self::Found,
            Self::Migration,
            Self::Pending,
            Self::Fault,
            Self::Stuck,
            Self::Recursion,
            Self::Ftrace,
            Self::Walk,
            Self::Quiesce,
            Self::Calibration,
        ]
    }
}

/// One finalized slot: the per-slot verdict plus the witness fd identity
/// the engine matches against the trusted pin (§6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WitnessSlot {
    pub(crate) verdict: FileVerdict,
    pub(crate) fd_dev: u64,
    pub(crate) fd_ino: u64,
    /// The witness fd's open-time pin, for the condition-4 baseline join.
    pub(crate) pin: crate::discovery::identity::Pin,
}

/// The driver's finalize product (§6.1): stamps plus one slot per input
/// path, in input order. The engine keys slots to objects by pin identity
/// and adds the recorded scope stamp (engine domain) per object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WitnessVerdict {
    pub(crate) active_ns: u64,
    pub(crate) scope_start_ns: Option<u64>,
    pub(crate) walk_started_ns: u64,
    pub(crate) slots: Vec<WitnessSlot>,
}

/// Quiescent-close deadline (§4.6 step 3): 1 s as busy-poll flips.
/// Each flip is one 1 ms sleep plus a state read.
pub(crate) const QUIESCE_MAX_FLIPS: u32 = 1000;

/// Backend operations for finalize (extends the start seam).
pub(crate) trait FinalizeBackend {
    type Error: std::fmt::Debug;
    /// Run one presence walk to EOF.
    fn run_walk(&mut self) -> Result<WalkOutcome, Self::Error>;
    /// Read PW_STATE.
    fn read_state(&mut self) -> Result<PwState, Self::Error>;
    /// Deactivate (active = 0).
    fn deactivate(&mut self) -> Result<(), Self::Error>;
    /// Poll busy until 0; returns true if quiesced within `max_flips` reads.
    fn settle_busy(&mut self, max_flips: u32) -> Result<bool, Self::Error>;
    /// Poll departure balance (idle and `pending_in == pending_out`);
    /// returns true if observed within `max_flips` reads. Best-effort:
    /// finalize proceeds either way and the close-time check decides.
    fn settle_balanced(&mut self, max_flips: u32) -> Result<bool, Self::Error>;
    /// Release hooks and close the object.
    fn release(&mut self) -> Result<(), Self::Error>;
    /// Verifier recursion misses for one program (0 when healthy).
    fn recursion_misses(&mut self, program: &str) -> Result<u64, Self::Error>;
}

/// Balance-drain deadline: 1 s as poll flips, mirroring
/// [`QUIESCE_MAX_FLIPS`]. Each flip is one 1 ms sleep plus a state read.
/// Entries still uncompleted after the drain are pinned or leaked-alive,
/// never slow: measured stuck entries persist past 7 s, so a longer
/// bound only delays the sound Pending verdict.
pub(crate) const BALANCE_MAX_FLIPS: u32 = 1000;

/// Poll departure balance through `read` (which reports
/// `(busy, pending_in, pending_out)` or `None` when the state could
/// not be read): true once an idle balanced read is observed, false
/// after `max_flips` misses. A missed read sleeps once, including the
/// last one; zero flips never read and report false. Read gaps are
/// misses, never errors: the close-time read still decides.
pub(crate) fn settle_balance_with(
    mut read: impl FnMut() -> Option<(u64, u64, u64)>,
    max_flips: u32,
    mut sleep: impl FnMut(),
) -> bool {
    for _ in 0..max_flips {
        if read()
            .is_some_and(|(busy, pending_in, pending_out)| busy == 0 && pending_in == pending_out)
        {
            return true;
        }
        sleep();
    }
    false
}

/// Finalize: one walk, deactivate, balance drain, settle, read,
/// release. Returns per-slot verdicts; any failure keeps windows with
/// its §8 group 3-5 reason. Ordering (walk vs attach) is the engine
/// builder's: only `finish_prearm_capture` knows each object's exact
/// attach stamp. Checks run in close order; the first failure wins for
/// every slot.
///
/// The walk runs exactly once: an abandoned walk emits no END, so a
/// second walk could never satisfy `walk_end == 1` (§8 group 3).
/// EAGAIN resumes inside the single walk (§4.5).
pub(crate) fn finalize_with<B: FinalizeBackend>(
    backend: &mut B,
    slots: usize,
    ftrace_enabled: Option<String>,
) -> Vec<FileVerdict> {
    let keep_all = |reason: KeepReason| vec![FileVerdict::Keep(reason); slots];
    let walk_ok = matches!(backend.run_walk(), Ok(WalkOutcome::Done));
    // Close ordering: deactivate, settle, read, release (always
    // release). A failed deactivate still drains the close, but the
    // state read is then untrusted: the hooks may have stayed live.
    let deactivated = backend.deactivate().is_ok();
    // Balance drain (busy-host churn): the deactivate above froze new
    // departures (their hook stays gated), while torn-completions are
    // ungated by design, so lagged completions keep landing through
    // this settle instead of freezing as PENDING. Best-effort and
    // verdict-neutral: a timeout (a genuinely pinned teardown) proceeds
    // exactly as today, and the close-time Pending check below still
    // decides. Skipped when the walk already failed or the deactivate
    // did, so a doomed close fails fast.
    if walk_ok && deactivated {
        let _ = backend.settle_balanced(BALANCE_MAX_FLIPS);
    }
    let settled = backend.settle_busy(QUIESCE_MAX_FLIPS).unwrap_or(false);
    // Single close-time read (§4.6 step 4): pending is frozen after
    // deactivate + settle, so re-reading cannot observe a change.
    let state = backend.read_state().ok();
    let _ = backend.release();
    if !walk_ok {
        return keep_all(KeepReason::Walk);
    }
    if !deactivated {
        return keep_all(KeepReason::Quiesce);
    }
    if !settled {
        return keep_all(KeepReason::Quiesce);
    }
    let state = match state {
        Some(state) => state,
        // An unreadable close-time state is a fault, not evidence.
        None => return keep_all(KeepReason::Fault),
    };
    // Global conditions (§2.5-7).
    if state.walk_end != 1 {
        return keep_all(KeepReason::Walk);
    }
    if state.faults != 0 {
        return keep_all(KeepReason::Fault);
    }
    if state.stuck != 0 {
        return keep_all(KeepReason::Stuck);
    }
    if state.pending_in != state.pending_out {
        return keep_all(KeepReason::Pending);
    }
    if state.migrations != 0 {
        return keep_all(KeepReason::Migration);
    }
    if ftrace_enabled.as_deref().map(str::trim) != Some("1") {
        return keep_all(KeepReason::Ftrace);
    }
    for program in [
        PROGRAM_UNMAP,
        PROGRAM_DEPART_EXIT,
        PROGRAM_DEPART_EXEC,
        PROGRAM_DEPART,
        PROGRAM_TORN,
        PROGRAM_MIGRATE,
        PROGRAM_WALK,
    ] {
        // Missing programs report 0 misses (not attached on this
        // kernel); an unreadable count on a loaded program is missing
        // health evidence, not a clean bill.
        if !matches!(backend.recursion_misses(program), Ok(0)) {
            return keep_all(KeepReason::Recursion);
        }
    }
    // Per-slot lattice: any bit keeps that slot. A slot with several
    // bits reports found first, then latch, then torn: a positive
    // sighting at close dominates (mprotect splits fire the unmap hook
    // via vma_prepare/complete without detaching anything, so latch can
    // be spurious while found is ground truth); a live detach dominates
    // exit-path (accounted) activity. Pinned live by the P2-7
    // mprotect-dance cell.
    (0..slots)
        .map(|slot| {
            let bit = 1u64 << slot;
            if state.found_slots & bit != 0 {
                FileVerdict::Keep(KeepReason::Found)
            } else if state.latch_slots & bit != 0 {
                FileVerdict::Keep(KeepReason::Latched)
            } else if state.torn_slots & bit != 0 {
                FileVerdict::Keep(KeepReason::Torn)
            } else {
                FileVerdict::Clear
            }
        })
        .collect()
}

/// The witness load's BTF from the process-wide share: prototype
/// checks run over the shared parse's own raw bytes, then the shared
/// parse loads the programs. One read and one parse serve the witness
/// and the attach path together.
fn btf_for_start(
    host: &super::host_btf::HostBtf,
    need_migrate: bool,
) -> Result<(DepartFamily, &aya::Btf), Unavailable> {
    let raw_btf = host
        .original_bytes_for(host.btf())
        .expect("the shared parse binds its own raw bytes");
    check_target_protos(raw_btf, need_migrate)?;
    let family = resolve_depart_family(raw_btf)?;
    Ok((family, host.btf()))
}

/// Classify a shared-cache load failure exactly as the pre-share
/// raw-first order did: unreadable, then prototype, then the preserved
/// parse text. The re-read runs only on this already-failed path.
fn unavailable_for_shared_failure(
    error: &super::host_btf::CachedError,
    need_migrate: bool,
    read_raw: impl FnOnce() -> std::io::Result<Vec<u8>>,
) -> Unavailable {
    let raw_btf = match read_raw() {
        Ok(raw_btf) => raw_btf,
        Err(io) => return Unavailable::Btf(format!("host BTF unreadable: {io}")),
    };
    if let Err(unavailable) = check_target_protos(&raw_btf, need_migrate) {
        return unavailable;
    }
    // The re-read passes every prototype check (which subsumes family
    // resolution), so the shared failure is the parse itself.
    Unavailable::Btf(format!("{error:?}"))
}

/// Top-level start (engine entry): gates, BTF resolve, load, calibrate,
/// activate. Returns Unavailable (never fatal) when the witness cannot
/// run on this kernel/scope; the capture proceeds with today's windows.
pub(crate) fn start(
    paths: &[std::path::PathBuf],
    scope: &crate::attach::Scope,
    pidns_initial: bool,
    budget: &mut crate::discovery::scan::CaptureWorkBudget,
) -> Result<StartupWitness<LiveBackend>, Unavailable> {
    let ftrace = std::fs::read_to_string("/proc/sys/kernel/ftrace_enabled").ok();
    let lto = super::instance::lto_refusal();
    gate_startup(paths.len(), pidns_initial, ftrace, lto)?;
    let (scope_kind, target_tgid, cgroup_id, need_migrate) = match scope {
        crate::attach::Scope::Pid(pid) => (1u32, *pid, 0u64, false),
        crate::attach::Scope::Cgroup { id, .. } => (2u32, 0, *id, true),
        crate::attach::Scope::System => (3u32, 0, 0, false),
    };
    // Fill parses before the prototype checks: one parse on deny kernels, reused by attach.
    let host = match super::host_btf::shared() {
        Ok(host) => host,
        Err(error) => {
            return Err(unavailable_for_shared_failure(&error, need_migrate, || {
                std::fs::read(crate::attach::identity_iter::VMLINUX_BTF_PATH)
            }));
        }
    };
    let (family, btf) = btf_for_start(host, need_migrate)?;
    let depart: &[&'static str] = match family {
        DepartFamily::Pair => &[PROGRAM_DEPART_EXIT, PROGRAM_DEPART_EXEC],
        DepartFamily::Single => &[PROGRAM_DEPART],
    };
    let loaded = load_witness_programs(btf, depart, need_migrate)
        .map_err(|error| Unavailable::Btf(format!("{error}")))?;
    let mut backend = LiveBackend::from_loaded(loaded.ebpf);
    // --pid walks use a pidfd link; cgroup/system walk whole-system.
    if let crate::attach::Scope::Pid(pid) = scope {
        // SAFETY: pidfd_open on a live pid; closed with the backend.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, *pid, 0) };
        if raw < 0 {
            return Err(Unavailable::Btf("witness pidfd_open failed".into()));
        }
        use std::os::unix::io::FromRawFd as _;
        // SAFETY: owned fd from a successful pidfd_open.
        let pidfd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw as i32) };
        backend.set_pidfd(Some(pidfd));
    }
    start_with(
        paths,
        scope_kind,
        target_tgid,
        cgroup_id,
        need_migrate,
        family,
        backend,
        || crate::attach::monotonic_ns().unwrap_or(0),
        budget,
    )
}

#[cfg(test)]
#[path = "prearm_witness_tests.rs"]
mod prearm_witness_tests;

#[cfg(test)]
mod tests;
