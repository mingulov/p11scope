//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/identity_iter.rs

use super::*;

// ---------------------------------------------------------------------------
// aya loader (D2a route decision: the clang object loads as-is).
// ---------------------------------------------------------------------------

/// The clang-built identity object, embedded by `build.rs`. Alignment
/// matters: aya parses it as ELF in place.
pub static IDENTITY_OBJECT: &[u8] =
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/p11scope-ebpf-identity"));

/// Anchor program name in the identity object.
pub const ANCHOR_PROGRAM: &str = "p11_anchor_vma";
/// Target program name in the identity object.
pub const TARGET_PROGRAM: &str = "p11_identity_vma";
/// Iterator type for [`aya::programs::Iter::load`].
pub const ITER_TYPE_TASK_VMA: &str = "task_vma";

/// Why the identity object failed to load.
#[derive(Debug)]
pub enum LoadError {
    /// Object, BTF, or map failure from aya's loader.
    Ebpf(aya::EbpfError),
    /// Program verification failure.
    Program(aya::programs::ProgramError),
    /// A program the object must contain is missing.
    MissingProgram(&'static str),
    /// A verified program fd could not be cloned for the strict receipt.
    FdClone(io::Error),
}

impl From<aya::EbpfError> for LoadError {
    fn from(error: aya::EbpfError) -> Self {
        Self::Ebpf(error)
    }
}

impl From<aya::programs::ProgramError> for LoadError {
    fn from(error: aya::programs::ProgramError) -> Self {
        Self::Program(error)
    }
}

impl From<io::Error> for LoadError {
    fn from(error: io::Error) -> Self {
        Self::FdClone(error)
    }
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ebpf(error) => write!(formatter, "{error:#}"),
            Self::Program(error) => write!(formatter, "{error:#}"),
            Self::MissingProgram(name) => write!(formatter, "program {name} missing from object"),
            Self::FdClone(error) => write!(formatter, "program fd clone failed: {error}"),
        }
    }
}

impl std::error::Error for LoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Ebpf(error) => Some(error),
            Self::Program(error) => Some(error),
            Self::MissingProgram(_) => None,
            Self::FdClone(error) => Some(error),
        }
    }
}

/// Extract the kernel verifier log carried by a loader failure, if any.
/// Program-load failures always carry one (even permission-looking
/// `EACCES`: verifier rejections arrive with that errno); object-side
/// failures carry none.
pub fn verifier_log_of(error: &LoadError) -> Option<String> {
    let program = match error {
        LoadError::Program(program) => program,
        LoadError::Ebpf(aya::EbpfError::ProgramError(program)) => program,
        _ => return None,
    };
    match program {
        aya::programs::ProgramError::LoadError { verifier_log, .. } => {
            Some(verifier_log.to_string())
        }
        _ => None,
    }
}

/// Unverified load: parse, CO-RE relocation, and map creation only.
/// `None` disables relocation and leaves the programs unloaded; even with
/// `Some`, this function never loads a program. It exists for the
/// explicitly-unprivileged smoke test, which proves parsing and syscall
/// reachability. It MUST never back a "verified" or "loaded" claim: use
/// [`load_identity_object_strict`], which requires readable BTF and both
/// verified program fds.
pub fn load_identity_object_unverified(btf: Option<&aya::Btf>) -> Result<aya::Ebpf, LoadError> {
    let mut loader = aya::EbpfLoader::new();
    loader.btf(btf);
    let ebpf = loader.load(IDENTITY_OBJECT)?;
    Ok(ebpf)
}

/// A verified identity object: both `iter/task_vma` programs passed the
/// kernel verifier, and their fds are retained here as the receipt.
pub struct StrictIdentity {
    /// The loaded object (maps + both verified programs).
    pub ebpf: aya::Ebpf,
    /// Cloned fd of the verified anchor program.
    pub anchor_fd: OwnedFd,
    /// Cloned fd of the verified target program.
    pub target_fd: OwnedFd,
}

/// FDs one strict identity load retains: the 5 maps (`anchors`,
/// `anchor_slots`, `anchor_observed`, `config`, `scope_bitmap`) plus
/// the 2 verified programs, plus the 2 cloned program fds above, plus
/// the one shared BTF fd aya retains through program data (one distinct
/// fd via `Arc`; `iter` loads fail when its BTF load fails, so a
/// successful strict load holds it).
/// Pinned against `vma_identity.c` by `strict_load_fd_cost_matches_object`.
pub(crate) const STRICT_LOAD_RETAINED_FDS: usize = 10;

/// FDs the functional probe holds above its probe object at its iterator
/// peak: the 2 anchor files, the observer pidfd, and one attach link
/// plus its iterator (runs are sequential). The fork pipe's read end
/// closes before the first iterator runs, so it is not counted.
/// Nested, the child pidfd replaces the observer pidfd (closed first),
/// so the peak stays 5 there too.
pub(crate) const FUNCTIONAL_PROBE_TRANSIENT_FDS: usize = 5;

/// FDs a session setup may hold at peak: the probe load (10) plus the
/// probe transients (5), plus the ProbeDir verification fd held through
/// setup (the former spare; the fork pipe pair and the BTF read both
/// close before the peak). The fresh load after the probe drop, and the
/// diagnostic follow-up load on failure, each hold at most the retained
/// count. Lazy session init must reserve this peak before opening
/// anything. Live privileged proof of the peak rides the later D3d live
/// cells.
pub(crate) const SESSION_SETUP_PEAK_FDS: usize =
    STRICT_LOAD_RETAINED_FDS + FUNCTIONAL_PROBE_TRANSIENT_FDS + 1;

/// Strict load: maps plus both `iter/task_vma` programs, with CO-RE
/// relocated against readable `btf`. A successful return means both
/// programs passed the verifier and both fds are retained. EVERY
/// program-load error fails here — callers must not classify any of them
/// as "unprivileged" (verifier rejections arrive as `EACCES`).
/// Attaching itself is W3-2's probe.
pub fn load_identity_object_strict(btf: &aya::Btf) -> Result<StrictIdentity, LoadError> {
    let mut loader = aya::EbpfLoader::new();
    loader.btf(Some(btf));
    let mut ebpf = loader.load(IDENTITY_OBJECT)?;
    for name in [ANCHOR_PROGRAM, TARGET_PROGRAM] {
        let program: &mut aya::programs::Iter = ebpf
            .program_mut(name)
            .ok_or(LoadError::MissingProgram(name))?
            .try_into()?;
        program.load(ITER_TYPE_TASK_VMA, btf)?;
    }
    let fd_of = |ebpf: &aya::Ebpf, name: &'static str| -> Result<OwnedFd, LoadError> {
        let program = ebpf.program(name).ok_or(LoadError::MissingProgram(name))?;
        Ok(program.fd()?.as_fd().try_clone_to_owned()?)
    };
    Ok(StrictIdentity {
        anchor_fd: fd_of(&ebpf, ANCHOR_PROGRAM)?,
        target_fd: fd_of(&ebpf, TARGET_PROGRAM)?,
        ebpf,
    })
}

// ---------------------------------------------------------------------------
// Kernel eligibility (D2c §6.1): the deny is a BTF member check of the
// named fix, never a version range. `uname -r` cannot express the floor
// (Debian 12 ships `6.1.0-NN` with a 6.1.1xx base, F0). This module
// therefore scans raw vmlinux BTF itself: aya's `Btf` answers existence
// by name and kind, but exposes no member list, so the `mm` check needs
// the wire format. Pure and unprivileged; every anomaly denies.
// ---------------------------------------------------------------------------

/// Where the running kernel exposes its raw BTF blob.
pub const VMLINUX_BTF_PATH: &str = "/sys/kernel/btf/vmlinux";

/// BTF type-kind numbers (uapi `struct btf_type`: kind in info bits
/// 24..29, vlen in bits 0..16, kind-flag in bit 31). Pinned against
/// `aya_obj::btf::BtfKind` by `btf_kind_consts_match_aya`.
pub const BTF_KIND_STRUCT: u32 = 4;
/// Union kind: named so the wrong-kind test reads as a uapi pin.
pub const BTF_KIND_UNION: u32 = 5;
/// Enum kind (the `pid_fd` fallback witness).
pub const BTF_KIND_ENUM: u32 = 6;
/// Func kind (the `pid_fd` primary witness).
pub const BTF_KIND_FUNC: u32 = 12;

/// The iterator seq-info struct that gained `mm` with the fix (F0).
pub const TASK_VMA_INFO_STRUCT: &str = "bpf_iter_seq_task_vma_info";
/// The member the fix adds: the iterator's own mm reference.
pub const TASK_VMA_INFO_MM_MEMBER: &str = "mm";
/// Parameterized task iterators (v6.1+, F0 row 2): either witness proves
/// `pid_fd` support, the second covering stripped-FUNC BTF.
pub const TASK_ITER_ATTACH_FUNC: &str = "bpf_iter_attach_task";
/// Enum witness for parameterized task iterators (§6.1 item 4).
pub const TASK_ITER_TYPE_ENUM: &str = "bpf_iter_task_type";

/// The named fix, quoted in every `kernel_fix_missing` diagnostic (§7).
pub const MM_FIX_TEXT: &str = "upstream 7ff94f276f8e \"bpf: keep a reference to the mm, in case the task is dead.\" (v6.2; 6.1.8+)";

/// Why raw BTF could not be scanned. Every variant denies (fail closed):
/// an unscannable blob is treated as fix-missing, never as eligible.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BtfScanError {
    /// Fewer than the 24 header bytes.
    TooShort,
    /// Not a BTF blob (magic `0xE_B9F`).
    BadMagic,
    /// Wrong version, nonzero flags, short header length, or incoherent
    /// offsets.
    BadHeader,
    /// A claimed region extends past the end of the bytes.
    Truncated,
    /// A name offset escapes the string section or lacks a NUL.
    BadString(u32),
    /// A type kind with no known record layout (carries the kind).
    UnknownKind(u32),
}

impl std::fmt::Display for BtfScanError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooShort => write!(formatter, "BTF shorter than its header"),
            Self::BadMagic => write!(formatter, "not a BTF blob"),
            Self::BadHeader => write!(formatter, "bad BTF header"),
            Self::Truncated => write!(formatter, "BTF region past end of bytes"),
            Self::BadString(offset) => write!(formatter, "bad BTF string at {offset}"),
            Self::UnknownKind(kind) => write!(formatter, "unknown BTF kind {kind}"),
        }
    }
}

impl std::error::Error for BtfScanError {}

/// Selection-time deny reasons (§7). Labels are the published vocabulary;
/// D3d discloses them verbatim in `observation.identity.fallback`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KernelDeny {
    /// BTF lacks `bpf_iter_seq_task_vma_info.mm`: 5.15.y and 6.1.0–6.1.7.
    FixMissing,
    /// Neither `pid_fd` witness present: unparameterized task iterators.
    NoTaskIterPidfd,
    /// vmlinux BTF unreadable (carries the path and io error).
    NoBtf(String),
}

impl KernelDeny {
    /// The §7 reason label.
    pub fn label(&self) -> &'static str {
        match self {
            Self::FixMissing => "kernel_fix_missing",
            Self::NoTaskIterPidfd => "no_task_iter_pidfd",
            Self::NoBtf(_) => "no_btf",
        }
    }

    /// The full `"<label>: <detail>"` reason. The fix-missing text names
    /// the upstream commit; no reason mentions release strings.
    pub fn reason(&self) -> String {
        match self {
            Self::FixMissing => format!(
                "kernel_fix_missing: BTF struct {TASK_VMA_INFO_STRUCT} has no member `{TASK_VMA_INFO_MM_MEMBER}` ({MM_FIX_TEXT})"
            ),
            Self::NoTaskIterPidfd => format!(
                "no_task_iter_pidfd: BTF has neither FUNC {TASK_ITER_ATTACH_FUNC} nor ENUM {TASK_ITER_TYPE_ENUM}"
            ),
            Self::NoBtf(detail) => format!("no_btf: {detail}"),
        }
    }
}

impl std::fmt::Display for KernelDeny {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.reason())
    }
}

impl std::error::Error for KernelDeny {}

pub(super) const BTF_MAGIC: u16 = 0xE_B9F;
pub(super) const BTF_HEADER_LEN: usize = 24;

pub(super) fn btf_u32_at(raw: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(raw[at..at + 4].try_into().unwrap_or([0; 4]))
}

/// Split a raw BTF blob into its type and string sections. vmlinux BTF
/// matches host endianness; this observer is little-endian-only
/// (Linux x86-64-first), so a big-endian blob fails as `BadMagic`.
pub(super) fn btf_sections(raw: &[u8]) -> Result<(&[u8], &[u8]), BtfScanError> {
    if raw.len() < BTF_HEADER_LEN {
        return Err(BtfScanError::TooShort);
    }
    if u16::from_le_bytes(raw[0..2].try_into().unwrap_or([0; 2])) != BTF_MAGIC {
        return Err(BtfScanError::BadMagic);
    }
    // Version 1 with no flags: the kernel refuses anything else, and the
    // exact prototype checks of the other BTF users already do.
    if raw[2] != 1 || raw[3] != 0 {
        return Err(BtfScanError::BadHeader);
    }
    let header_len = btf_u32_at(raw, 4) as usize;
    let type_off = btf_u32_at(raw, 8) as usize;
    let type_len = btf_u32_at(raw, 12) as usize;
    let str_off = btf_u32_at(raw, 16) as usize;
    let str_len = btf_u32_at(raw, 20) as usize;
    if header_len < BTF_HEADER_LEN {
        return Err(BtfScanError::BadHeader);
    }
    let types_at = header_len
        .checked_add(type_off)
        .ok_or(BtfScanError::BadHeader)?;
    let types_end = types_at
        .checked_add(type_len)
        .ok_or(BtfScanError::BadHeader)?;
    let strings_at = header_len
        .checked_add(str_off)
        .ok_or(BtfScanError::BadHeader)?;
    let strings_end = strings_at
        .checked_add(str_len)
        .ok_or(BtfScanError::BadHeader)?;
    if types_end > raw.len() || strings_end > raw.len() {
        return Err(BtfScanError::Truncated);
    }
    Ok((&raw[types_at..types_end], &raw[strings_at..strings_end]))
}

/// Resolve a BTF string offset. Offset 0 is the anonymous empty name.
pub(super) fn btf_string(strings: &[u8], offset: u32) -> Result<&[u8], BtfScanError> {
    let offset = offset as usize;
    if offset >= strings.len() {
        return Err(BtfScanError::BadString(offset as u32));
    }
    let tail = &strings[offset..];
    let end = tail
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(BtfScanError::BadString(offset as u32))?;
    Ok(&tail[..end])
}

/// Extra bytes after a type's 12-byte header, by kind and vlen (uapi
/// `struct btf_array` / `btf_member` / `btf_enum` / `btf_param` /
/// `btf_var` / `btf_var_secinfo` / `btf_enum64`, plus the single-word
/// tails of INT, VAR, and DECL_TAG).
/// Unknown kinds fail: their records cannot be skipped soundly, so the
/// blob cannot prove eligibility.
///
/// DECL_TAG counts 4, not 8: uapi's 8-byte `struct btf_decl_tag`
/// overlays `type` on the common header's third word, leaving only
/// `component_idx` as extra. (An 8-byte count desyncs the walk at the
/// first `bpf_fastcall` tag of a real vmlinux blob — caught by the
/// host-BTF test against an independent python walk.)
pub(super) fn btf_extra_len(kind: u32, vlen: usize) -> Result<usize, BtfScanError> {
    let scaled = |size: usize| vlen.checked_mul(size).ok_or(BtfScanError::Truncated);
    match kind {
        0 | 2 | 7 | 8 | 9 | 10 | 11 | 12 | 16 | 18 => Ok(0),
        1 | 14 | 17 => Ok(4),
        3 => Ok(12),
        4 | 5 => scaled(12),
        6 => scaled(8),
        13 => scaled(8),
        15 => scaled(12),
        19 => scaled(12),
        unknown => Err(BtfScanError::UnknownKind(unknown)),
    }
}

/// Walk every type in a raw blob. The visitor sees `(kind, name, record,
/// strings)` and returns true to stop early with found.
pub(super) fn btf_each_type(
    raw: &[u8],
    mut visit: impl FnMut(u32, &[u8], &[u8], &[u8]) -> Result<bool, BtfScanError>,
) -> Result<bool, BtfScanError> {
    let (types, strings) = btf_sections(raw)?;
    let mut at = 0usize;
    while at < types.len() {
        let rest = &types[at..];
        if rest.len() < 12 {
            return Err(BtfScanError::Truncated);
        }
        let name_off = btf_u32_at(rest, 0);
        let info = btf_u32_at(rest, 4);
        let kind = (info >> 24) & 0x1F;
        let vlen = (info & 0xFFFF) as usize;
        let record_len = 12usize
            .checked_add(btf_extra_len(kind, vlen)?)
            .ok_or(BtfScanError::Truncated)?;
        if rest.len() < record_len {
            return Err(BtfScanError::Truncated);
        }
        let name = btf_string(strings, name_off)?;
        if visit(kind, name, &rest[..record_len], strings)? {
            return Ok(true);
        }
        at += record_len;
    }
    Ok(false)
}

/// Whether any STRUCT `struct_name` in raw BTF carries `member`. True
/// only when at least one same-named struct exists AND every same-named
/// struct has the member: same-name distinct-layout types must not let
/// an unpatched shape pass on a patched twin's evidence. (vmlinux BTF is
/// deduplicated, so in practice exactly one struct answers.)
pub fn btf_has_struct_member(
    raw: &[u8],
    struct_name: &str,
    member: &str,
) -> Result<bool, BtfScanError> {
    let mut seen = false;
    let mut missing = false;
    btf_each_type(raw, |kind, name, record, strings| {
        if kind != BTF_KIND_STRUCT || name != struct_name.as_bytes() {
            return Ok(false);
        }
        seen = true;
        let vlen = (btf_u32_at(record, 4) & 0xFFFF) as usize;
        let mut found = false;
        for index in 0..vlen {
            let base = 12 + index * 12;
            let member_name = btf_string(strings, btf_u32_at(record, base))?;
            if member_name == member.as_bytes() {
                found = true;
                break;
            }
        }
        missing |= !found;
        Ok(false)
    })?;
    Ok(seen && !missing)
}

/// Whether any type of `kind` named `name` exists in raw BTF.
pub fn btf_has_named_type(raw: &[u8], kind: u32, name: &str) -> Result<bool, BtfScanError> {
    btf_each_type(raw, |found_kind, found_name, _, _| {
        Ok(found_kind == kind && found_name == name.as_bytes())
    })
}

/// Eligibility items 2–4 (§6.1) over raw BTF bytes: the `mm` fix must be
/// present, plus one `pid_fd` witness. Gated on BTF fields only — never
/// on release strings. An unscannable blob denies as fix-missing.
pub fn check_kernel_identity_btf(raw: &[u8]) -> Result<(), KernelDeny> {
    match btf_has_struct_member(raw, TASK_VMA_INFO_STRUCT, TASK_VMA_INFO_MM_MEMBER) {
        Ok(true) => {}
        Ok(false) | Err(_) => return Err(KernelDeny::FixMissing),
    }
    let attach = btf_has_named_type(raw, BTF_KIND_FUNC, TASK_ITER_ATTACH_FUNC).unwrap_or(false);
    let task_type = btf_has_named_type(raw, BTF_KIND_ENUM, TASK_ITER_TYPE_ENUM).unwrap_or(false);
    if attach || task_type {
        Ok(())
    } else {
        Err(KernelDeny::NoTaskIterPidfd)
    }
}

/// Read the running kernel's raw BTF. Unreadable BTF denies as `no_btf`.
pub fn read_vmlinux_btf() -> Result<Vec<u8>, KernelDeny> {
    std::fs::read(VMLINUX_BTF_PATH)
        .map_err(|error| KernelDeny::NoBtf(format!("{VMLINUX_BTF_PATH}: {error}")))
}

/// Deny before load: read vmlinux BTF and run the §6.1 items 2–4 checks.
/// Callers must run this before any loader or BPF call and refuse on
/// `Err` — the 5.15 guest cell proves the refusal issues zero `bpf()`
/// calls through this module's instrumented wrapper. Returns the
/// scanned bytes on success.
pub fn ensure_kernel_identity_btf() -> Result<Vec<u8>, KernelDeny> {
    let raw = read_vmlinux_btf()?;
    check_kernel_identity_btf(&raw)?;
    Ok(raw)
}

// ---------------------------------------------------------------------------
// Anchor arena (§3.3) and functional probe (§6.5).
// ---------------------------------------------------------------------------

/// A slot arena: a `PROT_NONE` anonymous reservation of `slots *
/// ANCHOR_STRIDE` bytes (8 MiB of address space at full cap, no RSS).
/// Slot `i` is the page at `base + i * ANCHOR_STRIDE`, mapped
/// `MAP_FIXED` `PROT_READ` from the held fd; its neighbours stay
/// anonymous `PROT_NONE`, so the anchor VMA can never merge and
/// `vm_start` identifies the slot exactly. `Drop` unmaps the reservation.
pub struct AnchorArena {
    pub(super) base: u64,
    pub(super) slots: u32,
}

impl AnchorArena {
    /// Reserve an arena for `slots` anchor pages. Rejects 0 and anything
    /// past `ANCHOR_SLOTS` with `EINVAL` before any mapping.
    pub fn reserve(slots: u32) -> io::Result<Self> {
        if slots == 0 || slots > ANCHOR_SLOTS {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let len = u64::from(slots) * ANCHOR_STRIDE;
        // SAFETY: anonymous reservation (`MAP_NORESERVE`, no fd); `len >
        // 0` and page-aligned by construction.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len as usize,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        if base == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            base: base.addr() as u64,
            slots,
        })
    }

    /// Reservation base address (page-aligned).
    pub fn base(&self) -> u64 {
        self.base
    }

    /// Reservation length in bytes (`slots * ANCHOR_STRIDE`).
    pub fn len(&self) -> u64 {
        u64::from(self.slots) * ANCHOR_STRIDE
    }

    /// Whether the arena holds no slots. Always false: `reserve` rejects
    /// 0, but the predicate keeps `len` honest for lints.
    pub fn is_empty(&self) -> bool {
        self.slots == 0
    }

    /// Slot `slot`'s page address, or `None` past the reservation.
    pub fn slot_page(&self, slot: u32) -> Option<u64> {
        if slot >= self.slots {
            return None;
        }
        Some(self.base + u64::from(slot) * ANCHOR_STRIDE)
    }

    /// Map one page `PROT_READ` (never `PROT_EXEC`) at slot `slot` from
    /// offset 0 of `file`, `MAP_FIXED` inside this reservation. Only the
    /// slot page is replaced; the guard neighbours are untouched. The
    /// caller must not assign slots to empty files (D3b policy): the
    /// mapping itself is unopinionated.
    pub fn map_slot(&self, slot: u32, file: BorrowedFd<'_>) -> io::Result<()> {
        let page = self
            .slot_page(slot)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
        // SAFETY: `MAP_FIXED` within our own reservation replaces exactly
        // the slot page; the fd is borrowed live.
        let at = unsafe {
            libc::mmap(
                page as *mut libc::c_void,
                PAGE_GRANULE as usize,
                libc::PROT_READ,
                libc::MAP_PRIVATE | libc::MAP_FIXED,
                file.as_raw_fd(),
                0,
            )
        };
        if at == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Release slot `slot` back to anonymous `PROT_NONE`, rejoining the
    /// reservation. Ordering rule (I1): call only after the last run
    /// that used the slot has been read to END or abandoned.
    pub fn release_slot(&self, slot: u32) -> io::Result<()> {
        let page = self
            .slot_page(slot)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
        // SAFETY: like `map_slot`, restoring the reservation's own shape.
        let at = unsafe {
            libc::mmap(
                page as *mut libc::c_void,
                PAGE_GRANULE as usize,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        if at == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// The `config[0]` for a pass over this arena: `installed` slots of
    /// this reservation, observed by `observer_tgid`. Validate with
    /// [`validate_arena_config`] before writing (the probe does). Member
    /// runs are never installed configs: the target fields stay zeroed.
    /// Pass [`observer_tgid_for_config`]: a nested observer cannot name
    /// its own initial-namespace tgid, so it passes the zero wildcard
    /// (the anchor runs are pidfd-bound; see the BPF header).
    pub fn config(&self, generation: u64, installed: u32, observer_tgid: u32) -> IdentityConfig {
        IdentityConfig {
            generation,
            arena_base: self.base,
            arena_len: self.len(),
            slots: installed,
            observer_tgid,
            target_tgid: 0,
            target_tid: 0,
        }
    }
}

impl Drop for AnchorArena {
    fn drop(&mut self) {
        // SAFETY: the exact reservation this arena owns. Errors are
        // impossible here (a live private mapping) and ignored in `Drop`
        // by convention.
        unsafe {
            libc::munmap(self.base as *mut libc::c_void, self.len() as usize);
        }
    }
}

/// The `observer_tgid` config value: our own pid where numbering agrees
/// (the BPF check verifies the pidfd binding), else the zero wildcard.
/// A nested observer cannot name its own initial-namespace tgid (this
/// /proc numbers only its own namespace, so the lineage never lists
/// it); tgids are never zero, so the wildcard is unambiguous.
pub(crate) fn observer_tgid_for_config() -> u32 {
    if crate::pidns::numbering().agrees() {
        std::process::id()
    } else {
        0
    }
}

/// Write `config[0]` on a freshly loaded object.
pub fn write_identity_config(
    ebpf: &mut aya::Ebpf,
    config: &IdentityConfig,
) -> Result<(), ProbeError> {
    let map = ebpf.map_mut("config").ok_or_else(|| ProbeError {
        stage: "config-map",
        detail: "config map missing from the loaded object".to_owned(),
    })?;
    let mut array =
        aya::maps::Array::<_, IdentityConfig>::try_from(map).map_err(|error| ProbeError {
            stage: "config-cast",
            detail: error.to_string(),
        })?;
    array.set(0, config, 0).map_err(|error| ProbeError {
        stage: "config-write",
        detail: error.to_string(),
    })
}

/// Set exactly `tgids`' bits in the scope bitmap of a freshly loaded
/// object (zero-init, so set == OR). An out-of-bitmap tgid fails loudly:
/// silently dropping a target would forge a "no record" outcome.
pub fn write_scope_bitmap(ebpf: &mut aya::Ebpf, tgids: &[u32]) -> Result<(), ProbeError> {
    let mut words = BTreeMap::new();
    for tgid in tgids {
        let (word, bit) = scope_word_bit(*tgid).ok_or_else(|| ProbeError {
            stage: "scope-bit",
            detail: format!("tgid {tgid} past the scope bitmap"),
        })?;
        *words.entry(word as u32).or_insert(0u64) |= bit;
    }
    let map = ebpf.map_mut("scope_bitmap").ok_or_else(|| ProbeError {
        stage: "scope-map",
        detail: "scope_bitmap map missing from the loaded object".to_owned(),
    })?;
    let mut array = aya::maps::Array::<_, u64>::try_from(map).map_err(|error| ProbeError {
        stage: "scope-cast",
        detail: error.to_string(),
    })?;
    for (word, bits) in words {
        array.set(word, bits, 0).map_err(|error| ProbeError {
            stage: "scope-write",
            detail: error.to_string(),
        })?;
    }
    Ok(())
}

/// Write a permissive scope bitmap (every representable tgid in scope).
/// Nested witness runs bind the target by pidfd instead of the bitmap
/// (its initial-namespace tgid is unknowable from a nested namespace);
/// the bitmap must not filter the bound task out. The pidfd is already
/// the scope, so the permissive bitmap widens nothing.
pub fn write_permissive_scope_bitmap(ebpf: &mut aya::Ebpf) -> Result<(), ProbeError> {
    let map = ebpf.map_mut("scope_bitmap").ok_or_else(|| ProbeError {
        stage: "scope-map",
        detail: "scope_bitmap map missing from the loaded object".to_owned(),
    })?;
    let mut array = aya::maps::Array::<_, u64>::try_from(map).map_err(|error| ProbeError {
        stage: "scope-cast",
        detail: error.to_string(),
    })?;
    for word in 0..SCOPE_WORDS as u32 {
        array.set(word, u64::MAX, 0).map_err(|error| ProbeError {
            stage: "scope-write",
            detail: error.to_string(),
        })?;
    }
    Ok(())
}

/// Clear every scope word. Backstop for the permissive-to-selective
/// transition only (see [`ScopeBitmap`]); the tracked-word path clears
/// its own cells.
pub(super) fn write_permissive_cleared(ebpf: &mut aya::Ebpf) -> Result<(), ProbeError> {
    let map = ebpf.map_mut("scope_bitmap").ok_or_else(|| ProbeError {
        stage: "scope-map",
        detail: "scope_bitmap map missing from the loaded object".to_owned(),
    })?;
    let mut array = aya::maps::Array::<_, u64>::try_from(map).map_err(|error| ProbeError {
        stage: "scope-cast",
        detail: error.to_string(),
    })?;
    for word in 0..SCOPE_WORDS as u32 {
        array.set(word, 0, 0).map_err(|error| ProbeError {
            stage: "scope-write",
            detail: error.to_string(),
        })?;
    }
    Ok(())
}
