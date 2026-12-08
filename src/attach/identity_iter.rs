//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Stage 3 Wave D kernel-side identity (D2a+b): the aya loader, record
//! parser, run reader, and raw iterator syscalls for the `vma_identity` BPF
//! object (`crates/ebpf/native/vma_identity.c`).
//!
//! Standalone by construction: this file takes no `crate::` dependency.
//! Wired into `attach.rs` (W3-2). Every ABI constant mirrors
//! `vma_identity.h`; the inline tests pin the shared layout against that
//! header.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Record ABI (§5). Mirrors `vma_identity.h`; `c_header_records_match` pins it.
// ---------------------------------------------------------------------------

/// Record magic `0x4950` ("PI"), little-endian.
pub const RECORD_MAGIC: u16 = 0x4950;
/// Record layout version the parser accepts.
pub const RECORD_VERSION: u8 = 1;
/// Every record is exactly 32 bytes.
pub const RECORD_LEN: usize = 32;
/// `kind` of a target verdict record.
pub const KIND_VMA: u8 = 1;
/// `kind` of an anchor-installation record.
pub const KIND_ANCHOR: u8 = 2;
/// `kind` of the end-of-run record.
pub const KIND_END: u8 = 3;
/// VMA verdict for "other file": no anchor matched this VMA.
pub const VERDICT_NONE: u32 = 0xFFFF_FFFF;
/// Anchor verdict: the slot installed.
pub const ANCHOR_OK: u32 = 0;
/// Anchor verdict: the slot aliases another installed slot (`start` names it).
pub const ANCHOR_DUP: u32 = 1;
/// Anchor verdict: the anchor map refused the insert.
pub const ANCHOR_FULL: u32 = 2;
/// Anchor verdict: the arena VMA failed the shape check.
pub const ANCHOR_BAD_SHAPE: u32 = 3;
/// Anchor verdict: a current-generation slot changed inode mid-pass (a
/// wrong-scope second installer, or the anchor page remapped during the
/// walk). Contested, never installed — and never a second `OK`.
pub const ANCHOR_CONFLICT: u32 = 4;
/// Anchor slots in the kernel maps.
pub const ANCHOR_SLOTS: u32 = 1024;
/// Slot arena stride in bytes: an anchor page plus its guard page (§3.3).
pub const ANCHOR_STRIDE: u64 = 8192;
/// Words in the scope bitmap; covers `PID_MAX_LIMIT` (2^22).
pub const SCOPE_WORDS: usize = 65_536;
/// I6 kernel-pointer guard: no record address field may reach 2^56.
pub const POINTER_GUARD: u64 = 1 << 56;
/// Page granularity every VMA range must honor.
pub const PAGE_GRANULE: u64 = 4096;

// ---------------------------------------------------------------------------
// `config[0]` and the scope bitmap.
// ---------------------------------------------------------------------------

/// Userspace view of `struct p11_identity_config`: observer addresses and
/// counters only, never kernel pointers. The anchor run is always per-pid
/// on the observer: userspace installs its own tgid here and the anchor
/// program skips every other task, so a wrong-scope walk cannot install
/// foreign inodes under observer slots.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityConfig {
    /// Pass generation; anchor entries and records must carry it (I2).
    pub generation: u64,
    /// Observer's anchor-arena base address.
    pub arena_base: u64,
    /// Observer's anchor-arena length in bytes.
    pub arena_len: u64,
    /// Slots installed this pass (`<= ANCHOR_SLOTS`).
    pub slots: u32,
    /// Observer's tgid: the only task the anchor program installs for.
    pub observer_tgid: u32,
    /// Member runs only: the retained survivor's group (else zero).
    pub target_tgid: u32,
    /// Member runs only: the retained survivor's tid (else zero). A
    /// nonzero tid selects exactly this task and bypasses the scope
    /// bitmap; every other run sees both target fields zeroed.
    pub target_tid: u32,
}

const _: () = assert!(size_of::<IdentityConfig>() == 40);
const _: () = assert!(std::mem::offset_of!(IdentityConfig, generation) == 0);
const _: () = assert!(std::mem::offset_of!(IdentityConfig, arena_base) == 8);
const _: () = assert!(std::mem::offset_of!(IdentityConfig, arena_len) == 16);
const _: () = assert!(std::mem::offset_of!(IdentityConfig, slots) == 24);
const _: () = assert!(std::mem::offset_of!(IdentityConfig, observer_tgid) == 28);
const _: () = assert!(std::mem::offset_of!(IdentityConfig, target_tgid) == 32);
const _: () = assert!(std::mem::offset_of!(IdentityConfig, target_tid) == 36);

/// Value of an `anchors` entry, for documentation and tests. The kernel owns
/// these entries; userspace never reads them (I6).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchorEntry {
    pub slot: u32,
    pub pad: u32,
    pub generation: u64,
}

const _: () = assert!(size_of::<AnchorEntry>() == 16);
const _: () = assert!(std::mem::offset_of!(AnchorEntry, generation) == 8);

/// Bitmap cell for `tgid`: `(word, bit)`, or `None` past the bitmap (the
/// in-program bound check drops such tasks before they can emit).
pub fn scope_word_bit(tgid: u32) -> Option<(usize, u64)> {
    let word = (tgid >> 6) as usize;
    if word >= SCOPE_WORDS {
        return None;
    }
    Some((word, 1u64 << (tgid & 63)))
}

/// Set `tgid`'s bit in a scope bitmap slice. Returns false (without touching
/// the slice) when the tgid is past the bitmap or the slice is short.
pub fn scope_set_bit(bitmap: &mut [u64], tgid: u32) -> bool {
    let Some((word, bit)) = scope_word_bit(tgid) else {
        return false;
    };
    let Some(cell) = bitmap.get_mut(word) else {
        return false;
    };
    *cell |= bit;
    true
}

/// Test `tgid`'s bit. A short slice or an out-of-range tgid reads as absent.
pub fn scope_test_bit(bitmap: &[u64], tgid: u32) -> bool {
    let Some((word, bit)) = scope_word_bit(tgid) else {
        return false;
    };
    bitmap.get(word).is_some_and(|cell| cell & bit != 0)
}

/// Why an anchor-arena config was rejected before iteration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArenaConfigError {
    /// More slots than the kernel maps hold.
    TooManySlots,
    /// The arena reservation exceeds the full-capacity extent.
    ArenaTooLong,
    /// The arena base is not page-aligned, so stride math cannot work.
    BaseMisaligned,
    /// `base + len` wraps: the kernel's range filter would misbehave.
    RangeOverflow,
    /// A nonzero slot count with an empty arena installs nothing by
    /// construction — certainly a bug, rejected loudly.
    EmptyArena,
    /// The arena length is not page-aligned, so it cannot map whole pages.
    LenMisaligned,
    /// The arena is shorter than `slots * ANCHOR_STRIDE`: at least one
    /// slot's page would lie outside the reservation.
    ArenaTooShort,
}

/// Validate an anchor-arena config BEFORE writing it to `config[0]` and
/// iterating. An oversized arena lets the kernel's slot quotient exceed
/// the u32 record field (the truncation this gate exists to prevent); an
/// undersized or misaligned one admits VMAs the reservation cannot
/// contain; every other rejection is a nonsense config that would
/// silently install nothing or mis-filter. W3-2 calls this on every pass
/// setup. The reservation model: `slots` stride-spaced pages starting at
/// a page-aligned `arena_base`, so the length must be page-aligned and
/// cover at least `slots * ANCHOR_STRIDE` bytes.
pub fn validate_arena_config(config: &IdentityConfig) -> Result<(), ArenaConfigError> {
    if config.slots > ANCHOR_SLOTS {
        return Err(ArenaConfigError::TooManySlots);
    }
    if config.arena_len > u64::from(ANCHOR_SLOTS) * ANCHOR_STRIDE {
        return Err(ArenaConfigError::ArenaTooLong);
    }
    if config.arena_base & (PAGE_GRANULE - 1) != 0 {
        return Err(ArenaConfigError::BaseMisaligned);
    }
    if config.arena_base.checked_add(config.arena_len).is_none() {
        return Err(ArenaConfigError::RangeOverflow);
    }
    if config.slots > 0 && config.arena_len == 0 {
        return Err(ArenaConfigError::EmptyArena);
    }
    if config.arena_len & (PAGE_GRANULE - 1) != 0 {
        return Err(ArenaConfigError::LenMisaligned);
    }
    if config.arena_len < u64::from(config.slots) * ANCHOR_STRIDE {
        return Err(ArenaConfigError::ArenaTooShort);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Parser (§5). Pure and unprivileged; every anomaly rejects the whole run.
// ---------------------------------------------------------------------------

/// Which program produced the stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunKind {
    /// `p11_identity_vma`: VMA verdicts plus one END.
    Target,
    /// `p11_anchor_vma`: anchor outcomes plus one END.
    Anchor,
}

/// How the iterator walked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunMode {
    /// Whole-system walk: tgids arrive in ascending order (F2).
    WholeSystem,
    /// Per-pid walk: every record names one tgid.
    PerPid,
}

/// What the parser expects a run to prove. `scope` is exactly the pids whose
/// maps text userspace read and that need a verdict (I10).
pub struct Expect<'a> {
    /// Pass generation; every record must carry its low 32 bits.
    pub generation: u64,
    /// Slots installed this pass; bounds every non-`NONE` verdict.
    pub slots: u32,
    /// In-scope tgids.
    pub scope: &'a BTreeSet<u32>,
    /// Whether an emitted tgid outside `scope` rejects the run. False
    /// only for pidfd-bound witness runs under a nested observer, where
    /// the emitted initial-namespace tgids are unknowable and the pidfd
    /// (plus the single-tgid walk shape) is already the scope.
    pub enforce_scope: bool,
    /// Walk shape.
    pub mode: RunMode,
    /// Producing program.
    pub run: RunKind,
}

/// Per-range verdict of a target run: the matched anchor slot, or no match.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetVerdict {
    Slot(u32),
    Unmatched,
}

/// Per-slot outcome of an anchor run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorOutcome {
    Ok,
    /// Aliases the named installed slot.
    Dup(u32),
    Full,
    BadShape,
    /// The slot changed inode mid-pass (a wrong-scope second installer,
    /// or the anchor page remapped during the walk). Contested: never
    /// installed, and never confused with `Ok`.
    Conflict,
}

/// A parsed run: the exact-range join input plus anchor outcomes. Records
/// never supply keys, paths, permissions, or grouping (I8).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Run {
    /// Target verdicts by `(tgid, (start, end))`.
    pub by_pid: BTreeMap<u32, BTreeMap<(u64, u64), TargetVerdict>>,
    /// Anchor outcomes by slot. A slot with conflicting repeats downgrades
    /// to `BadShape` (never installed): per-key fail-closed, not run failure.
    pub anchors: BTreeMap<u32, AnchorOutcome>,
    /// `BAD_SHAPE` diagnostics for slots outside the installed range:
    /// arena VMAs past `slots` (stale mappings from a wider pass), or
    /// saturated unrepresentable quotients. Never installed, never
    /// aliases — reported separately so they cannot poison a legitimate
    /// slot's outcome.
    pub outer_bad_shape: BTreeSet<u32>,
    /// Pids whose exact-range duplicates conflicted (F5): that pid alone
    /// falls back to the userspace proof, and its records are dropped here so
    /// no consumer can use them.
    pub demoted_pids: BTreeSet<u32>,
}

/// Why a run was rejected. Every variant fails the whole run closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// Length is not a multiple of 32.
    Length,
    /// Bad magic.
    Magic,
    /// Bad version.
    Version,
    /// Unknown kind.
    Kind,
    /// Generation mismatch.
    Gen,
    /// No END record.
    MissingEnd,
    /// END is not the last record (this also covers a repeated END: the
    /// first END is then not last).
    EndNotLast,
    /// A VMA range has `start >= end`.
    RangeOrder,
    /// A VMA range is not 4 KiB aligned.
    RangeAlign,
    /// A record address field reached the 2^56 pointer guard (I6).
    PointerShape,
    /// A verdict is neither `NONE`/known-anchor-outcome nor below the slots.
    VerdictRange,
    /// A tgid is not in scope (I10).
    TgidScope,
    /// Whole-system tgids decreased.
    TgidOrder,
    /// An ANCHOR record in a target run, or VMA in an anchor run.
    WrongRunKind,
    /// A per-pid run named more than one tgid.
    MultiTgid,
    /// An END record carries a nonzero payload.
    EndPayload,
    /// An ANCHOR record carries a malformed payload.
    AnchorPayload,
    /// The expected slot count exceeds `ANCHOR_SLOTS`: no kernel run can
    /// produce slots the maps cannot hold.
    ExpectSlots,
    /// The expected generation exceeds the u32 record field: distinct
    /// passes would accept identical records, so the run identity is
    /// ambiguous.
    ExpectGen,
    /// A `DUP` alias names a missing, failed, self, or cyclic destination:
    /// aliases must resolve to a valid installed (`OK`) root.
    Alias,
}

fn u16_at(record: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([record[at], record[at + 1]])
}

fn u32_at(record: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([record[at], record[at + 1], record[at + 2], record[at + 3]])
}

fn u64_at(record: &[u8], at: usize) -> u64 {
    u64::from_le_bytes([
        record[at],
        record[at + 1],
        record[at + 2],
        record[at + 3],
        record[at + 4],
        record[at + 5],
        record[at + 6],
        record[at + 7],
    ])
}

/// Follow `slot` through the collapsed alias graph to its installed
/// root. Only `Ok` slots are installed: `Full`, `BadShape`, and
/// `Conflict` destinations fail, as do missing slots, self-reference,
/// and cycles.
fn resolve_anchor_root(anchors: &BTreeMap<u32, AnchorOutcome>, slot: u32) -> Result<u32, Invalid> {
    let mut seen = BTreeSet::new();
    let mut at = slot;
    loop {
        if !seen.insert(at) {
            return Err(Invalid::Alias);
        }
        match anchors.get(&at) {
            Some(AnchorOutcome::Dup(next)) => {
                if *next == at {
                    return Err(Invalid::Alias);
                }
                at = *next;
            }
            Some(AnchorOutcome::Ok) => return Ok(at),
            _ => return Err(Invalid::Alias),
        }
    }
}

/// Parse one run's bytes. Pure: no syscalls, no allocation past the output,
/// and no panic on any input (the byte-flip tests pin this).
///
/// Structural decode, NOT authentication: an accepted `Run` is proven
/// well-formed against the contract, not proven genuine. Legal in-range
/// mutations — a single-bit `Slot(2)→Slot(3)` verdict flip, or
/// `FULL→OK` — yield a *different* valid `Run`; corruption detection
/// needs encoding help (checksums live outside this 32-byte ABI), and
/// hostile-kernel assertions need independent validation (a parser cannot
/// authenticate the stream it parses). What the parser does guarantee:
/// every structural anomaly fails the whole run closed.
pub fn parse(bytes: &[u8], expect: &Expect) -> Result<Run, Invalid> {
    // The expectation itself is validated first: an oversized slot count
    // would admit impossible kernel slots, and a generation wider than
    // the u32 record field would let distinct passes (7 vs 0x1_00000007)
    // accept identical records. The `as u32` below is lossless past this.
    if expect.slots > ANCHOR_SLOTS {
        return Err(Invalid::ExpectSlots);
    }
    if expect.generation > u64::from(u32::MAX) {
        return Err(Invalid::ExpectGen);
    }
    if !bytes.len().is_multiple_of(RECORD_LEN) {
        return Err(Invalid::Length);
    }
    if bytes.is_empty() {
        return Err(Invalid::MissingEnd);
    }
    let records = bytes.len() / RECORD_LEN;
    let want_gen = expect.generation as u32;
    let mut run = Run::default();
    let mut last_tgid: Option<u32> = None;
    let mut only_tgid: Option<u32> = None;
    for index in 0..records {
        let record = &bytes[index * RECORD_LEN..(index + 1) * RECORD_LEN];
        let magic = u16_at(record, 0);
        let version = record[2];
        let kind = record[3];
        let a = u32_at(record, 4);
        let start = u64_at(record, 8);
        let end = u64_at(record, 16);
        let verdict = u32_at(record, 24);
        let generation = u32_at(record, 28);
        if magic != RECORD_MAGIC {
            return Err(Invalid::Magic);
        }
        if version != RECORD_VERSION {
            return Err(Invalid::Version);
        }
        if generation != want_gen {
            return Err(Invalid::Gen);
        }
        match kind {
            KIND_END => {
                if index != records - 1 {
                    return Err(Invalid::EndNotLast);
                }
                if a != 0 || start != 0 || end != 0 || verdict != 0 {
                    return Err(Invalid::EndPayload);
                }
            }
            KIND_VMA => {
                if !matches!(expect.run, RunKind::Target) {
                    return Err(Invalid::WrongRunKind);
                }
                if start >= end {
                    return Err(Invalid::RangeOrder);
                }
                if start & (PAGE_GRANULE - 1) != 0 || end & (PAGE_GRANULE - 1) != 0 {
                    return Err(Invalid::RangeAlign);
                }
                if start >= POINTER_GUARD || end >= POINTER_GUARD {
                    return Err(Invalid::PointerShape);
                }
                let parsed = if verdict == VERDICT_NONE {
                    TargetVerdict::Unmatched
                } else if verdict < expect.slots {
                    TargetVerdict::Slot(verdict)
                } else {
                    return Err(Invalid::VerdictRange);
                };
                if expect.enforce_scope && !expect.scope.contains(&a) {
                    return Err(Invalid::TgidScope);
                }
                match expect.mode {
                    RunMode::WholeSystem => {
                        if last_tgid.is_some_and(|last| a < last) {
                            return Err(Invalid::TgidOrder);
                        }
                        last_tgid = Some(a);
                    }
                    RunMode::PerPid => match only_tgid {
                        None => only_tgid = Some(a),
                        Some(first) if first == a => {}
                        Some(_) => return Err(Invalid::MultiTgid),
                    },
                }
                if run.demoted_pids.contains(&a) {
                    continue;
                }
                let conflicted = matches!(
                    run.by_pid.get(&a),
                    Some(previous) if matches!(previous.get(&(start, end)), Some(before) if *before != parsed)
                );
                if conflicted {
                    run.by_pid.remove(&a);
                    run.demoted_pids.insert(a);
                } else {
                    run.by_pid
                        .entry(a)
                        .or_default()
                        .insert((start, end), parsed);
                }
            }
            KIND_ANCHOR => {
                if !matches!(expect.run, RunKind::Anchor) {
                    return Err(Invalid::WrongRunKind);
                }
                if start >= POINTER_GUARD || end >= POINTER_GUARD {
                    return Err(Invalid::PointerShape);
                }
                // Out-of-range shape diagnostics never enter the slot
                // namespace: route them to the separate report set. (Only
                // BAD_SHAPE admits out-of-range `a`; every other outcome
                // bounds-checks below.)
                if verdict == ANCHOR_BAD_SHAPE && a >= expect.slots {
                    if start != 0 || end != 0 {
                        return Err(Invalid::AnchorPayload);
                    }
                    run.outer_bad_shape.insert(a);
                    continue;
                }
                let outcome = match verdict {
                    ANCHOR_OK => {
                        if start != 0 || end != 0 {
                            return Err(Invalid::AnchorPayload);
                        }
                        if a >= expect.slots {
                            return Err(Invalid::VerdictRange);
                        }
                        AnchorOutcome::Ok
                    }
                    ANCHOR_DUP => {
                        if end != 0 {
                            return Err(Invalid::AnchorPayload);
                        }
                        if a >= expect.slots || start >= u64::from(expect.slots) {
                            return Err(Invalid::VerdictRange);
                        }
                        AnchorOutcome::Dup(start as u32)
                    }
                    ANCHOR_FULL => {
                        if start != 0 || end != 0 {
                            return Err(Invalid::AnchorPayload);
                        }
                        if a >= expect.slots {
                            return Err(Invalid::VerdictRange);
                        }
                        AnchorOutcome::Full
                    }
                    ANCHOR_BAD_SHAPE => {
                        if start != 0 || end != 0 {
                            return Err(Invalid::AnchorPayload);
                        }
                        // In-range here (out-of-range routed above): a shape
                        // failure downgrades its slot, never installs.
                        AnchorOutcome::BadShape
                    }
                    ANCHOR_CONFLICT => {
                        if start != 0 || end != 0 {
                            return Err(Invalid::AnchorPayload);
                        }
                        if a >= expect.slots {
                            return Err(Invalid::VerdictRange);
                        }
                        AnchorOutcome::Conflict
                    }
                    _ => return Err(Invalid::VerdictRange),
                };
                match run.anchors.get(&a) {
                    None => {
                        run.anchors.insert(a, outcome);
                    }
                    Some(previous) if *previous == outcome => {}
                    Some(_) => {
                        run.anchors.insert(a, AnchorOutcome::BadShape);
                    }
                }
            }
            _ => return Err(Invalid::Kind),
        }
    }
    let tail = &bytes[(records - 1) * RECORD_LEN..records * RECORD_LEN];
    if tail[3] != KIND_END {
        return Err(Invalid::MissingEnd);
    }
    // Alias validation runs after ALL conflicts collapsed: a destination
    // downgraded by a later repeat must fail the aliases pointing at it.
    // Aliases are exposed resolved to their installed root, so consumers
    // never chase chains.
    let dup_slots: Vec<u32> = run
        .anchors
        .iter()
        .filter(|(_, outcome)| matches!(outcome, AnchorOutcome::Dup(_)))
        .map(|(slot, _)| *slot)
        .collect();
    for slot in dup_slots {
        let root = resolve_anchor_root(&run.anchors, slot)?;
        run.anchors.insert(slot, AnchorOutcome::Dup(root));
    }
    Ok(run)
}

// ---------------------------------------------------------------------------
// Reader (§5). Drains one iterator fd to EOF.
// ---------------------------------------------------------------------------

/// Iterator read buffer: 64 KiB, above the 32 KiB kernel buffer (F4).
pub const READ_BUF_LEN: usize = 64 * 1024;

/// Why a run could not be read. Any of these fails the run; none is valid
/// output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// The deadline passed while retrying `EINTR`/`EAGAIN`.
    Deadline,
    /// The stream passed `max_bytes` without EOF.
    TooLarge,
    /// Any other errno from `read()`.
    Errno(i32),
}

/// One raw read outcome for `drive_read_run`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadOutcome {
    /// `n` fresh bytes were written into the chunk.
    Bytes(usize),
    /// End of stream.
    Eof,
    /// Reschedule-and-resume signal; the iterator keeps its state.
    Again,
    /// Interrupted; no bytes, no state change.
    Intr,
    /// Any other errno: the run fails.
    Errno(i32),
}

/// Drain reads to EOF over a scriptable reader. Retries `EINTR` and
/// `EAGAIN` (F4: a 1M-object read with no output keeps the iterator
/// state, so the next `read()` continues the same walk); counts the
/// `EAGAIN` resumptions. Stops after the END record plus the EOF read;
/// the parser then proves the stream held exactly one END. `max_bytes`
/// caps a runaway stream.
///
/// The `deadline` is mandatory (a plain `Instant`, never optional): every
/// kernel run must bound its retries. It is checked before every read and
/// after every read returns, including EOF — a result that arrives after
/// expiry is rejected. This is a COOPERATIVE deadline only: a single
/// blocked `read()` cannot be interrupted, so the wait for one read is
/// unbounded; the guarantee is that overdue RESULTS are never accepted.
///
/// `read` fills `chunk` and reports; on `Bytes(n)` the first `n` chunk
/// bytes are consumed. Returns the bytes and the resumption count.
fn drive_read_run(
    chunk: &mut [u8; READ_BUF_LEN],
    read: &mut impl FnMut(&mut [u8]) -> ReadOutcome,
    deadline: Instant,
    max_bytes: usize,
) -> (Result<Vec<u8>, ReadError>, u64) {
    let mut out = Vec::new();
    let mut resumptions = 0u64;
    loop {
        if Instant::now() >= deadline {
            return (Err(ReadError::Deadline), resumptions);
        }
        match read(chunk) {
            ReadOutcome::Again => {
                resumptions += 1;
                continue;
            }
            ReadOutcome::Intr => continue,
            ReadOutcome::Errno(errno) => {
                return (Err(ReadError::Errno(errno)), resumptions);
            }
            ReadOutcome::Eof => {
                // The read itself may have crossed the deadline (a blocked
                // read is uninterruptible): reject overdue results, EOF
                // included.
                if Instant::now() >= deadline {
                    return (Err(ReadError::Deadline), resumptions);
                }
                return (Ok(out), resumptions);
            }
            ReadOutcome::Bytes(got) => {
                // The read itself may have crossed the deadline (a blocked
                // read is uninterruptible): reject overdue results.
                if Instant::now() >= deadline {
                    return (Err(ReadError::Deadline), resumptions);
                }
                let fresh = &chunk[..got];
                if out.len() + fresh.len() > max_bytes {
                    return (Err(ReadError::TooLarge), resumptions);
                }
                out.extend_from_slice(fresh);
            }
        }
    }
}

/// Drain `fd` to EOF: `drive_read_run` over the real `read()`. See the
/// drive for the retry, cap and deadline contract.
pub fn read_run(
    fd: BorrowedFd<'_>,
    deadline: Instant,
    max_bytes: usize,
) -> Result<Vec<u8>, ReadError> {
    read_run_counted(fd, deadline, max_bytes).0
}

/// Drain `fd` to EOF like `read_run`, also returning the `EAGAIN`
/// resumption count (WU-13 P-C phase 2 scale measurement).
pub(crate) fn read_run_counted(
    fd: BorrowedFd<'_>,
    deadline: Instant,
    max_bytes: usize,
) -> (Result<Vec<u8>, ReadError>, u64) {
    let mut chunk = [0u8; READ_BUF_LEN];
    drive_read_run(
        &mut chunk,
        &mut |buf| {
            // SAFETY: `read()` writes at most `buf.len()` bytes into `buf`.
            let got = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if got == 0 {
                return ReadOutcome::Eof;
            }
            if got > 0 {
                return ReadOutcome::Bytes(got as usize);
            }
            match io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO)
            {
                errno if errno == libc::EAGAIN => ReadOutcome::Again,
                errno if errno == libc::EINTR => ReadOutcome::Intr,
                errno => ReadOutcome::Errno(errno),
            }
        },
        deadline,
        max_bytes,
    )
}

// ---------------------------------------------------------------------------
// Raw iterator syscalls (F6). aya's `Iter::attach` cannot pass `iter_info`,
// so per-pid runs (the anchor run, phase-D confirms) need raw link creation.
// Layouts verified against `include/uapi/linux/bpf.h` (6.1 and 7.2 caches)
// and cross-checked against aya's generated bindings by the harness.
// ---------------------------------------------------------------------------

/// `BPF_LINK_CREATE` command number.
pub const BPF_LINK_CREATE: u32 = 28;
/// `BPF_ITER_CREATE` command number.
pub const BPF_ITER_CREATE: u32 = 33;
/// `BPF_MAP_CREATE` command number.
pub const BPF_MAP_CREATE: u32 = 0;
/// `BPF_MAP_UPDATE_ELEM` command number.
pub const BPF_MAP_UPDATE_ELEM: u32 = 2;
/// `BPF_MAP_DELETE_ELEM` command number.
pub const BPF_MAP_DELETE_ELEM: u32 = 3;
/// `BPF_MAP_LOOKUP_ELEM` command number (I6 read surface: tests only).
pub const BPF_MAP_LOOKUP_ELEM: u32 = 1;
/// `BPF_MAP_GET_NEXT_KEY` command number (I6 read surface: tests only).
pub const BPF_MAP_GET_NEXT_KEY: u32 = 4;
/// `BPF_MAP_LOOKUP_AND_DELETE_ELEM` command number (I6 read surface:
/// tests only).
pub const BPF_MAP_LOOKUP_AND_DELETE_ELEM: u32 = 21;
/// `BPF_MAP_LOOKUP_BATCH` command number (I6 read surface: tests only).
pub const BPF_MAP_LOOKUP_BATCH: u32 = 24;
/// `BPF_OBJ_GET_INFO_BY_FD` command number.
pub const BPF_OBJ_GET_INFO_BY_FD: u32 = 15;
/// `BPF_MAP_TYPE_HASH` map type.
pub const BPF_MAP_TYPE_HASH: u32 = 1;
/// `BPF_MAP_TYPE_ARRAY` map type.
pub const BPF_MAP_TYPE_ARRAY: u32 = 2;
/// `BPF_TRACE_ITER` attach type for `iter/task_vma` links.
pub const BPF_TRACE_ITER: u32 = 28;
/// `BPF_F_WRONLY` map flag: the kernel-only anchor maps.
pub const BPF_F_WRONLY: u32 = 16;
/// `BPF_F_MMAPABLE` map flag: the scope bitmap.
pub const BPF_F_MMAPABLE: u32 = 1024;
/// `BPF_ANY`: create or update.
pub const BPF_ANY: u64 = 0;

/// `union bpf_iter_link_info` (16 bytes): the task member is
/// `{tid@0, pid@4, pid_fd@8}` plus 4 bytes of union padding.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IterLinkInfo {
    pub tid: u32,
    pub pid: u32,
    pub pid_fd: u32,
    pub reserved: u32,
}

const _: () = assert!(size_of::<IterLinkInfo>() == 16);
const _: () = assert!(std::mem::offset_of!(IterLinkInfo, tid) == 0);
const _: () = assert!(std::mem::offset_of!(IterLinkInfo, pid) == 4);
const _: () = assert!(std::mem::offset_of!(IterLinkInfo, pid_fd) == 8);

/// `BPF_LINK_CREATE` attr through `iter_info_len` (F6: `iter_info` at 16,
/// `iter_info_len` at 24). Trailing union members stay zero: whole-system
/// links pass a null `iter_info`, per-pid links point at an [`IterLinkInfo`].
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkCreateAttr {
    pub prog_fd: u32,
    pub target_fd: u32,
    pub attach_type: u32,
    pub flags: u32,
    pub iter_info: u64,
    pub iter_info_len: u32,
    pub reserved: u32,
}

const _: () = assert!(size_of::<LinkCreateAttr>() == 32);
const _: () = assert!(std::mem::offset_of!(LinkCreateAttr, prog_fd) == 0);
const _: () = assert!(std::mem::offset_of!(LinkCreateAttr, attach_type) == 8);
const _: () = assert!(std::mem::offset_of!(LinkCreateAttr, flags) == 12);
const _: () = assert!(std::mem::offset_of!(LinkCreateAttr, iter_info) == 16);
const _: () = assert!(std::mem::offset_of!(LinkCreateAttr, iter_info_len) == 24);

/// `BPF_ITER_CREATE` attr: `{link_fd@0, flags@4}`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IterCreateAttr {
    pub link_fd: u32,
    pub flags: u32,
}

const _: () = assert!(size_of::<IterCreateAttr>() == 8);

/// `BPF_MAP_*_ELEM` attr: `{map_fd@0, key@8, value@16, flags@24}`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapElemAttr {
    pub map_fd: u32,
    pub reserved: u32,
    pub key: u64,
    pub value: u64,
    pub flags: u64,
}

const _: () = assert!(size_of::<MapElemAttr>() == 32);
const _: () = assert!(std::mem::offset_of!(MapElemAttr, map_fd) == 0);
const _: () = assert!(std::mem::offset_of!(MapElemAttr, key) == 8);
const _: () = assert!(std::mem::offset_of!(MapElemAttr, value) == 16);
const _: () = assert!(std::mem::offset_of!(MapElemAttr, flags) == 24);

/// `BPF_MAP_*_BATCH` attr: `{in_batch@0, out_batch@8, keys@16,
/// values@24, count@32, map_fd@36, elem_flags@40, flags@48}` (56 bytes).
/// Test-only use (I6): production code never reads the anchor maps.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapBatchAttr {
    pub in_batch: u64,
    pub out_batch: u64,
    pub keys: u64,
    pub values: u64,
    pub count: u32,
    pub map_fd: u32,
    pub elem_flags: u64,
    pub flags: u64,
}

const _: () = assert!(size_of::<MapBatchAttr>() == 56);
const _: () = assert!(std::mem::offset_of!(MapBatchAttr, in_batch) == 0);
const _: () = assert!(std::mem::offset_of!(MapBatchAttr, out_batch) == 8);
const _: () = assert!(std::mem::offset_of!(MapBatchAttr, keys) == 16);
const _: () = assert!(std::mem::offset_of!(MapBatchAttr, values) == 24);
const _: () = assert!(std::mem::offset_of!(MapBatchAttr, count) == 32);
const _: () = assert!(std::mem::offset_of!(MapBatchAttr, map_fd) == 36);
const _: () = assert!(std::mem::offset_of!(MapBatchAttr, elem_flags) == 40);
const _: () = assert!(std::mem::offset_of!(MapBatchAttr, flags) == 48);

/// `BPF_OBJ_GET_INFO_BY_FD` attr: `{bpf_fd@0, info_len@4, info@8}`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjGetInfoAttr {
    pub bpf_fd: u32,
    pub info_len: u32,
    pub info: u64,
}

const _: () = assert!(size_of::<ObjGetInfoAttr>() == 16);
const _: () = assert!(std::mem::offset_of!(ObjGetInfoAttr, bpf_fd) == 0);
const _: () = assert!(std::mem::offset_of!(ObjGetInfoAttr, info_len) == 4);
const _: () = assert!(std::mem::offset_of!(ObjGetInfoAttr, info) == 8);

/// Prefix of `struct bpf_map_info` the handle check reads: the kernel
/// fills what fits, so a short buffer is a supported query for exactly
/// these fields. Metadata only — keys and values are never read.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MapInfoPrefix {
    pub map_type: u32,
    pub id: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
}

const _: () = assert!(size_of::<MapInfoPrefix>() == 24);
const _: () = assert!(std::mem::offset_of!(MapInfoPrefix, map_type) == 0);
const _: () = assert!(std::mem::offset_of!(MapInfoPrefix, key_size) == 8);
const _: () = assert!(std::mem::offset_of!(MapInfoPrefix, value_size) == 12);
const _: () = assert!(std::mem::offset_of!(MapInfoPrefix, max_entries) == 16);
const _: () = assert!(std::mem::offset_of!(MapInfoPrefix, map_flags) == 20);

/// Test-visible count of this module's `bpf()` wrapper entries
/// (attempted syscalls, counted before dispatch so failures count
/// too). The 5.15 denial cell asserts the selection/deny path issues
/// zero through this wrapper; a liveness ping proves the counter
/// moves on a real syscall. Scope is this wrapper only: aya and the
/// other raw `bpf()` sites bypass this counter. Zero product effect:
/// compiled out of non-test builds.
#[cfg(test)]
static BPF_CALL_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn bpf(cmd: u32, attr: *mut std::ffi::c_void, size: usize) -> io::Result<i32> {
    #[cfg(test)]
    BPF_CALL_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // SAFETY: raw bpf() with a caller-sized attr; exactly what libbpf does.
    let ret = unsafe { libc::syscall(libc::SYS_bpf, cmd as libc::c_long, attr, size) };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret as i32)
    }
}

/// Test seam: attempted `bpf()` syscalls through this module's
/// wrapper so far (other `bpf()` sites bypass this counter).
#[cfg(test)]
pub(crate) fn test_bpf_call_count() -> u64 {
    BPF_CALL_COUNT.load(std::sync::atomic::Ordering::Relaxed)
}

/// Encode the `iter_info` selector for a task_vma link: `None` is the
/// explicit whole-system walk (zero info, len 0); `Some(pidfd)` is the
/// per-pid walk (info carrying the pidfd, len 16). A pidfd numbered 0 is
/// rejected with `EINVAL`: the kernel narrows the task iterator only on
/// `pid_fd != 0`, so encoding fd 0 would silently select a whole-system
/// walk. Callers that close stdin must `F_DUPFD_CLOEXEC` the pidfd to ≥1
/// (retained through link creation) before calling.
fn encode_task_vma_selector(pid_fd: Option<BorrowedFd<'_>>) -> io::Result<(IterLinkInfo, u32)> {
    match pid_fd {
        None => Ok((
            IterLinkInfo {
                tid: 0,
                pid: 0,
                pid_fd: 0,
                reserved: 0,
            },
            0,
        )),
        Some(fd) => {
            let raw = fd.as_raw_fd();
            if raw == 0 {
                return Err(io::Error::from_raw_os_error(libc::EINVAL));
            }
            Ok((
                IterLinkInfo {
                    tid: 0,
                    pid: 0,
                    pid_fd: raw as u32,
                    reserved: 0,
                },
                size_of::<IterLinkInfo>() as u32,
            ))
        }
    }
}

/// Encode the `iter_info` selector for a member (TID-scoped) run over
/// `tid` in group `tgid`: the tid set, `pid`/`pid_fd` zero, len 16. The
/// kernel narrows the task iterator only on this exact shape. The pair
/// is custody-derived by the caller (a validated member selector, never
/// a bare numeric); this encoder additionally refuses what cannot run:
/// a zero tgid or tid fails with `EINVAL`, and a tid that is not a live
/// member of the group (foreign TGID, stale or reaped selector) fails
/// with the `tgkill` `ESRCH`, before any `bpf()` syscall. `EPERM` means
/// alive (present but unpermitted), exactly like the custody gate.
pub fn encode_tid_selector(tgid: u32, tid: u32) -> io::Result<(IterLinkInfo, u32)> {
    if tgid == 0 || tid == 0 {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    // SAFETY: signal 0 sends nothing; only the existence check runs. The raw
    // syscall keeps the static musl build, whose libc has no tgkill wrapper.
    let done = unsafe {
        libc::syscall(
            libc::SYS_tgkill,
            libc::c_long::from(tgid),
            libc::c_long::from(tid),
            0,
        )
    };
    if done != 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EPERM) {
            // Present but unpermitted: still a live member.
        } else {
            return Err(error);
        }
    }
    Ok((
        IterLinkInfo {
            tid,
            pid: 0,
            pid_fd: 0,
            reserved: 0,
        },
        size_of::<IterLinkInfo>() as u32,
    ))
}

/// Create a `task_vma` iterator link for `prog_fd`: whole-system with
/// `pid_fd = None`, or one process with `Some(pidfd)`. The pidfd names the
/// task only at attach (F2); generation proof stays the confirm pin's job.
/// A pidfd numbered 0 fails with `EINVAL` before any syscall (see
/// [`encode_task_vma_selector`]); it must never encode as `pid_fd: 0`.
pub fn link_create_task_vma(
    prog_fd: BorrowedFd<'_>,
    pid_fd: Option<BorrowedFd<'_>>,
) -> io::Result<OwnedFd> {
    let (info, len) = encode_task_vma_selector(pid_fd)?;
    let attr = LinkCreateAttr {
        prog_fd: prog_fd.as_raw_fd() as u32,
        target_fd: 0,
        attach_type: BPF_TRACE_ITER,
        flags: 0,
        iter_info: if len == 0 {
            0
        } else {
            std::ptr::addr_of!(info).addr() as u64
        },
        iter_info_len: len,
        reserved: 0,
    };
    let mut attr = attr;
    let fd = bpf(
        BPF_LINK_CREATE,
        std::ptr::addr_of_mut!(attr).cast(),
        size_of::<LinkCreateAttr>(),
    )?;
    // SAFETY: the syscall returned a new owned fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Create a `task_vma` iterator link for `prog_fd` scoped to exactly the
/// `tid` in group `tgid` (see [`encode_tid_selector`]): the member-run
/// shape, with `pid`/`pid_fd` zero. Unrunnable pairs refuse before any
/// syscall; the tid names the task only at attach and generation proof
/// stays the confirm path's job.
pub fn link_create_task_vma_tid(
    prog_fd: BorrowedFd<'_>,
    tgid: u32,
    tid: u32,
) -> io::Result<OwnedFd> {
    let (info, len) = encode_tid_selector(tgid, tid)?;
    link_create_task_vma_tid_encoded(prog_fd, &info, len)
}

/// Create the member-run link from an already-encoded selector: the
/// `bpf()` half of [`link_create_task_vma_tid`]. Callers that classify
/// encode-time refusals (a target that exited before the run) encode
/// once with [`encode_tid_selector`] and create here, so no second
/// gate can misclassify the same death as an attempted run.
pub fn link_create_task_vma_tid_encoded(
    prog_fd: BorrowedFd<'_>,
    info: &IterLinkInfo,
    len: u32,
) -> io::Result<OwnedFd> {
    let attr = LinkCreateAttr {
        prog_fd: prog_fd.as_raw_fd() as u32,
        target_fd: 0,
        attach_type: BPF_TRACE_ITER,
        flags: 0,
        iter_info: std::ptr::addr_of!(*info).addr() as u64,
        iter_info_len: len,
        reserved: 0,
    };
    let mut attr = attr;
    let fd = bpf(
        BPF_LINK_CREATE,
        std::ptr::addr_of_mut!(attr).cast(),
        size_of::<LinkCreateAttr>(),
    )?;
    // SAFETY: the syscall returned a new owned fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Open the readable iterator file for a link. The reader drains this fd.
pub fn iter_create(link_fd: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    let mut attr = IterCreateAttr {
        link_fd: link_fd.as_raw_fd() as u32,
        flags: 0,
    };
    let fd = bpf(
        BPF_ITER_CREATE,
        std::ptr::addr_of_mut!(attr).cast(),
        size_of::<IterCreateAttr>(),
    )?;
    // SAFETY: the syscall returned a new owned fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

// ---------------------------------------------------------------------------
// Write-only anchor handle (I6). Deliberately no `Debug`, `Display`, or
// `Serialize`, and no read API: the fds cannot read by kernel enforcement,
// and this type cannot even ask.
// ---------------------------------------------------------------------------

/// Writer for the kernel-only anchor maps. Holds the two `WRONLY` fds;
/// production code constructs (validates) only. There is intentionally
/// no `get`, `lookup`, `iter`, `keys`, `insert`, or `Debug`
/// implementation: only the anchor program installs identity assertions.
/// Teardown lives behind `#[cfg(test)]` as an interim test-only
/// primitive — unrestricted bookkeeping has no place in the non-test API
/// (a stray `set_slot` could otherwise clear the slot cell the anchor
/// program's conflict guard reads); production teardown is W3-2's
/// kernel-side slot/generation command. Inode addresses enter the kernel
/// here and never come back.
///
/// The fields are intentionally never read (I6: no read API exists, and
/// the kernel refuses reads through these fds). The `dead_code` allow is
/// that invariant, not tidiness: any future read must go through a new
/// audited API, which the I6 exact-API test will flag.
#[allow(dead_code)]
pub struct AnchorMaps {
    hash: OwnedFd,
    slots: OwnedFd,
}

/// Check one anchor-map handle: a `WRONLY` fd (`EBADF` otherwise) for a
/// map with exactly the expected type, key/value sizes, and capacity
/// (`EINVAL` otherwise), via `BPF_OBJ_GET_INFO_BY_FD`. The creation-time
/// `WRONLY` map flag is NOT re-checked here: the kernel reports the live
/// shape in `map_info` but the write-only-ness on the fd itself (a
/// `WRONLY` map yields `O_WRONLY` fds, and reads through them fail with
/// `EPERM`). Metadata only — keys and values are never read.
fn validated_map_fd(
    fd: BorrowedFd<'_>,
    want_type: u32,
    want_key: u32,
    want_value: u32,
    want_max: u32,
) -> io::Result<()> {
    // SAFETY: `fcntl(F_GETFL)` on a live owned fd.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & libc::O_ACCMODE != libc::O_WRONLY {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    let mut info = MapInfoPrefix::default();
    let mut attr = ObjGetInfoAttr {
        bpf_fd: fd.as_raw_fd() as u32,
        info_len: size_of::<MapInfoPrefix>() as u32,
        info: std::ptr::addr_of_mut!(info).addr() as u64,
    };
    bpf(
        BPF_OBJ_GET_INFO_BY_FD,
        std::ptr::addr_of_mut!(attr).cast(),
        size_of::<ObjGetInfoAttr>(),
    )?;
    if info.map_type != want_type
        || info.key_size != want_key
        || info.value_size != want_value
        || info.max_entries != want_max
    {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    Ok(())
}

impl AnchorMaps {
    /// Wrap the two anchor-map fds (cloned from the loaded object). The
    /// handles are validated: each must be a `WRONLY` fd for a map with
    /// exactly the expected type, key/value sizes, and capacity (checked
    /// via `BPF_OBJ_GET_INFO_BY_FD` plus the fd access mode) — otherwise
    /// a size-mismatched map would turn updates into kernel over-reads of
    /// caller memory. No validation reads of map CONTENTS are possible:
    /// the fds refuse them with `EPERM`.
    pub fn new(hash: OwnedFd, slots: OwnedFd) -> io::Result<Self> {
        validated_map_fd(hash.as_fd(), BPF_MAP_TYPE_HASH, 8, 16, ANCHOR_SLOTS)?;
        validated_map_fd(slots.as_fd(), BPF_MAP_TYPE_ARRAY, 4, 8, ANCHOR_SLOTS)?;
        Ok(Self { hash, slots })
    }

    #[cfg(test)]
    fn update(fd: BorrowedFd<'_>, key: &[u8], value: &[u8]) -> io::Result<()> {
        let attr = MapElemAttr {
            map_fd: fd.as_raw_fd() as u32,
            reserved: 0,
            key: key.as_ptr().addr() as u64,
            value: value.as_ptr().addr() as u64,
            flags: BPF_ANY,
        };
        let mut attr = attr;
        bpf(
            BPF_MAP_UPDATE_ELEM,
            std::ptr::addr_of_mut!(attr).cast(),
            size_of::<MapElemAttr>(),
        )?;
        Ok(())
    }

    #[cfg(test)]
    fn delete(fd: BorrowedFd<'_>, key: &[u8]) -> io::Result<()> {
        let attr = MapElemAttr {
            map_fd: fd.as_raw_fd() as u32,
            reserved: 0,
            key: key.as_ptr().addr() as u64,
            value: 0,
            flags: 0,
        };
        let mut attr = attr;
        bpf(
            BPF_MAP_DELETE_ELEM,
            std::ptr::addr_of_mut!(attr).cast(),
            size_of::<MapElemAttr>(),
        )?;
        Ok(())
    }

    /// Delete `addr` from `anchors`. Absent keys fail with `ENOENT`, which
    /// the caller treats as already clear. Deletion can only clear an
    /// assertion, never manufacture one the target program would trust.
    ///
    /// Test-only interim teardown primitive: the address must come from
    /// the caller's own bookkeeping (never from a kernel read — these fds
    /// refuse reads). W3-2 replaces address-keyed teardown with a
    /// kernel-side slot/generation command that removes the entry without
    /// userspace ever handling an inode address.
    #[cfg(test)]
    pub fn remove(&self, addr: u64) -> io::Result<()> {
        Self::delete(self.hash.as_fd(), &addr.to_ne_bytes())
    }

    /// Record `addr` as slot `slot`'s last-installed address. Mirrors the
    /// program's own bookkeeping for slots userspace tears down directly.
    /// Test-only interim alongside [`AnchorMaps::remove`]: same W3-2
    /// replacement. (Unrestricted bookkeeping must stay out of the
    /// non-test API: clearing a slot cell without clearing its hash
    /// assertion would blind the program's conflict guard to a reinstall.)
    #[cfg(test)]
    pub fn set_slot(&self, slot: u32, addr: u64) -> io::Result<()> {
        Self::update(self.slots.as_fd(), &slot.to_ne_bytes(), &addr.to_ne_bytes())
    }
}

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
    /// Wrong version, short header length, or incoherent offsets.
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

const BTF_MAGIC: u16 = 0xE_B9F;
const BTF_HEADER_LEN: usize = 24;

fn btf_u32_at(raw: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(raw[at..at + 4].try_into().unwrap_or([0; 4]))
}

/// Split a raw BTF blob into its type and string sections. vmlinux BTF
/// matches host endianness; this observer is little-endian-only
/// (Linux x86-64-first), so a big-endian blob fails as `BadMagic`.
fn btf_sections(raw: &[u8]) -> Result<(&[u8], &[u8]), BtfScanError> {
    if raw.len() < BTF_HEADER_LEN {
        return Err(BtfScanError::TooShort);
    }
    if u16::from_le_bytes(raw[0..2].try_into().unwrap_or([0; 2])) != BTF_MAGIC {
        return Err(BtfScanError::BadMagic);
    }
    if raw[2] != 1 {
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
fn btf_string(strings: &[u8], offset: u32) -> Result<&[u8], BtfScanError> {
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
fn btf_extra_len(kind: u32, vlen: usize) -> Result<usize, BtfScanError> {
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
fn btf_each_type(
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
    base: u64,
    slots: u32,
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

/// §6.5 probe files: two distinct files, a hard link to the first, and a
/// byte-identical copy of the first. All paths are canonicalized (the
/// child's maps text is matched against them verbatim).
pub struct ProbeFixture {
    /// First anchored file (slot 0).
    pub a: PathBuf,
    /// Second anchored file (slot 1).
    pub b: PathBuf,
    /// Hard link to `a`: must read back slot 0.
    pub hardlink: PathBuf,
    /// Byte-identical copy of `a` (distinct inode): must read NONE.
    pub copy: PathBuf,
}

/// Write the §6.5 fixture into `dir` (one page per file, deterministic
/// contents) and self-validate the discrimination the probe asserts:
/// the link shares `a`'s inode, the copy shares its bytes but not its
/// inode, and `b` differs in both.
///
/// Exclusive by construction: `dir` must be a directory we own (a final
/// symlink is refused, never followed), every fixture file is created
/// `O_CREAT|O_EXCL|O_NOFOLLOW` under the open directory fd, and any
/// pre-existing name fails instead of truncating or following. There is
/// no rerun-over-a-surviving-dir path: each probe owns a fresh dir.
pub fn write_probe_fixture(dir: &Path) -> io::Result<ProbeFixture> {
    use std::os::unix::ffi::OsStrExt as _;
    let owned = |what: &str| io::Error::new(io::ErrorKind::PermissionDenied, what);
    let cdir = std::ffi::CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: `open` of a NUL-terminated path; `O_NOFOLLOW` refuses a
    // final symlink while resolving intermediate components as usual.
    let raw = unsafe {
        libc::open(
            cdir.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful `open` returned a new owned fd.
    let dirfd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `fstat` on a live fd with a writable out-param.
    if unsafe { libc::fstat(dirfd.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful `fstat` initialized `stat`.
    let stat = unsafe { stat.assume_init() };
    if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "probe fixture dir is not a directory",
        ));
    }
    // SAFETY: `geteuid` takes no arguments and always succeeds.
    if stat.st_uid != unsafe { libc::geteuid() } {
        return Err(owned("probe fixture dir is not owned by us"));
    }
    // The canonical path is pinned to the open fd, so the child's maps
    // text (matched verbatim) cannot race a path swap.
    let dir = std::fs::read_link(format!("/proc/self/fd/{}", dirfd.as_raw_fd()))?;
    let write_new = |name: &str, bytes: &[u8]| -> io::Result<()> {
        let cname =
            std::ffi::CString::new(name).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        // SAFETY: `openat` under the verified directory fd; `O_EXCL`
        // fails on any pre-existing name (file or symlink) instead of
        // truncating or following it.
        let raw = unsafe {
            libc::openat(
                dirfd.as_raw_fd(),
                cname.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the successful `openat` returned a new owned fd.
        let mut file = unsafe { std::fs::File::from_raw_fd(raw) };
        use io::Write as _;
        file.write_all(bytes)?;
        // The fd closes here; nothing else in the probe holds the fixture
        // open past its write.
        drop(file);
        Ok(())
    };
    let a_bytes: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
    let b_bytes: Vec<u8> = (0..4096u32).map(|i| ((i % 241) as u8) ^ 0x5A).collect();
    let a = dir.join("probe-a");
    let b = dir.join("probe-b");
    let hardlink = dir.join("probe-a-link");
    let copy = dir.join("probe-a-copy");
    write_new("probe-a", &a_bytes)?;
    write_new("probe-b", &b_bytes)?;
    let link_old = std::ffi::CString::new("probe-a").expect("static name has no NUL");
    let link_new = std::ffi::CString::new("probe-a-link").expect("static name has no NUL");
    // SAFETY: `linkat` under the verified directory fd; flags 0 never
    // follows a symlink, and `probe-a` above is the regular file this
    // call just created exclusively.
    if unsafe {
        libc::linkat(
            dirfd.as_raw_fd(),
            link_old.as_ptr(),
            dirfd.as_raw_fd(),
            link_new.as_ptr(),
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    write_new("probe-a-copy", &a_bytes)?;
    // The verified 0700 owned dir admits no other writer, so the
    // path reads below are exact. The directory fd stays open through
    // them and closes with this scope.
    let _dir_guard = dirfd;
    use std::os::unix::fs::MetadataExt as _;
    let ino = |path: &Path| std::fs::metadata(path).map(|meta| meta.ino());
    let (ino_a, ino_b, ino_link, ino_copy) = (ino(&a)?, ino(&b)?, ino(&hardlink)?, ino(&copy)?);
    let mismatch = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what);
    if ino_a != ino_link {
        return Err(mismatch("probe fixture: hard link left a's inode"));
    }
    if ino_a == ino_b || ino_a == ino_copy {
        return Err(mismatch("probe fixture: distinct files share an inode"));
    }
    if std::fs::read(&copy)? != a_bytes {
        return Err(mismatch("probe fixture: copy diverged from a"));
    }
    if a_bytes == b_bytes {
        return Err(mismatch("probe fixture: a and b are byte-identical"));
    }
    Ok(ProbeFixture {
        a,
        b,
        hardlink,
        copy,
    })
}

/// A forked child that maps each of its paths `PROT_READ|PROT_EXEC`
/// `MAP_PRIVATE`, reports the mapping addresses over a pipe, then pauses
/// until reaped. `Drop` kills (`SIGKILL`) and reaps, so a probe that
/// bails early never leaks a child or a zombie.
pub struct MappedChild {
    pid: u32,
    addrs: Vec<u64>,
    reaped: bool,
}

impl MappedChild {
    /// The child's pid (a group leader in the observer's namespace).
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// The reported mapping addresses, in path order.
    pub fn addrs(&self) -> &[u64] {
        &self.addrs
    }

    /// Kill (`SIGKILL`) and reap the child. Idempotent; `Drop` calls this
    /// when a probe bails early.
    pub fn reap(&mut self) {
        if self.reaped {
            return;
        }
        self.reaped = true;
        // SAFETY: signal + `waitpid` on our own forked child; `waitpid`
        // retries `EINTR`, and every outcome (including `ECHILD`) ends here.
        unsafe {
            libc::kill(self.pid as libc::pid_t, libc::SIGKILL);
            let mut status = 0;
            loop {
                if libc::waitpid(self.pid as libc::pid_t, &mut status, 0) >= 0 {
                    break;
                }
                if io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                    break;
                }
            }
        }
    }
}

impl Drop for MappedChild {
    fn drop(&mut self) {
        self.reap();
    }
}

/// Fork a child that maps `paths` executable and reports the addresses.
///
/// Fork-safety: the child touches only async-signal-safe calls (`open`,
/// `mmap`, `close`, `write`, `pause`, `_exit`, plus a test-only
/// parent-death arm: `prctl`, `getppid`) and read-only inherited
/// memory (the pre-fork `CString`s); it never allocates, never touches a
/// Rust lock, and never returns into the test harness. The arm is
/// `#[cfg(test)]` (every current caller is a test cell), so release
/// builds keep the exact old child. Failure modes exit
/// 11 (`open`), 12 (`mmap`), or 13 (report), which the parent reads back
/// from the exit status on EOF. The parent reads exactly one address per
/// path: the child either reports all of them or dies first, so the read
/// cannot hang.
pub fn spawn_exec_mapping_child(paths: &[PathBuf]) -> io::Result<MappedChild> {
    if paths.is_empty() {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let cpaths: Vec<std::ffi::CString> = paths
        .iter()
        .map(|path| {
            use std::os::unix::ffi::OsStrExt as _;
            std::ffi::CString::new(path.as_os_str().as_bytes())
                .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
        })
        .collect::<Result<_, _>>()?;
    let mut pipe = [0; 2];
    // SAFETY: `pipe` writes two fresh fds on success.
    if unsafe { libc::pipe(pipe.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fork` in a multithreaded parent is sound when the child
    // issues only async-signal-safe calls and `_exit`s (documented above).
    // Test-only parent-death owner (same body as
    // `crate::fixture_guard::DieWithParent` below): `#[cfg(test)]` keeps
    // release behavior identical.
    #[cfg(test)]
    let owner = std::process::id();
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let error = io::Error::last_os_error();
        unsafe {
            libc::close(pipe[0]);
            libc::close(pipe[1]);
        }
        return Err(error);
    }
    if pid == 0 {
        #[cfg(test)]
        unsafe {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
                libc::_exit(127);
            }
            if libc::getppid() != owner as libc::pid_t {
                libc::_exit(127);
            }
        }
        unsafe {
            libc::close(pipe[0]);
            for cpath in &cpaths {
                // SAFETY: child-only, AS-safe (`open`, `mmap`, `close`).
                let fd = libc::open(cpath.as_ptr(), libc::O_RDONLY);
                if fd < 0 {
                    libc::_exit(11);
                }
                let at = libc::mmap(
                    std::ptr::null_mut(),
                    PAGE_GRANULE as usize,
                    libc::PROT_READ | libc::PROT_EXEC,
                    libc::MAP_PRIVATE,
                    fd,
                    0,
                );
                libc::close(fd);
                if at == libc::MAP_FAILED {
                    libc::_exit(12);
                }
                let bytes = (at.addr() as u64).to_le_bytes();
                let mut wrote = 0;
                while wrote < bytes.len() {
                    // SAFETY: `write` of the live stack bytes.
                    let got =
                        libc::write(pipe[1], bytes[wrote..].as_ptr().cast(), bytes.len() - wrote);
                    if got <= 0 {
                        libc::_exit(13);
                    }
                    wrote += got as usize;
                }
            }
            libc::close(pipe[1]);
            loop {
                libc::pause();
            }
        }
    }
    // SAFETY: parent: the write end belongs to the child now.
    unsafe {
        libc::close(pipe[1]);
    }
    let mut addrs = Vec::with_capacity(paths.len());
    for _ in paths {
        let mut word = [0u8; 8];
        let mut have = 0;
        while have < word.len() {
            // SAFETY: `read` into the live stack buffer.
            let got =
                unsafe { libc::read(pipe[0], word[have..].as_mut_ptr().cast(), word.len() - have) };
            if got == 0 {
                // EOF: the child died before reporting; its exit code
                // names the failed step (11/12/13).
                let mut status = 0;
                unsafe {
                    libc::close(pipe[0]);
                    libc::waitpid(pid, &mut status, 0);
                }
                return Err(io::Error::other(format!(
                    "probe child {pid} died before reporting (status {status})"
                )));
            }
            if got < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                unsafe {
                    libc::close(pipe[0]);
                    libc::kill(pid, libc::SIGKILL);
                    let mut status = 0;
                    libc::waitpid(pid, &mut status, 0);
                }
                return Err(error);
            }
            have += got as usize;
        }
        addrs.push(u64::from_le_bytes(word));
    }
    unsafe {
        libc::close(pipe[0]);
    }
    Ok(MappedChild {
        pid: pid as u32,
        addrs,
        reaped: false,
    })
}

/// Fork `count` children that report nothing and pause until reaped: the
/// lightweight whole-system population for cost runs. Each shares the
/// observer's VMAs copy-on-write, so spawn is fast and RSS stays ~flat
/// (every child still emits its inherited exec VMAs, which is exactly
/// what the whole-system run must walk). Returns [`MappedChild`]s with
/// empty [`MappedChild::addrs`] (reap-on-drop; a mid-spawn fork failure
/// reaps the already-spawned prefix via the same path). In test builds
/// each child reports one readiness byte after arming its parent-death
/// signal, and this returns only after reading every byte, so a
/// returned child is always armed (see the body).
pub fn spawn_pause_children(count: u32) -> io::Result<Vec<MappedChild>> {
    if count == 0 {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    // Test-only parent-death owner (same body as
    // `crate::fixture_guard::DieWithParent` below): `#[cfg(test)]` keeps
    // release behavior identical.
    #[cfg(test)]
    let owner = std::process::id();
    // Test-only readiness pipe: the parent reads one byte per child
    // before returning, so a returned child has always armed. Without
    // this, the spawner thread can exit before a child arms, and the
    // `getppid` recheck cannot observe thread death, so the child
    // misses its death signal and parks in `pause()` forever.
    #[cfg(test)]
    let mut ready = [0; 2];
    #[cfg(test)]
    if unsafe { libc::pipe(ready.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut children = Vec::with_capacity(count as usize);
    for _ in 0..count {
        // SAFETY: like `spawn_exec_mapping_child`, but the child only
        // arms, reports readiness (test builds), and pauses: no exec
        // report, no return.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            #[cfg(test)]
            unsafe {
                libc::close(ready[0]);
                libc::close(ready[1]);
            }
            return Err(io::Error::last_os_error());
        }
        if pid == 0 {
            #[cfg(test)]
            unsafe {
                libc::close(ready[0]);
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
                    libc::_exit(127);
                }
                if libc::getppid() != owner as libc::pid_t {
                    libc::_exit(127);
                }
                let byte = [1u8; 1];
                if libc::write(ready[1], byte.as_ptr().cast(), byte.len()) != byte.len() as isize {
                    libc::_exit(127);
                }
                libc::close(ready[1]);
            }
            unsafe {
                loop {
                    libc::pause();
                }
            }
        }
        children.push(MappedChild {
            pid: pid as u32,
            addrs: Vec::new(),
            reaped: false,
        });
    }
    #[cfg(test)]
    {
        // SAFETY: parent: the write end belongs to the children now; one
        // byte per child proves every child armed before this returns. A
        // child that dies first closes its ends, so a short read ends as
        // EOF, never a hang. Any error drops the already-spawned prefix
        // through the same reap-on-drop path as a fork failure.
        unsafe {
            libc::close(ready[1]);
        }
        for _ in 0..count {
            let mut byte = [0u8; 1];
            loop {
                let got = unsafe { libc::read(ready[0], byte.as_mut_ptr().cast(), byte.len()) };
                if got == byte.len() as isize {
                    break;
                }
                if got == 0 {
                    unsafe {
                        libc::close(ready[0]);
                    }
                    return Err(io::Error::other("pause child died before arming"));
                }
                if got < 0 {
                    let error = io::Error::last_os_error();
                    if error.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    unsafe {
                        libc::close(ready[0]);
                    }
                    return Err(error);
                }
            }
        }
        unsafe {
            libc::close(ready[0]);
        }
    }
    Ok(children)
}

/// Why the functional probe failed: the stage plus the cause. Every stage
/// fails the probe loudly; there is no fallback inside §6.5 (selection
/// falls back to userspace on `probe_failed`, D3d's job).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeError {
    /// Short stage tag (`fixture`, `child`, `arena-config`, `config-map`,
    /// `scope-map`, `link`, `iter`, `read`, `parse-anchor`, `parse-target`,
    /// `join`, ...).
    pub stage: &'static str,
    /// The underlying cause, rendered.
    pub detail: String,
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "functional probe {}: {}",
            self.stage, self.detail
        )
    }
}

impl std::error::Error for ProbeError {}

fn probe_io(stage: &'static str, error: io::Error) -> ProbeError {
    ProbeError {
        stage,
        detail: error.to_string(),
    }
}

// SAFETY: `repr(C)`, `Copy`, all-primitive fields: every bit pattern is a
// valid value, so aya may read and write it as map bytes.
unsafe impl aya::Pod for IdentityConfig {}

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
fn write_permissive_cleared(ebpf: &mut aya::Ebpf) -> Result<(), ProbeError> {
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

/// Tracks the words written on one fresh strict-loaded identity object.
/// A failed replacement cannot authorize an iterator run.
#[derive(Default)]
pub(crate) struct ScopeBitmap {
    words: BTreeSet<u32>,
    ready: bool,
    /// The map currently holds the permissive bitmap (see
    /// [`write_permissive_scope_bitmap`]): a later selective replace
    /// must clear every word first, since the tracked `words` do not
    /// cover it. No production path transitions back (nested installs
    /// skip the selective write and non-nested sessions never go
    /// permissive; numbering is fixed per process), so the full clear
    /// is a correctness backstop only.
    permissive: bool,
}

impl ScopeBitmap {
    #[cfg(test)]
    pub(crate) fn fixture_replace_observed(
        &mut self,
        tgids: &[u32],
        mut write: impl FnMut(u32, u64),
    ) -> Result<(), &'static str> {
        // Fixture permissive writes record nothing (there is no map),
        // so a selective replace only resets the flag.
        self.permissive = false;
        self.replace_with(
            tgids,
            |word, bits| {
                write(word, bits);
                Ok(())
            },
            || "invalid fixture scope",
        )
    }

    pub(crate) fn ready(&self) -> bool {
        self.ready
    }

    pub(crate) fn invalidate(&mut self) {
        self.ready = false;
    }

    /// Authorize the install's anchor run without touching the map.
    /// Nested installs only: the anchor program never reads the bitmap
    /// (see `p11_anchor_vma`), and every nested target run
    /// re-establishes the permissive bitmap before reading, so the
    /// skipped selective write can neither widen nor narrow any run.
    /// The `permissive` flag is untouched: a sticky permissive map
    /// stays sticky, and a fresh zero map stays zero until the first
    /// nested target run fills it.
    pub(crate) fn mark_ready_without_write(&mut self) {
        self.ready = true;
    }

    pub(crate) fn replace(
        &mut self,
        ebpf: &mut aya::Ebpf,
        tgids: &[u32],
    ) -> Result<(), ProbeError> {
        self.ready = false;
        // A permissive map is not covered by the tracked words: clear
        // every word before the selective rewrite. No production path
        // takes this transition (nested installs skip the selective
        // write), so the clear is a backstop only.
        if self.permissive {
            write_permissive_cleared(ebpf)?;
            self.permissive = false;
        }
        let map = ebpf.map_mut("scope_bitmap").ok_or_else(|| ProbeError {
            stage: "scope-map",
            detail: "scope_bitmap map missing from the loaded object".into(),
        })?;
        let mut array = aya::maps::Array::<_, u64>::try_from(map).map_err(|error| ProbeError {
            stage: "scope-cast",
            detail: error.to_string(),
        })?;
        self.replace_with(
            tgids,
            |word, bits| {
                array.set(word, bits, 0).map_err(|error| ProbeError {
                    stage: "scope-write",
                    detail: error.to_string(),
                })
            },
            || ProbeError {
                stage: "scope-bit",
                detail: "tgid outside the scope bitmap".into(),
            },
        )
    }

    /// Make the map permissive for nested pidfd-bound runs (see
    /// [`write_permissive_scope_bitmap`]). Sticky: later calls are
    /// no-ops, since the map already permits every representable tgid
    /// and numbering never changes under a running process.
    pub(crate) fn replace_permissive(&mut self, ebpf: &mut aya::Ebpf) -> Result<(), ProbeError> {
        self.ready = false;
        if !self.permissive {
            write_permissive_scope_bitmap(ebpf)?;
            self.words.clear();
            self.permissive = true;
        }
        self.ready = true;
        Ok(())
    }

    /// Fixture twin of [`ScopeBitmap::replace_permissive`]: no map
    /// exists, so only the sticky flag is set.
    #[cfg(test)]
    pub(crate) fn replace_permissive_fixture(&mut self) {
        self.ready = false;
        self.words.clear();
        self.permissive = true;
        self.ready = true;
    }

    fn replace_with<E>(
        &mut self,
        tgids: &[u32],
        mut write: impl FnMut(u32, u64) -> Result<(), E>,
        invalid: impl FnOnce() -> E,
    ) -> Result<(), E> {
        self.ready = false;
        let mut words = BTreeMap::new();
        for &tgid in tgids {
            let Some((word, bit)) = scope_word_bit(tgid) else {
                return Err(invalid());
            };
            *words.entry(word as u32).or_insert(0u64) |= bit;
        }
        for &word in &self.words {
            write(word, 0)?;
        }
        self.words.clear();
        for (word, bits) in words {
            // Track attempts too: a writer may have applied the update before
            // reporting failure. A later replacement must clear that cell.
            self.words.insert(word);
            write(word, bits)?;
        }
        self.ready = true;
        Ok(())
    }
}

/// Open a pidfd for `pid`. A descriptor numbered 0 is re-numbered to ≥1
/// (`F_DUPFD_CLOEXEC`, restoring the closed-stdin state): the link
/// encoder rejects fd 0 rather than risk a silent whole-system walk.
pub fn open_pidfd(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: `pidfd_open(pid, 0)` returns a new owned fd or -1.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the syscall returned a new owned fd.
    let owned = unsafe { OwnedFd::from_raw_fd(raw as i32) };
    if owned.as_raw_fd() != 0 {
        return Ok(owned);
    }
    // SAFETY: `F_DUPFD_CLOEXEC` a live fd to ≥1; `owned` (fd 0) then
    // drops, restoring the closed-stdin state.
    let duped = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 1) };
    if duped < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fcntl` returned a new owned fd.
    Ok(unsafe { OwnedFd::from_raw_fd(duped) })
}

/// Attach `prog_fd` (whole-system, or per-pid on `pid_fd`) and drain one
/// run to EOF under `deadline` and `max_bytes`. The link and iter fds
/// close on drop.
pub fn attach_and_read_run(
    prog_fd: BorrowedFd<'_>,
    pid_fd: Option<BorrowedFd<'_>>,
    deadline: Instant,
    max_bytes: usize,
) -> Result<Vec<u8>, ProbeError> {
    attach_and_read_run_typed(prog_fd, pid_fd, deadline, max_bytes).map_err(|error| match error {
        OwnedRunError::Attach(error) => error,
        // Only the member path produces this (its typed caller maps it
        // first); pass the encode-stage detail through unchanged.
        OwnedRunError::TargetExited(error) => error,
        OwnedRunError::Read(error) => ProbeError {
            stage: "read",
            detail: format!("{error:?}"),
        },
    })
}

#[derive(Debug)]
pub(crate) enum OwnedRunError {
    Attach(ProbeError),
    Read(ReadError),
    /// The pre-syscall gate refused: the member target exited before
    /// any syscall ran. A dead selector, never an attempted run.
    TargetExited(ProbeError),
}

/// The same owned attach/read/close path, retaining the finite read cause for
/// private backend demotion. Existing probe diagnostics keep their wrapper.
pub(crate) fn attach_and_read_run_typed(
    prog_fd: BorrowedFd<'_>,
    pid_fd: Option<BorrowedFd<'_>>,
    deadline: Instant,
    max_bytes: usize,
) -> Result<Vec<u8>, OwnedRunError> {
    let link = link_create_task_vma(prog_fd, pid_fd)
        .map_err(|error| OwnedRunError::Attach(probe_io("link", error)))?;
    let iter = iter_create(link.as_fd())
        .map_err(|error| OwnedRunError::Attach(probe_io("iter", error)))?;
    consume_owned_run(iter, link, deadline, max_bytes).map_err(OwnedRunError::Read)
}

/// Return only completed bytes or failure after both concrete run descriptors
/// close. No reference or callback can detach an iterator from its arena owner.
pub(crate) fn consume_owned_run(
    iter: OwnedFd,
    link: OwnedFd,
    deadline: Instant,
    max_bytes: usize,
) -> Result<Vec<u8>, ReadError> {
    let result = read_run(iter.as_fd(), deadline, max_bytes);
    drop(iter);
    drop(link);
    result
}

/// The single executable file range for `path` in a maps text. Exactly
/// one must exist: zero means the mapping is gone (the child died),
/// several means an unexpected merge or split.
fn find_exec_range(maps: &str, path: &Path) -> Result<(u64, u64), ProbeError> {
    let want = path.to_string_lossy();
    let mut hits = Vec::new();
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let range = fields.next().unwrap_or("");
        let perms = fields.next().unwrap_or("");
        let tail: Vec<&str> = fields.collect();
        if tail.last() == Some(&want.as_ref()) && perms.as_bytes().get(2) == Some(&b'x') {
            let (start, end) = range.split_once('-').ok_or_else(|| ProbeError {
                stage: "join",
                detail: format!("unparsable maps range for {want}"),
            })?;
            let parse = |hex: &str| {
                u64::from_str_radix(hex, 16).map_err(|_| ProbeError {
                    stage: "join",
                    detail: format!("unparsable maps range for {want}"),
                })
            };
            hits.push((parse(start)?, parse(end)?));
        }
    }
    if hits.len() != 1 {
        return Err(ProbeError {
            stage: "join",
            detail: format!(
                "expected exactly one exec VMA for {want}, found {}",
                hits.len()
            ),
        });
    }
    Ok(hits[0])
}

/// The verdicts of a pidfd-bound run's sole emitter, if the run has
/// exactly one. Nested witness runs match this instead of a numbered
/// pid: the pidfd already bound the task, and its initial-namespace
/// tgid is unknowable from a nested namespace. Zero emitters is an
/// unvisited target; more than one is impossible (the parser's
/// single-tgid walk shape rejects it) and fails closed here anyway.
pub(crate) fn sole_target_records(run: &Run) -> Option<&BTreeMap<(u64, u64), TargetVerdict>> {
    if run.by_pid.len() == 1 {
        run.by_pid.values().next()
    } else {
        None
    }
}

/// The §6.5 verdicts, as data: callers assert (tests) or print (the
/// `identity_probe` example) — this function never decides pass/fail
/// itself beyond failing loudly on malformed runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionalProbeReport {
    /// The probe child's pid (the only tgid that may emit).
    pub child_pid: u32,
    /// Anchor outcomes by slot, in slot order.
    pub anchor_outcomes: Vec<(u32, AnchorOutcome)>,
    /// Verdict at the hard link's range: `Slot(0)` on success.
    pub hardlink_verdict: TargetVerdict,
    /// Verdict at the second file's range: `Slot(1)` on success.
    pub second_verdict: TargetVerdict,
    /// Verdict at the byte-identical copy's range: `Unmatched` on success.
    pub copy_verdict: TargetVerdict,
    /// Records emitted for the child (3 probe + inherited exec VMAs).
    pub child_record_count: usize,
    /// Of those, the `Unmatched` ones (inherited VMAs + the copy).
    pub child_unmatched_count: usize,
    /// Tgids that emitted, sorted (must be exactly `[child_pid]`).
    pub pids_seen: Vec<u32>,
    /// Pids with conflicting exact-range duplicates (must be empty).
    pub demoted_pids: Vec<u32>,
    /// Whether the stale-generation phase read `Unmatched` at both
    /// anchored ranges (the `gen`-check probe).
    pub stale_unmatched: bool,
}

/// Run the §6.5 functional probe: fixture files, an executable-mapping
/// child, a 2-slot arena (A→0, B→1), a per-pid anchor run on the
/// observer, a whole-system target run over the child, and a
/// stale-generation target phase. `loaded` must be freshly strict-loaded
/// (zeroed maps); `generation` must be in `1..u32::MAX` (the stale phase
/// uses `generation + 1`, and the parser compares low 32 bits). Slots
/// release after the last run is consumed (I1 ordering).
pub fn run_functional_probe(
    dir: &Path,
    loaded: &mut StrictIdentity,
    generation: u64,
) -> Result<FunctionalProbeReport, ProbeError> {
    if generation == 0 || generation >= u64::from(u32::MAX) {
        return Err(ProbeError {
            stage: "generation",
            detail: format!("generation {generation} outside 1..u32::MAX"),
        });
    }
    // Under a nested observer the emitted initial-namespace tgids are
    // unknowable (this /proc numbers only its own namespace), so the
    // target runs bind the child by pidfd instead of the scope bitmap
    // and match the sole emitter instead of a numbered pid.
    let nested = !crate::pidns::numbering().agrees();
    let fixture = write_probe_fixture(dir).map_err(|error| probe_io("fixture", error))?;
    let mut child = spawn_exec_mapping_child(&[
        fixture.hardlink.clone(),
        fixture.b.clone(),
        fixture.copy.clone(),
    ])
    .map_err(|error| probe_io("child", error))?;
    // Ground truth from the child's maps (robust to merge/split): the
    // exact exec ranges the kernel must report for each probe file.
    let maps = std::fs::read_to_string(format!("/proc/{}/maps", child.pid()))
        .map_err(|error| probe_io("maps", error))?;
    let hardlink_range = find_exec_range(&maps, &fixture.hardlink)?;
    let second_range = find_exec_range(&maps, &fixture.b)?;
    let copy_range = find_exec_range(&maps, &fixture.copy)?;
    // The arena reserves AFTER the fork, so the child never inherits
    // anchor VMAs (they are non-exec and out of scope anyway; this keeps
    // the probe's VMA accounting exact).
    let arena = AnchorArena::reserve(2).map_err(|error| probe_io("arena", error))?;
    let file_a = std::fs::File::open(&fixture.a).map_err(|error| probe_io("anchor-open", error))?;
    let file_b = std::fs::File::open(&fixture.b).map_err(|error| probe_io("anchor-open", error))?;
    arena
        .map_slot(0, file_a.as_fd())
        .map_err(|error| probe_io("anchor-map", error))?;
    arena
        .map_slot(1, file_b.as_fd())
        .map_err(|error| probe_io("anchor-map", error))?;
    let observer = std::process::id();
    let config = arena.config(generation, 2, observer_tgid_for_config());
    validate_arena_config(&config).map_err(|error| ProbeError {
        stage: "arena-config",
        detail: format!("{error:?}"),
    })?;
    write_identity_config(&mut loaded.ebpf, &config)?;
    if nested {
        write_permissive_scope_bitmap(&mut loaded.ebpf)?;
    } else {
        write_scope_bitmap(&mut loaded.ebpf, &[child.pid()])?;
    }
    // Anchor run: ALWAYS per-pid on the observer.
    let pidfd = open_pidfd(observer).map_err(|error| probe_io("pidfd", error))?;
    let anchor_bytes = attach_and_read_run(
        loaded.anchor_fd.as_fd(),
        Some(pidfd.as_fd()),
        Instant::now() + Duration::from_secs(5),
        64 * 1024,
    )?;
    let anchor_run = parse(
        &anchor_bytes,
        &Expect {
            generation,
            slots: 2,
            scope: &BTreeSet::from([observer]),
            enforce_scope: true,
            mode: RunMode::PerPid,
            run: RunKind::Anchor,
        },
    )
    .map_err(|error| ProbeError {
        stage: "parse-anchor",
        detail: format!("{error:?}"),
    })?;
    let mut anchor_outcomes: Vec<(u32, AnchorOutcome)> = anchor_run.anchors.into_iter().collect();
    anchor_outcomes.sort_by_key(|(slot, _)| *slot);
    // The observer pidfd served only the anchor run above: close it
    // before the child pidfd opens, so the nested probe holds 5
    // transient fds like the pin counts, never 6.
    drop(pidfd);
    // Target run: whole-system with only the child in scope where
    // numbering agrees, else pidfd-bound on the live child (its
    // initial-namespace tgid is unknowable nested).
    let child_pidfd = if nested {
        Some(open_pidfd(child.pid()).map_err(|error| probe_io("child-pidfd", error))?)
    } else {
        None
    };
    let target_bytes = attach_and_read_run(
        loaded.target_fd.as_fd(),
        child_pidfd.as_ref().map(|fd| fd.as_fd()),
        Instant::now() + Duration::from_secs(5),
        64 * 1024,
    )?;
    let target_run = parse(
        &target_bytes,
        &Expect {
            generation,
            slots: 2,
            scope: &BTreeSet::from([child.pid()]),
            enforce_scope: !nested,
            mode: if nested {
                RunMode::PerPid
            } else {
                RunMode::WholeSystem
            },
            run: RunKind::Target,
        },
    )
    .map_err(|error| ProbeError {
        stage: "parse-target",
        detail: format!("{error:?}"),
    })?;
    let child_ranges = if nested {
        sole_target_records(&target_run).ok_or_else(|| ProbeError {
            stage: "join",
            detail: format!("child {} emitted no unique records", child.pid()),
        })?
    } else {
        target_run
            .by_pid
            .get(&child.pid())
            .ok_or_else(|| ProbeError {
                stage: "join",
                detail: format!("child {} emitted no records", child.pid()),
            })?
    };
    let verdict_at = |range: &(u64, u64)| {
        child_ranges.get(range).copied().ok_or_else(|| ProbeError {
            stage: "join",
            detail: format!("no record at {}-{}", range.0, range.1),
        })
    };
    let hardlink_verdict = verdict_at(&hardlink_range)?;
    let second_verdict = verdict_at(&second_range)?;
    let copy_verdict = verdict_at(&copy_range)?;
    let child_record_count = child_ranges.len();
    let child_unmatched_count = child_ranges
        .values()
        .filter(|verdict| **verdict == TargetVerdict::Unmatched)
        .count();
    let mut pids_seen: Vec<u32> = target_run.by_pid.keys().copied().collect();
    pids_seen.sort();
    let mut demoted_pids: Vec<u32> = target_run.demoted_pids.iter().copied().collect();
    demoted_pids.sort();
    // Stale phase: bump the generation without re-anchoring; every
    // verdict must flip to NONE (the `gen`-check probe).
    let stale_generation = generation + 1;
    write_identity_config(
        &mut loaded.ebpf,
        &IdentityConfig {
            generation: stale_generation,
            ..config
        },
    )?;
    let stale_bytes = attach_and_read_run(
        loaded.target_fd.as_fd(),
        child_pidfd.as_ref().map(|fd| fd.as_fd()),
        Instant::now() + Duration::from_secs(5),
        64 * 1024,
    )?;
    let stale_run = parse(
        &stale_bytes,
        &Expect {
            generation: stale_generation,
            slots: 2,
            scope: &BTreeSet::from([child.pid()]),
            enforce_scope: !nested,
            mode: if nested {
                RunMode::PerPid
            } else {
                RunMode::WholeSystem
            },
            run: RunKind::Target,
        },
    )
    .map_err(|error| ProbeError {
        stage: "parse-stale",
        detail: format!("{error:?}"),
    })?;
    let stale_ranges = if nested {
        sole_target_records(&stale_run).ok_or_else(|| ProbeError {
            stage: "join",
            detail: format!("child {} emitted no unique stale records", child.pid()),
        })?
    } else {
        stale_run
            .by_pid
            .get(&child.pid())
            .ok_or_else(|| ProbeError {
                stage: "join",
                detail: format!("child {} emitted no stale records", child.pid()),
            })?
    };
    let stale_unmatched = [hardlink_range, second_range]
        .iter()
        .all(|range| stale_ranges.get(range) == Some(&TargetVerdict::Unmatched));
    // Release AFTER the last run is consumed (I1 ordering rule).
    arena
        .release_slot(0)
        .map_err(|error| probe_io("anchor-release", error))?;
    arena
        .release_slot(1)
        .map_err(|error| probe_io("anchor-release", error))?;
    child.reap();
    Ok(FunctionalProbeReport {
        child_pid: child.pid(),
        anchor_outcomes,
        hardlink_verdict,
        second_verdict,
        copy_verdict,
        child_record_count,
        child_unmatched_count,
        pids_seen,
        demoted_pids,
        stale_unmatched,
    })
}

#[cfg(test)]
mod tests;
