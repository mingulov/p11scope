//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/identity_iter.rs

use super::*;
use std::sync::OnceLock;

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
pub fn anchor_stride() -> u64 {
    2 * page_granule()
}
/// Words in the scope bitmap; covers `PID_MAX_LIMIT` (2^22).
pub const SCOPE_WORDS: usize = 65_536;
/// I6 kernel-pointer guard: no record address field may reach 2^56.
pub const POINTER_GUARD: u64 = 1 << 56;
/// Page granularity every VMA range must honor: the running kernel's
/// page size, queried once. Callers that fork must call this in the
/// parent before forking and pass the plain value into the child
/// (the identity probe does): a first `OnceLock` initialization in
/// a forked child would run `sysconf` outside the parent's lock
/// state. A failed query falls back to 4 KiB, the historical granule.
pub fn page_granule() -> u64 {
    static PAGE: OnceLock<u64> = OnceLock::new();
    *PAGE.get_or_init(|| {
        // SAFETY: `sysconf` has no pointer preconditions; `_SC_PAGESIZE`
        // is a valid query name.
        let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        u64::try_from(size)
            .ok()
            .filter(|size| *size >= 4096 && size.is_power_of_two())
            .unwrap_or(4096)
    })
}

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
    /// The arena is shorter than `slots * anchor_stride()`: at least one
    /// slot's page would lie outside the reservation.
    ArenaTooShort,
    /// The arena is longer than `slots * anchor_stride()` for a nonzero
    /// slot count: on aarch64 the derived-geometry BPF side would fold
    /// the extra length into a wider stride and mis-attribute slots, so
    /// the reservation must be exactly `slots` strides there. On
    /// x86-64 the BPF side uses compile-time geometry and a roomy
    /// reservation validates, as at the base release.
    ArenaTooLongForSlots,
}

/// Validate an anchor-arena config BEFORE writing it to `config[0]` and
/// iterating. An oversized arena lets the kernel's slot quotient exceed
/// the u32 record field (the truncation this gate exists to prevent); an
/// undersized or misaligned one admits VMAs the reservation cannot
/// contain; every other rejection is a nonsense config that would
/// silently install nothing or mis-filter. W3-2 calls this on every pass
/// setup. The reservation model: `slots` stride-spaced pages starting at
/// a page-aligned `arena_base`. On aarch64, for a nonzero slot count the
/// length must be exactly `slots * anchor_stride()` bytes: the BPF side
/// derives its stride as `arena_len / slots`, so any extra length would
/// widen the derived stride and mis-attribute every slot. On x86-64 the
/// BPF side folds compile-time stride/page constants, so a roomy
/// reservation (length at least `slots * anchor_stride()`, at most the
/// full-capacity extent) validates exactly as at the base release. A
/// zero slot count installs nothing on either geometry (`q >= slots`
/// always holds), so its length is unconstrained beyond alignment above.
pub fn validate_arena_config(config: &IdentityConfig) -> Result<(), ArenaConfigError> {
    if config.slots > ANCHOR_SLOTS {
        return Err(ArenaConfigError::TooManySlots);
    }
    if config.arena_len > u64::from(ANCHOR_SLOTS) * anchor_stride() {
        return Err(ArenaConfigError::ArenaTooLong);
    }
    if config.arena_base & (page_granule() - 1) != 0 {
        return Err(ArenaConfigError::BaseMisaligned);
    }
    if config.arena_base.checked_add(config.arena_len).is_none() {
        return Err(ArenaConfigError::RangeOverflow);
    }
    if config.slots > 0 && config.arena_len == 0 {
        return Err(ArenaConfigError::EmptyArena);
    }
    if config.arena_len & (page_granule() - 1) != 0 {
        return Err(ArenaConfigError::LenMisaligned);
    }
    if config.arena_len < u64::from(config.slots) * anchor_stride() {
        return Err(ArenaConfigError::ArenaTooShort);
    }
    // Exact-shape refusal is aarch64-only: only there does the BPF
    // side derive stride/page from `arena_len / slots`. The x86-64
    // validator keeps the base roomy acceptance.
    #[cfg(target_arch = "aarch64")]
    if config.slots > 0 && config.arena_len != u64::from(config.slots) * anchor_stride() {
        return Err(ArenaConfigError::ArenaTooLongForSlots);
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

pub(super) fn u16_at(record: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([record[at], record[at + 1]])
}

pub(super) fn u32_at(record: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([record[at], record[at + 1], record[at + 2], record[at + 3]])
}

pub(super) fn u64_at(record: &[u8], at: usize) -> u64 {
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
                if start & (page_granule() - 1) != 0 || end & (page_granule() - 1) != 0 {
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

// SAFETY: `repr(C)`, `Copy`, all-primitive fields: every bit pattern is a
// valid value, so aya may read and write it as map bytes.
unsafe impl aya::Pod for IdentityConfig {}
