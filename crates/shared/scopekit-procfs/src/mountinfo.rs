//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Mount-table (`mountinfo`, `fdinfo` mount id) parsers and the resumable
//! mount-table reader.
//!
//! Ports the table lookups of `src/discovery/identity.rs`
//! (`mount_super_options`, `mount_super_options_for_tmpfs_device`), the
//! two octal-unescape shapes (`src/discovery/scan.rs`,
//! `src/fanotify.rs`), the overlay row/layer readers of
//! `src/discovery/scan.rs`, the mount-identity pair of
//! `src/fanotify.rs`, and the whole resumable mount-table read of
//! `src/discovery/scan.rs` (`MountinfoProgress`, `MountinfoStep`,
//! `MountinfoUtf8`, the stride-charged scan/drain pass) against the
//! domain-free [`MountTableBudget`] trait. Mount *identity* decisions
//! (which row proves which file) belong to the identity lane.

use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Table lookups and unescape shapes.
// ---------------------------------------------------------------------------

/// Decode the four mountinfo octal escapes the kernel emits, in the
/// `unescape_mountinfo_field` shape of `src/discovery/scan.rs`
/// (`\040` space, `\011` tab, `\012` newline, `\134` backslash, in
/// that order). Any other backslash sequence stays literal.
pub fn unescape_field(field: &str) -> String {
    field
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Decode mountinfo octal escapes in a mount-point field, byte-exact
/// (the `unescape_mountinfo` shape of `src/fanotify.rs`): any
/// `\NNN` octal triplet decodes to its byte, anything else stays
/// literal. Unlike [`unescape_field`] this also decodes triplets the
/// kernel never emits (e.g. `\055`); on kernel-emitted tables the two
/// agree byte for byte (pinned by the differential tests).
pub fn unescape_octal(field: &str) -> PathBuf {
    use std::os::unix::ffi::OsStringExt;
    let mut out = Vec::with_capacity(field.len());
    let bytes = field.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\'
            && index + 3 < bytes.len()
            && bytes[index + 1].is_ascii_digit()
            && bytes[index + 2].is_ascii_digit()
            && bytes[index + 3].is_ascii_digit()
        {
            let value = (bytes[index + 1] - b'0') * 64
                + (bytes[index + 2] - b'0') * 8
                + (bytes[index + 3] - b'0');
            out.push(value);
            index += 4;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    PathBuf::from(std::ffi::OsString::from_vec(out))
}

/// The super-options field of mount `mnt_id` in a mountinfo table, or
/// `None` when the mount is absent or its line is malformed. Pure so the
/// table format is unit-testable.
pub fn mount_super_options(mountinfo: &str, mnt_id: u64) -> Option<&str> {
    let want = mnt_id.to_string();
    mountinfo.lines().find_map(|line| {
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        if fields.first() != Some(&want.as_str()) {
            return None;
        }
        let separator = fields.iter().position(|field| *field == "-")?;
        let after = &fields[separator + 1..];
        // After the separator the kernel emits exactly the filesystem
        // type, the mount source and the super-options; anything else is
        // malformed and fails closed.
        (after.len() == 3).then_some(after[2])
    })
}

/// One mountinfo row's super-options when the row is a tmpfs mount of
/// superblock device (`major`, `minor`): strict shapes only, like
/// [`mount_super_options`] — a malformed row never matches, it only
/// fails this row while the scan continues.
fn tmpfs_row_super_options_for_device(row: &str, major: u64, minor: u64) -> Option<&str> {
    let fields: Vec<&str> = row.split_ascii_whitespace().collect();
    let (row_major, row_minor) = fields.get(2)?.split_once(':')?;
    if row_major.parse::<u64>().ok() != Some(major) || row_minor.parse::<u64>().ok() != Some(minor)
    {
        return None;
    }
    let separator = fields.iter().position(|field| *field == "-")?;
    let after = &fields[separator + 1..];
    if after.len() != 3 || after[0] != "tmpfs" {
        return None;
    }
    Some(after[2])
}

/// The super-options of the tmpfs row mounted from superblock device
/// (`major`, `minor`), or `None` when no row matches. The row must read
/// `tmpfs`: only there does one device name one inode space.
pub fn mount_super_options_for_tmpfs_device(
    mountinfo: &str,
    major: u64,
    minor: u64,
) -> Option<&str> {
    mountinfo
        .lines()
        .find_map(|line| tmpfs_row_super_options_for_device(line, major, minor))
}

/// One mount's mount id plus its filesystem device (`major:minor` from
/// mountinfo), the identity pair the fanotify mark pass keys coverage
/// on. Parsing only: coverage policy stays with the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MountIdDev {
    pub mount_id: u64,
    pub dev_major: u32,
    pub dev_minor: u32,
}

/// Parse one mountinfo identity pair (`mount id`, `major:minor`).
/// `None` on any malformed input — such a mount can be marked but its
/// coverage cannot be retained, so a failed mark counts it uncovered
/// (fail-closed).
pub fn mount_identity_pair(mount_id: &str, dev: &str) -> Option<MountIdDev> {
    let (major, minor) = dev.split_once(':')?;
    Some(MountIdDev {
        mount_id: mount_id.parse().ok()?,
        dev_major: major.parse().ok()?,
        dev_minor: minor.parse().ok()?,
    })
}

/// Covering overlay row for `merged`: the longest mountpoint prefix
/// among overlay rows, with its superblock options and the path's
/// remainder. Selected without a layer filter, so the upper and lower
/// readers always resolve the same row: a nested lower-only mount
/// inside an overlay with an upperdir answers no upper (its own row
/// names none), never the outer row's. `None` when no overlay row
/// covers the path or the remainder escapes (fail closed). A row
/// without the wanted layer yields no candidate in that reader.
fn overlay_row_for(mountinfo: &str, merged: &Path) -> Option<(String, String)> {
    let merged_str = merged.to_string_lossy();
    let mut best: Option<(usize, String, String)> = None;
    for line in mountinfo.lines() {
        let Some((pre, post)) = line.split_once(" - ") else {
            continue;
        };
        let pre_fields: Vec<&str> = pre.split_whitespace().collect();
        let post_fields: Vec<&str> = post.split_whitespace().collect();
        let (Some(mountpoint), Some(fstype)) = (pre_fields.get(4), post_fields.first()) else {
            continue;
        };
        if *fstype != "overlay" {
            continue;
        }
        let mountpoint = unescape_field(mountpoint);
        let rest = match merged_str.strip_prefix(mountpoint.as_str()) {
            Some(rest) => rest,
            None => continue,
        };
        let rel = if rest.is_empty() {
            ""
        } else if let Some(rel) = rest.strip_prefix('/') {
            rel
        } else if mountpoint.ends_with('/') {
            // The root mount consumed the only separator: the rest is
            // already relative. Every other mountpoint ends mid-path
            // here, so only the root falls through.
            rest
        } else {
            continue;
        };
        if Path::new(rel)
            .components()
            .any(|component| component == std::path::Component::ParentDir)
        {
            continue;
        }
        let super_opts = post_fields.get(2).unwrap_or(&"");
        let len = mountpoint.len();
        // An over-mount at the same mountpoint appears later in
        // mountinfo and is the visible one, so equal lengths resolve to
        // the later row.
        if best
            .as_ref()
            .is_some_and(|(best_len, _, _)| *best_len > len)
        {
            continue;
        }
        best = Some((len, (*super_opts).to_string(), rel.to_string()));
    }
    best.map(|(_, opts, rel)| (opts, rel))
}

/// The `upperdir` of an overlay row's super options, unescaped. `None`
/// when the row names none.
fn overlay_upperdir(super_opts: &str) -> Option<String> {
    super_opts
        .split(',')
        .find_map(|opt| opt.strip_prefix("upperdir="))
        .filter(|dir| !dir.is_empty())
        .map(unescape_field)
}

/// The ordered `lowerdir` stack of an overlay row's super options,
/// unescaped. `None` refuses the row outright: a `datadir` layer or
/// the legacy data-only `::` separator names a layer this reader
/// cannot resolve, so the stack would be incomplete.
fn overlay_lowerdirs(super_opts: &str) -> Option<Vec<String>> {
    let mut lowers = Vec::new();
    for opt in super_opts.split(',') {
        // A data-only lower layer this reader cannot resolve: the stack
        // would be incomplete, so the row refuses outright.
        if opt.starts_with("datadir") {
            return None;
        }
        if let Some(stack) = opt.strip_prefix("lowerdir=") {
            let layers: Vec<&str> = stack.split(':').collect();
            // The legacy data-only separator (`lowerdir=/a::/b`): the
            // kernel prints the user's colon string verbatim, and an
            // empty element between non-empty ones names a layer this
            // reader cannot resolve — the row refuses like `datadir`.
            let data_only_gap = layers.iter().enumerate().any(|(at, layer)| {
                layer.is_empty()
                    && layers[..at].iter().any(|peer| !peer.is_empty())
                    && layers[at + 1..].iter().any(|peer| !peer.is_empty())
            });
            if data_only_gap {
                return None;
            }
            lowers.extend(
                layers
                    .iter()
                    .filter(|layer| !layer.is_empty())
                    .map(|layer| unescape_field(layer)),
            );
        } else if let Some(dir) = opt.strip_prefix("lowerdir+=") {
            // fsconfig mounts print one lowerdir+= per layer, in kernel
            // order: each entry is one layer, never a colon stack.
            if !dir.is_empty() {
                lowers.push(unescape_field(dir));
            }
        }
    }
    Some(lowers)
}

/// Lower-layer candidates for a merged path, read back from a mount
/// table: the overlay mount with the longest mountpoint prefix of the
/// path contributes its `lowerdir` stack in order, each joined with the
/// path's remainder. fsconfig rows (`lowerdir+=` per layer) contribute
/// in entry order; a row naming any `datadir` layer refuses outright,
/// as does a `lowerdir` stack with an empty element between non-empty
/// ones (the legacy data-only separator).
/// Empty when no overlay row covers the path, the row names no
/// lowerdir, or the remainder escapes (fail closed): the caller keeps
/// the named gap. Mountinfo escapes are decoded on both sides; the
/// stack splits on `:` exactly like the kernel mount parser.
pub fn lower_candidates_from_mountinfo(mountinfo: &str, merged: &Path) -> Vec<PathBuf> {
    lower_rooted_candidates_from_mountinfo(mountinfo, merged)
        .into_iter()
        .map(|(_, candidate)| candidate)
        .collect()
}

/// Each lower-layer candidate paired with its layer directory: the
/// same list [`lower_candidates_from_mountinfo`] returns, with the
/// root each entry was joined under. Callers that treat an entry's
/// absence as "no entry" must first require the root to stat as a
/// directory — an unstatable layer proves no absence.
pub fn lower_rooted_candidates_from_mountinfo(
    mountinfo: &str,
    merged: &Path,
) -> Vec<(PathBuf, PathBuf)> {
    let Some((super_opts, rel)) = overlay_row_for(mountinfo, merged) else {
        return Vec::new();
    };
    let Some(lowers) = overlay_lowerdirs(&super_opts) else {
        return Vec::new();
    };
    if lowers.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for lower in lowers {
        let root = PathBuf::from(&lower);
        let candidate = root.join(&rel);
        if !out
            .iter()
            .any(|(_, known): &(PathBuf, PathBuf)| *known == candidate)
        {
            out.push((root, candidate));
        }
    }
    out
}

/// Upper-layer candidate for a merged path, read back from a mount
/// table: the overlay mount with the longest mountpoint prefix of the
/// path contributes its `upperdir` joined with the path's remainder.
/// `None` when no overlay row covers the path, the row names no
/// upperdir, or the remainder escapes (fail closed). Test-only:
/// production reads through [`upper_rooted_candidate_from_mountinfo`].
#[cfg(test)]
pub fn upper_candidate_from_mountinfo(mountinfo: &str, merged: &Path) -> Option<PathBuf> {
    upper_rooted_candidate_from_mountinfo(mountinfo, merged).map(|(_, candidate)| candidate)
}

/// The upper-layer candidate paired with its layer directory: the
/// same path [`upper_candidate_from_mountinfo`] returns, with the
/// root it was joined under (see
/// [`lower_rooted_candidates_from_mountinfo`] for why the root
/// matters).
pub fn upper_rooted_candidate_from_mountinfo(
    mountinfo: &str,
    merged: &Path,
) -> Option<(PathBuf, PathBuf)> {
    let (super_opts, rel) = overlay_row_for(mountinfo, merged)?;
    let upper = overlay_upperdir(&super_opts)?;
    let root = PathBuf::from(&upper);
    let candidate = root.join(&rel);
    Some((root, candidate))
}

// ---------------------------------------------------------------------------
// The resumable mount-table reader.
// ---------------------------------------------------------------------------

/// Production mount-table byte bound (64 MiB absolute).
pub const MAX_MOUNTINFO_BYTES: u64 = 64 * 1024 * 1024;
/// Production mount-table entry bound.
pub const MAX_MOUNTINFO_ENTRIES: usize = 1_048_576;
/// Lines charged per stride inside the mount-table scan.
pub const MOUNTINFO_STRIDE: usize = 64;
/// Bytes charged per stride inside the mount-table scan.
pub const MOUNTINFO_BYTE_STRIDE: usize = 8 * 1024;
/// Default chunk size of one mount-table read pass (1 MiB).
pub const MOUNTINFO_READ_CHUNK: usize = 1024 * 1024;

/// Refusal text when a mount table exceeds its byte bound (kept
/// byte-identical).
pub const MOUNTINFO_CEILING_REASON: &str =
    "capture mountinfo byte ceiling reached; the incomplete mount table was refused";
/// Refusal text when a mount table exceeds its entry bound.
pub const MOUNTINFO_ENTRY_CEILING_REASON: &str =
    "capture mountinfo entry ceiling reached; the incomplete mount table was refused";
/// The deadline stop that re-parks a resumable read (the scan's
/// `SCAN_DEADLINE_REASON`, repeated here because the park rule matches
/// it; text kept byte-identical).
pub const MOUNTINFO_DEADLINE_STOP: &str =
    "capture discovery deadline reached; remaining provider bytes were not scanned";
/// The I/O-ceiling stop that re-parks a resumable read (the scan's
/// `IO_CEILING_REASON`).
pub const MOUNTINFO_IO_STOP: &str =
    "capture attempted-I/O ceiling reached; remaining provider bytes were not read";
/// The work-ceiling stop that re-parks a resumable read (the scan's
/// `WORK_CEILING_REASON`).
pub const MOUNTINFO_WORK_STOP: &str =
    "capture discovery work ceiling reached; remaining provider bytes were not scanned";

/// A mount-table stop reason passed through from the budget, by text.
/// All producers hand `&'static str` constants, so the rule below and
/// the callers' wait classification keep matching on text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountStopReason(pub &'static str);

impl fmt::Display for MountStopReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// How a mount-table read failed.
#[derive(Debug)]
pub enum MountReadError {
    /// Past the byte bound.
    ByteCeiling,
    /// Past the entry bound.
    EntryCeiling,
    /// Not valid UTF-8 at the exact byte.
    InvalidUtf8 { byte: usize },
    /// Ends mid-sequence.
    IncompleteUtf8,
    /// The completed table still fails UTF-8 conversion (unreachable:
    /// the incremental validator already proved every byte; kept so the
    /// conversion error keeps its historical text).
    InvalidTail(std::string::FromUtf8Error),
    /// A budget stop a one-shot read surfaces as an error (or a
    /// terminal stop even a resumable read refuses).
    Stopped(MountStopReason),
    /// The table could not be read.
    Io(std::io::Error),
}

impl fmt::Display for MountReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ByteCeiling => f.write_str(MOUNTINFO_CEILING_REASON),
            Self::EntryCeiling => f.write_str(MOUNTINFO_ENTRY_CEILING_REASON),
            Self::InvalidUtf8 { byte } => {
                write!(
                    f,
                    "mount table is not valid UTF-8: invalid sequence at byte {byte}"
                )
            }
            Self::IncompleteUtf8 => write!(
                f,
                "mount table is not valid UTF-8: incomplete sequence at end of table"
            ),
            Self::InvalidTail(error) => {
                write!(f, "mount table is not valid UTF-8: {error}")
            }
            Self::Stopped(reason) => write!(f, "{reason}"),
            Self::Io(error) => write!(f, "cannot read mount table: {error}"),
        }
    }
}

impl std::error::Error for MountReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

/// Every budget interaction a mount-table read pass makes: unit spends,
/// the sticky stop, I/O accounting and the per-object leg. The capture
/// budget is the real one; the deadline stays a caller closure.
pub trait MountTableBudget {
    /// Spend work units; the reason on exhaustion.
    fn spend(&mut self, units: u64) -> Result<(), &'static str>;
    /// The latched stop, if any.
    fn stopped_reason(&self) -> Option<&'static str>;
    /// Record bytes actually read.
    fn record_io(&mut self, bytes: usize);
    /// Bytes the capture window still admits (0 spends nothing).
    fn remaining_window_io(&self) -> u64;
    /// This pass's per-object leg in bytes.
    fn per_object_bytes(&self) -> u64;
    /// Note that the window-I/O ceiling stopped the pass (the capture
    /// budget latches its scan stop on inventory policy here).
    fn note_io_stop(&mut self);
}

/// [`MountTableBudget`] for one-shot paths without a capture budget:
/// always spends, never stops, records nothing, and grants the whole
/// absolute bound as one leg. The reader's own 64 MiB/entry bounds
/// still apply.
#[derive(Debug, Default)]
pub struct UnboundedMountTableBudget {
    recorded: u64,
}

impl MountTableBudget for UnboundedMountTableBudget {
    fn spend(&mut self, _units: u64) -> Result<(), &'static str> {
        Ok(())
    }
    fn stopped_reason(&self) -> Option<&'static str> {
        None
    }
    fn record_io(&mut self, bytes: usize) {
        self.recorded = self.recorded.saturating_add(bytes as u64);
    }
    fn remaining_window_io(&self) -> u64 {
        u64::MAX
    }
    fn per_object_bytes(&self) -> u64 {
        MAX_MOUNTINFO_BYTES
    }
    fn note_io_stop(&mut self) {}
}

/// Incremental UTF-8 validator for the mount-table reader: one O(1)
/// step per byte inside the already-metered newline scan, so encoding
/// is proved in bounded strides instead of one table-wide validation
/// after the last poll. Accepts exactly valid UTF-8 (overlong,
/// surrogate, and out-of-range sequences refused with the same
/// second-byte restrictions `str` enforces); an incomplete tail
/// refuses at EOF. The all-zero state is fresh (`remaining == 0`
/// short-circuits `lo`/`hi`, and every multi-byte lead resets both),
/// so the derived `Default` starts validation cleanly. `Copy` so the
/// scan probes each byte on a copy and commits only scanned bytes,
/// keeping the validator exactly at the cursor across a parked stop.
#[derive(Debug, Default, Clone, Copy)]
struct MountinfoUtf8 {
    remaining: u8,
    lo: u8,
    hi: u8,
}

impl MountinfoUtf8 {
    /// Feeds one byte; false when the byte is invalid in sequence.
    pub fn next(&mut self, byte: u8) -> bool {
        if self.remaining == 0 {
            if byte < 0x80 {
                return true;
            }
            let (remaining, lo, hi) = match byte {
                0xC2..=0xDF => (1, 0x80, 0xBF),
                0xE0 => (2, 0xA0, 0xBF),
                0xE1..=0xEC | 0xEE..=0xEF => (2, 0x80, 0xBF),
                0xED => (2, 0x80, 0x9F),
                0xF0 => (3, 0x90, 0xBF),
                0xF1..=0xF3 => (3, 0x80, 0xBF),
                0xF4 => (3, 0x80, 0x8F),
                _ => return false,
            };
            self.remaining = remaining;
            self.lo = lo;
            self.hi = hi;
            true
        } else if self.lo <= byte && byte <= self.hi {
            self.remaining -= 1;
            self.lo = 0x80;
            self.hi = 0xBF;
            true
        } else {
            false
        }
    }

    pub fn complete(&self) -> bool {
        self.remaining == 0
    }
}

/// The bytes and line counters of one mount-table read so far. A one-shot
/// read starts and ends empty-handed within one call; a resumable read
/// keeps this across passes beside its open table fd.
#[derive(Debug, Default)]
pub struct MountinfoProgress {
    table: Vec<u8>,
    observed_lines: usize,
    newline_count: usize,
    /// Incremental UTF-8 validator state over `table`: persists across
    /// resumable legs so a multi-byte sequence split by a leg boundary
    /// still validates (and refuses) exactly once.
    encoding: MountinfoUtf8,
    /// Scan cursor: bytes of `table` fully scanned (validated and
    /// stride-charged). A parked mid-chunk stop leaves
    /// `scanned < table.len()`; the next pass scans from the cursor
    /// before reading more, so no byte is skipped, repeated, or
    /// published unvalidated.
    scanned: usize,
    /// Counted-but-uncharged lines (an incomplete stride): persists
    /// across a parked stop and drains at the next stride boundary.
    pending_lines: usize,
    /// Byte meter within the current byte stride: persists across a
    /// parked stop, resets at each drain and byte-stride spend.
    byte_stride_used: usize,
    /// Line charges already spent this segment: persists across a
    /// parked stop and folds into `observed_lines` at the drain.
    lines_charged: usize,
    /// Newlines scanned in the current logical chunk: folds into
    /// `newline_count` when the chunk drains, persists across a park.
    chunk_newlines: usize,
}

impl MountinfoProgress {
    /// Bytes read so far (the parked remainder starts after them).
    pub fn bytes_read(&self) -> u64 {
        u64::try_from(self.table.len()).unwrap_or(u64::MAX)
    }

    /// Bytes this progress holds in memory (its buffer's capacity), the
    /// charge a parked read must reserve while it waits for the next pass.
    pub fn held_bytes(&self) -> usize {
        self.table.capacity()
    }
}

/// How one mount-table read pass ended without an error.
#[derive(Debug, PartialEq, Eq)]
pub enum MountinfoStep {
    /// EOF proved the table complete.
    Complete(String),
    /// A resumable read met this pass's per-object leg before EOF.
    LegReached,
    /// A resumable read met a controller-healable budget stop (exactly
    /// the deadline, I/O-ceiling and work-ceiling stops) before EOF.
    /// Every byte the fd already returned is kept in the progress, so
    /// the caller parks the read and resumes it next pass; only a
    /// refusal (the `Err` arm — terminal stops included) or a
    /// generation change discards it. A one-shot read never returns
    /// this: its budget stops stay errors.
    Stopped(MountStopReason),
}

/// The bound a mount-table read pass applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MountinfoBound {
    /// The whole table within `min(per_object, 64 MiB)` in one call; one
    /// byte past it refuses with the excess byte charged.
    OneShot,
    /// At most the per-object leg (plus the one-byte EOF probe) per call,
    /// the whole table within 64 MiB across calls; the leg parks.
    Resumable,
}

/// Whether a mount-table stop reason re-parks a resumable read:
/// exactly the deadline, I/O-ceiling and work-ceiling stops. Every
/// other stop — the terminal collection stop above all, plus clock and
/// decode-allowance stops — refuses with its reason, so it never holds
/// the parked fd and bytes across passes.
fn mountinfo_stop_parks(reason: &str) -> bool {
    matches!(
        reason,
        MOUNTINFO_DEADLINE_STOP | MOUNTINFO_IO_STOP | MOUNTINFO_WORK_STOP
    )
}

/// Read one whole mount table within `min(per_object, 64 MiB)` in one
/// call; one byte past it refuses. No independent deadline (see
/// [`read_mountinfo_with`]).
pub fn read_mountinfo<R: Read, B: MountTableBudget>(
    reader: R,
    budget: &mut B,
) -> Result<String, MountReadError> {
    read_mountinfo_with(reader, budget, MOUNTINFO_READ_CHUNK, no_deadline)
}

/// [`read_mountinfo`] with an explicit chunk size and deadline rule.
/// The deadline closure observes fresh budget state and names the stop.
pub fn read_mountinfo_with<R: Read, B: MountTableBudget>(
    reader: R,
    budget: &mut B,
    chunk_size: usize,
    deadline: impl FnMut(&mut B) -> Option<&'static str>,
) -> Result<String, MountReadError> {
    let mut progress = MountinfoProgress::default();
    match read_mountinfo_pass(
        reader,
        budget,
        chunk_size,
        deadline,
        &mut progress,
        MountinfoBound::OneShot,
    )? {
        MountinfoStep::Complete(text) => Ok(text),
        // A one-shot read refuses at its leg inside the pass loop.
        MountinfoStep::LegReached => Err(MountReadError::ByteCeiling),
        // A one-shot read returns budget stops as errors inside the loop.
        MountinfoStep::Stopped(reason) => Err(MountReadError::Stopped(reason)),
    }
}

/// One pass of a resumable mount-table read: continues `progress` and
/// stops at this pass's per-object leg ([`MountinfoStep::LegReached`])
/// instead of refusing, so the caller can park the read and resume it next
/// pass. The 64 MiB absolute cap and the entry cap still refuse.
/// No independent deadline (see [`read_mountinfo_resumable_with`]).
pub fn read_mountinfo_resumable<R: Read, B: MountTableBudget>(
    reader: R,
    budget: &mut B,
    progress: &mut MountinfoProgress,
) -> Result<MountinfoStep, MountReadError> {
    read_mountinfo_resumable_with(reader, budget, MOUNTINFO_READ_CHUNK, no_deadline, progress)
}

/// [`read_mountinfo_resumable`] with an explicit chunk size and deadline rule.
pub fn read_mountinfo_resumable_with<R: Read, B: MountTableBudget>(
    reader: R,
    budget: &mut B,
    chunk_size: usize,
    deadline: impl FnMut(&mut B) -> Option<&'static str>,
    progress: &mut MountinfoProgress,
) -> Result<MountinfoStep, MountReadError> {
    read_mountinfo_pass(
        reader,
        budget,
        chunk_size,
        deadline,
        progress,
        MountinfoBound::Resumable,
    )
}

/// The default deadline rule used by [`read_mountinfo`] and
/// [`read_mountinfo_resumable`]: no independent deadline, the sticky
/// stop only. Callers with a real deadline pass their own closure to
/// the `_with` forms (the in-tree pass passes
/// `CaptureWorkBudget::check_deadline_now`).
fn no_deadline<B: MountTableBudget>(_: &mut B) -> Option<&'static str> {
    // No fresh observation: the pass loop already polls
    // `stopped_reason` itself.
    None
}

#[cfg(test)]
thread_local! {
    static READER_BYTES_SCANNED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static READER_NEWLINES_SCANNED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Scan `progress.table[progress.scanned..]` (freshly appended bytes or a
/// parked tail): validate UTF-8 incrementally, charge 64-line strides and
/// 8 KiB byte strides with stop polls between them, and advance the
/// cursor past every scanned byte. A stop returns it through `stop`
/// (parked, or refused for terminal stops) with the cursor and stride
/// meters persisted; the next pass resumes the stride checks exactly
/// where this one stopped, so every line charges exactly once. Invalid
/// bytes refuse at their exact position. `Continue(())` scanned the
/// whole range; `Break(outcome)` is the pass's return value.
fn scan_mountinfo_segment<B: MountTableBudget>(
    progress: &mut MountinfoProgress,
    budget: &mut B,
    deadline: &mut impl FnMut(&mut B) -> Option<&'static str>,
    stop: &impl Fn(&'static str) -> Result<MountinfoStep, MountReadError>,
) -> std::ops::ControlFlow<Result<MountinfoStep, MountReadError>> {
    use std::ops::ControlFlow::{Break, Continue};
    // A newline first completes the prior partial for free; the freebie
    // is spent once the segment scanned any newline, so a resume
    // derives it from the persisted newline count instead of
    // re-granting it.
    let mut first_newline_free =
        progress.observed_lines > progress.newline_count && progress.chunk_newlines == 0;
    while progress.scanned < progress.table.len() {
        let at = progress.scanned;
        let byte = progress.table[at];
        // Invalid input fails fast before the stride spend below, so a
        // bad byte never charges its boundary credit — but the probe runs
        // on a copy: a stop inside the stride checks below parks with the
        // validator exactly at the cursor, so the resume re-validates the
        // boundary byte from the right state instead of double-stepping a
        // split multibyte sequence. Probing computes the step without
        // committing it: validation is uncharged work, so looking at the
        // boundary byte before its stride pays or polls changes no
        // accounting — only committed bytes (cursor, counters, charges)
        // define the stop position the tests pin.
        let mut probe = progress.encoding;
        if !probe.next(byte) {
            return Break(Err(MountReadError::InvalidUtf8 { byte: at }));
        }
        if progress.pending_lines == MOUNTINFO_STRIDE {
            if progress
                .observed_lines
                .checked_add(progress.lines_charged)
                .and_then(|lines| lines.checked_add(MOUNTINFO_STRIDE))
                .is_none_or(|lines| lines > MAX_MOUNTINFO_ENTRIES)
            {
                return Break(Err(MountReadError::EntryCeiling));
            }
            if let Err(reason) = budget.spend(u64::try_from(MOUNTINFO_STRIDE).unwrap_or(u64::MAX)) {
                return Break(stop(reason));
            }
            progress.lines_charged += MOUNTINFO_STRIDE;
            progress.pending_lines = 0;
            progress.byte_stride_used = 0;
            // No stopped_reason poll here: a successful spend proves
            // nothing is latched (`charge_work` fails when a stop is
            // already set, and the budget is `&mut`-borrowed so no
            // other thread can latch behind us). Only the deadline
            // closure below observes fresh state.
            if let Some(reason) = deadline(budget) {
                return Break(stop(reason));
            }
        }
        if progress.byte_stride_used == MOUNTINFO_BYTE_STRIDE {
            if let Err(reason) = budget.spend(1) {
                return Break(stop(reason));
            }
            progress.byte_stride_used = 0;
            // Same: the successful spend proves the latch clear; only
            // the deadline observes fresh state.
            if let Some(reason) = deadline(budget) {
                return Break(stop(reason));
            }
        }
        #[cfg(test)]
        READER_BYTES_SCANNED.with(|counter| counter.set(counter.get() + 1));
        progress.encoding = probe;
        progress.byte_stride_used += 1;
        progress.scanned += 1;
        if byte == b'\n' {
            #[cfg(test)]
            READER_NEWLINES_SCANNED.with(|counter| counter.set(counter.get() + 1));
            progress.chunk_newlines += 1;
            if first_newline_free {
                first_newline_free = false;
            } else {
                progress.pending_lines += 1;
            }
        }
    }
    Continue(())
}

/// Drain one scanned segment: count its trailing partial line, charge the
/// remaining counted lines in strides, fold the segment into the pass
/// totals, and apply the per-object leg. The segment meters reset, so the
/// next segment starts clean. `Break` carries a spend-stop (parked through
/// `stop`, or refused for terminal stops), a ceiling refusal, or the leg
/// outcome.
///
/// The trailing partial stays out of `pending_lines` and charges last, on
/// its own: a stop inside the newline strides then parks newline
/// remainder only, and the resume re-derives the still-uncounted trailing
/// from scratch instead of double-counting a parked counted-but-uncharged
/// partial (or counting its completing newline as new). Every spend
/// failure first folds the completed counts (`newline_count` advances past
/// every scanned newline, `observed_lines` past every paid charge), so the
/// parked state keeps the pass shape: every scanned newline folded, every
/// paid charge observed, the uncharged remainder in `pending_lines`, and at
/// most one open partial at the table end.
fn drain_mountinfo_segment<B: MountTableBudget>(
    progress: &mut MountinfoProgress,
    budget: &mut B,
    stop: &impl Fn(&'static str) -> Result<MountinfoStep, MountReadError>,
    bound: MountinfoBound,
    leg: u64,
    pass_start: usize,
    table_cap: u64,
) -> std::ops::ControlFlow<Result<MountinfoStep, MountReadError>> {
    use std::ops::ControlFlow::{Break, Continue};
    // A trailing partial line is new unless it continues the same
    // prior partial (no newline in this segment while the previous
    // segment ended mid-line): a newline first completes the prior
    // partial for free, leaving the new trailing bytes uncounted.
    let prev_partial = progress.observed_lines > progress.newline_count;
    let trailing_new = progress.table.last().is_some_and(|last| *last != b'\n')
        && (progress.chunk_newlines > 0 || !prev_partial);
    let Some(next_newline_count) = progress.newline_count.checked_add(progress.chunk_newlines)
    else {
        return Break(Err(MountReadError::EntryCeiling));
    };
    // Fold the completed counts before parking on a spend failure: the
    // scanned newlines are final and the paid charges must survive, while
    // the uncharged remainder (`pending_lines`) and the byte meter resume
    // untouched. `None` is unreachable in practice — every folded add was
    // pre-checked below — but the caller refuses closed on it.
    let fold_for_stop = |progress: &mut MountinfoProgress| -> Option<()> {
        progress.newline_count = next_newline_count;
        progress.observed_lines = progress
            .observed_lines
            .checked_add(progress.lines_charged)?;
        progress.lines_charged = 0;
        progress.chunk_newlines = 0;
        Some(())
    };
    // Park on a spend failure, refusing closed when the stop fold itself
    // overflows (unreachable: every folded add was pre-checked).
    let park_on_spend_stop = |progress: &mut MountinfoProgress, reason: &'static str| {
        if fold_for_stop(progress).is_none() {
            Break(Err(MountReadError::EntryCeiling))
        } else {
            Break(stop(reason))
        }
    };
    while progress.pending_lines > 0 {
        let stride = progress.pending_lines.min(MOUNTINFO_STRIDE);
        if progress
            .observed_lines
            .checked_add(progress.lines_charged)
            .and_then(|lines| lines.checked_add(stride))
            .is_none_or(|lines| lines > MAX_MOUNTINFO_ENTRIES)
        {
            return Break(Err(MountReadError::EntryCeiling));
        }
        if let Err(reason) = budget.spend(u64::try_from(stride).unwrap_or(u64::MAX)) {
            return park_on_spend_stop(progress, reason);
        }
        progress.lines_charged += stride;
        progress.pending_lines -= stride;
    }
    if trailing_new {
        if progress
            .observed_lines
            .checked_add(progress.lines_charged)
            .and_then(|lines| lines.checked_add(1))
            .is_none_or(|lines| lines > MAX_MOUNTINFO_ENTRIES)
        {
            return Break(Err(MountReadError::EntryCeiling));
        }
        if let Err(reason) = budget.spend(1) {
            return park_on_spend_stop(progress, reason);
        }
        progress.lines_charged += 1;
    }
    // A segment ending exactly on a byte-stride edge still pays the
    // boundary byte stride: one conservative unit, since the line
    // charges above do not reset the byte meter.
    if progress.byte_stride_used == MOUNTINFO_BYTE_STRIDE
        && let Err(reason) = budget.spend(1)
    {
        return park_on_spend_stop(progress, reason);
    }
    if u64::try_from(progress.table.len()).unwrap_or(u64::MAX) > table_cap {
        return Break(Err(MountReadError::ByteCeiling));
    }
    let Some(next_lines) = progress.observed_lines.checked_add(progress.lines_charged) else {
        return Break(Err(MountReadError::EntryCeiling));
    };
    if next_lines > MAX_MOUNTINFO_ENTRIES {
        return Break(Err(MountReadError::EntryCeiling));
    }
    progress.newline_count = next_newline_count;
    progress.observed_lines = next_lines;
    progress.pending_lines = 0;
    progress.byte_stride_used = 0;
    progress.lines_charged = 0;
    progress.chunk_newlines = 0;
    if bound == MountinfoBound::Resumable
        && u64::try_from(progress.table.len().saturating_sub(pass_start)).unwrap_or(u64::MAX) > leg
    {
        // The probe byte past the leg proved more table: keep every
        // byte read (the fd position moved past them) and park.
        return Break(Ok(MountinfoStep::LegReached));
    }
    Continue(())
}

fn read_mountinfo_pass<R: Read, B: MountTableBudget>(
    mut reader: R,
    budget: &mut B,
    chunk_size: usize,
    mut deadline: impl FnMut(&mut B) -> Option<&'static str>,
    progress: &mut MountinfoProgress,
    bound: MountinfoBound,
) -> Result<MountinfoStep, MountReadError> {
    // The mount table is bounded by the per-object leg and the
    // absolute byte cap together: the bound is min(per_object, 64 MiB)
    // per pass, never raised. A table larger than the leg resumes
    // across passes (resumable reads), never takes a bigger single
    // bound. A zero leg admits nothing.
    let leg = budget.per_object_bytes();
    if leg.min(MAX_MOUNTINFO_BYTES) == 0 {
        return Err(MountReadError::ByteCeiling);
    }
    let table_cap = match bound {
        MountinfoBound::OneShot => leg.min(MAX_MOUNTINFO_BYTES),
        MountinfoBound::Resumable => MAX_MOUNTINFO_BYTES,
    };
    let pass_start = progress.table.len();
    // Budget stops heal: a resumable read keeps its progress and parks,
    // a one-shot read refuses as before. Only the controller-named
    // healable stops park; every other stop refuses even
    // when resumable, so a terminal stop never holds the slot.
    let stop = |reason: &'static str| match bound {
        MountinfoBound::OneShot => Err(MountReadError::Stopped(MountStopReason(reason))),
        MountinfoBound::Resumable if mountinfo_stop_parks(reason) => {
            Ok(MountinfoStep::Stopped(MountStopReason(reason)))
        }
        MountinfoBound::Resumable => Err(MountReadError::Stopped(MountStopReason(reason))),
    };

    use std::ops::ControlFlow::Break;
    let mut chunk = vec![0; chunk_size.max(1)];
    let mut interrupted = 0u32;
    loop {
        // Resume: scan the parked tail (bytes the fd already returned
        // past the cursor) and drain it before reading more. The stride
        // checks pick up exactly where the parked pass stopped, so a
        // stop mid-chunk neither skips nor double-charges any line.
        if progress.scanned < progress.table.len() {
            if let Break(outcome) = scan_mountinfo_segment(progress, budget, &mut deadline, &stop) {
                return outcome;
            }
            if let Break(outcome) =
                drain_mountinfo_segment(progress, budget, &stop, bound, leg, pass_start, table_cap)
            {
                return outcome;
            }
        }
        if let Some(reason) = budget.stopped_reason() {
            return stop(reason);
        }
        if let Some(reason) = deadline(budget) {
            return stop(reason);
        }

        let capture_left = budget.remaining_window_io();
        if capture_left == 0 {
            budget.note_io_stop();
            return stop(MOUNTINFO_IO_STOP);
        }
        let table_bytes = u64::try_from(progress.table.len()).unwrap_or(u64::MAX);
        let table_left = table_cap.saturating_sub(table_bytes);
        let mut wanted = u64::try_from(chunk.len())
            .unwrap_or(u64::MAX)
            .min(capture_left)
            .min(table_left.saturating_add(1));
        if bound == MountinfoBound::Resumable {
            let pass_bytes = u64::try_from(progress.table.len() - pass_start).unwrap_or(u64::MAX);
            wanted = wanted.min(leg.saturating_sub(pass_bytes).saturating_add(1));
        }
        let wanted = usize::try_from(wanted).unwrap_or(chunk.len());
        if wanted == 0 {
            return Err(MountReadError::ByteCeiling);
        }
        if let Err(reason) = budget.spend(1) {
            return stop(reason);
        }

        let read = match reader.read(&mut chunk[..wanted]) {
            Ok(read) => {
                interrupted = 0;
                read
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                // Past a hundred consecutive interrupts without
                // progress the fd is hostile (or the storm will never
                // end): fail the read instead of spinning past every
                // budget, which an unbounded probe can never see.
                interrupted += 1;
                if interrupted > crate::maps_read::MAX_CONSECUTIVE_INTERRUPTED_READS {
                    return Err(MountReadError::Io(error));
                }
                continue;
            }
            Err(error) => return Err(MountReadError::Io(error)),
        };
        // A lying reader reports more than it was offered: clamp to
        // the request before the count sizes any slice or charge.
        let read = read.min(wanted);
        budget.record_io(read);
        if read == 0 {
            if let Some(reason) = deadline(budget) {
                return stop(reason);
            }
            // The table ends here: the incremental validator must be at
            // a character boundary, else the table ends mid-sequence.
            if !progress.encoding.complete() {
                return Err(MountReadError::IncompleteUtf8);
            }
            // Lines a stopped pass read but could not charge are owed:
            // charge them before the table is published. The drain folds
            // its segment newlines even when its spends fail, so the
            // unfolded term below is always zero here; it stays as a
            // fail-closed exact count, pinned by the assert.
            let lines = progress
                .newline_count
                .saturating_add(progress.chunk_newlines)
                .saturating_add(usize::from(
                    progress.table.last().is_some_and(|byte| *byte != b'\n'),
                ));
            let owed = lines.saturating_sub(progress.observed_lines);
            if owed > 0 {
                if let Err(reason) = budget.spend(u64::try_from(owed).unwrap_or(u64::MAX)) {
                    return stop(reason);
                }
                progress.observed_lines = lines;
            }
            debug_assert!(
                progress.scanned == progress.table.len(),
                "mount-table EOF with unscanned bytes"
            );
            debug_assert!(
                progress.chunk_newlines == 0,
                "mount-table EOF with an unfolded segment"
            );
            return String::from_utf8(std::mem::take(&mut progress.table))
                .map(MountinfoStep::Complete)
                .map_err(MountReadError::InvalidTail);
        }

        // INV-2: the chunk is scanned in bounded strides — at most
        // MOUNTINFO_STRIDE new lines or MOUNTINFO_BYTE_STRIDE bytes per
        // credit, with a stop poll before looking past each boundary —
        // so a stop landing mid-chunk parks with a scan cursor instead
        // of charging the whole chunk in one spend. Line totals match
        // the old whole-chunk scan exactly.
        progress
            .table
            .len()
            .checked_add(read)
            .ok_or(MountReadError::ByteCeiling)?;
        progress.table.extend_from_slice(&chunk[..read]);
        if let Break(outcome) = scan_mountinfo_segment(progress, budget, &mut deadline, &stop) {
            return outcome;
        }
        if let Break(outcome) =
            drain_mountinfo_segment(progress, budget, &stop, bound, leg, pass_start, table_cap)
        {
            return outcome;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROW: &str = "23 1 8:1 / / rw - ext4 /dev/sda1 rw\n";
    const OVERLAY: &str = "42 23 0:38 / /mnt/ovl rw,relatime - overlay overlay rw,relatime,lowerdir=/lo/a:/lo/b,upperdir=/up/upper,workdir=/wk/work\n";

    #[test]
    fn unescape_shapes_agree_on_kernel_escapes() {
        for (escaped, plain) in [
            ("a\\040b", "a b"),
            ("a\\011b", "a\tb"),
            ("a\\012b", "a\nb"),
            ("a\\134b", "a\\b"),
            ("/plain/path", "/plain/path"),
        ] {
            assert_eq!(unescape_field(escaped), plain);
            assert_eq!(unescape_octal(escaped), PathBuf::from(plain));
        }
        // Only the octal shape decodes triplets the kernel never emits.
        assert_eq!(unescape_field("\\055"), "\\055");
        assert_eq!(unescape_octal("\\055"), PathBuf::from("-"));
        // A backslash without three trailing digits stays literal in both.
        assert_eq!(unescape_field("a\\1b"), "a\\1b");
        assert_eq!(unescape_octal("a\\1b"), PathBuf::from("a\\1b"));
    }

    #[test]
    fn super_options_needs_the_exact_post_separator_shape() {
        let table = "20 1 8:1 / / rw - ext4 /dev/sda rw\n21 1 8:2 / /data rw - ext4 /dev/sdb ro\n";
        assert_eq!(mount_super_options(table, 21), Some("ro"));
        assert_eq!(mount_super_options(table, 99), None);
        // Finding F1 (in-tree latent panic, kept for parity): the
        // `(len == 3).then_some(after[2])` shape indexes eagerly, so a
        // mount-id-matching row with fewer than 3 post-separator fields
        // panics instead of failing the row closed. Kernel tables always
        // carry 3; the switch-over lane rules on `then` vs `then_some`.
        let short = std::panic::catch_unwind(|| {
            mount_super_options("21 1 8:2 / /data rw - ext4 /dev/sdb\n", 21)
        });
        assert!(short.is_err());
        // A row with MORE than 3 post-separator fields fails closed
        // (no panic: the index exists, the shape refuses).
        assert_eq!(
            mount_super_options("21 1 8:2 / /data rw - ext4 /dev/sdb ro,nosuid extra\n", 21),
            None
        );
        assert_eq!(
            mount_super_options_for_tmpfs_device(
                "30 1 0:26 / /run rw - tmpfs tmpfs rw,nosuid\n",
                0,
                26
            ),
            Some("rw,nosuid")
        );
        assert_eq!(
            mount_super_options_for_tmpfs_device("30 1 0:26 / /run rw - ext4 /dev/x rw\n", 0, 26),
            None
        );
    }

    #[test]
    fn identity_pair_parses_mount_id_and_device() {
        assert_eq!(
            mount_identity_pair("23", "8:1"),
            Some(MountIdDev {
                mount_id: 23,
                dev_major: 8,
                dev_minor: 1,
            })
        );
        assert_eq!(mount_identity_pair("xx", "8:1"), None);
        assert_eq!(mount_identity_pair("23", "8"), None);
        assert_eq!(mount_identity_pair("23", "x:1"), None);
    }

    #[test]
    fn overlay_candidates_resolve_both_layers() {
        let merged = Path::new("/mnt/ovl/sub/file");
        let lowers = lower_candidates_from_mountinfo(OVERLAY, merged);
        assert_eq!(
            lowers,
            vec![
                PathBuf::from("/lo/a/sub/file"),
                PathBuf::from("/lo/b/sub/file"),
            ]
        );
        assert_eq!(
            upper_candidate_from_mountinfo(OVERLAY, merged),
            Some(PathBuf::from("/up/upper/sub/file"))
        );
        // A datadir layer refuses the whole stack.
        let datadir = OVERLAY.replace("lowerdir=", "datadir=/d,lowerdir=");
        assert!(lower_candidates_from_mountinfo(&datadir, merged).is_empty());
        // An escaping remainder refuses.
        assert!(lower_candidates_from_mountinfo(OVERLAY, Path::new("/mnt/ovl/../x")).is_empty());
        assert!(lower_candidates_from_mountinfo(ROW, merged).is_empty());
        // A repeated layer joins once (dedup, not two candidates).
        // Kill check: pushing without the known-check duplicates it.
        let dup = OVERLAY.replace("/lo/a:/lo/b", "/lo/a:/lo/a");
        assert_eq!(
            lower_candidates_from_mountinfo(&dup, merged),
            vec![PathBuf::from("/lo/a/sub/file")]
        );
        // An over-mount at the same mountpoint resolves to the later row.
        // Kill check: keeping the first row on ties answers the old stack.
        let over = format!("{OVERLAY}{OVERLAY}");
        assert_eq!(
            lower_candidates_from_mountinfo(&over, merged),
            lower_candidates_from_mountinfo(OVERLAY, merged)
        );
        let other = "42 23 0:38 / /mnt/ovl rw - overlay overlay rw,lowerdir=/zz,upperdir=/uu\n";
        assert_eq!(
            lower_candidates_from_mountinfo(&format!("{OVERLAY}{other}"), merged),
            vec![PathBuf::from("/zz/sub/file")]
        );
    }

    #[test]
    fn one_shot_read_completes_a_small_table() {
        let mut budget = UnboundedMountTableBudget::default();
        let text = read_mountinfo(ROW.as_bytes(), &mut budget).unwrap();
        assert_eq!(text, ROW);
        assert!(
            read_mountinfo_with(
                ROW.as_bytes(),
                &mut budget,
                8,
                |_: &mut UnboundedMountTableBudget| None,
            )
            .is_ok()
        );
    }

    #[test]
    fn resumable_read_parks_at_the_leg_and_completes_next_pass() {
        struct Leg {
            leg: u64,
        }
        impl MountTableBudget for Leg {
            fn spend(&mut self, _units: u64) -> Result<(), &'static str> {
                Ok(())
            }
            fn stopped_reason(&self) -> Option<&'static str> {
                None
            }
            fn record_io(&mut self, _bytes: usize) {}
            fn remaining_window_io(&self) -> u64 {
                u64::MAX
            }
            fn per_object_bytes(&self) -> u64 {
                self.leg
            }
            fn note_io_stop(&mut self) {}
        }
        // Two passes over one reader: the first parks at a 4-byte leg,
        // the second (with a full leg) completes the same table.
        let table = ROW.repeat(4);
        let mut first = Leg { leg: 4 };
        let mut progress = MountinfoProgress::default();
        let mut reader = table.as_bytes();
        let step =
            read_mountinfo_resumable_with(&mut reader, &mut first, 64, |_| None, &mut progress)
                .unwrap();
        assert_eq!(step, MountinfoStep::LegReached);
        assert!(progress.bytes_read() > 0);
        let mut second = Leg { leg: u64::MAX };
        let step =
            read_mountinfo_resumable_with(&mut reader, &mut second, 64, |_| None, &mut progress)
                .unwrap();
        assert_eq!(step, MountinfoStep::Complete(table));
    }

    #[test]
    fn invalid_bytes_refuse_at_their_position() {
        let mut budget = UnboundedMountTableBudget::default();
        let mut table = ROW.as_bytes().to_vec();
        table[5] = 0xFF;
        let error = read_mountinfo(&table[..], &mut budget).unwrap_err();
        assert!(matches!(error, MountReadError::InvalidUtf8 { byte: 5 }));
        assert!(error.to_string().contains("byte 5"));
        let incomplete = &[0xE2, 0x82][..];
        assert!(matches!(
            read_mountinfo(incomplete, &mut budget).unwrap_err(),
            MountReadError::IncompleteUtf8
        ));
    }

    #[test]
    fn byte_ceiling_fires_past_64mib() {
        // Just under the entry ceiling (1M rows) but past the byte cap:
        // ~70 MiB of valid rows refuse with ByteCeiling, not EntryCeiling.
        let row = format!("{:>68}\n", "23 1 8:1 / /m rw - ext4 /d rw");
        assert!(row.len() > 64);
        let table = row.repeat(1_000_000);
        assert!(table.len() as u64 > MAX_MOUNTINFO_BYTES);
        let mut budget = UnboundedMountTableBudget::default();
        let error =
            read_mountinfo_with(table.as_bytes(), &mut budget, 1 << 20, |_| None).unwrap_err();
        assert!(matches!(error, MountReadError::ByteCeiling), "{error}");
    }

    #[test]
    fn entry_ceiling_fires_past_1m_rows() {
        let table = "1 0 8:1 / / rw - ext4 /d rw\n".repeat(MAX_MOUNTINFO_ENTRIES + 64);
        let mut budget = UnboundedMountTableBudget::default();
        let error =
            read_mountinfo_with(table.as_bytes(), &mut budget, 1 << 20, |_| None).unwrap_err();
        assert!(matches!(error, MountReadError::EntryCeiling), "{error}");
    }

    #[test]
    fn resume_across_a_split_multibyte_sequence() {
        // A 2-byte char whose lead lands exactly on the 8 KiB byte-stride
        // edge, with a budget that pays the chunk read but refuses the
        // boundary byte-stride spend: the pass parks with the cursor
        // before the continuation byte and the validator committed
        // through the lead only (probe-before-commit). The resume then
        // re-validates the continuation from the right state and the
        // table completes. Kill check: committing the probe before the
        // stride checks parks the validator ahead of the cursor, and the
        // resume refuses the continuation as a bad lead.
        let mut table = vec![b'x'; MOUNTINFO_BYTE_STRIDE - 1];
        table.extend_from_slice("é\ntail\n".as_bytes());
        struct Exact {
            units: u64,
        }
        impl MountTableBudget for Exact {
            fn spend(&mut self, units: u64) -> Result<(), &'static str> {
                if units > self.units {
                    return Err(MOUNTINFO_WORK_STOP);
                }
                self.units -= units;
                Ok(())
            }
            fn stopped_reason(&self) -> Option<&'static str> {
                None
            }
            fn record_io(&mut self, _bytes: usize) {}
            fn remaining_window_io(&self) -> u64 {
                u64::MAX
            }
            fn per_object_bytes(&self) -> u64 {
                u64::MAX
            }
            fn note_io_stop(&mut self) {}
        }
        let mut progress = MountinfoProgress::default();
        let mut reader = table.as_slice();
        let mut first = Exact { units: 1 };
        let step = read_mountinfo_resumable_with(
            &mut reader,
            &mut first,
            table.len(),
            |_: &mut Exact| None,
            &mut progress,
        )
        .unwrap();
        assert!(
            matches!(step, MountinfoStep::Stopped(_)),
            "expected a parked mid-sequence stop, got {step:?}"
        );
        let mut second = Exact { units: u64::MAX };
        let step = read_mountinfo_resumable_with(
            &mut reader,
            &mut second,
            table.len(),
            |_: &mut Exact| None,
            &mut progress,
        )
        .unwrap();
        assert_eq!(
            step,
            MountinfoStep::Complete(String::from_utf8(table).unwrap())
        );
    }

    #[test]
    fn byte_stride_spends_land_on_exact_edges() {
        // A counting budget pins the exact spend sequence: one spend per
        // chunk read (including the EOF probe), one byte-stride spend
        // per 8 KiB boundary crossed, one trailing-partial spend, plus
        // the segment-edge boundary spend when a segment ends exactly on
        // the edge. Kill checks: skipping the edge spend, or dropping
        // the drain boundary spend.
        struct Counting {
            spends: Vec<u64>,
        }
        impl MountTableBudget for Counting {
            fn spend(&mut self, units: u64) -> Result<(), &'static str> {
                self.spends.push(units);
                Ok(())
            }
            fn stopped_reason(&self) -> Option<&'static str> {
                None
            }
            fn record_io(&mut self, _bytes: usize) {}
            fn remaining_window_io(&self) -> u64 {
                u64::MAX
            }
            fn per_object_bytes(&self) -> u64 {
                u64::MAX
            }
            fn note_io_stop(&mut self) {}
        }
        // 8193 content bytes, no newline until the end: the scan crosses
        // exactly one byte-stride boundary (at committed byte 8192).
        let table = vec![b'y'; MOUNTINFO_BYTE_STRIDE + 1];
        let mut budget = Counting { spends: Vec::new() };
        let mut progress = MountinfoProgress::default();
        let step = read_mountinfo_resumable_with(
            &table[..],
            &mut budget,
            table.len(),
            |_: &mut Counting| None,
            &mut progress,
        )
        .unwrap();
        assert!(matches!(step, MountinfoStep::Complete(_)));
        assert_eq!(
            budget.spends,
            vec![1, 1, 1, 1],
            "read + stride + trailing + eof probe"
        );
        // Exactly one stride, ending on the edge: the drain still pays
        // the boundary byte stride on top of the trailing line.
        let table = vec![b'z'; MOUNTINFO_BYTE_STRIDE];
        let mut budget = Counting { spends: Vec::new() };
        let mut progress = MountinfoProgress::default();
        let step = read_mountinfo_resumable_with(
            &table[..],
            &mut budget,
            table.len(),
            |_: &mut Counting| None,
            &mut progress,
        )
        .unwrap();
        assert!(matches!(step, MountinfoStep::Complete(_)));
        assert_eq!(
            budget.spends,
            vec![1, 1, 1, 1],
            "read + trailing + edge boundary + eof probe"
        );
    }

    #[test]
    fn only_healable_stops_park() {
        assert!(mountinfo_stop_parks(MOUNTINFO_DEADLINE_STOP));
        assert!(mountinfo_stop_parks(MOUNTINFO_IO_STOP));
        assert!(mountinfo_stop_parks(MOUNTINFO_WORK_STOP));
        assert!(!mountinfo_stop_parks(
            "cgroup collection stopped or shared work allowance exhausted"
        ));
        assert!(!mountinfo_stop_parks(""));
    }

    #[test]
    fn utf8_validator_matches_str() {
        // Every overlong, surrogate and out-of-range lead refuses like str.
        for bytes in [
            &b"\xc0\x80"[..],
            b"\xed\xa0\x80",
            b"\xf4\x90\x80\x80",
            b"\xff",
        ] {
            let mut validator = MountinfoUtf8::default();
            let mut ok = true;
            for byte in bytes {
                ok &= validator.next(*byte);
            }
            assert!(!ok || !validator.complete(), "{bytes:?}");
            assert!(std::str::from_utf8(bytes).is_err());
        }
        for bytes in ["plain", "caf\u{e9}", "\u{1f600}"] {
            let mut validator = MountinfoUtf8::default();
            assert!(bytes.bytes().all(|byte| validator.next(byte)));
            assert!(validator.complete());
        }
    }
}
