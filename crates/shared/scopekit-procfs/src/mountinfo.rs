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

use self::pass::*;

mod pass;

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

/// One mountinfo row, as the kernel wrote it. A mount point is printed
/// raw apart from four escaped characters, so no field need be UTF-8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountRow<'a> {
    pub mount_id: &'a [u8],
    /// `major:minor`.
    pub device: &'a [u8],
    /// Still escaped ([`unescape_octal`]).
    pub mount_point: &'a [u8],
    pub fstype: &'a [u8],
    pub super_options: Option<&'a [u8]>,
}

/// The rows of a mountinfo table. A line without the ` - ` separator,
/// the five fields before it or the filesystem type after it is skipped.
pub fn rows(table: &[u8]) -> impl Iterator<Item = MountRow<'_>> {
    table.split(|byte| *byte == b'\n').filter_map(|line| {
        let separator = line.windows(3).position(|window| window == b" - ")?;
        let mut mount = line[..separator].split(|byte| *byte == b' ');
        let mut source = line[separator + 3..].split(|byte| *byte == b' ');
        let mount_id = mount.next()?;
        let device = mount.nth(1)?;
        let mount_point = mount.nth(1)?;
        let fstype = source.next().filter(|fstype| !fstype.is_empty())?;
        Some(MountRow {
            mount_id,
            device,
            mount_point,
            fstype,
            super_options: source.nth(1),
        })
    })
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
#[cfg(any(test, feature = "test-hook"))]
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
/// `IO_CEILING_REASON`, the same text the maps reader stops with).
pub const MOUNTINFO_IO_STOP: &str = crate::maps_read::MAPS_IO_CEILING_REASON;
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
    /// The stop a freshly observed deadline names, if any; the default
    /// for a budget without a deadline is none (the pass loop already
    /// polls [`MountTableBudget::stopped_reason`]).
    fn check_deadline(&mut self) -> Option<&'static str> {
        None
    }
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

    /// The line meters, for tests of the stride accounting: (newlines,
    /// lines observed, lines pending, segment newlines, segment charges).
    #[cfg(any(test, feature = "test-hook"))]
    pub fn line_meters(&self) -> (usize, usize, usize, usize, usize) {
        (
            self.newline_count,
            self.observed_lines,
            self.pending_lines,
            self.chunk_newlines,
            self.lines_charged,
        )
    }

    /// The scan cursor, the bytes held and the byte-stride meter.
    #[cfg(any(test, feature = "test-hook"))]
    pub fn scan_position(&self) -> (usize, usize, usize) {
        (self.scanned, self.table.len(), self.byte_stride_used)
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
/// call; one byte past it refuses. Polls the budget's deadline.
pub fn read_mountinfo<R: Read, B: MountTableBudget>(
    reader: R,
    budget: &mut B,
) -> Result<String, MountReadError> {
    read_mountinfo_with(reader, budget, MOUNTINFO_READ_CHUNK, B::check_deadline)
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
/// Polls the budget's deadline.
pub fn read_mountinfo_resumable<R: Read, B: MountTableBudget>(
    reader: R,
    budget: &mut B,
    progress: &mut MountinfoProgress,
) -> Result<MountinfoStep, MountReadError> {
    read_mountinfo_resumable_with(
        reader,
        budget,
        MOUNTINFO_READ_CHUNK,
        B::check_deadline,
        progress,
    )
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

/// What the reader actually scanned, per thread.
#[cfg(any(test, feature = "test-hook"))]
pub mod test_hook {
    use std::cell::Cell;

    thread_local! {
        pub(super) static BYTES: Cell<u64> = const { Cell::new(0) };
        pub(super) static NEWLINES: Cell<u64> = const { Cell::new(0) };
    }

    /// Bytes scanned since the last reset.
    pub fn bytes_scanned() -> u64 {
        BYTES.with(Cell::get)
    }

    /// Newline terminators scanned since the last reset.
    pub fn newlines_scanned() -> u64 {
        NEWLINES.with(Cell::get)
    }

    pub fn reset_scanned() {
        BYTES.with(|counter| counter.set(0));
        NEWLINES.with(|counter| counter.set(0));
    }
}

#[cfg(test)]
mod tests;
