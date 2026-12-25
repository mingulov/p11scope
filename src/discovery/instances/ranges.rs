//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/instances.rs

use super::*;

/// The private probed runtime address of one call. Never rendered.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct EntryIp(pub(super) u64);

impl EntryIp {
    pub(crate) const fn new(raw: u64) -> Self {
        Self(raw)
    }
}

impl fmt::Debug for EntryIp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EntryIp(<private>)")
    }
}

/// One mapping range of a watched file in one process. Private addresses.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct MapRange {
    pub(super) start: u64,
    pub(super) end: u64,
    pub(super) file_offset: u64,
    pub(super) executable: bool,
}

impl MapRange {
    pub(crate) const fn new(start: u64, end: u64, file_offset: u64, executable: bool) -> Self {
        Self {
            start,
            end,
            file_offset,
            executable,
        }
    }

    pub(super) fn contains(&self, ip: u64) -> bool {
        self.start <= ip && ip < self.end
    }
}

/// Whether two scans show the same mapping: the same file bytes at the
/// same addresses with the same permissions, after folding VMA
/// split/merge artifacts. Adjacent congruent runs merge; anything else
/// (rebased, resized, unmapped, remapped, repermissioned, overlapping
/// or reordered-beyond-sorting ranges) compares unequal, failing closed
/// toward a new instance. Stays inside the router: only the equality
/// bit leaves, never the addresses.
pub(super) fn same_mapping(previous: &[MapRange], current: &[MapRange]) -> bool {
    fn merged(ranges: &[MapRange]) -> Vec<MapRange> {
        let mut sorted = ranges.to_vec();
        sorted.sort();
        let mut out: Vec<MapRange> = Vec::with_capacity(sorted.len());
        for range in sorted {
            let mergeable = out.last().is_some_and(|last: &MapRange| {
                last.end == range.start
                    && range.start > last.start
                    && last
                        .end
                        .checked_sub(last.start)
                        .and_then(|len| last.file_offset.checked_add(len))
                        == Some(range.file_offset)
                    && last.executable == range.executable
            });
            if mergeable {
                if let Some(last) = out.last_mut() {
                    last.end = range.end;
                }
            } else {
                out.push(range);
            }
        }
        out
    }
    merged(previous) == merged(current)
}

/// Q1(b): whether the witness's `INSTANCE_COUNT.storage_null` counter
/// provably moved between the key's last observation and the current
/// scan pass. Unknown on either side keeps the legacy rule: only a
/// proven move fails closed toward a new instance.
pub(super) fn storage_moved_since(snapshot: Option<u64>, seen: Option<u64>) -> bool {
    matches!((snapshot, seen), (Some(now), Some(was)) if now != was)
}

impl fmt::Debug for MapRange {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "MapRange(<private>, executable={})",
            self.executable
        )
    }
}

/// The ranges of one file (by its maps-visible `dev:ino`) in a parsed snapshot.
pub(crate) fn ranges_for(
    entries: &[MapEntry],
    major: u64,
    minor: u64,
    inode: u64,
) -> Vec<MapRange> {
    let mut ranges: Vec<MapRange> = entries
        .iter()
        .filter(|entry| {
            entry.inode == inode
                && entry.inode != 0
                && entry.device.major == major
                && entry.device.minor == minor
        })
        .map(|entry| {
            MapRange::new(
                entry.start,
                entry.end,
                entry.file_offset,
                entry.permissions[2] == b'x',
            )
        })
        .collect();
    ranges.sort();
    ranges
}

/// The physical identity of one mapped file as `stat()` through its
/// `/proc/<pid>/map_files/<start>-<end>` link reports it. The maps key
/// (`i_sb->s_dev`, `i_ino`) is NOT unique: on btrfs inode numbers are unique
/// only per subvolume, and overlay without xino shares inode numbers across
/// layers. The map_files link resolves the VMA's own file, so this compares
/// like for like with the calibration mapping of the pinned fd.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MappedFileIdentity {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
}

impl From<scopekit_identity::StatFileId> for MappedFileIdentity {
    fn from(id: scopekit_identity::StatFileId) -> Self {
        Self {
            dev: id.dev.word(),
            ino: id.ino,
        }
    }
}

/// Keeps exactly the candidate ranges (selected by the non-unique maps key)
/// whose mapped file is the watched one, which can show more than one identity. A colliding file's ranges are
/// dropped; any range whose identity cannot be read refuses the whole scan
/// (it may have changed under the read), never a silent keep.
pub(crate) fn confirm_identity(
    ranges: Vec<MapRange>,
    watched: &[MappedFileIdentity],
    mut stat: impl FnMut(u64, u64) -> Result<MappedFileIdentity, String>,
) -> Result<Vec<MapRange>, String> {
    let mut kept = Vec::with_capacity(ranges.len());
    for range in ranges {
        if watched.contains(&stat(range.start, range.end)?) {
            kept.push(range);
        }
    }
    Ok(kept)
}
