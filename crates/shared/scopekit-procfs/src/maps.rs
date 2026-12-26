//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Strict lexical facts from Linux `/proc/<pid>/maps`.
//!
//! Port of `crates/manifest/src/maps.rs`: the whole module, with the
//! `String` errors replaced by [`MapsParseError`] (same line numbers,
//! same messages). `executable_file_keys` returns [`ObjectKey`] here —
//! the `mount_id: 0` lexical marker of `MappingFileKey` stays with the
//! identity side, which owns mount-resolved keys.

use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;

/// The rendered `major:minor` pair of a maps row or a mount-table row.
///
/// Never one of the two number layouts a device also has: the kernel's word
/// and the `st_dev` of `fstat` are types of `scopekit-identity`, which
/// converts them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Device {
    pub major: u64,
    pub minor: u64,
}

/// What `/proc/<pid>/maps` says a mapping is: `inode->i_sb->s_dev`, the device of the
/// *superblock* the mapping was reached through, not the file's `st_dev`. So this
/// identifies a mapping, never a physical file, and it is wrong in both directions:
///
///  - one file can have two keys — overlay mounts can expose a shared image-layer
///    object under different anonymous superblock devices. The inverse is also
///    possible: two independent byte-identical overlay instances can look the same
///    to the available metadata.
///  - two files, one key — an inode number is unique only within a filesystem. On
///    btrfs it is not even unique within one: subvolumes number inodes independently
///    while maps renders the one filesystem-wide `s_dev`.
///
/// Good only inside the listing it was read from: two keys of different
/// listings may be equal and name two files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectKey {
    pub device: Device,
    pub inode: u64,
}

impl ObjectKey {
    /// The key a row with these numbers has.
    pub const fn from_row(major: u64, minor: u64, inode: u64) -> Self {
        Self {
            device: Device { major, minor },
            inode,
        }
    }

    pub fn of(entry: &MapEntry) -> Self {
        Self {
            device: entry.device,
            inode: entry.inode,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapEntry {
    pub start: u64,
    pub end: u64,
    pub file_offset: u64,
    pub permissions: [u8; 4],
    pub device: Device,
    pub inode: u64,
    /// Kernel-rendered pathname bytes. `None` only when the field is absent.
    pub raw_path: Option<Vec<u8>>,
}

/// One maps field, for typed parse failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapsField {
    AddressRange,
    Permissions,
    FileOffset,
    Device,
    Inode,
    MappingStart,
    MappingEnd,
    DeviceMajor,
    DeviceMinor,
}

impl fmt::Display for MapsField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::AddressRange => "address range",
            Self::Permissions => "permissions",
            Self::FileOffset => "file offset",
            Self::Device => "device",
            Self::Inode => "inode",
            Self::MappingStart => "mapping start",
            Self::MappingEnd => "mapping end",
            Self::DeviceMajor => "device major",
            Self::DeviceMinor => "device minor",
        };
        f.write_str(name)
    }
}

/// Why one maps line failed, with its 1-based line number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapsParseError {
    /// 1-based number of the rejected line.
    pub line: usize,
    kind: MapsLineKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MapsLineKind {
    Missing(MapsField),
    Invalid(MapsField),
    PermissionsLen,
    BadPermissions,
    InvertedRange,
}

impl fmt::Display for MapsParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid /proc maps line {}: ", self.line)?;
        match self.kind {
            MapsLineKind::Missing(field) => write!(f, "missing {field}"),
            MapsLineKind::Invalid(field) => write!(f, "invalid {field}"),
            MapsLineKind::PermissionsLen => write!(f, "permissions must contain four bytes"),
            MapsLineKind::BadPermissions => write!(f, "invalid permissions"),
            MapsLineKind::InvertedRange => {
                write!(f, "mapping start must be less than end")
            }
        }
    }
}

impl std::error::Error for MapsParseError {}

/// Parse every nonempty maps line or reject the entire snapshot.
pub fn parse_maps(bytes: &[u8]) -> Result<Vec<MapEntry>, MapsParseError> {
    bytes
        .split(|byte| *byte == b'\n')
        .enumerate()
        .filter(|(_, line)| !line.is_empty())
        .map(|(index, line)| {
            parse_line(line).map_err(|kind| MapsParseError {
                line: index + 1,
                kind,
            })
        })
        .collect()
}

/// One maps line, checked in full. Its error says line 1.
pub fn parse_maps_line(line: &[u8]) -> Result<MapEntry, MapsParseError> {
    parse_line(line).map_err(|kind| MapsParseError { line: 1, kind })
}

/// Lexical keys for executable mappings in a parsed snapshot: mappings
/// with the execute bit and a nonzero inode. A maps line has no mount
/// id; these keys are lexical inventory only and must not be compared
/// with opened-file identities (the identity side marks that with an
/// explicit unknown mount id).
pub fn executable_keys(entries: &[MapEntry]) -> BTreeSet<ObjectKey> {
    entries
        .iter()
        .filter(|entry| entry.permissions[2] == b'x' && entry.inode != 0)
        .map(ObjectKey::of)
        .collect()
}

fn parse_line(mut line: &[u8]) -> Result<MapEntry, MapsLineKind> {
    // <start>-<end> <perms> <offset> <dev> <inode> [path with possible spaces]
    let range = field(&mut line, MapsField::AddressRange)?;
    let permissions: [u8; 4] = field(&mut line, MapsField::Permissions)?
        .try_into()
        .map_err(|_| MapsLineKind::PermissionsLen)?;
    if !matches!(permissions[0], b'r' | b'-')
        || !matches!(permissions[1], b'w' | b'-')
        || !matches!(permissions[2], b'x' | b'-')
        || !matches!(permissions[3], b'p' | b's')
    {
        return Err(MapsLineKind::BadPermissions);
    }
    let file_offset = parse_hex(
        field(&mut line, MapsField::FileOffset)?,
        MapsField::FileOffset,
    )?;
    let device = field(&mut line, MapsField::Device)?;
    let inode = parse_decimal(field(&mut line, MapsField::Inode)?, MapsField::Inode)?;

    let (start, end) = split_once(range, b'-', MapsField::AddressRange)?;
    let start = parse_hex(start, MapsField::MappingStart)?;
    let end = parse_hex(end, MapsField::MappingEnd)?;
    if start >= end {
        return Err(MapsLineKind::InvertedRange);
    }
    let (major, minor) = split_once(device, b':', MapsField::Device)?;
    let device = Device {
        major: parse_hex(major, MapsField::DeviceMajor)?,
        minor: parse_hex(minor, MapsField::DeviceMinor)?,
    };
    let raw_path = line.trim_ascii_start();

    Ok(MapEntry {
        start,
        end,
        file_offset,
        permissions,
        device,
        inode,
        raw_path: (!raw_path.is_empty()).then(|| raw_path.to_vec()),
    })
}

fn field<'a>(input: &mut &'a [u8], name: MapsField) -> Result<&'a [u8], MapsLineKind> {
    *input = input.trim_ascii_start();
    let end = input
        .iter()
        .position(|byte| byte.is_ascii_whitespace())
        .unwrap_or(input.len());
    if end == 0 {
        return Err(MapsLineKind::Missing(name));
    }
    let (value, rest) = input.split_at(end);
    *input = rest;
    Ok(value)
}

fn split_once(
    bytes: &[u8],
    delimiter: u8,
    name: MapsField,
) -> Result<(&[u8], &[u8]), MapsLineKind> {
    let mut parts = bytes.split(|byte| *byte == delimiter);
    let left = parts.next().unwrap_or_default();
    let right = parts.next().unwrap_or_default();
    if left.is_empty() || right.is_empty() || parts.next().is_some() {
        return Err(MapsLineKind::Invalid(name));
    }
    Ok((left, right))
}

fn parse_hex(bytes: &[u8], name: MapsField) -> Result<u64, MapsLineKind> {
    parse_digits(bytes, 16, name)
}

fn parse_decimal(bytes: &[u8], name: MapsField) -> Result<u64, MapsLineKind> {
    parse_digits(bytes, 10, name)
}

/// Digits only: `from_str_radix` would also take a leading `+`.
fn parse_digits(bytes: &[u8], radix: u32, name: MapsField) -> Result<u64, MapsLineKind> {
    std::str::from_utf8(bytes)
        .ok()
        .filter(|text| text.bytes().all(|byte| char::from(byte).is_digit(radix)))
        .and_then(|text| u64::from_str_radix(text, radix).ok())
        .ok_or(MapsLineKind::Invalid(name))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MappedPath {
    Usable(PathBuf),
    Unusable { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolved {
    File {
        path: MappedPath,
        raw_path: Vec<u8>,
        file_offset: u64,
        device: Device,
        inode: u64,
        permissions: [u8; 4],
    },
    Anonymous,
    Unmapped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidMapSnapshot {
    InvalidRange { index: usize },
    UnsortedOrOverlapping { left: usize, right: usize },
    FileOffsetOverflow { index: usize },
}

impl fmt::Display for InvalidMapSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRange { index } => {
                write!(formatter, "mapping {index} has an empty or inverted range")
            }
            Self::UnsortedOrOverlapping { left, right } => write!(
                formatter,
                "mappings {left} and {right} are unsorted or overlapping"
            ),
            Self::FileOffsetOverflow { index } => {
                write!(
                    formatter,
                    "mapping {index} file offset is not representable"
                )
            }
        }
    }
}

impl std::error::Error for InvalidMapSnapshot {}

/// Address lookup over one kernel-ordered `/proc/<pid>/maps` snapshot.
/// Intervals are half-open and must be sorted and non-overlapping.
#[derive(Debug, Clone, Copy)]
pub struct MapIndex<'a> {
    entries: &'a [MapEntry],
}

impl<'a> MapIndex<'a> {
    pub fn new(entries: &'a [MapEntry]) -> Result<Self, InvalidMapSnapshot> {
        for (index, entry) in entries.iter().enumerate() {
            if entry.start >= entry.end {
                return Err(InvalidMapSnapshot::InvalidRange { index });
            }
            if entry
                .raw_path
                .as_deref()
                .is_some_and(|raw_path| raw_path.starts_with(b"/"))
                && entry
                    .file_offset
                    .checked_add(entry.end - entry.start - 1)
                    .is_none()
            {
                return Err(InvalidMapSnapshot::FileOffsetOverflow { index });
            }
        }
        for (left, pair) in entries.windows(2).enumerate() {
            if pair[0].end > pair[1].start {
                return Err(InvalidMapSnapshot::UnsortedOrOverlapping {
                    left,
                    right: left + 1,
                });
            }
        }
        Ok(Self { entries })
    }

    /// The validated snapshot behind this index. Live consumers iterate it
    /// through the index they already built, never a second unvalidated slice.
    pub fn entries(&self) -> &'a [MapEntry] {
        self.entries
    }

    pub fn containing(&self, vaddr: u64) -> Option<&'a MapEntry> {
        let index = self.entries.partition_point(|entry| entry.start <= vaddr);
        index
            .checked_sub(1)
            .and_then(|index| self.entries.get(index))
            .filter(|entry| vaddr < entry.end)
    }

    pub fn resolve(&self, vaddr: u64) -> Resolved {
        resolved_for(self.containing(vaddr), vaddr)
    }
}

/// What the kernel appends to the name of a file that has no name left.
pub const DELETED_MARK: &str = " (deleted)";

/// The name before the kernel's [`DELETED_MARK`]; `None` without the mark.
/// A file may be called that itself: the text cannot tell.
pub fn deleted_name(raw: &[u8]) -> Option<&[u8]> {
    raw.strip_suffix(DELETED_MARK.as_bytes())
}

/// [`deleted_name`] of a text.
pub fn deleted_name_str(raw: &str) -> Option<&str> {
    deleted_name(raw.as_bytes()).map(|name| &raw[..name.len()])
}

pub fn mapped_path(raw: &[u8]) -> MappedPath {
    let unusable = if raw.windows(4).any(|window| window == b"\\012") {
        Some("ambiguous \\012 pathname")
    } else if deleted_name(raw).is_some() {
        Some("deleted mapping")
    } else {
        None
    };
    if let Some(reason) = unusable {
        return MappedPath::Unusable {
            reason: reason.into(),
        };
    }
    match std::str::from_utf8(raw) {
        Ok(path) => MappedPath::Usable(PathBuf::from(path)),
        Err(_) => MappedPath::Unusable {
            reason: "non-UTF-8 pathname".into(),
        },
    }
}

fn resolved_for(entry: Option<&MapEntry>, vaddr: u64) -> Resolved {
    match entry {
        None => Resolved::Unmapped,
        Some(m) => match &m.raw_path {
            Some(raw_path) if raw_path.starts_with(b"/") => {
                let file_offset = m
                    .file_offset
                    .checked_add(vaddr - m.start)
                    .expect("MapIndex validated the absolute-file offset range");
                Resolved::File {
                    path: mapped_path(raw_path),
                    raw_path: raw_path.clone(),
                    file_offset,
                    device: m.device,
                    inode: m.inode,
                    permissions: m.permissions,
                }
            }
            _ => Resolved::Anonymous,
        },
    }
}

pub fn resolve(maps: &[MapEntry], vaddr: u64) -> Result<Resolved, InvalidMapSnapshot> {
    Ok(MapIndex::new(maps)?.resolve(vaddr))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &[u8] = b"\
00400000-00452000 r-xp 00000000 08:02 173521 /usr/bin/dbus-daemon
7f8a1c000000-7f8a1c021000 rw-p 00000000 00:00 0
7ffc55555000-7ffc55576000 rw-p 00000000 00:00 0 [stack]
7f2b40000000-7f2b40021000 r-xp 00021000 08:01 999 /opt/with space/lib.so
7f2b50000000-7f2b50001000 r--p 00002000 08:01 998 /usr/lib/gone.so (deleted)
";

    #[test]
    fn the_deleted_mark_comes_off_the_end_only() {
        assert_eq!(
            deleted_name(b"/lib/x.so (deleted)"),
            Some(&b"/lib/x.so"[..])
        );
        assert_eq!(deleted_name(b"/lib/x.so"), None);
        assert_eq!(deleted_name(b"/lib/x.so (deleted) "), None);
        assert_eq!(
            deleted_name(b"/lib/\xff (deleted)"),
            Some(&b"/lib/\xff"[..])
        );
        // One mark: the file itself was called so.
        let twice = "/opt/\u{5de5} (deleted) (deleted)";
        assert_eq!(deleted_name_str(twice), Some("/opt/\u{5de5} (deleted)"));
        assert_eq!(deleted_name_str("/opt/app"), None);
    }

    #[test]
    fn a_signed_number_is_not_a_number() {
        for line in [
            "+1000-2000 r--p 00000000 00:15 7",
            "1000-2000 r--p +0 00:15 7",
            "1000-2000 r--p 00000000 00:+15 7",
            "1000-2000 r--p 00000000 00:15 +7",
        ] {
            assert!(parse_maps(line.as_bytes()).is_err(), "{line}");
        }
    }

    #[test]
    fn parses_entries_and_preserves_path_bytes() {
        let m = parse_maps(FIXTURE).unwrap();
        assert_eq!(m.len(), 5);
        assert_eq!(m[0].start, 0x400000);
        assert_eq!(m[0].end, 0x452000);
        assert_eq!(m[0].file_offset, 0);
        assert_eq!(m[0].permissions, *b"r-xp");
        assert_eq!(m[0].device, Device { major: 8, minor: 2 });
        assert_eq!(m[0].inode, 173521);
        assert_eq!(
            m[0].raw_path.as_deref(),
            Some(b"/usr/bin/dbus-daemon".as_slice())
        );
        assert_eq!(
            m[3].raw_path.as_deref(),
            Some(b"/opt/with space/lib.so".as_slice())
        );
        assert_eq!(m[1].raw_path, None);
        assert_eq!(m[2].raw_path.as_deref(), Some(b"[stack]".as_slice()));
        assert_eq!(
            m[4].raw_path.as_deref(),
            Some(b"/usr/lib/gone.so (deleted)".as_slice())
        );
    }

    #[test]
    fn executable_keys_cover_x_mappings_with_inodes() {
        let m = parse_maps(FIXTURE).unwrap();
        let keys = executable_keys(&m);
        assert_eq!(keys.len(), 2);
        assert!(keys.contains(&ObjectKey {
            device: Device { major: 8, minor: 2 },
            inode: 173521,
        }));
        assert!(keys.contains(&ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 999,
        }));
    }

    fn sorted_fixture() -> Vec<MapEntry> {
        let mut maps = parse_maps(FIXTURE).unwrap();
        maps.sort_by_key(|entry| entry.start);
        maps
    }

    #[test]
    fn resolves_with_segment_offset_arithmetic() {
        let m = sorted_fixture();
        assert_eq!(
            resolve(&m, 0x7f2b40000abc),
            Ok(Resolved::File {
                path: MappedPath::Usable(PathBuf::from("/opt/with space/lib.so")),
                raw_path: b"/opt/with space/lib.so".to_vec(),
                file_offset: 0x21abc,
                device: Device { major: 8, minor: 1 },
                inode: 999,
                permissions: *b"r-xp",
            })
        );
    }

    #[test]
    fn classifies_anonymous_and_unmapped() {
        let m = sorted_fixture();
        assert_eq!(resolve(&m, 0x7f8a1c000500), Ok(Resolved::Anonymous));
        assert_eq!(resolve(&m, 0x1), Ok(Resolved::Unmapped));
        assert_eq!(resolve(&m, 0x00452000), Ok(Resolved::Unmapped));
    }

    #[test]
    fn unusable_file_paths_remain_file_evidence() {
        let input = b"\
1000-2000 r-xp 0000 08:01 1 /tmp/nonutf8-\xff.so
2000-3000 r-xp 0000 08:01 2 /tmp/literal\\012name.so
3000-4000 r-xp 0000 08:01 3 /tmp/gone.so (deleted)
";
        let maps = parse_maps(input).unwrap();
        for (addr, expected) in [
            (0x1000, "non-UTF-8"),
            (0x2000, "ambiguous \\012"),
            (0x3000, "deleted"),
        ] {
            let Ok(Resolved::File {
                path: MappedPath::Unusable { reason },
                ..
            }) = resolve(&maps, addr)
            else {
                panic!("address {addr:#x} was not preserved as unusable file evidence");
            };
            assert!(reason.contains(expected), "{reason:?}");
        }
    }

    #[test]
    fn malformed_nonempty_line_is_rejected_with_its_number() {
        let error = parse_maps(b"not a maps line\n").unwrap_err();
        assert_eq!(error.line, 1);
        assert!(error.to_string().contains("line 1"), "{error}");
        assert_eq!(
            parse_maps(b"00400000-00452000 r-xp 00000000 08:02 173521 /ok\nbad\n")
                .unwrap_err()
                .line,
            2
        );
    }

    #[test]
    fn map_index_requires_sorted_non_overlapping_intervals() {
        let mut maps = sorted_fixture();
        maps.swap(0, 1);
        assert!(matches!(
            MapIndex::new(&maps),
            Err(InvalidMapSnapshot::UnsortedOrOverlapping { left: 0, right: 1 })
        ));

        let overlapping = vec![
            MapEntry {
                start: 0x1000,
                end: 0x3000,
                ..maps[0].clone()
            },
            MapEntry {
                start: 0x2000,
                end: 0x4000,
                ..maps[0].clone()
            },
        ];
        assert!(matches!(
            MapIndex::new(&overlapping),
            Err(InvalidMapSnapshot::UnsortedOrOverlapping { left: 0, right: 1 })
        ));

        let descending_disjoint = vec![
            MapEntry {
                start: 0x3000,
                end: 0x4000,
                ..maps[0].clone()
            },
            MapEntry {
                start: 0x1000,
                end: 0x2000,
                ..maps[0].clone()
            },
        ];
        assert!(matches!(
            MapIndex::new(&descending_disjoint),
            Err(InvalidMapSnapshot::UnsortedOrOverlapping { .. })
        ));

        let equal_starts = vec![
            MapEntry {
                start: 0x1000,
                end: 0x2000,
                ..maps[0].clone()
            },
            MapEntry {
                start: 0x1000,
                end: 0x3000,
                ..maps[0].clone()
            },
        ];
        assert!(matches!(
            MapIndex::new(&equal_starts),
            Err(InvalidMapSnapshot::UnsortedOrOverlapping { .. })
        ));

        for (start, end) in [(0x1000, 0x1000), (0x2000, 0x1000)] {
            let invalid_range = vec![MapEntry {
                start,
                end,
                ..maps[0].clone()
            }];
            assert!(matches!(
                MapIndex::new(&invalid_range),
                Err(InvalidMapSnapshot::InvalidRange { index: 0 })
            ));
        }
    }

    #[test]
    fn invalid_snapshot_is_distinguishable_from_valid_absence() {
        let file = MapEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode: 7,
            raw_path: Some(b"/opt/provider.so".to_vec()),
        };
        let anonymous = MapEntry {
            start: 0x3000,
            end: 0x4000,
            file_offset: 0,
            permissions: *b"rw-p",
            device: Device { major: 0, minor: 0 },
            inode: 0,
            raw_path: None,
        };
        let valid = vec![file.clone(), anonymous.clone()];
        let invalid = vec![
            file,
            anonymous,
            MapEntry {
                start: 0x3800,
                end: 0x4800,
                file_offset: 0,
                permissions: *b"rw-p",
                device: Device { major: 0, minor: 0 },
                inode: 0,
                raw_path: None,
            },
        ];

        assert!(matches!(
            resolve(&invalid, 0x1000),
            Err(InvalidMapSnapshot::UnsortedOrOverlapping { .. })
        ));
        assert!(matches!(
            resolve(&invalid, 0x9000),
            Err(InvalidMapSnapshot::UnsortedOrOverlapping { .. })
        ));
        assert!(matches!(resolve(&valid, 0x1000), Ok(Resolved::File { .. })));
        assert_eq!(resolve(&valid, 0x9000), Ok(Resolved::Unmapped));
    }

    #[test]
    fn map_index_rejects_file_offset_overflow() {
        let overflowing = vec![MapEntry {
            start: 0x1000,
            end: 0x1002,
            file_offset: u64::MAX,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode: 7,
            raw_path: Some(b"/opt/provider.so".to_vec()),
        }];
        assert!(matches!(
            MapIndex::new(&overflowing),
            Err(InvalidMapSnapshot::FileOffsetOverflow { index: 0 })
        ));

        let representable = vec![MapEntry {
            file_offset: u64::MAX - 1,
            ..overflowing[0].clone()
        }];
        let index = MapIndex::new(&representable).unwrap();
        assert!(matches!(
            index.resolve(0x1001),
            Resolved::File {
                file_offset: u64::MAX,
                ..
            }
        ));
    }

    #[test]
    fn map_index_resolves_gaps_adjacency_and_exclusive_ends() {
        let maps = vec![
            MapEntry {
                start: 0x1000,
                end: 0x2000,
                ..sorted_fixture()[0].clone()
            },
            MapEntry {
                start: 0x2000,
                end: 0x3000,
                ..sorted_fixture()[0].clone()
            },
            MapEntry {
                start: 0x4000,
                end: 0x5000,
                ..sorted_fixture()[0].clone()
            },
        ];
        let index = MapIndex::new(&maps).unwrap();
        assert_eq!(index.containing(0x1000).unwrap().start, 0x1000);
        assert_eq!(index.containing(0x1fff).unwrap().end, 0x2000);
        assert_eq!(index.containing(0x2000).unwrap().start, 0x2000);
        assert!(index.containing(0x3000).is_none());
        assert!(index.containing(0x3fff).is_none());
        assert_eq!(index.containing(0x4000).unwrap().start, 0x4000);
        assert!(index.containing(0x5000).is_none());
        assert_eq!(index.resolve(0x3000), Resolved::Unmapped);
    }
}
