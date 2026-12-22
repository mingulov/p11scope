//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The one reader of raw BTF bytes: header, sections, strings and type
//! records (`linux/btf.h`). aya resolves types by name and kind but exposes
//! no member or parameter list, so exact checks need the wire format. Pure
//! and unprivileged; every anomaly is an error the caller denies on.

/// Blob magic. vmlinux BTF matches host endianness; this observer is
/// little-endian-only (Linux x86-64-first), so a big-endian blob fails as
/// `BadMagic`.
const BTF_MAGIC: u16 = 0xE_B9F;
const BTF_HEADER_LEN: usize = 24;

/// Type-kind numbers (kind in info bits 24..29, vlen in bits 0..16,
/// kind-flag in bit 31). Pinned against `aya_obj::btf::BtfKind` by
/// `btf_kind_consts_match_aya`.
pub const BTF_KIND_INT: u32 = 1;
pub const BTF_KIND_PTR: u32 = 2;
pub const BTF_KIND_STRUCT: u32 = 4;
#[cfg(test)]
pub const BTF_KIND_UNION: u32 = 5;
pub const BTF_KIND_ENUM: u32 = 6;
pub const BTF_KIND_TYPEDEF: u32 = 8;
pub const BTF_KIND_VOLATILE: u32 = 9;
pub const BTF_KIND_CONST: u32 = 10;
pub const BTF_KIND_RESTRICT: u32 = 11;
pub const BTF_KIND_FUNC: u32 = 12;
pub const BTF_KIND_FUNC_PROTO: u32 = 13;
pub const BTF_KIND_TYPE_TAG: u32 = 18;

/// Typedef/qualifier chain bound for [`Types::resolve`].
const RESOLVE_LIMIT: usize = 32;

/// Why raw BTF could not be scanned. Every variant denies (fail closed):
/// an unscannable blob is never treated as eligible.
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

/// The little-endian word at `at`; 0 past the end. Callers bound the
/// record first (every [`each_type`] record is complete).
pub(crate) fn u32_at(raw: &[u8], at: usize) -> u32 {
    word(raw, at).unwrap_or(0)
}

/// The little-endian word at `at`, if it lies inside `raw`.
pub(crate) fn word(raw: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        raw.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// A record's kind (info bits 24..29).
pub(crate) fn kind(record: &[u8]) -> Option<u32> {
    Some((word(record, 4)? >> 24) & 0x1F)
}

/// Split a raw BTF blob into its type and string sections. The header is
/// checked strictly: magic, version 1, flags 0 (the kernel refuses any
/// other flags), a header length of at least 24 and both sections inside
/// the blob.
fn sections(raw: &[u8]) -> Result<(&[u8], &[u8]), BtfScanError> {
    if raw.len() < BTF_HEADER_LEN {
        return Err(BtfScanError::TooShort);
    }
    if u16::from_le_bytes([raw[0], raw[1]]) != BTF_MAGIC {
        return Err(BtfScanError::BadMagic);
    }
    if raw[2] != 1 || raw[3] != 0 {
        return Err(BtfScanError::BadHeader);
    }
    let header_len = u32_at(raw, 4) as usize;
    if header_len < BTF_HEADER_LEN {
        return Err(BtfScanError::BadHeader);
    }
    let region = |offset_at: usize, len_at: usize| {
        let start = header_len
            .checked_add(u32_at(raw, offset_at) as usize)
            .ok_or(BtfScanError::BadHeader)?;
        let end = start
            .checked_add(u32_at(raw, len_at) as usize)
            .ok_or(BtfScanError::BadHeader)?;
        raw.get(start..end).ok_or(BtfScanError::Truncated)
    };
    Ok((region(8, 12)?, region(16, 20)?))
}

/// Resolve a BTF string offset. Offset 0 is the anonymous empty name.
pub(crate) fn string(strings: &[u8], offset: u32) -> Result<&[u8], BtfScanError> {
    let tail = strings
        .get(offset as usize..)
        .ok_or(BtfScanError::BadString(offset))?;
    let end = tail
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(BtfScanError::BadString(offset))?;
    Ok(&tail[..end])
}

/// Extra bytes after a type's 12-byte header, by kind and vlen (uapi
/// `struct btf_array` / `btf_member` / `btf_enum` / `btf_param` /
/// `btf_var` / `btf_var_secinfo` / `btf_enum64`, plus the single-word
/// tails of INT, VAR, and DECL_TAG).
/// Unknown kinds fail: their records cannot be skipped soundly, so the
/// blob cannot prove anything.
///
/// DECL_TAG counts 4, not 8: uapi's 8-byte `struct btf_decl_tag`
/// overlays `type` on the common header's third word, leaving only
/// `component_idx` as extra. (An 8-byte count desyncs the walk at the
/// first `bpf_fastcall` tag of a real vmlinux blob — caught by the
/// host-BTF test against an independent python walk.)
fn extra_len(kind: u32, vlen: usize) -> Result<usize, BtfScanError> {
    let scaled = |size: usize| vlen.checked_mul(size).ok_or(BtfScanError::Truncated);
    match kind {
        0 | 2 | 7 | 8 | 9 | 10 | 11 | 12 | 16 | 18 => Ok(0),
        1 | 14 | 17 => Ok(4),
        3 => Ok(12),
        4 | 5 | 15 | 19 => scaled(12),
        6 | 13 => scaled(8),
        unknown => Err(BtfScanError::UnknownKind(unknown)),
    }
}

/// The complete record (header plus tail) that starts `types`.
fn record(types: &[u8]) -> Result<&[u8], BtfScanError> {
    if types.len() < 12 {
        return Err(BtfScanError::Truncated);
    }
    let info = u32_at(types, 4);
    let length = 12usize
        .checked_add(extra_len((info >> 24) & 0x1F, (info & 0xFFFF) as usize)?)
        .ok_or(BtfScanError::Truncated)?;
    types.get(..length).ok_or(BtfScanError::Truncated)
}

/// Walk every type in a raw blob. The visitor sees `(kind, name, record,
/// strings)` and returns true to stop early with found. Every record's
/// name must resolve.
pub(crate) fn each_type(
    raw: &[u8],
    mut visit: impl FnMut(u32, &[u8], &[u8], &[u8]) -> Result<bool, BtfScanError>,
) -> Result<bool, BtfScanError> {
    let (types, strings) = sections(raw)?;
    let mut at = 0usize;
    while at < types.len() {
        let found = record(&types[at..])?;
        let name = string(strings, u32_at(found, 0))?;
        if visit((u32_at(found, 4) >> 24) & 0x1F, name, found, strings)? {
            return Ok(true);
        }
        at += found.len();
    }
    Ok(false)
}

/// Every type of a blob, indexed by type id, for exact prototype checks.
/// A name is resolved only when asked, so one odd string elsewhere does
/// not hide an exact hook.
pub(crate) struct Types<'a> {
    records: Vec<&'a [u8]>,
    strings: &'a [u8],
}

impl<'a> Types<'a> {
    pub(crate) fn parse(raw: &'a [u8]) -> Option<Self> {
        let (types, strings) = sections(raw).ok()?;
        // Type id 0 is void and has no record.
        let mut records = vec![&types[..0]];
        let mut at = 0usize;
        while at < types.len() {
            let found = record(&types[at..]).ok()?;
            records.push(found);
            at += found.len();
        }
        Some(Self { records, strings })
    }

    /// The name of one record.
    pub(crate) fn name(&self, record: &[u8]) -> Option<&'a [u8]> {
        string(self.strings, word(record, 0)?).ok()
    }

    /// The record of `id` with typedefs and qualifiers skipped.
    pub(crate) fn resolve(&self, mut id: u32) -> Option<&'a [u8]> {
        for _ in 0..RESOLVE_LIMIT {
            let found = *self.records.get(id as usize)?;
            if !matches!(
                kind(found)?,
                BTF_KIND_TYPEDEF
                    | BTF_KIND_VOLATILE
                    | BTF_KIND_CONST
                    | BTF_KIND_RESTRICT
                    | BTF_KIND_TYPE_TAG
            ) {
                return Some(found);
            }
            id = word(found, 8)?;
        }
        None
    }

    /// The type a pointer `id` points at, typedefs and qualifiers skipped
    /// on both sides; `None` when `id` is no pointer.
    pub(crate) fn pointee(&self, id: u32) -> Option<&'a [u8]> {
        let pointer = self.resolve(id)?;
        (kind(pointer)? == BTF_KIND_PTR).then(|| self.resolve(word(pointer, 8)?))?
    }

    /// Whether `id` is a pointer to `struct name`.
    pub(crate) fn is_struct_pointer(&self, id: u32, name: &[u8]) -> bool {
        self.pointee(id).is_some_and(|target| {
            kind(target) == Some(BTF_KIND_STRUCT) && self.name(target) == Some(name)
        })
    }

    /// The resolved prototype record of the one FUNC called `name`; `None`
    /// when there is none or more than one. The caller checks its kind.
    pub(crate) fn function_proto(&self, name: &[u8]) -> Option<&'a [u8]> {
        let mut functions =
            self.records.iter().skip(1).filter(|found| {
                kind(found) == Some(BTF_KIND_FUNC) && self.name(found) == Some(name)
            });
        let function = functions.next()?;
        if functions.next().is_some() {
            return None;
        }
        self.resolve(word(function, 8)?)
    }
}
