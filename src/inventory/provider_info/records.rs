//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/provider_info.rs

use super::*;

/// Named reason on a padded string refused for non-UTF8 bytes.
pub(crate) const INFO_STRING_NON_UTF8: &str = "non_utf8_bytes";
/// Departed-INFO rows retired per fold call (spec §17.5, INV-2):
/// one bounded slice per call, resumable across calls, so a single
/// caller can never stall a pass no matter how many rows it owns.
pub(crate) const INFO_FOLD_ROWS_PER_CALL: usize = scopekit_credit::STRIDE as usize;
/// Mechanism rows kept per (module, caller, slot); extras refuse.
pub(crate) const INFO_MAX_MECHANISMS_PER_SLOT: usize = 128;
/// Token rows kept run-wide; new rows past this refuse with the
/// named `info_token_rows_refused` gap. Mirrors the retained-table
/// caller/module bound (`DEFAULT_MAX_CALLERS`).
pub(crate) const INFO_MAX_TOKEN_ROWS: usize = 4096;
/// Mechanism rows kept run-wide beside the per-slot cap; new rows
/// past this refuse with the named `info_mechanism_rows_refused`
/// gap. Mirrors the retained-table edge bound (`DEFAULT_MAX_EDGES`).
pub(crate) const INFO_MAX_MECHANISM_ROWS: usize = 32768;
/// Section version of the Task 7 projection (spec §10.1 allocator).
pub(crate) const PROVIDER_OBSERVATIONS_VERSION: u8 = 8;

/// Exact payload bytes per (kind, layout) (spec §17.1).
pub(super) fn info_payload_len(kind: u8, layout: u8) -> Option<u8> {
    match (kind, layout) {
        (INFO_KIND_PROVIDER, INFO_LAYOUT_LP64) => Some(76),
        (INFO_KIND_PROVIDER, INFO_LAYOUT_ILP32) => Some(72),
        (INFO_KIND_TOKEN, INFO_LAYOUT_LP64) => Some(76),
        (INFO_KIND_TOKEN, INFO_LAYOUT_ILP32) => Some(64),
        (INFO_KIND_MECHANISM, INFO_LAYOUT_LP64) => Some(24),
        (INFO_KIND_MECHANISM, INFO_LAYOUT_ILP32) => Some(12),
        _ => None,
    }
}

/// One decoded 176-byte info record (spec §17.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InfoRecord {
    pub endpoint: u32,
    pub kind: u8,
    pub layout: u8,
    pub host_tgid: u32,
    pub task_cookie: u64,
    pub exec_id: u64,
    pub slot: u64,
    pub mechanism: u64,
    pub status: u8,
    pub payload_len: u8,
    pub payload: [u8; INFO_PAYLOAD_MAX],
}

pub(super) fn le_u16(bytes: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([bytes[off], bytes[off + 1]])
}

pub(super) fn le_u32(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

pub(super) fn le_u64(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        bytes[off],
        bytes[off + 1],
        bytes[off + 2],
        bytes[off + 3],
        bytes[off + 4],
        bytes[off + 5],
        bytes[off + 6],
        bytes[off + 7],
    ])
}

/// Decode + validate one 176-byte record: exact length, known
/// header kind/layout with zero reserved, the slot/mechanism
/// placement rules, then trailer version, kind/layout agreement,
/// known status, exact payload length, zero reserved and zero
/// trailer slack past `payload_len` (spec §17.4). Refusals carry
/// named reasons. Endpoint resolution (known endpoint → module) is
/// the drain's job.
pub(crate) fn decode_info_record(bytes: &[u8]) -> Result<InfoRecord, &'static str> {
    if bytes.len() != INFO_RECORD_LEN {
        return Err("bad_length");
    }
    let kind = bytes[4];
    if !matches!(
        kind,
        INFO_KIND_PROVIDER | INFO_KIND_TOKEN | INFO_KIND_MECHANISM
    ) {
        return Err("unknown_kind");
    }
    let layout = bytes[5];
    if layout != INFO_LAYOUT_LP64 && layout != INFO_LAYOUT_ILP32 {
        return Err("unknown_layout");
    }
    if bytes[6..8] != [0, 0] || bytes[12..16] != [0, 0, 0, 0] {
        return Err("nonzero_reserved");
    }
    // Slot/mechanism placement (spec §17.4): slot is 0 for
    // C_GetInfo, mechanism is 0 for C_GetInfo/C_GetTokenInfo.
    let slot = le_u64(bytes, 32);
    let mechanism = le_u64(bytes, 40);
    if kind == INFO_KIND_PROVIDER && slot != 0 {
        return Err("nonzero_slot");
    }
    if kind != INFO_KIND_MECHANISM && mechanism != 0 {
        return Err("nonzero_mechanism");
    }
    // Trailer field positions come from the shared InfoTrailer
    // layout, never from copied numbers.
    let trailer = INFO_HEADER_LEN;
    let version_at = trailer + core::mem::offset_of!(InfoTrailer, version);
    let kind_at = trailer + core::mem::offset_of!(InfoTrailer, kind);
    let status_at = trailer + core::mem::offset_of!(InfoTrailer, status);
    let layout_at = trailer + core::mem::offset_of!(InfoTrailer, layout);
    let payload_len_at = trailer + core::mem::offset_of!(InfoTrailer, payload_len);
    let reserved_at = trailer + core::mem::offset_of!(InfoTrailer, reserved);
    let payload_at = trailer + core::mem::offset_of!(InfoTrailer, payload);
    debug_assert_eq!(payload_at + INFO_PAYLOAD_MAX, INFO_RECORD_LEN);
    if le_u16(bytes, version_at) != INFO_VERSION {
        return Err("unknown_version");
    }
    if bytes[kind_at] != kind {
        return Err("kind_mismatch");
    }
    if bytes[layout_at] != layout {
        return Err("layout_mismatch");
    }
    let status = bytes[status_at];
    if status != INFO_STATUS_OK && status != INFO_STATUS_UNAVAILABLE {
        return Err("unknown_status");
    }
    if bytes[reserved_at..reserved_at + 2] != [0, 0] {
        return Err("nonzero_reserved");
    }
    let payload_len = bytes[payload_len_at];
    if Some(payload_len) != info_payload_len(kind, layout) {
        return Err("bad_payload_len");
    }
    // Trailer slack past payload_len is zero-filled by the writer;
    // nonzero bytes are a writer bug and refuse (spec §17.4).
    let payload_end = payload_at + INFO_PAYLOAD_MAX;
    if bytes[payload_at + usize::from(payload_len)..payload_end]
        .iter()
        .any(|byte| *byte != 0)
    {
        return Err("nonzero_trailer_slack");
    }
    // Status 1 (unavailable) carries a zero payload over the whole
    // window: the return adapter zeroes it before emitting, so any
    // nonzero byte inside the declared prefix refuses (spec §17.1).
    if status == INFO_STATUS_UNAVAILABLE
        && bytes[payload_at..payload_at + usize::from(payload_len)]
            .iter()
            .any(|byte| *byte != 0)
    {
        return Err("nonzero_unavailable_payload");
    }
    let mut payload = [0u8; INFO_PAYLOAD_MAX];
    payload.copy_from_slice(&bytes[payload_at..payload_end]);
    Ok(InfoRecord {
        endpoint: le_u32(bytes, 0),
        kind,
        layout,
        host_tgid: le_u32(bytes, 8),
        task_cookie: le_u64(bytes, 16),
        exec_id: le_u64(bytes, 24),
        slot,
        mechanism,
        status,
        payload_len,
        payload,
    })
}

/// Trim one space-padded fixed-width string: truncate at the first
/// embedded NUL, trim trailing spaces; all-spaces publishes as the
/// empty string. Non-UTF8 refuses the field (spec §17.1).
pub(crate) fn trim_padded(bytes: &[u8]) -> Result<String, &'static str> {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    let mut text = &bytes[..end];
    while text.last() == Some(&b' ') {
        text = &text[..text.len() - 1];
    }
    std::str::from_utf8(text)
        .map(str::to_string)
        .map_err(|_| INFO_STRING_NON_UTF8)
}

/// Parsed `CK_INFO` payload: versions, padded strings, flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CkInfoValues {
    pub cryptoki_major: u8,
    pub cryptoki_minor: u8,
    pub manufacturer: Result<String, &'static str>,
    pub flags: u64,
    pub description: Result<String, &'static str>,
    pub library_major: u8,
    pub library_minor: u8,
}

/// Parsed `CK_TOKEN_INFO` ranges: manufacturer, model, flags (whole
/// word, incl. PIN-state bits), PIN lengths, versions. No other
/// token byte exists in this struct (spec §17.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TokenValues {
    pub manufacturer: Result<String, &'static str>,
    pub model: Result<String, &'static str>,
    pub flags: u64,
    pub pin_min_len: u64,
    pub pin_max_len: u64,
    pub hardware_major: u8,
    pub hardware_minor: u8,
    pub firmware_major: u8,
    pub firmware_minor: u8,
}

/// Parsed `CK_MECHANISM_INFO`: raw mechanism-dependent numbers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MechanismValues {
    pub min_key_size: u64,
    pub max_key_size: u64,
    pub flags: u64,
}

/// Parsed payload by record kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InfoValues {
    Provider(CkInfoValues),
    Token(TokenValues),
    Mechanism(MechanismValues),
}

pub(super) fn parse_ck_info(payload: &[u8], layout: u8) -> CkInfoValues {
    let word = layout == INFO_LAYOUT_LP64;
    let flags = if word {
        le_u64(payload, 34)
    } else {
        u64::from(le_u32(payload, 34))
    };
    let (description, library) = if word {
        (&payload[42..74], &payload[74..76])
    } else {
        (&payload[38..70], &payload[70..72])
    };
    CkInfoValues {
        cryptoki_major: payload[0],
        cryptoki_minor: payload[1],
        manufacturer: trim_padded(&payload[2..34]),
        flags,
        description: trim_padded(description),
        library_major: library[0],
        library_minor: library[1],
    }
}

pub(super) fn parse_token(payload: &[u8], layout: u8) -> TokenValues {
    // The PIN window packs ulMaxPinLen before ulMinPinLen (struct
    // address order, spec §17.1): LP64 payload+56 is struct
    // ulMaxPinLen@136 and payload+64 is ulMinPinLen@144; ia32
    // payload+52 is struct ulMaxPinLen@116 and payload+56 is
    // ulMinPinLen@120.
    let word = layout == INFO_LAYOUT_LP64;
    let (flags, pin_max_len, pin_min_len, versions) = if word {
        (
            le_u64(payload, 48),
            le_u64(payload, 56),
            le_u64(payload, 64),
            &payload[72..76],
        )
    } else {
        (
            u64::from(le_u32(payload, 48)),
            u64::from(le_u32(payload, 52)),
            u64::from(le_u32(payload, 56)),
            &payload[60..64],
        )
    };
    TokenValues {
        manufacturer: trim_padded(&payload[0..32]),
        model: trim_padded(&payload[32..48]),
        flags,
        pin_min_len,
        pin_max_len,
        hardware_major: versions[0],
        hardware_minor: versions[1],
        firmware_major: versions[2],
        firmware_minor: versions[3],
    }
}

pub(super) fn parse_mechanism(payload: &[u8], layout: u8) -> MechanismValues {
    if layout == INFO_LAYOUT_LP64 {
        MechanismValues {
            min_key_size: le_u64(payload, 0),
            max_key_size: le_u64(payload, 8),
            flags: le_u64(payload, 16),
        }
    } else {
        MechanismValues {
            min_key_size: u64::from(le_u32(payload, 0)),
            max_key_size: u64::from(le_u32(payload, 4)),
            flags: u64::from(le_u32(payload, 8)),
        }
    }
}

/// Parse a decoded record's payload (§17.1 ranges). Lengths are
/// exact by construction; strings refuse per field, never the row.
pub(crate) fn parse_info_payload(record: &InfoRecord) -> InfoValues {
    let payload = &record.payload[..usize::from(record.payload_len)];
    match record.kind {
        INFO_KIND_PROVIDER => InfoValues::Provider(parse_ck_info(payload, record.layout)),
        INFO_KIND_TOKEN => InfoValues::Token(parse_token(payload, record.layout)),
        _ => InfoValues::Mechanism(parse_mechanism(payload, record.layout)),
    }
}
