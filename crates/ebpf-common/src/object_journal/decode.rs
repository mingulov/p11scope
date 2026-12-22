//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/ebpf-common/src/object_journal.rs
//!
//! Validation and decoding of BEGIN, END and ABANDON journal records, and
//! the compact END form.

use super::*;

/// Validate one complete 224-byte BEGIN record: exact version/length/kind,
/// finite header flags, nonzero identity, finite entry evidence and exact
/// descriptor agreement.
///
/// `descriptor` is `Some` frozen object row for object calls (requested
/// lists follow its template pairs) and `None` for lifecycle/neutral calls
/// without an object row (requested lists must be all zero). The `None` path
/// is structural only: it proves the descriptor names a known non-object
/// function, while the journal's frozen endpoint table (effect-neutral,
/// lifecycle, negative-only) is enforced by the consumer, not the wire.
pub fn validate_begin(
    bytes: &[u8],
    descriptor: Option<&ObjectDescriptorWire>,
) -> Option<ValidatedJournalBegin> {
    if bytes.len() != JOURNAL_BEGIN_BYTES {
        return None;
    }
    if !valid_common_header(bytes, JOURNAL_BEGIN_BYTES, JOURNAL_KIND_BEGIN) {
        return None;
    }
    if bytes[5] & !JOURNAL_BEGIN_NO_END != 0 {
        return None;
    }
    let layout = bytes[124];
    if layout != OBJECT_LAYOUT_LP64 && layout != OBJECT_LAYOUT_ILP32 {
        return None;
    }
    // Session and input words obey the H7 handle rule: VALUE requires a
    // nonzero word, every other finite status requires a zero word; ia32
    // words carry no high bits.
    if !valid_word(bytes[125], journal_u64(bytes, 80), layout) {
        return None;
    }
    if !valid_word(bytes[126], journal_u64(bytes, 88), layout) {
        return None;
    }
    if !valid_word(bytes[127], journal_u64(bytes, 96), layout) {
        return None;
    }
    // The copied entry stamp must be VALID with known bits only. Any
    // epoch/global/fault/slot values are finite evidence.
    let stamp_flags = journal_u16(bytes, 78);
    if stamp_flags & instance::STAMP_VALID == 0 || stamp_flags & !STAMP_MASK != 0 {
        return None;
    }
    // The copied capture word carries only frozen H7 capture bits.
    if journal_u32(bytes, 120) & !CAPTURE_MASK != 0 {
        return None;
    }
    let index = journal_u32(bytes, 108);
    if index == 0 || index >= MAX_DESCRIPTORS {
        return None;
    }
    let function = index - 1;
    pkcs11_module::function_name(usize::try_from(function).ok()?)?;
    match descriptor {
        Some(row) => {
            if row.function != function
                || row.action == 0
                || row.action > OBJECT_ACTION_MAX
                || row.guard == 0
                || row.guard > OBJECT_GUARD_SCALAR_DERIVE
            {
                return None;
            }
            for pair in 0..2 {
                let args = &row.template_args[2 * pair..2 * pair + 2];
                let present = args[0] != ARG_NONE && args[1] != ARG_NONE;
                if (args[0] != ARG_NONE) != (args[1] != ARG_NONE) {
                    return None;
                }
                let list = &bytes[128 + 36 * pair..128 + 36 * (pair + 1)];
                if !present {
                    if list.iter().any(|byte| *byte != 0) {
                        return None;
                    }
                } else if !valid_attribute_list(list) {
                    return None;
                }
            }
        }
        None => {
            if object_descriptor(function).is_some() {
                return None;
            }
            if bytes[128..200].iter().any(|byte| *byte != 0) {
                return None;
            }
        }
    }
    if journal_u32(bytes, 220) != 0 {
        return None;
    }
    let mut owned = [0u8; JOURNAL_BEGIN_BYTES];
    owned.copy_from_slice(bytes);
    Some(ValidatedJournalBegin { bytes: owned })
}

/// Validate one complete END record in the full (632-byte), compact
/// (472-byte) or END+length (648-byte) form. Every form must
/// reconstruct the exact same 608-byte H7 completed payload: event
/// type CALL, affiliation at most 1, and either a validated all-zero
/// absent tail (only with `descriptor` `None` and the absent bit set)
/// or the exact H7 tail validator against the frozen row. The
/// END+length form additionally validates its 16-byte trailer against
/// the call's evidence row. A tracked END has a nonzero key; only
/// UNJOURNALED has both key words zero and is delivered through
/// ordinary transport.
pub fn validate_end(
    bytes: &[u8],
    descriptor: Option<&ObjectDescriptorWire>,
) -> Option<ValidatedJournalEnd> {
    if bytes.len() != JOURNAL_END_FULL_BYTES
        && bytes.len() != JOURNAL_END_COMPACT_BYTES
        && bytes.len() != JOURNAL_END_LENGTH_BYTES
    {
        return None;
    }
    if !valid_common_header_shape(bytes, bytes.len(), JOURNAL_KIND_END)
        || !valid_end_identity(bytes[5], journal_u64(bytes, 8), journal_u64(bytes, 16))
    {
        return None;
    }
    let tail_absent = bytes[5] & JOURNAL_END_TAIL_ABSENT != 0;
    let mut owned = [0u8; JOURNAL_END_LENGTH_BYTES];
    owned[..bytes.len()].copy_from_slice(bytes);
    let end = ValidatedJournalEnd {
        raw: owned,
        raw_len: bytes.len(),
    };
    let payload = end.payload_bytes();
    if journal_u32(&payload, 284) != event_type::CALL {
        return None;
    }
    if journal_u64(&payload, 320) > 1 {
        return None;
    }
    let tail = &payload[368..];
    if tail_absent {
        if descriptor.is_some() || tail.iter().any(|byte| *byte != 0) {
            return None;
        }
    } else {
        let row = descriptor?;
        if !validate_object_tail(tail, row) {
            return None;
        }
    }
    if end.length() {
        // The trailer measures the completed call named by the
        // payload's target function (payload offset 108: thirteen
        // 8-byte Event words, then slot and target function).
        let function = journal_u32(&payload, 108);
        validate_length_trailer(&bytes[JOURNAL_END_FULL_BYTES..], function)?;
    }
    Some(end)
}

/// Build the length trailer for one return verdict under the given
/// endpoint kind (resolved by the caller): OK carries the word, every
/// other verdict carries status unavailable with a zero value. The
/// BPF length return builds every trailer through this mapping, so
/// the producer side matches [`validate_end`].
pub fn length_trailer_for_verdict(kind: u8, verdict: LengthReturnVerdict) -> LengthTrailer {
    let (status, value) = match verdict {
        LengthReturnVerdict::Value(word) => (LENGTH_STATUS_OK, word),
        LengthReturnVerdict::Unavailable | LengthReturnVerdict::StashMismatch => {
            (LENGTH_STATUS_UNAVAILABLE, 0)
        }
    };
    LengthTrailer {
        version: LENGTH_TRAILER_VERSION,
        kind,
        status,
        reserved: [0; 4],
        value,
    }
}

/// Validate one 16-byte length trailer against the completed call's
/// evidence row: exact version, finite kind and status, zero
/// reserved, zero value unless OK, and the kind matching the
/// endpoint's S/V row, or a relay outer's relayed kind (see
/// [`length_relay_kind`]). A trailer on any other function without a
/// length row (or an info row) refuses. Returns the trailer on success.
fn validate_length_trailer(trailer: &[u8], function: u32) -> Option<LengthTrailer> {
    if trailer.len() != LENGTH_TRAILER_BYTES {
        return None;
    }
    let version = journal_u16(trailer, 0);
    let kind = trailer[2];
    let status = trailer[3];
    let value = journal_u64(trailer, 8);
    if version != LENGTH_TRAILER_VERSION {
        return None;
    }
    if status != LENGTH_STATUS_OK && status != LENGTH_STATUS_UNAVAILABLE {
        return None;
    }
    if status == LENGTH_STATUS_UNAVAILABLE && value != 0 {
        return None;
    }
    if trailer[4..8].iter().any(|byte| *byte != 0) {
        return None;
    }
    // A relay outer (no position of its own) accepts exactly its
    // relayed kind: the nested same-provider V-scalar it carries.
    let want = match evidence_position(function) {
        Some(row) if row.info => return None,
        Some(row) if row.length_cell_arg != ARG_NONE && row.length_scalar_arg == ARG_NONE => {
            LENGTH_KIND_SCELL
        }
        Some(row) if row.length_scalar_arg != ARG_NONE && row.length_cell_arg == ARG_NONE => {
            LENGTH_KIND_VSCALAR
        }
        Some(_) => return None,
        None => length_relay_kind(function)?,
    };
    if kind != want {
        return None;
    }
    Some(LengthTrailer {
        version,
        kind,
        status,
        reserved: [trailer[4], trailer[5], trailer[6], trailer[7]],
        value,
    })
}

/// Validate one complete 64-byte ABANDON record: exact version/length/kind,
/// zero flags, nonzero identity and a finite reason code.
pub fn validate_abandon(bytes: &[u8]) -> Option<ValidatedJournalAbandon> {
    if bytes.len() != JOURNAL_ABANDON_BYTES {
        return None;
    }
    if !valid_common_header(bytes, JOURNAL_ABANDON_BYTES, JOURNAL_KIND_ABANDON) {
        return None;
    }
    if bytes[5] != 0 {
        return None;
    }
    reason_name(journal_u32(bytes, 52))?;
    let mut owned = [0u8; JOURNAL_ABANDON_BYTES];
    owned.copy_from_slice(bytes);
    Some(ValidatedJournalAbandon { bytes: owned })
}

/// Whether a 608-byte completed payload is eligible for the compact END
/// form: exactly 608 bytes with every byte of the omitted span (120..280)
/// zero. Any nonzero legacy value forces the full form.
pub fn end_compact_eligible(payload: &[u8]) -> bool {
    payload.len() == OBJECT_TAIL_BYTES + 368
        && payload[COMPACT_OMIT_START..COMPACT_OMIT_END]
            .iter()
            .all(|byte| *byte == 0)
}

/// Pack one compact END record from an eligible 608-byte payload: the
/// header plus the payload with the 160-byte omitted span removed. Refuses
/// ineligible payloads, non-END flags and any identity tuple inconsistent
/// with UNJOURNALED. This does not activate compact production emission.
pub fn pack_compact_end(
    thread: u64,
    sequence: u64,
    flags: u8,
    payload: &[u8],
) -> Option<[u8; JOURNAL_END_COMPACT_BYTES]> {
    if !valid_end_identity(flags, thread, sequence) {
        return None;
    }
    if !end_compact_eligible(payload) {
        return None;
    }
    let mut bytes = [0u8; JOURNAL_END_COMPACT_BYTES];
    bytes[0..2].copy_from_slice(&JOURNAL_VERSION.to_le_bytes());
    bytes[2..4].copy_from_slice(&(JOURNAL_END_COMPACT_BYTES as u16).to_le_bytes());
    bytes[4] = JOURNAL_KIND_END;
    bytes[5] = flags;
    bytes[8..16].copy_from_slice(&thread.to_le_bytes());
    bytes[16..24].copy_from_slice(&sequence.to_le_bytes());
    bytes[JOURNAL_COMMON_BYTES..JOURNAL_COMMON_BYTES + COMPACT_OMIT_START]
        .copy_from_slice(&payload[..COMPACT_OMIT_START]);
    bytes[JOURNAL_COMMON_BYTES + COMPACT_OMIT_START..]
        .copy_from_slice(&payload[COMPACT_OMIT_END..]);
    Some(bytes)
}

/// One decoded journal record in any of the four wire forms. The Session's
/// retained decoder extends to these lengths alongside the existing
/// 368/608-byte forms; every other length is malformed.
#[derive(Clone, Copy)]
#[allow(clippy::large_enum_variant)] // The frozen 632-byte END stays allocation-free in transfer.
pub enum JournalRecord {
    Begin(ValidatedJournalBegin),
    End(ValidatedJournalEnd),
    Abandon(ValidatedJournalAbandon),
}

impl core::fmt::Debug for JournalRecord {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Begin(_) => "JournalRecord::Begin(<private>)",
            Self::End(_) => "JournalRecord::End(<private>)",
            Self::Abandon(_) => "JournalRecord::Abandon(<private>)",
        })
    }
}

/// Decode one raw ring record into its validated journal form, or `None`
/// when its length is not a journal form or its bytes refuse. Descriptor
/// agreement mirrors the H7 decoder: the record's descriptor word selects
/// the frozen receipt-bound row, and only a live object row takes the
/// object path — anything else takes the structural no-row path, which
/// the validators re-check. The prefix alone never validates.
pub fn decode_journal_record(
    bytes: &[u8],
    descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
) -> Option<JournalRecord> {
    match bytes.len() {
        JOURNAL_BEGIN_BYTES => {
            let index = journal_u32(bytes, 108);
            validate_begin(bytes, live_row(index, descriptors)).map(JournalRecord::Begin)
        }
        JOURNAL_END_FULL_BYTES | JOURNAL_END_COMPACT_BYTES | JOURNAL_END_LENGTH_BYTES => {
            if bytes[5] & JOURNAL_END_TAIL_ABSENT != 0 {
                return validate_end(bytes, None).map(JournalRecord::End);
            }
            // The tail descriptor word sits at the full-form offset in
            // both 632 and 648 (the trailer rides past the payload).
            let index = if bytes.len() == JOURNAL_END_COMPACT_BYTES {
                journal_u32(bytes, compact_tail_index_offset())
            } else {
                journal_u32(bytes, JOURNAL_COMMON_BYTES + 372)
            };
            validate_end(bytes, live_row(index, descriptors)).map(JournalRecord::End)
        }
        JOURNAL_ABANDON_BYTES => validate_abandon(bytes).map(JournalRecord::Abandon),
        _ => None,
    }
}

/// The frozen row for one descriptor word, or `None` when the word names
/// no live object row (out of range, zero, or the NONE row). The caller
/// still validates on the taken path; this only selects it.
fn live_row(
    index: u32,
    descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
) -> Option<&ObjectDescriptorWire> {
    if index == 0 || index >= MAX_DESCRIPTORS {
        return None;
    }
    let row = &descriptors[index as usize];
    (row.action != 0).then_some(row)
}

/// Offset of the tail descriptor word inside a compact END record: header
/// plus the carried 120-byte prefix, 48-byte capture/identity span and
/// 40-byte continuity, then the tail's own 4-byte header.
const fn compact_tail_index_offset() -> usize {
    JOURNAL_COMMON_BYTES + COMPACT_OMIT_START + 48 + 40 + 4
}

/// Exact version/length/kind, zero reserved word and nonzero identity.
fn valid_common_header(bytes: &[u8], len: usize, kind: u8) -> bool {
    valid_common_header_shape(bytes, len, kind)
        && journal_u64(bytes, 8) != 0
        && journal_u64(bytes, 16) != 0
}

fn valid_common_header_shape(bytes: &[u8], len: usize, kind: u8) -> bool {
    journal_u16(bytes, 0) == JOURNAL_VERSION
        && journal_u16(bytes, 2) == len as u16
        && bytes[4] == kind
        && journal_u16(bytes, 6) == 0
}

/// Only END permits a zero key, and only with the exact ordinary-payload
/// flag. BEGIN/ABANDON retain their nonzero common-header invariant.
fn valid_end_identity(flags: u8, thread: u64, sequence: u64) -> bool {
    if flags & !(JOURNAL_END_TAIL_ABSENT | JOURNAL_END_UNJOURNALED) != 0 {
        return false;
    }
    if flags & JOURNAL_END_UNJOURNALED != 0 {
        thread == 0 && sequence == 0
    } else {
        thread != 0 && sequence != 0
    }
}

/// The H7 handle rule for one copied entry word: a finite status, VALUE if
/// and only if the word is nonzero, and no high bits on ia32.
fn valid_word(status: u8, word: u64, layout: u8) -> bool {
    if status > OBJECT_HANDLE_STATUS_MAX {
        return false;
    }
    if layout == OBJECT_LAYOUT_ILP32 && word > u64::from(u32::MAX) {
        return false;
    }
    if status == 1 {
        word != 0
    } else {
        word == 0
    }
}

pub(super) fn journal_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

pub(super) fn journal_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

pub(super) fn journal_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}
