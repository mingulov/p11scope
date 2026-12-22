//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Finite object-journal wire contracts (H8). Exact kernel/userspace layouts
//! for BEGIN/END/ABANDON journal records plus their pure validators.
//!
//! These frozen types authorize no target read by themselves. Ordinary
//! production roots and Session remain unlinked; separately gated private
//! proof roots exercise the native producer and these records. Host/compile
//! checks do not establish kernel-load acceptance. The journal child treats
//! records as untrusted until the validators and Session-owned audit accept them.
//!
//! Layouts are exact native little-endian `repr(C)` with zero padding. Like
//! the H7 wire, validated records hold raw target words (pointers, handles,
//! lengths) that must never be logged verbatim, so their `Debug` is redacted
//! to a bare type label (enough for `expect`, never the bytes).
//!
//! Provenance: the internal object-journal bootstrap plan (prototype
//! wire table). The BEGIN descriptor word reuses the frozen
//! `function ordinal + 1` convention shared by START markers, H7 tails and
//! the static capture descriptors.

use crate::evidence_table::{
    evidence_position, length_relay_kind, LENGTH_KIND_SCELL, LENGTH_KIND_VSCALAR, LENGTH_STATUS_OK,
    LENGTH_STATUS_UNAVAILABLE, LENGTH_TRAILER_VERSION,
};
use crate::instance;
use crate::object_flow::LengthReturnVerdict;
use crate::object_policy::object_descriptor;
use crate::object_wire::{
    valid_attribute_list, validate_object_tail, ObjectDescriptorWire, ObjectEventRecord,
    OBJECT_ACTION_MAX, OBJECT_GUARD_SCALAR_DERIVE, OBJECT_HANDLE_STATUS_MAX, OBJECT_LAYOUT_ILP32,
    OBJECT_LAYOUT_LP64, OBJECT_TAIL_BYTES,
};
use crate::{capture, event_type, ARG_NONE, MAX_DESCRIPTORS};

/// Journal record protocol version and exact byte lengths (wire bytes
/// without the ring's 8-byte header).
pub const JOURNAL_VERSION: u16 = 1;
pub const JOURNAL_COMMON_BYTES: usize = 24;
pub const JOURNAL_BEGIN_BYTES: usize = 224;
pub const JOURNAL_END_FULL_BYTES: usize = 632;
pub const JOURNAL_END_COMPACT_BYTES: usize = 472;
pub const JOURNAL_ABANDON_BYTES: usize = 64;
/// The END+length form (spec §8.3): the full END plus the 16-byte
/// length trailer. Emitted only by the journal length programs under
/// `--key-sizes`; dispatch is by exact length only.
pub const JOURNAL_END_LENGTH_BYTES: usize = 648;
/// The 16-byte length trailer: version, kind, status, reserved, value.
pub const LENGTH_TRAILER_BYTES: usize = 16;

/// Ring occupancy per record form, including the 8-byte ring header.
pub const JOURNAL_BEGIN_RING_BYTES: usize = JOURNAL_BEGIN_BYTES + 8;
pub const JOURNAL_END_FULL_RING_BYTES: usize = JOURNAL_END_FULL_BYTES + 8;
pub const JOURNAL_END_COMPACT_RING_BYTES: usize = JOURNAL_END_COMPACT_BYTES + 8;
pub const JOURNAL_ABANDON_RING_BYTES: usize = JOURNAL_ABANDON_BYTES + 8;
pub const JOURNAL_END_LENGTH_RING_BYTES: usize = JOURNAL_END_LENGTH_BYTES + 8;

/// Journal record kinds.
pub const JOURNAL_KIND_BEGIN: u8 = 1;
pub const JOURNAL_KIND_END: u8 = 2;
pub const JOURNAL_KIND_ABANDON: u8 = 3;

/// BEGIN header bit0: the producer commits that no END will ever follow for
/// this key. Any later END for a NO_END key is a contradiction, never a
/// completion.
pub const JOURNAL_BEGIN_NO_END: u8 = 0x01;
/// END header bit1: the 240-byte object tail is absent (all zero). Requires
/// the no-object-descriptor path; a present tail uses the exact H7 validator.
pub const JOURNAL_END_TAIL_ABSENT: u8 = 0x02;
/// END header bit2: the completed payload has no journal invocation key.
/// Both identity words must be zero; dispatch treats the validated payload
/// as one ordinary record, never a BEGIN/END transaction.
pub const JOURNAL_END_UNJOURNALED: u8 = 0x04;

/// Unvalidated frozen 24-byte END header. Field values, flags and identity
/// still require [`validate_end`]; this layout conveys no authority.
/// Private physical identity words deliberately have no `Debug`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct JournalEndHeader {
    pub version: u16,
    pub length: u16,
    pub kind: u8,
    pub flags: u8,
    pub reserved: u16,
    pub thread: u64,
    pub sequence: u64,
}

/// Unvalidated frozen 632-byte full END: the header followed by the exact
/// existing 608-byte completed payload. No `Debug`: payload words are private.
///
/// A BPF producer must initialize every field directly in reserved ring
/// storage, rather than constructing this full value on its stack. This
/// representation neither emits bytes nor bypasses [`validate_end`].
#[repr(C)]
#[derive(Clone, Copy)]
pub struct JournalEndFull {
    pub header: JournalEndHeader,
    pub payload: ObjectEventRecord,
}

/// Unvalidated frozen 16-byte length trailer (spec §8.3): the version,
/// the S/V evidence kind, the OK/unavailable status, four reserved
/// bytes (doubling as alignment before the word), and the length word
/// (zero unless the status is OK). Reserved bytes and the
/// unavailable-zero rule are validated by [`validate_end`]; the kind
/// additionally matches the endpoint's evidence row. Like the other
/// journal wire types, deliberately no `Debug`.
///
/// A BPF producer initializes it in reserved ring storage beside the
/// END, never on its stack.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LengthTrailer {
    pub version: u16,
    pub kind: u8,
    pub status: u8,
    pub reserved: [u8; 4],
    pub value: u64,
}

/// Unvalidated frozen 648-byte END+length: the full END followed by
/// the length trailer. No `Debug`: payload words are private. Same
/// reserve-and-fill emission rule as [`JournalEndFull`].
#[repr(C)]
#[derive(Clone, Copy)]
pub struct JournalEndLength {
    pub header: JournalEndHeader,
    pub payload: ObjectEventRecord,
    pub trailer: LengthTrailer,
}

// Pin the production ABI, including the inherited private continuity and
// object tail. Header field boundaries and the last payload word account for
// every byte: no implicit header, inter-record or trailing padding is allowed.
const _: () = {
    use core::mem::{align_of, offset_of, size_of};

    assert!(size_of::<JournalEndHeader>() == JOURNAL_COMMON_BYTES);
    assert!(align_of::<JournalEndHeader>() == 8);
    assert!(offset_of!(JournalEndHeader, version) == 0);
    assert!(offset_of!(JournalEndHeader, length) == 2);
    assert!(offset_of!(JournalEndHeader, kind) == 4);
    assert!(offset_of!(JournalEndHeader, flags) == 5);
    assert!(offset_of!(JournalEndHeader, reserved) == 6);
    assert!(offset_of!(JournalEndHeader, thread) == 8);
    assert!(offset_of!(JournalEndHeader, sequence) == 16);
    assert!(
        offset_of!(JournalEndHeader, sequence) + size_of::<u64>() == size_of::<JournalEndHeader>()
    );

    assert!(size_of::<JournalEndFull>() == JOURNAL_END_FULL_BYTES);
    assert!(align_of::<JournalEndFull>() == 8);
    assert!(offset_of!(JournalEndFull, header) == 0);
    assert!(offset_of!(JournalEndFull, payload) == JOURNAL_COMMON_BYTES);
    assert!(size_of::<ObjectEventRecord>() == 608);
    assert!(align_of::<ObjectEventRecord>() == 8);
    assert!(offset_of!(JournalEndFull, payload.base.event) == 24);
    assert!(offset_of!(JournalEndFull, payload.base.continuity) == 352);
    assert!(offset_of!(JournalEndFull, payload.base.continuity.entry_ip) == 352);
    assert!(offset_of!(JournalEndFull, payload.base.continuity.entry_stamp) == 360);
    assert!(offset_of!(JournalEndFull, payload.base.continuity.return_stamp) == 376);
    assert!(offset_of!(JournalEndFull, payload.object) == 392);
    assert!(offset_of!(JournalEndFull, payload.object.reserved2) == 628);
    assert!(
        offset_of!(JournalEndFull, payload.object.reserved2) + size_of::<u32>()
            == size_of::<JournalEndFull>()
    );
    assert!(
        offset_of!(JournalEndFull, payload) + size_of::<ObjectEventRecord>()
            == size_of::<JournalEndFull>()
    );

    assert!(size_of::<LengthTrailer>() == LENGTH_TRAILER_BYTES);
    assert!(align_of::<LengthTrailer>() == 8);
    assert!(offset_of!(LengthTrailer, version) == 0);
    assert!(offset_of!(LengthTrailer, kind) == 2);
    assert!(offset_of!(LengthTrailer, status) == 3);
    assert!(offset_of!(LengthTrailer, reserved) == 4);
    assert!(offset_of!(LengthTrailer, value) == 8);
    assert!(offset_of!(LengthTrailer, value) + size_of::<u64>() == size_of::<LengthTrailer>());

    assert!(size_of::<JournalEndLength>() == JOURNAL_END_LENGTH_BYTES);
    assert!(align_of::<JournalEndLength>() == 8);
    assert!(offset_of!(JournalEndLength, header) == 0);
    assert!(offset_of!(JournalEndLength, payload) == JOURNAL_COMMON_BYTES);
    assert!(
        offset_of!(JournalEndLength, trailer)
            == JOURNAL_COMMON_BYTES + size_of::<ObjectEventRecord>()
    );
    assert!(
        offset_of!(JournalEndLength, trailer) + size_of::<LengthTrailer>()
            == size_of::<JournalEndLength>()
    );
};

/// Finite ABANDON reasons. Wire carries the code only, never a string; the
/// reason-to-disposition matrix lives with the journal consumer, and a wire
/// reason alone never certifies a bounded terminal witness.
///
/// Emitters: entry collision (native owner insert), insert-failed,
/// scope-lost, abi-refused and identity-refused (entry/return roots),
/// exec-exit (native owner cleanup) and sync-return-result-lost (return
/// roots, plus the native settle coercion of an unsettled normal removal).
/// The consumer still accepts every finite code, emitted or reserved.
pub const JOURNAL_REASON_ENTRY_COLLISION: u32 = 1;
pub const JOURNAL_REASON_INSERT_FAILED: u32 = 2;
pub const JOURNAL_REASON_SCOPE_LOST: u32 = 3;
pub const JOURNAL_REASON_ABI_REFUSED: u32 = 4;
pub const JOURNAL_REASON_IDENTITY_REFUSED: u32 = 5;
pub const JOURNAL_REASON_EXEC_EXIT: u32 = 6;
/// Reserved: `JOURNAL_REASON_STOP_CLEANUP` names a future stop sweep; no
/// producer emits it. Open-gate exec/exit cleanup settles retained calls,
/// while a closed stop gate admits no such witness: pending custody stays
/// pending with unknown disposition until the sweep is designed.
pub const JOURNAL_REASON_STOP_CLEANUP: u32 = 7;
/// Reserved: `JOURNAL_REASON_PARTIAL_TRANSACTION` names a torn combined
/// transaction; the live producer never emits it and refuses forward instead.
pub const JOURNAL_REASON_PARTIAL_TRANSACTION: u32 = 8;
pub const JOURNAL_REASON_SYNC_RETURN_RESULT_LOST: u32 = 9;

/// Human label for one finite reason code; unknown codes have no label.
pub fn reason_name(reason: u32) -> Option<&'static str> {
    match reason {
        JOURNAL_REASON_ENTRY_COLLISION => Some("entry-collision"),
        JOURNAL_REASON_INSERT_FAILED => Some("insert-failed"),
        JOURNAL_REASON_SCOPE_LOST => Some("scope-lost"),
        JOURNAL_REASON_ABI_REFUSED => Some("abi-refused"),
        JOURNAL_REASON_IDENTITY_REFUSED => Some("identity-refused"),
        JOURNAL_REASON_EXEC_EXIT => Some("exec-exit"),
        JOURNAL_REASON_STOP_CLEANUP => Some("stop-cleanup"),
        JOURNAL_REASON_PARTIAL_TRANSACTION => Some("partial-transaction"),
        JOURNAL_REASON_SYNC_RETURN_RESULT_LOST => Some("sync-return-result-lost"),
        _ => None,
    }
}

/// The two legacy attribute arrays plus their eight count/bool words inside
/// a 608-byte completed payload (Event bytes 120..280, 160 bytes). The
/// compact END form omits exactly this span; eligibility requires every
/// omitted byte to be zero, so decode reconstructs exactly those zeros.
const COMPACT_OMIT_START: usize = 120;
const COMPACT_OMIT_END: usize = 280;

/// Only the frozen H7 capture bits may appear in a BEGIN's copied capture
/// word: mechanism (bits 0-1), output (bits 2-3), argument-read failure (4),
/// async session (5) and async value unreadable (6).
const CAPTURE_MASK: u32 = capture::MECHANISM_MASK
    | capture::OUTPUT_MASK
    | capture::ARG_READ_FAILURE
    | capture::ASYNC_SESSION
    | capture::ASYNC_VALUE_UNREADABLE;

/// Only the frozen stamp bits may appear in a BEGIN's copied entry stamp:
/// the VALID bit plus the five finite condition bits.
const STAMP_MASK: u16 = instance::STAMP_VALID
    | instance::STAMP_NO_FILE
    | instance::STAMP_NO_TASK
    | instance::STAMP_SHARED_MM
    | instance::STAMP_OVERFLOW
    | instance::STAMP_LOCAL_FAULT;

/// One validated 224-byte BEGIN record. Constructible only through
/// [`validate_begin`], so possession proves full structural validation.
/// Holds raw target words: deliberately redacted `Debug`.
#[derive(Clone, Copy)]
pub struct ValidatedJournalBegin {
    bytes: [u8; JOURNAL_BEGIN_BYTES],
}

impl ValidatedJournalBegin {
    /// Physical-task lifetime ticket (never zero, never recycled).
    pub fn thread(&self) -> u64 {
        journal_u64(&self.bytes, 8)
    }

    /// Per-thread affecting-entry sequence (never zero).
    pub fn sequence(&self) -> u64 {
        journal_u64(&self.bytes, 16)
    }

    /// Whether the producer committed NO_END for this key.
    pub fn no_end(&self) -> bool {
        self.bytes[5] & JOURNAL_BEGIN_NO_END != 0
    }

    /// Retained entry slot.
    pub fn slot(&self) -> u32 {
        journal_u32(&self.bytes, 104)
    }

    /// Canonical descriptor word (`function ordinal + 1`).
    pub fn descriptor(&self) -> u32 {
        journal_u32(&self.bytes, 108)
    }

    /// Retained entry pid_tgid evidence.
    pub fn pid_tgid(&self) -> u64 {
        journal_u64(&self.bytes, 24)
    }

    /// Retained entry timestamp evidence (nanoseconds).
    pub fn entry_ns(&self) -> u64 {
        journal_u64(&self.bytes, 48)
    }

    /// Retained entry image evidence (task cookie, exec id).
    pub fn image_cookie(&self) -> u64 {
        journal_u64(&self.bytes, 32)
    }

    /// Retained entry image evidence (task cookie, exec id).
    pub fn image_exec(&self) -> u64 {
        journal_u64(&self.bytes, 40)
    }

    /// Retained entry probe-address evidence.
    pub fn entry_ip(&self) -> u64 {
        journal_u64(&self.bytes, 56)
    }

    /// The exact copied 16-byte entry stamp.
    pub fn entry_stamp(&self) -> [u8; 16] {
        let mut stamp = [0u8; 16];
        stamp.copy_from_slice(&self.bytes[64..80]);
        stamp
    }

    /// Retained session word and its finite handle status.
    pub fn session_word(&self) -> u64 {
        journal_u64(&self.bytes, 80)
    }

    /// Retained session word and its finite handle status.
    pub fn session_status(&self) -> u8 {
        self.bytes[125]
    }

    /// Retained input word and status for position 0 or 1.
    pub fn input_word(&self, index: usize) -> u64 {
        journal_u64(&self.bytes, 88 + 8 * (index & 1))
    }

    /// Retained input word and status for position 0 or 1.
    pub fn input_status(&self, index: usize) -> u8 {
        self.bytes[126 + (index & 1)]
    }

    /// Copied entry mechanism evidence.
    pub fn entry_mechanism(&self) -> u64 {
        journal_u64(&self.bytes, 112)
    }

    /// Copied finite capture word.
    pub fn capture(&self) -> u32 {
        journal_u32(&self.bytes, 120)
    }

    /// Validated layout code.
    pub fn layout(&self) -> u8 {
        self.bytes[124]
    }

    /// One exact 36-byte requested attribute list (pair 0 or 1).
    pub fn requested_pair(&self, index: usize) -> [u8; 36] {
        let mut list = [0u8; 36];
        let base = 128 + 36 * (index & 1);
        list.copy_from_slice(&self.bytes[base..base + 36]);
        list
    }

    /// Retained slot identity evidence.
    pub fn slot_id(&self) -> u64 {
        journal_u64(&self.bytes, 200)
    }

    /// Copied call-flags evidence.
    pub fn call_flags(&self) -> u64 {
        journal_u64(&self.bytes, 208)
    }

    /// Copied user-type evidence.
    pub fn user_type(&self) -> u32 {
        journal_u32(&self.bytes, 216)
    }

    /// The exact validated BEGIN bytes.
    pub fn bytes(&self) -> &[u8; JOURNAL_BEGIN_BYTES] {
        &self.bytes
    }
}

impl core::fmt::Debug for ValidatedJournalBegin {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ValidatedJournalBegin(<private>)")
    }
}

/// One validated END record (full 632-byte, compact 472-byte, or
/// END+length 648-byte form). Constructible only through
/// [`validate_end`]. Holds raw target words: deliberately redacted
/// `Debug`.
#[derive(Clone, Copy)]
pub struct ValidatedJournalEnd {
    raw: [u8; JOURNAL_END_LENGTH_BYTES],
    raw_len: usize,
}

impl ValidatedJournalEnd {
    /// Physical-task lifetime ticket, or zero for an unjournaled payload.
    pub fn thread(&self) -> u64 {
        journal_u64(&self.raw, 8)
    }

    /// Per-thread affecting-entry sequence, or zero for an unjournaled payload.
    pub fn sequence(&self) -> u64 {
        journal_u64(&self.raw, 16)
    }

    /// Whether this END arrived in the compact form.
    pub fn compact(&self) -> bool {
        self.raw_len == JOURNAL_END_COMPACT_BYTES
    }

    /// Whether this END arrived in the END+length form (carrying the
    /// validated 16-byte trailer past the 608-byte payload).
    pub fn length(&self) -> bool {
        self.raw_len == JOURNAL_END_LENGTH_BYTES
    }

    /// The validated length trailer, present exactly on the END+length
    /// form. The bytes were validated at construction; this re-reads
    /// the pinned offsets without re-matching the row.
    pub fn length_trailer(&self) -> Option<LengthTrailer> {
        if !self.length() {
            return None;
        }
        let base = JOURNAL_END_FULL_BYTES;
        Some(LengthTrailer {
            version: journal_u16(&self.raw, base),
            kind: self.raw[base + 2],
            status: self.raw[base + 3],
            reserved: [
                self.raw[base + 4],
                self.raw[base + 5],
                self.raw[base + 6],
                self.raw[base + 7],
            ],
            value: journal_u64(&self.raw, base + 8),
        })
    }

    /// Whether the object tail is absent (all-zero tail, no object row).
    pub fn tail_absent(&self) -> bool {
        self.raw[5] & JOURNAL_END_TAIL_ABSENT != 0
    }

    /// Whether this validated END carries an ordinary completed payload
    /// instead of a journal invocation. Its thread and sequence are both
    /// zero, so consumers must normalize it before journal accounting.
    pub fn unjournaled(&self) -> bool {
        self.raw[5] & JOURNAL_END_UNJOURNALED != 0
    }

    /// The exact validated wire bytes of this END (either length).
    pub fn raw_bytes(&self) -> &[u8] {
        &self.raw[..self.raw_len]
    }

    /// The reconstructed base record (Event plus private continuity) of
    /// the validated 608-byte payload, identical for both END forms.
    pub fn payload_base(&self) -> crate::EventRecord {
        let payload = self.payload_bytes();
        let mut base = [0u8; 368];
        base.copy_from_slice(&payload[..368]);
        // SAFETY: exactly `EventRecord` bytes; the shared transport type
        // is `repr(C)` and plain-old-data.
        unsafe { core::ptr::read_unaligned(base.as_ptr().cast::<crate::EventRecord>()) }
    }

    /// The exact 240-byte object tail of the validated payload: the
    /// carried H7 tail, or all zeros for the absent-tail form.
    pub fn payload_tail(&self) -> [u8; OBJECT_TAIL_BYTES] {
        let payload = self.payload_bytes();
        let mut tail = [0u8; OBJECT_TAIL_BYTES];
        tail.copy_from_slice(&payload[368..]);
        tail
    }

    /// The reconstructed exact 608-byte H7 completed payload. For the full
    /// form this is the carried payload; for the compact form it is the
    /// carried prefix/suffix with the 160 omitted zero bytes restored, so
    /// both forms yield byte-identical payloads. For the END+length form
    /// this is the carried 608-byte prefix (the trailer past it is read
    /// through [`ValidatedJournalEnd::length_trailer`], never here).
    pub fn payload_bytes(&self) -> [u8; OBJECT_TAIL_BYTES + 368] {
        let mut payload = [0u8; OBJECT_TAIL_BYTES + 368];
        if self.compact() {
            payload[..COMPACT_OMIT_START].copy_from_slice(
                &self.raw[JOURNAL_COMMON_BYTES..JOURNAL_COMMON_BYTES + COMPACT_OMIT_START],
            );
            payload[COMPACT_OMIT_END..].copy_from_slice(
                &self.raw[JOURNAL_COMMON_BYTES + COMPACT_OMIT_START..self.raw_len],
            );
        } else if self.length() {
            payload.copy_from_slice(&self.raw[JOURNAL_COMMON_BYTES..JOURNAL_END_FULL_BYTES]);
        } else {
            payload.copy_from_slice(&self.raw[JOURNAL_COMMON_BYTES..self.raw_len]);
        }
        payload
    }
}

impl core::fmt::Debug for ValidatedJournalEnd {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ValidatedJournalEnd(<private>)")
    }
}

/// One validated 64-byte ABANDON record. Constructible only through
/// [`validate_abandon`]. Holds raw target words: redacted `Debug`.
#[derive(Clone, Copy)]
pub struct ValidatedJournalAbandon {
    bytes: [u8; JOURNAL_ABANDON_BYTES],
}

impl ValidatedJournalAbandon {
    /// Physical-task lifetime ticket of the abandoned key.
    pub fn thread(&self) -> u64 {
        journal_u64(&self.bytes, 8)
    }

    /// Per-thread sequence of the abandoned key.
    pub fn sequence(&self) -> u64 {
        journal_u64(&self.bytes, 16)
    }

    /// Retained slot evidence.
    pub fn slot(&self) -> u32 {
        journal_u32(&self.bytes, 48)
    }

    /// Finite abandonment reason code (1..=9).
    pub fn reason(&self) -> u32 {
        journal_u32(&self.bytes, 52)
    }

    /// Retained pid_tgid evidence.
    pub fn pid_tgid(&self) -> u64 {
        journal_u64(&self.bytes, 24)
    }

    /// Retained image evidence (task cookie, exec id).
    pub fn image_cookie(&self) -> u64 {
        journal_u64(&self.bytes, 32)
    }

    /// Retained image evidence (task cookie, exec id).
    pub fn image_exec(&self) -> u64 {
        journal_u64(&self.bytes, 40)
    }

    /// Retained entry timestamp evidence (nanoseconds).
    pub fn entry_ns(&self) -> u64 {
        journal_u64(&self.bytes, 56)
    }

    /// The exact validated ABANDON bytes.
    pub fn bytes(&self) -> &[u8; JOURNAL_ABANDON_BYTES] {
        &self.bytes
    }
}

impl core::fmt::Debug for ValidatedJournalAbandon {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ValidatedJournalAbandon(<private>)")
    }
}

mod decode;
pub use decode::*;

/// Statically pin the frozen wire sizes against the H7 tail and payload.
#[cfg(test)]
mod tests;
