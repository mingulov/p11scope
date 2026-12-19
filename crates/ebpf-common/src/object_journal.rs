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

fn journal_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn journal_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn journal_u64(bytes: &[u8], offset: usize) -> u64 {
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

/// Statically pin the frozen wire sizes against the H7 tail and payload.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::object_wire::{
        canonical_object_wire, publish_object_descriptors, ObjectCallWire, ObjectEventRecord,
        OBJECT_CALL_BYTES, OBJECT_CALL_VERSION,
    };

    fn function_named(name: &str) -> u32 {
        (0..MAX_DESCRIPTORS - 1)
            .find(|index| pkcs11_module::function_name(*index as usize) == Some(name))
            .expect("the frozen catalog contains the named fixture function")
    }

    fn tracked_full_end() -> (JournalEndFull, ObjectDescriptorWire) {
        let function = function_named("C_CreateObject");
        let descriptor = canonical_object_wire(function);
        let payload = ObjectEventRecord {
            base: crate::EventRecord {
                event: crate::Event {
                    ts_ns: 17,
                    duration_ns: 3,
                    pid_tgid: 0x1111_2222_3333_4444,
                    session: 0x5050,
                    slot_id: 0x6060,
                    slot: 11,
                    target_function: function,
                    event_type: event_type::CALL,
                    image: crate::ImageIdentity {
                        task_cookie: 0x1010,
                        exec_id: 0x2020,
                    },
                    root_affiliation: 1,
                    ..Default::default()
                },
                continuity: crate::InstanceContinuity {
                    entry_ip: 0x4040,
                    entry_stamp: crate::InstanceStamp {
                        epoch: 7,
                        global: 8,
                        fault: 9,
                        file_slot_plus1: 3,
                        flags: instance::STAMP_VALID,
                    },
                    return_stamp: crate::InstanceStamp {
                        epoch: 7,
                        global: 8,
                        fault: 9,
                        file_slot_plus1: 3,
                        flags: instance::STAMP_VALID,
                    },
                },
            },
            object: ObjectCallWire {
                version: OBJECT_CALL_VERSION,
                bytes: OBJECT_CALL_BYTES,
                descriptor_index: function + 1,
                layout: OBJECT_LAYOUT_LP64,
                action: descriptor.action,
                result_handles: [0x9090, 0],
                result_status: [1, 0],
                ..Default::default()
            },
        };
        (
            JournalEndFull {
                header: JournalEndHeader {
                    version: JOURNAL_VERSION,
                    length: JOURNAL_END_FULL_BYTES as u16,
                    kind: JOURNAL_KIND_END,
                    flags: 0,
                    reserved: 0,
                    thread: 0x1111_2222_3333_4444,
                    sequence: 0x5555_6666_7777_8888,
                },
                payload,
            },
            descriptor,
        )
    }

    fn unjournaled_absent_full_end() -> JournalEndFull {
        let (mut record, _) = tracked_full_end();
        record.header.flags = JOURNAL_END_TAIL_ABSENT | JOURNAL_END_UNJOURNALED;
        record.header.thread = 0;
        record.header.sequence = 0;
        record.payload.object = ObjectCallWire::default();
        let function = function_named("C_Sign");
        assert_eq!(canonical_object_wire(function).action, 0);
        record.payload.base.event.target_function = function;
        record
    }

    fn full_end_bytes(record: &JournalEndFull) -> &[u8] {
        // SAFETY: the frozen repr(C) transports consist only of initialized
        // integer fields. Their exact no-padding layout is compile-time pinned above.
        unsafe {
            core::slice::from_raw_parts(
                core::ptr::from_ref(record).cast::<u8>(),
                JOURNAL_END_FULL_BYTES,
            )
        }
    }

    fn assert_typed_end_interoperates(
        record: &JournalEndFull,
        descriptor: Option<&ObjectDescriptorWire>,
    ) {
        let bytes = full_end_bytes(record);
        let payload = &bytes[JOURNAL_COMMON_BYTES..];
        let full = validate_end(bytes, descriptor).expect("typed END passes the actual validator");
        assert!(!full.compact());
        assert_eq!(full.thread(), record.header.thread);
        assert_eq!(full.sequence(), record.header.sequence);
        assert!(full.raw_bytes() == bytes, "full wire bytes remain exact");
        assert!(
            full.payload_bytes().as_slice() == payload,
            "the exact initialized payload survives"
        );

        let rows = publish_object_descriptors();
        let Some(JournalRecord::End(decoded)) = decode_journal_record(bytes, &rows) else {
            panic!("the actual dispatcher accepts the typed full END");
        };
        assert!(decoded.payload_bytes().as_slice() == payload);
        assert!(end_compact_eligible(payload));
        let packed = pack_compact_end(
            record.header.thread,
            record.header.sequence,
            record.header.flags,
            payload,
        )
        .expect("the unchanged compact packer accepts eligible typed payload bytes");
        let compact = validate_end(&packed, descriptor).expect("actual compact END validation");
        assert!(compact.compact());
        assert_eq!(compact.thread(), full.thread());
        assert_eq!(compact.sequence(), full.sequence());
        assert_eq!(compact.tail_absent(), full.tail_absent());
        assert_eq!(compact.unjournaled(), full.unjournaled());
        assert!(
            compact.payload_bytes().as_slice() == payload,
            "compact reconstruction preserves every payload byte"
        );
    }

    #[test]
    fn object_journal_typed_full_end_preserves_tracked_payload() {
        let (mut record, descriptor) = tracked_full_end();
        for layout in [OBJECT_LAYOUT_LP64, OBJECT_LAYOUT_ILP32] {
            record.payload.object.layout = layout;
            assert_typed_end_interoperates(&record, Some(&descriptor));
            let validated = validate_end(full_end_bytes(&record), Some(&descriptor)).unwrap();
            assert!(!validated.tail_absent() && !validated.unjournaled());
            let base = validated.payload_base();
            assert_eq!(
                base.continuity.entry_ip,
                record.payload.base.continuity.entry_ip
            );
            assert!(base.continuity.entry_stamp == record.payload.base.continuity.entry_stamp);
            assert!(base.continuity.return_stamp == record.payload.base.continuity.return_stamp);
        }
        record.payload.base.event.attr_count = 1;
        let payload = &full_end_bytes(&record)[JOURNAL_COMMON_BYTES..];
        assert!(!end_compact_eligible(payload));
        assert!(
            pack_compact_end(record.header.thread, record.header.sequence, 0, payload).is_none()
        );
        assert!(
            validate_end(full_end_bytes(&record), Some(&descriptor)).is_some(),
            "legacy data remains valid in the full form"
        );
    }

    #[test]
    fn object_journal_typed_full_end_preserves_unjournaled_absent_payload() {
        let record = unjournaled_absent_full_end();
        assert_typed_end_interoperates(&record, None);
        let validated = validate_end(full_end_bytes(&record), None).unwrap();
        assert!(validated.tail_absent() && validated.unjournaled());
        assert!(validated.payload_tail().iter().all(|byte| *byte == 0));
        let (_, descriptor) = tracked_full_end();
        assert!(validate_end(full_end_bytes(&record), Some(&descriptor)).is_none());
    }

    #[test]
    fn object_journal_typed_full_end_poison_is_not_repaired() {
        let (record, descriptor) = tracked_full_end();
        let poisons: &[fn(&mut JournalEndFull)] = &[
            |end| end.header.version = 0,
            |end| end.header.length = JOURNAL_END_COMPACT_BYTES as u16,
            |end| end.header.kind = JOURNAL_KIND_BEGIN,
            |end| end.header.reserved = 1,
            |end| end.header.flags = JOURNAL_BEGIN_NO_END,
            |end| end.header.flags = JOURNAL_END_UNJOURNALED,
            |end| end.header.thread = 0,
            |end| end.header.sequence = 0,
            |end| end.payload.base.event.event_type = u32::MAX,
            |end| end.payload.base.event.root_affiliation = 2,
            |end| end.payload.object.reserved0 = 1,
            |end| end.payload.object.reserved1 = 1,
            |end| end.payload.object.reserved2 = 1,
            |end| end.payload.object.flags = 0x100,
            |end| end.payload.object.descriptor_index = 0,
            |end| end.payload.object.layout = 0,
            |end| end.payload.object.result_status[0] = 0,
            |end| end.payload.object.result_handles[0] = 0,
        ];
        for (case, poison) in poisons.iter().enumerate() {
            let mut invalid = record;
            poison(&mut invalid);
            assert!(
                validate_end(full_end_bytes(&invalid), Some(&descriptor)).is_none(),
                "typed poison {case} must refuse without repair"
            );
        }
        assert!(validate_end(full_end_bytes(&record), Some(&descriptor)).is_some());
    }

    #[test]
    fn object_journal_typed_absent_tail_rejects_identity_flags_and_any_tail_byte() {
        let record = unjournaled_absent_full_end();
        let poisons: &[fn(&mut JournalEndFull)] = &[
            |end| end.header.reserved = 1,
            |end| end.header.flags |= 0x80,
            |end| end.header.flags &= !JOURNAL_END_TAIL_ABSENT,
            |end| end.header.flags &= !JOURNAL_END_UNJOURNALED,
            |end| end.header.thread = 1,
            |end| end.header.sequence = 1,
        ];
        for poison in poisons {
            let mut invalid = record;
            poison(&mut invalid);
            assert!(validate_end(full_end_bytes(&invalid), None).is_none());
        }
        for offset in JOURNAL_COMMON_BYTES + 368..JOURNAL_END_FULL_BYTES {
            let mut invalid = [0u8; JOURNAL_END_FULL_BYTES];
            invalid.copy_from_slice(full_end_bytes(&record));
            invalid[offset] = 1;
            assert!(
                validate_end(&invalid, None).is_none(),
                "absent-tail byte {offset} must be zero"
            );
        }
        assert!(validate_end(full_end_bytes(&record), None).is_some());
    }

    #[test]
    fn object_journal_sizes_match_h7_payload() {
        use crate::object_wire::{OBJECT_ATTR_STATUS_MAX, OBJECT_CALL_BYTES};
        assert_eq!(OBJECT_CALL_BYTES as usize, OBJECT_TAIL_BYTES);
        assert_eq!(
            JOURNAL_END_FULL_BYTES,
            JOURNAL_COMMON_BYTES + 368 + OBJECT_TAIL_BYTES
        );
        assert_eq!(
            JOURNAL_END_COMPACT_BYTES,
            JOURNAL_END_FULL_BYTES - (COMPACT_OMIT_END - COMPACT_OMIT_START)
        );
        assert_eq!(COMPACT_OMIT_END - COMPACT_OMIT_START, 160);
        assert_eq!(OBJECT_ATTR_STATUS_MAX, 10);
    }

    // ------------------------------------------------------------------
    // END+length trailers (v0.8.0 keymeta Task 2, spec §8.3).
    // ------------------------------------------------------------------

    use crate::evidence_table::{
        LENGTH_KIND_SCELL, LENGTH_KIND_VSCALAR, LENGTH_STATUS_OK, LENGTH_STATUS_UNAVAILABLE,
        LENGTH_TRAILER_VERSION,
    };

    fn trailer_bytes_twin(trailer: &LengthTrailer) -> &[u8] {
        // SAFETY: the frozen repr(C) trailer holds only initialized
        // integer fields; its exact no-padding layout is pinned below.
        unsafe { core::slice::from_raw_parts(core::ptr::from_ref(trailer).cast::<u8>(), 16) }
    }

    fn end_length_bytes_twin(
        record: &JournalEndFull,
        trailer: &LengthTrailer,
    ) -> [u8; JOURNAL_END_LENGTH_BYTES] {
        let mut record = *record;
        record.header.length = JOURNAL_END_LENGTH_BYTES as u16;
        let mut bytes = [0u8; JOURNAL_END_LENGTH_BYTES];
        bytes[..JOURNAL_END_FULL_BYTES].copy_from_slice(full_end_bytes(&record));
        bytes[JOURNAL_END_FULL_BYTES..].copy_from_slice(trailer_bytes_twin(trailer));
        bytes
    }

    fn tracked_absent_end_for_twin(name: &str) -> JournalEndFull {
        let function = function_named(name);
        let mut record = unjournaled_absent_full_end();
        record.payload.base.event.target_function = function;
        record.header.flags = JOURNAL_END_TAIL_ABSENT;
        record.header.thread = 0x1111_2222_3333_4444;
        record.header.sequence = 0x5555_6666_7777_8888;
        record
    }

    fn tracked_wrap_end_twin() -> (JournalEndFull, ObjectDescriptorWire) {
        use crate::object_wire::{OBJECT_DERIVE_UNAVAILABLE, OBJECT_LAYOUT_LP64};
        let function = function_named("C_WrapKey");
        let descriptor = canonical_object_wire(function);
        let (mut record, _) = tracked_full_end();
        record.payload.base.event.target_function = function;
        record.payload.object = ObjectCallWire {
            version: OBJECT_CALL_VERSION,
            bytes: OBJECT_CALL_BYTES,
            descriptor_index: function + 1,
            layout: OBJECT_LAYOUT_LP64,
            action: descriptor.action,
            entry_derive: OBJECT_DERIVE_UNAVAILABLE,
            input_handles: [0x7070, 0x8080],
            input_status: [1, 1],
            ..Default::default()
        };
        (record, descriptor)
    }

    fn ok_trailer_twin(kind: u8, value: u64) -> LengthTrailer {
        LengthTrailer {
            version: LENGTH_TRAILER_VERSION,
            kind,
            status: LENGTH_STATUS_OK,
            reserved: [0; 4],
            value,
        }
    }

    /// The 648-byte END+length form validates: exact header, the
    /// unchanged 608-byte payload (byte-identical to the base form),
    /// and the carried trailer. Both tail shapes (absent-tail C_Sign,
    /// present-tail C_WrapKey) dispatch through the actual decoder.
    #[test]
    fn end_length_form_validates_with_trailer() {
        let rows = publish_object_descriptors();
        // Absent-tail S endpoint (C_Sign, tracked).
        let record = tracked_absent_end_for_twin("C_Sign");
        let trailer = ok_trailer_twin(LENGTH_KIND_SCELL, 256);
        let bytes = end_length_bytes_twin(&record, &trailer);
        let end = validate_end(&bytes, None).expect("trailered absent-tail END validates");
        assert!(!end.compact());
        assert!(end.length());
        assert!(end.tail_absent());
        assert!(!end.unjournaled());
        assert_eq!(end.thread(), record.header.thread);
        assert_eq!(end.sequence(), record.header.sequence);
        let carried = end
            .length_trailer()
            .expect("the trailer rides the validated END");
        assert_eq!(carried.version, LENGTH_TRAILER_VERSION);
        assert_eq!(carried.kind, LENGTH_KIND_SCELL);
        assert_eq!(carried.status, LENGTH_STATUS_OK);
        assert_eq!(carried.value, 256);
        assert_eq!(carried.reserved, [0; 4]);
        assert_eq!(end.raw_bytes(), bytes.as_slice());
        assert_eq!(
            end.payload_bytes().as_slice(),
            &full_end_bytes(&record)[JOURNAL_COMMON_BYTES..],
            "the 608-byte payload is byte-identical to the base form"
        );
        let Some(JournalRecord::End(decoded)) = decode_journal_record(&bytes, &rows) else {
            panic!("the actual dispatcher accepts the 648 form");
        };
        assert!(decoded.length());
        assert_eq!(decoded.length_trailer().unwrap().value, 256);
        // Base forms carry no trailer.
        let base = validate_end(full_end_bytes(&record), None).unwrap();
        assert!(!base.length());
        assert!(base.length_trailer().is_none());
        // Present-tail S endpoint (C_WrapKey, tracked).
        let (wrap, descriptor) = tracked_wrap_end_twin();
        assert!(
            validate_end(full_end_bytes(&wrap), Some(&descriptor)).is_some(),
            "the Wrap base END is valid first (positive control)"
        );
        let wrap_bytes = end_length_bytes_twin(&wrap, &ok_trailer_twin(LENGTH_KIND_SCELL, 40));
        let wrap_end = validate_end(&wrap_bytes, Some(&descriptor))
            .expect("trailered present-tail END validates");
        assert!(wrap_end.length());
        assert!(!wrap_end.tail_absent());
        assert_eq!(wrap_end.length_trailer().unwrap().value, 40);
        let Some(JournalRecord::End(decoded)) = decode_journal_record(&wrap_bytes, &rows) else {
            panic!("the actual dispatcher accepts the trailered Wrap END");
        };
        assert_eq!(decoded.length_trailer().unwrap().value, 40);
        // Absent-tail V endpoint (C_Verify, tracked).
        let verify = tracked_absent_end_for_twin("C_Verify");
        let verify_bytes =
            end_length_bytes_twin(&verify, &ok_trailer_twin(LENGTH_KIND_VSCALAR, 64));
        let verify_end = validate_end(&verify_bytes, None).expect("trailered V END validates");
        assert_eq!(
            verify_end.length_trailer().unwrap().kind,
            LENGTH_KIND_VSCALAR
        );
        // An unavailable trailer (status 0, zero value) validates: the
        // completion stands, the length is unknown.
        let unavailable = LengthTrailer {
            version: LENGTH_TRAILER_VERSION,
            kind: LENGTH_KIND_SCELL,
            status: LENGTH_STATUS_UNAVAILABLE,
            reserved: [0; 4],
            value: 0,
        };
        let unavailable_bytes = end_length_bytes_twin(&record, &unavailable);
        let unavailable_end = validate_end(&unavailable_bytes, None)
            .expect("unavailable trailer validates with a zero value");
        assert_eq!(
            unavailable_end.length_trailer().unwrap().status,
            LENGTH_STATUS_UNAVAILABLE
        );
    }

    /// Trailer-validator twins (version/kind/row/zero-reserved): every
    /// violation refuses the record loudly, never a silent misparse.
    /// A 648-byte record whose header still says 632 refuses, and a
    /// trailer on a function without a length row refuses.
    #[test]
    fn end_length_trailer_violations_refuse() {
        let record = tracked_absent_end_for_twin("C_Sign");
        let good = ok_trailer_twin(LENGTH_KIND_SCELL, 256);
        assert!(validate_end(&end_length_bytes_twin(&record, &good), None).is_some());
        let cases: [(&str, LengthTrailer); 9] = [
            ("version 0", LengthTrailer { version: 0, ..good }),
            ("version 2", LengthTrailer { version: 2, ..good }),
            ("kind 0", LengthTrailer { kind: 0, ..good }),
            ("kind 3", LengthTrailer { kind: 3, ..good }),
            ("kind 99", LengthTrailer { kind: 99, ..good }),
            (
                "V kind at an S endpoint",
                LengthTrailer {
                    kind: LENGTH_KIND_VSCALAR,
                    ..good
                },
            ),
            ("status 2", LengthTrailer { status: 2, ..good }),
            ("status 99", LengthTrailer { status: 99, ..good }),
            (
                "nonzero value on unavailable",
                LengthTrailer {
                    status: LENGTH_STATUS_UNAVAILABLE,
                    value: 1,
                    ..good
                },
            ),
        ];
        for (name, trailer) in cases {
            assert!(
                validate_end(&end_length_bytes_twin(&record, &trailer), None).is_none(),
                "{name} refuses"
            );
        }
        // Each reserved byte must be zero.
        for offset in 0..4 {
            let mut trailer = good;
            trailer.reserved[offset] = 1;
            assert!(
                validate_end(&end_length_bytes_twin(&record, &trailer), None).is_none(),
                "reserved byte {offset} refuses"
            );
        }
        // An S trailer at a V endpoint refuses (row mismatch, other way).
        let verify = tracked_absent_end_for_twin("C_Verify");
        assert!(
            validate_end(&end_length_bytes_twin(&verify, &good), None).is_none(),
            "S kind at a V endpoint refuses"
        );
        // A trailer on a function without a length row refuses.
        let create = tracked_full_end().0;
        assert!(
            validate_end(&end_length_bytes_twin(&create, &good), None).is_none(),
            "trailer at a non-length function refuses"
        );
        let init = tracked_absent_end_for_twin("C_Initialize");
        assert!(
            validate_end(&end_length_bytes_twin(&init, &good), None).is_none(),
            "trailer at C_Initialize refuses"
        );
        // A relay outer accepts exactly its relayed V-scalar (OK or
        // unavailable); an S trailer there refuses, and so does a V
        // trailer at a kindless function that is not a relay outer.
        let relayed = ok_trailer_twin(LENGTH_KIND_VSCALAR, 256);
        let relay_unavailable = LengthTrailer {
            status: LENGTH_STATUS_UNAVAILABLE,
            value: 0,
            ..relayed
        };
        for outer in ["C_VerifySignature", "C_VerifySignatureFinal"] {
            let end = tracked_absent_end_for_twin(outer);
            let parsed = validate_end(&end_length_bytes_twin(&end, &relayed), None)
                .unwrap_or_else(|| panic!("{outer}: relayed V-scalar accepted"));
            assert_eq!(parsed.length_trailer().unwrap().value, 256, "{outer}");
            assert!(
                validate_end(&end_length_bytes_twin(&end, &relay_unavailable), None).is_some(),
                "{outer}: unavailable relay accepted"
            );
            assert!(
                validate_end(&end_length_bytes_twin(&end, &good), None).is_none(),
                "{outer}: S kind at a relay outer refuses"
            );
        }
        for kindless in [
            "C_VerifySignatureUpdate",
            "C_VerifyRecover",
            "C_VerifyMessage",
        ] {
            let end = tracked_absent_end_for_twin(kindless);
            assert!(
                validate_end(&end_length_bytes_twin(&end, &relayed), None).is_none(),
                "{kindless}: V trailer at a non-relay kindless function refuses"
            );
        }
        // A 648-byte record whose header still says 632 refuses.
        let mut mislabeled = end_length_bytes_twin(&record, &good);
        mislabeled[2..4].copy_from_slice(&(JOURNAL_END_FULL_BYTES as u16).to_le_bytes());
        assert!(
            validate_end(&mislabeled, None).is_none(),
            "648 bytes with a 632 length field refuse"
        );
    }

    /// Modeled-path stamp twin: a present-tail Wrap 648 carrying
    /// `FUNCTION_NONE` (the unstamped BPF shape) refuses wholesale,
    /// losing the completion; with the cookie-derived stamp it
    /// validates. Documents fail-closed and the BPF stamp requirement.
    #[test]
    fn end_length_function_none_wrap_refuses_and_stamped_validates() {
        use crate::FUNCTION_NONE;
        let (mut wrap, descriptor) = tracked_wrap_end_twin();
        let trailer = ok_trailer_twin(LENGTH_KIND_SCELL, 40);
        assert!(
            validate_end(&end_length_bytes_twin(&wrap, &trailer), Some(&descriptor)).is_some(),
            "the stamped Wrap 648 validates (positive control)"
        );
        wrap.payload.base.event.target_function = FUNCTION_NONE;
        assert!(
            validate_end(&end_length_bytes_twin(&wrap, &trailer), Some(&descriptor)).is_none(),
            "the unstamped FUNCTION_NONE Wrap 648 refuses"
        );
    }

    /// Dispatch twins: 648 accepts; the dropped carriers (488/760/600)
    /// and every neighbor stay malformed; the legacy forms
    /// (224/632/472/368/608) are unchanged.
    #[test]
    fn end_length_dispatch_pins_form_lengths() {
        let rows = publish_object_descriptors();
        let record = tracked_absent_end_for_twin("C_Sign");
        let good = ok_trailer_twin(LENGTH_KIND_SCELL, 256);
        let bytes = end_length_bytes_twin(&record, &good);
        assert!(matches!(
            decode_journal_record(&bytes, &rows),
            Some(JournalRecord::End(_))
        ));
        // Dropped carriers and neighbors: malformed, never decoded.
        for len in [488usize, 760, 600, 647, 649, 640, 656] {
            let mut truncated = [0u8; 760];
            let kept = len.min(JOURNAL_END_LENGTH_BYTES);
            truncated[..kept].copy_from_slice(&bytes[..kept]);
            // A resized record keeps a 648 length field, so even the
            // length-prefix alone refuses; fix the field to isolate the
            // dispatch-by-length rule.
            truncated[2..4].copy_from_slice(&(len as u16).to_le_bytes());
            assert!(
                decode_journal_record(&truncated[..len], &rows).is_none(),
                "{len}-byte record stays malformed"
            );
        }
        // Legacy forms still dispatch exactly as before.
        let base = full_end_bytes(&record);
        assert!(matches!(
            decode_journal_record(base, &rows),
            Some(JournalRecord::End(_))
        ));
        // The 648 prefix is not a 632 record: its length field says 648.
        assert!(decode_journal_record(&bytes[..JOURNAL_END_FULL_BYTES], &rows).is_none());
    }

    /// Verdict mapping: OK carries the word under the endpoint's
    /// kind; every other verdict carries status unavailable with a
    /// zero value. The BPF length return builds every trailer through
    /// this mapping, so the producer side matches the validator.
    #[test]
    fn length_trailer_for_verdict_maps_status_and_value() {
        use crate::object_flow::LengthReturnVerdict;
        for kind in [LENGTH_KIND_SCELL, LENGTH_KIND_VSCALAR] {
            let ok = length_trailer_for_verdict(kind, LengthReturnVerdict::Value(256));
            assert_eq!(ok.version, LENGTH_TRAILER_VERSION);
            assert_eq!(ok.kind, kind);
            assert_eq!(ok.status, LENGTH_STATUS_OK);
            assert_eq!(ok.value, 256);
            assert_eq!(ok.reserved, [0; 4]);
            for verdict in [
                LengthReturnVerdict::Unavailable,
                LengthReturnVerdict::StashMismatch,
            ] {
                let unavailable = length_trailer_for_verdict(kind, verdict);
                assert_eq!(unavailable.version, LENGTH_TRAILER_VERSION);
                assert_eq!(unavailable.kind, kind);
                assert_eq!(unavailable.status, LENGTH_STATUS_UNAVAILABLE);
                assert_eq!(unavailable.value, 0);
                assert_eq!(unavailable.reserved, [0; 4]);
            }
        }
    }

    /// The trailer is exactly 16 bytes with pinned offsets; the
    /// END+length form is exactly 648 bytes (632 + 16).
    #[test]
    fn end_length_wire_sizes_are_exact() {
        use core::mem::{align_of, offset_of, size_of};
        assert_eq!(size_of::<LengthTrailer>(), 16);
        assert_eq!(size_of::<JournalEndLength>(), JOURNAL_END_LENGTH_BYTES);
        assert_eq!(JOURNAL_END_LENGTH_BYTES, 648);
        assert_eq!(JOURNAL_END_LENGTH_RING_BYTES, JOURNAL_END_LENGTH_BYTES + 8);
        assert_eq!(offset_of!(LengthTrailer, version), 0);
        assert_eq!(offset_of!(LengthTrailer, kind), 2);
        assert_eq!(offset_of!(LengthTrailer, status), 3);
        assert_eq!(offset_of!(LengthTrailer, reserved), 4);
        assert_eq!(offset_of!(LengthTrailer, value), 8);
        assert_eq!(align_of::<LengthTrailer>(), 8);
        assert_eq!(align_of::<JournalEndLength>(), 8);
        assert_eq!(offset_of!(JournalEndLength, header), 0);
        assert_eq!(offset_of!(JournalEndLength, payload), JOURNAL_COMMON_BYTES);
        assert_eq!(
            offset_of!(JournalEndLength, trailer),
            JOURNAL_COMMON_BYTES + 608
        );
        assert_eq!(
            offset_of!(JournalEndLength, trailer) + size_of::<LengthTrailer>(),
            size_of::<JournalEndLength>()
        );
    }
}
