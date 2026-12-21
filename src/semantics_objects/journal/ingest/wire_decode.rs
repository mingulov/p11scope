//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/ingest.rs

use super::*;

/// Image evidence of an END payload (reconstructed identically for both
/// forms), for taint localization before any key matches.
pub(in crate::semantics_objects::journal) fn end_image(end: &ValidatedJournalEnd) -> (u64, u64) {
    let base = end.payload_base();
    (base.event.image.task_cookie, base.event.image.exec_id)
}

/// One staged BEGIN's entry-invariant identity, read from wire scalars.
pub(in crate::semantics_objects::journal) fn identity_of_begin(
    begin: &ValidatedJournalBegin,
) -> CallIdentity {
    CallIdentity {
        image: (begin.image_cookie(), begin.image_exec()),
        function: begin.descriptor() - 1,
        pid_tgid: begin.pid_tgid(),
        entry_ns: begin.entry_ns(),
        slot: begin.slot(),
        slot_id: begin.slot_id(),
        flags: begin.call_flags(),
        user_type: begin.user_type(),
    }
}

/// One staged open entry's attribution shape: the BEGIN's identity and
/// entry words, plus its staged END's returned words.
pub(in crate::semantics_objects::journal) fn shape_of_entry(entry: &OpenEntry) -> StagedShape {
    StagedShape {
        identity: identity_of_begin(&entry.begin),
        entry: EntryWords::of_begin(&entry.begin),
        end: entry
            .end
            .map(|end| ReturnedWords::of_event(&end.end.payload_base().event)),
    }
}

/// Whether a return value is still pending (provider-deferred): never a
/// completed synchronous return, never a terminal witness.
pub(in crate::semantics_objects::journal) fn is_pending_rv(rv: u64) -> bool {
    pkcs11_types::CkRv(rv) == pkcs11_types::CkRv::PENDING
}

/// The P1 async producer rewrite, shared by END-vs-BEGIN agreement
/// (`returned_fields_agree`) and ordinary-CALL corroboration (both
/// matchers below): an OK `C_AsyncGetID` return may gain ONLY the
/// value-unreadable bit (null output pointer or unreadable id), never
/// clearing it and never beside another capture change. Callers keep the
/// mechanism word exact. Unreachable in production today — async controls
/// are negative-only, never admitted to the open/refused tables — so
/// output-neutral; once tracked, a GetID whose END was lost carries bit 6
/// only on its preserved CALL and corroborates its BEGIN here. Claim
/// attribution checks a claim against its BEGIN through the same rules
/// (`returned_words_agree`), so a tracked OK GetID with a null or
/// unreadable id would name its own BEGIN as well.
pub(in crate::semantics_objects::journal) fn async_get_id_capture_gain(
    descriptor: u32,
    rv: u64,
    before: u32,
    after: u32,
) -> bool {
    let lifecycle = crate::kinds::DESCRIPTORS
        .get(descriptor as usize)
        .map(|semantics| semantics.lifecycle);
    lifecycle == Some(p11scope_ebpf_common::lifecycle::ASYNC_GET_ID)
        && rv == 0
        && (before ^ after) == capture::ASYNC_VALUE_UNREADABLE
        && after & capture::ASYNC_VALUE_UNREADABLE != 0
}

/// Whether one ordinary CALL record corroborates one open BEGIN: the
/// exact retained invocation — same image, same process, exact
/// entry-time agreement plus the entry-invariant call identity —
/// observed strictly after the BEGIN with a completed (non-pending)
/// return value. Entry agreement is exact (`ts - duration`, the return
/// path's own entry reconstruction): a merely later timestamp from
/// another invocation never qualifies. The words the return path may
/// rewrite (session, mechanism, capture) follow the same producer rules
/// as END agreement (`returned_fields_agree`): a lost END's preserved
/// CALL carries the return-read mechanism, the `SESSION_NONE` of a
/// sessionless call or the returned `C_OpenSession` handle, and the OK
/// `C_AsyncGetID` value-unreadable bit.
pub(in crate::semantics_objects::journal) fn ordinary_matches_begin(
    event: &p11scope_ebpf_common::Event,
    ordinal: u64,
    begin: &ValidatedJournalBegin,
    begin_ordinal: u64,
) -> bool {
    ordinal > begin_ordinal
        && event.ts_ns.checked_sub(event.duration_ns) == Some(begin.entry_ns())
        && event.pid_tgid == begin.pid_tgid()
        && event.image.task_cookie == begin.image_cookie()
        && event.image.exec_id == begin.image_exec()
        && event.slot == begin.slot()
        && event.slot_id == begin.slot_id()
        && event.user_type == begin.user_type()
        && event.flags == begin.call_flags()
        && returned_fields_agree(begin, event)
}

/// Whether one ordinary CALL record corroborates one refused BEGIN:
/// the same exact-invocation binding and producer rewrite rules as an
/// open BEGIN.
pub(in crate::semantics_objects::journal) fn ordinary_matches_refused(
    event: &p11scope_ebpf_common::Event,
    ordinal: u64,
    refused: &RefusedBegin,
) -> bool {
    let shape = refused.shape();
    ordinal > refused.cut
        && event.ts_ns.checked_sub(event.duration_ns) == Some(refused.entry_ns)
        && event.pid_tgid == refused.pid_tgid
        && event.image.task_cookie == refused.image.0
        && event.image.exec_id == refused.image.1
        && event.slot == refused.slot
        && event.slot_id == refused.slot_id
        && event.user_type == refused.user_type
        && event.flags == refused.flags
        && returned_words_agree(&shape.entry, &ReturnedWords::of_event(event))
}

// ---------------------------------------------------------------------------
// Production conversion: validated wire to model facts (H9's sealed input)
// ---------------------------------------------------------------------------

pub(in crate::semantics_objects::journal) fn returned_word_fits_layout(
    word: u64,
    layout: u8,
) -> bool {
    use p11scope_ebpf_common::object_wire::{OBJECT_LAYOUT_ILP32, OBJECT_LAYOUT_LP64};
    match layout {
        OBJECT_LAYOUT_LP64 => true,
        OBJECT_LAYOUT_ILP32 => word <= u64::from(u32::MAX),
        _ => false,
    }
}

/// Match the session/mechanism rewrites made by capture_return_facts.
/// Unreadable entry evidence is never an absent session; capture states are
/// enums, and a captured VALUE (including zero or MECH_NONE's numeric value)
/// stays exact. Other capture bits and ingress are unchanged; an OK
/// `C_AsyncGetID` return may gain the value-unreadable bit for a null output
/// pointer or unreadable id, here and in ordinary-CALL corroboration alike
/// (`async_get_id_capture_gain`).
pub(in crate::semantics_objects::journal) fn returned_fields_agree(
    begin: &ValidatedJournalBegin,
    event: &p11scope_ebpf_common::Event,
) -> bool {
    returned_words_agree(
        &EntryWords::of_begin(begin),
        &ReturnedWords::of_event(event),
    )
}

/// The rewrite rules of `returned_fields_agree` over plain words, shared by
/// END agreement, ordinary-CALL corroboration (open and refused BEGINs)
/// and claim attribution: an admission claim carries the same return-time
/// words as the END, so it names its BEGIN under exactly these rules.
pub(in crate::semantics_objects::journal) fn returned_words_agree(
    entry: &EntryWords,
    event: &ReturnedWords,
) -> bool {
    use p11scope_ebpf_common::object_capture::handle_status;
    use p11scope_ebpf_common::{ARG_NONE, MECH_NONE, SESSION_NONE, lifecycle};

    let Some(semantics) = crate::kinds::DESCRIPTORS.get(entry.descriptor as usize) else {
        return false;
    };
    let absent_session = semantics.session_arg == ARG_NONE
        && entry.session_status == handle_status::ABSENT
        && entry.session == 0;
    let session_agrees = event.session == entry.session
        || (absent_session
            && (event.session == SESSION_NONE
                || (semantics.lifecycle == lifecycle::OPEN_SESSION
                    && entry.capture & capture::OUTPUT_MASK == capture::OUTPUT_NON_NULL
                    && matches!(event.rv, 0 | 0x204)
                    && returned_word_fits_layout(event.session, entry.layout))));
    if !session_agrees {
        return false;
    }

    if event.mechanism == entry.mechanism && event.capture == entry.capture {
        return true;
    }
    let before = entry.capture;
    let after = event.capture;
    // Wire-contract rule: an OK `C_AsyncGetID` return may gain ONLY
    // the value-unreadable bit (null output pointer or unreadable
    // id), with the mechanism word unchanged — the shared
    // `async_get_id_capture_gain` predicate, also used by
    // ordinary-CALL corroboration. Every other function, return code
    // or bit change falls through to the strict rule below — in
    // particular the bit never clears and never appears beside
    // another change.
    if event.mechanism == entry.mechanism
        && async_get_id_capture_gain(entry.descriptor, event.rv, before, after)
    {
        return true;
    }
    let entry_state = before & capture::MECHANISM_MASK;
    let return_state = after & capture::MECHANISM_MASK;
    let entry_failed = before & capture::ARG_READ_FAILURE != 0;
    let return_failed = after & capture::ARG_READ_FAILURE != 0;
    if (before ^ after) & !(capture::MECHANISM_MASK | capture::ARG_READ_FAILURE) != 0
        || (entry_failed && !return_failed)
        || semantics.mechanism_arg == ARG_NONE
        || !p11scope_ebpf_common::return_allows_mechanism(event.rv)
    {
        return false;
    }
    if entry_state == capture::MECHANISM_VALUE {
        if event.mechanism != entry.mechanism {
            return false;
        }
    } else if !matches!(
        entry_state,
        capture::MECHANISM_NONE | capture::MECHANISM_UNREADABLE
    ) || entry.mechanism != MECH_NONE
    {
        return false;
    }
    match return_state {
        capture::MECHANISM_VALUE => {
            entry_failed == return_failed
                && returned_word_fits_layout(event.mechanism, entry.layout)
        }
        capture::MECHANISM_UNREADABLE => return_failed && event.mechanism == entry.mechanism,
        _ => false,
    }
}

/// Whether one END agrees with the BEGIN's immutable evidence and the
/// producer's finite scalar return rewrites. Entry time is not repeated
/// (the END carries return time), so the existing lower bound remains;
/// ordinary corroboration retains its exact entry-time reconstruction.
pub(in crate::semantics_objects::journal) fn end_agrees_with_begin(
    begin: &ValidatedJournalBegin,
    end: &ValidatedJournalEnd,
) -> bool {
    let base = end.payload_base();
    let tail = end.payload_tail();
    let event = &base.event;
    if event.image.task_cookie != begin.image_cookie()
        || event.image.exec_id != begin.image_exec()
        || event.pid_tgid != begin.pid_tgid()
        || event.slot != begin.slot()
        || !returned_fields_agree(begin, event)
        || event.slot_id != begin.slot_id()
        || event.flags != begin.call_flags()
        || event.user_type != begin.user_type()
        || event.ts_ns < begin.entry_ns()
    {
        return false;
    }
    if base.continuity.entry_ip != begin.entry_ip() {
        return false;
    }
    if !stamp_agrees(&base.continuity.entry_stamp, &begin.entry_stamp()) {
        return false;
    }
    if end.tail_absent() {
        if tail.iter().any(|byte| *byte != 0) {
            return false;
        }
        // Absent tails ride only the no-row path: the BEGIN descriptor
        // names a known non-object function.
        let function = begin.descriptor() - 1;
        if pkcs11_module::function_name(function as usize).is_none()
            || p11scope_ebpf_common::object_policy::object_descriptor(function).is_some()
        {
            return false;
        }
        return true;
    }
    if tail_u32(&tail, 4) != begin.descriptor() || tail[12] != begin.layout() {
        return false;
    }
    for index in 0..2 {
        if tail_u64(&tail, 16 + 8 * index) != begin.input_word(index)
            || tail[112 + index] != begin.input_status(index)
        {
            return false;
        }
    }
    for pair in 0..2 {
        let kept = begin.requested_pair(pair);
        if tail[128 + 36 * pair..128 + 36 * (pair + 1)] != kept {
            return false;
        }
    }
    true
}

pub(in crate::semantics_objects::journal) fn stamp_agrees(
    stamp: &p11scope_ebpf_common::InstanceStamp,
    bytes: &[u8; 16],
) -> bool {
    u32::from_le_bytes(bytes[0..4].try_into().expect("stamp epoch")) == stamp.epoch
        && u32::from_le_bytes(bytes[4..8].try_into().expect("stamp global")) == stamp.global
        && u32::from_le_bytes(bytes[8..12].try_into().expect("stamp fault")) == stamp.fault
        && u16::from_le_bytes(bytes[12..14].try_into().expect("stamp slot"))
            == stamp.file_slot_plus1
        && u16::from_le_bytes(bytes[14..16].try_into().expect("stamp flags")) == stamp.flags
}

pub(in crate::semantics_objects::journal) fn tail_u32(tail: &[u8; 240], offset: usize) -> u32 {
    u32::from_le_bytes([
        tail[offset],
        tail[offset + 1],
        tail[offset + 2],
        tail[offset + 3],
    ])
}

/// A descriptor-bearing END's carried function ordinal, or None when the
/// tail is absent (no object row, nothing checkable). The descriptor word
/// is `function + 1`; a zero word (invalid for a validated present tail)
/// maps to `u32::MAX` so it never matches a retained valid function.
pub(in crate::semantics_objects::journal) fn end_tail_function(
    end: &ValidatedJournalEnd,
) -> Option<u32> {
    if end.tail_absent() {
        return None;
    }
    let descriptor = tail_u32(&end.payload_tail(), 4);
    Some(descriptor.wrapping_sub(1))
}

/// One validated handle word plus its H7 status to a model handle input:
/// absent stays absent, a value carries its nonzero word, and every other
/// finite status (unreadable, invalid, alias, duplicate, unavailable,
/// suppressed, changed) is explicitly unreadable, never a zero handle.
pub(in crate::semantics_objects::journal) fn handle_input<T>(
    status: u8,
    word: u64,
    make: impl Fn(u64) -> Option<T>,
) -> HandleInput<T> {
    match status {
        0 => HandleInput::Absent,
        1 => make(word).map_or(HandleInput::Unreadable, HandleInput::Value),
        _ => HandleInput::Unreadable,
    }
}

/// One validated result slot to a model result: absent and never-authorized
/// (protocol-unavailable, suppressed) stay uncaptured; a value carries its
/// nonzero handle; every other finite status is explicitly unreadable.
pub(in crate::semantics_objects::journal) fn result_slot(status: u8, word: u64) -> ResultSlot {
    match status {
        0 | 7 | 8 => ResultSlot::NotCaptured,
        1 => {
            super::super::ObjectHandle::new(word).map_or(ResultSlot::Unreadable, ResultSlot::Handle)
        }
        _ => ResultSlot::Unreadable,
    }
}

/// Captured mechanism evidence from a finite capture word plus its
/// mechanism word. The capture bits select the variant; only VALUE reads
/// the word.
pub(in crate::semantics_objects::journal) fn mechanism_evidence(
    capture_word: u32,
    mechanism: u64,
) -> MechanismEvidence {
    match capture_word & capture::MECHANISM_MASK {
        x if x == capture::MECHANISM_NONE => MechanismEvidence::NotCaptured,
        x if x == capture::MECHANISM_NULL => MechanismEvidence::Null,
        x if x == capture::MECHANISM_UNREADABLE => MechanismEvidence::Unreadable,
        _ => MechanismEvidence::Value(mechanism),
    }
}

/// One validated 36-byte attribute list to model requested facts: absent
/// (all zero) and uninspected lists carry no facts; an inspected list maps
/// each cell within its inspected count. The wire TRUNCATED bit (a
/// template beyond eight slots) rides beside the retained first eight
/// cells (controller KEYMETA-T1 rulings 2026-11-16, ruling 2); the
/// validator already pins the honest shape (bit set only at eight
/// inspected cells). The wire HEADER_READ_FAILURE and INVALID_SPAN
/// bits ride beside them the same way (fix round 4): a partly-read
/// template still promotes its observed cells, and its unseen fields
/// name the partly-read reason.
pub(in crate::semantics_objects::journal) fn attribute_list(
    list: &[u8; 36],
) -> Option<AttributeList> {
    if list.iter().all(|byte| *byte == 0) {
        return None;
    }
    if list[33] & p11scope_ebpf_common::object_wire::OBJECT_ATTR_LIST_UNINSPECTED != 0 {
        return None;
    }
    let inspected = usize::from(list[32]);
    let mut observations = Vec::new();
    for cell in list.as_chunks::<4>().0.iter().take(inspected.min(8)) {
        observations.push(attribute_cell(
            cell[0],
            cell[1],
            u16::from_le_bytes([cell[2], cell[3]]),
        ));
    }
    let truncated = list[33] & p11scope_ebpf_common::object_capture::attr_list_flag::TRUNCATED != 0;
    let partly_read = list[33]
        & (p11scope_ebpf_common::object_capture::attr_list_flag::HEADER_READ_FAILURE
            | p11scope_ebpf_common::object_capture::attr_list_flag::INVALID_SPAN)
        != 0;
    Some(AttributeList::with_flags(
        &observations,
        truncated,
        partly_read,
    ))
}

/// One validated attribute cell to a model observation. Values re-check
/// full-width membership (scalars) or exact curve identity (EC params);
/// anything unclassifiable is unsupported, never invented. Unknown
/// selectors retain nothing.
pub(in crate::semantics_objects::journal) fn attribute_cell(
    kind: u8,
    status: u8,
    value: u16,
) -> AttrObservation {
    use p11scope_ebpf_common::object_policy::classify_attribute_scalar;
    let kind = match kind {
        1 => Some(SafeAttributeKind::Class),
        2 => Some(SafeAttributeKind::KeyType),
        3 => Some(SafeAttributeKind::Token),
        4 => Some(SafeAttributeKind::ValueLen),
        5 => Some(SafeAttributeKind::ModulusBits),
        6 => Some(SafeAttributeKind::EcParams),
        // F16 (7.05 PQC): the parameter-set scalar re-checks
        // full-width membership below like every scalar kind.
        7 => Some(SafeAttributeKind::ParameterSet),
        _ => None,
    };
    let (status, value) = match status {
        1 => {
            let value = match kind {
                Some(SafeAttributeKind::EcParams) => match value {
                    1 => Some(FieldValue::Curve(
                        p11scope_ebpf_common::object_policy::SafeCurve::Secp256r1,
                    )),
                    2 => Some(FieldValue::Curve(
                        p11scope_ebpf_common::object_policy::SafeCurve::Secp384r1,
                    )),
                    3 => Some(FieldValue::Curve(
                        p11scope_ebpf_common::object_policy::SafeCurve::Secp521r1,
                    )),
                    // R2 new-site: Montgomery/Edwards curve codes.
                    4 => Some(FieldValue::Curve(
                        p11scope_ebpf_common::object_policy::SafeCurve::X25519,
                    )),
                    5 => Some(FieldValue::Curve(
                        p11scope_ebpf_common::object_policy::SafeCurve::X448,
                    )),
                    6 => Some(FieldValue::Curve(
                        p11scope_ebpf_common::object_policy::SafeCurve::Ed25519,
                    )),
                    7 => Some(FieldValue::Curve(
                        p11scope_ebpf_common::object_policy::SafeCurve::Ed448,
                    )),
                    _ => None,
                },
                Some(kind) => {
                    classify_attribute_scalar(kind, u64::from(value)).map(FieldValue::Scalar)
                }
                None => None,
            };
            match value {
                Some(value) => (QueryStatus::Established, Some(value)),
                None => (QueryStatus::Unsupported, None),
            }
        }
        2 => (QueryStatus::Unsupported, None),
        3 | 5 => (QueryStatus::Unavailable, None),
        4 => (QueryStatus::SizeOnly, None),
        6..=9 => (QueryStatus::Malformed, None),
        10 => (QueryStatus::Unavailable, None),
        _ => (QueryStatus::NotQueried, None),
    };
    AttrObservation::classified(kind, status, value)
}

/// One staged BEGIN to its sealed origin fact. Scope stays unknown: the
/// wire carries no slot/token-epoch proof, and unknown widens
/// conservatively rather than joining across a token reset.
pub(in crate::semantics_objects::journal) fn origin_of(
    domain: ObjectDomain,
    begin_ordinal: u64,
    ticket: JournalTicket,
    begin: &ValidatedJournalBegin,
) -> OriginFact {
    OriginFact {
        domain,
        cut: RefCut::sealed(ConsumptionOrdinal(begin_ordinal)),
        key: CallKey::sealed(ticket),
        entry_ns: begin.entry_ns(),
        function: begin.descriptor() - 1,
        session: handle_input(
            begin.session_status(),
            begin.session_word(),
            SessionHandle::new,
        ),
        inputs: [
            handle_input(
                begin.input_status(0),
                begin.input_word(0),
                super::super::ObjectHandle::new,
            ),
            handle_input(
                begin.input_status(1),
                begin.input_word(1),
                super::super::ObjectHandle::new,
            ),
        ],
        requested: [
            attribute_list(&begin.requested_pair(0)),
            attribute_list(&begin.requested_pair(1)),
        ],
        entry_mechanism: mechanism_evidence(begin.capture(), begin.entry_mechanism()),
        scope: super::super::SlotScope::Unknown,
        entry_output: output_evidence(begin.capture()),
        thread: begin.pid_tgid(),
    }
}

/// Finite S1 output-pointer decision from a capture word: only VALUE
/// reads words elsewhere, and this class never does. Mirrors
/// [`mechanism_evidence`] for the OUTPUT bits.
pub(in crate::semantics_objects::journal) fn output_evidence(
    capture_word: u32,
) -> super::super::OutputEvidence {
    match capture_word & capture::OUTPUT_MASK {
        x if x == capture::OUTPUT_NONE => super::super::OutputEvidence::NotCaptured,
        x if x == capture::OUTPUT_NULL => super::super::OutputEvidence::Null,
        x if x == capture::OUTPUT_UNREADABLE => super::super::OutputEvidence::Unreadable,
        _ => super::super::OutputEvidence::NonNull,
    }
}

/// One staged BEGIN to its H9 correlation fingerprint: the sealed
/// session and mechanism class, mirroring [`origin_of`] exactly.
pub(in crate::semantics_objects::journal) fn sealed_fingerprint(
    begin: &ValidatedJournalBegin,
) -> (
    super::super::HandleInput<super::super::SessionHandle>,
    super::super::state::MechClass,
) {
    (
        handle_input(
            begin.session_status(),
            begin.session_word(),
            super::super::SessionHandle::new,
        ),
        super::super::state::MechClass::of(mechanism_evidence(
            begin.capture(),
            begin.entry_mechanism(),
        )),
    )
}

/// One staged END to its sealed completion fact. A successful
/// `C_OpenSession` END carries the handle the return read from the
/// application's output cell (allowlist v1; the BEGIN/END agreement admits
/// that rewrite only on an OK or pending return with a non-null output);
/// see [`session_output_of`]. Everything else reports no session output.
/// The settled length outcome for one staged END (keymeta §9): the
/// validated trailer's value, or unavailable when BPF refused the
/// shape (refused shapes retain zero). Base-form ENDs carry nothing.
pub(in crate::semantics_objects::journal) fn sealed_length(
    end: Option<StagedEnd>,
) -> Option<crate::keymeta::LengthOutcome> {
    use crate::keymeta::LengthOutcome;
    let trailer = end?.end.length_trailer()?;
    if trailer.status == p11scope_ebpf_common::evidence_table::LENGTH_STATUS_OK {
        Some(LengthOutcome::Value(trailer.value))
    } else {
        Some(LengthOutcome::Unavailable)
    }
}

pub(in crate::semantics_objects::journal) fn completed_of(
    end_ordinal: u64,
    function: u32,
    end: &ValidatedJournalEnd,
) -> CompletedFact {
    let base = end.payload_base();
    let tail = end.payload_tail();
    let event = &base.event;
    let action = tail[13];
    let results = if end.tail_absent() {
        [ResultSlot::NotCaptured, ResultSlot::NotCaptured]
    } else {
        [
            result_slot(tail[114], tail_u64(&tail, 32)),
            result_slot(tail[115], tail_u64(&tail, 40)),
        ]
    };
    CompletedFact {
        cut: RefCut::sealed(ConsumptionOrdinal(end_ordinal)),
        end_ns: event.ts_ns,
        rv: event.rv,
        return_mechanism: mechanism_evidence(event.capture, event.mechanism),
        results,
        session_out: session_output_of(function, event),
        found: find_of(action, &tail, end.tail_absent()),
        attributes: attributes_of(action, &tail, end.tail_absent()),
        thread: event.pid_tgid,
    }
}

pub(in crate::semantics_objects::journal) fn tail_u64(tail: &[u8; 240], offset: usize) -> u64 {
    u64::from_le_bytes([
        tail[offset],
        tail[offset + 1],
        tail[offset + 2],
        tail[offset + 3],
        tail[offset + 4],
        tail[offset + 5],
        tail[offset + 6],
        tail[offset + 7],
    ])
}

/// The session output of one sealed END, by the same rule S1 applies to
/// the same return event: a `CKR_OK` `C_OpenSession` whose return read
/// produced a word (not `SESSION_NONE`, the unread or failed-read value)
/// names its new session. Any other `C_OpenSession` outcome stays
/// honestly unreadable rather than absent; other calls have no output.
pub(in crate::semantics_objects::journal) fn session_output_of(
    function: u32,
    event: &p11scope_ebpf_common::Event,
) -> HandleInput<SessionHandle> {
    if Some(function) != crate::kinds::function_id("C_OpenSession") {
        return HandleInput::Absent;
    }
    if event.rv == pkcs11_types::CkRv::OK.0
        && event.session != p11scope_ebpf_common::SESSION_NONE
        && let Some(handle) = SessionHandle::new(event.session)
    {
        HandleInput::Value(handle)
    } else {
        HandleInput::Unreadable
    }
}

/// The Find section to a model find result: only a validated Find section
/// with all-value cells establishes handles; anything else is explicitly
/// unknown, never a partial guess.
pub(in crate::semantics_objects::journal) fn find_of(
    action: u8,
    tail: &[u8; 240],
    absent: bool,
) -> FindResult {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_FIND;
    if absent || action != OBJECT_ACTION_FIND || tail[126] == 0 {
        if absent || action != OBJECT_ACTION_FIND {
            return FindResult::NotCaptured;
        }
        return FindResult::Unreadable;
    }
    let len = usize::from(tail[124]);
    let mut handles = Vec::new();
    for index in 0..len {
        if tail[116 + index] != 1 {
            return FindResult::Unreadable;
        }
        let Some(handle) = super::super::ObjectHandle::new(tail_u64(tail, 48 + 8 * index)) else {
            return FindResult::Unreadable;
        };
        handles.push(handle);
    }
    let mut found = FindResult::handles(&handles);
    if tail[125] & 1 != 0 {
        found = match found {
            FindResult::Handles { handles, .. } => FindResult::Handles {
                handles,
                truncated: true,
            },
            other => other,
        };
    }
    found
}

/// The Get result list to model established facts; only Get populates it.
pub(in crate::semantics_objects::journal) fn attributes_of(
    action: u8,
    tail: &[u8; 240],
    absent: bool,
) -> Option<AttributeList> {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_GET;
    if absent || action != OBJECT_ACTION_GET {
        return None;
    }
    let mut list = [0u8; 36];
    list.copy_from_slice(&tail[200..236]);
    attribute_list(&list)
}
