//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/events.rs

use super::*;

pub(super) fn decode_exact<T: aya::Pod>(bytes: &[u8]) -> Option<T> {
    if bytes.len() != size_of::<T>() {
        return None;
    }
    // SAFETY: the exact length was checked and all shared transport types are
    // repr(C) Pod values. Ring records need not satisfy T's alignment.
    Some(unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) })
}

/// Decodes one ring-buffer record into its `Event`, or `None` if its length
/// differs from `size_of::<EventRecord>()` or its root affiliation is invalid.
/// The record's private continuity tail is dropped here: renderers and
/// reducers only ever receive the bare `Event`.
pub fn decode(bytes: &[u8]) -> Option<Event> {
    decode_record(bytes).map(|record| record.event)
}

/// The whole `EVENTS` record, private continuity included (Task 3 Stage A).
/// Only the load-instance router may consume the continuity.
pub(crate) fn decode_record(bytes: &[u8]) -> Option<EventRecord> {
    let record: EventRecord = decode_exact(bytes)?;
    (record.event.root_affiliation <= 1).then_some(record)
}

pub(crate) fn decode_discovery(bytes: &[u8]) -> Option<DiscoveryRecord> {
    let record = decode_exact(bytes)?;
    valid_discovery_record(&record).then_some(record)
}

/// One decoded EVENTS record with its optional validated object tail.
/// Slice D wires this envelope through the H3 drain, collection, pending
/// queue and routed call on the attested allowlisted lane only. Like the
/// base record it wraps, it is a plain validated value; move-only
/// discipline lives one level up in the owned routed call and evidence.
#[derive(Clone, Copy)]
pub(crate) struct DecodedEventRecord {
    pub(crate) base: EventRecord,
    pub(crate) object: Option<ValidatedObjectCall>,
    /// Resource-only lineage from the same original journal END. Ordinary
    /// decoding never constructs it, and routing grants it no authority.
    pub(crate) joint_resource:
        Option<crate::semantics_objects::journal::joint_driver::JointResourceOrigin>,
}

impl DecodedEventRecord {
    /// Compare the complete constructor-decoded payload, private continuity
    /// and object tail without allocating a wire copy or reading padding.
    /// Resource lineage is checked separately by the original owner.
    pub(crate) fn same_decoded_payload(&self, other: &Self) -> bool {
        let a = &self.base.event;
        let b = &other.base.event;
        (
            a.ts_ns,
            a.duration_ns,
            a.pid_tgid,
            a.cgroup_id,
            a.session,
            a.slot_id,
            a.mechanism,
            a.flags,
            a.rv,
            a.p0,
            a.p1,
            a.p2,
        ) == (
            b.ts_ns,
            b.duration_ns,
            b.pid_tgid,
            b.cgroup_id,
            b.session,
            b.slot_id,
            b.mechanism,
            b.flags,
            b.rv,
            b.p0,
            b.p1,
            b.p2,
        ) && (
            a.async_value,
            a.slot,
            a.target_function,
            a.user_type,
            a.shape,
            a.capture,
            a.event_type,
            a.image,
            a.child_image,
            a.root_affiliation,
        ) == (
            b.async_value,
            b.slot,
            b.target_function,
            b.user_type,
            b.shape,
            b.capture,
            b.event_type,
            b.image,
            b.child_image,
            b.root_affiliation,
        ) && (
            a.attr_count,
            a.attr_total,
            a.attr_bools,
            a.attr_bools_seen,
            a.attr_count1,
            a.attr_total1,
            a.attr_bools1,
            a.attr_bools_seen1,
        ) == (
            b.attr_count,
            b.attr_total,
            b.attr_bools,
            b.attr_bools_seen,
            b.attr_count1,
            b.attr_total1,
            b.attr_bools1,
            b.attr_bools_seen1,
        ) && a.attr_types == b.attr_types
            && a.attr_types1 == b.attr_types1
            && self.base.continuity.entry_ip == other.base.continuity.entry_ip
            && self.base.continuity.entry_stamp == other.base.continuity.entry_stamp
            && self.base.continuity.return_stamp == other.base.continuity.return_stamp
            && self.object.as_ref().map(|object| object.tail_bytes())
                == other.object.as_ref().map(|object| object.tail_bytes())
    }
}

/// Decode the exact 368/608-byte forms atomically; the extended form is
/// CALL-only and returns the validated tail intact. The prefix alone
/// never validates: a malformed tail refuses the whole record even when
/// its Event prefix looks valid. Bare `decode_record` stays 368-only.
pub(crate) fn decode_object_record(
    bytes: &[u8],
    descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
) -> Option<DecodedEventRecord> {
    if bytes.len() == size_of::<EventRecord>() {
        return decode_record(bytes).map(|base| DecodedEventRecord {
            base,
            object: None,
            joint_resource: None,
        });
    }
    if bytes.len() != size_of::<EventRecord>() + OBJECT_TAIL_BYTES {
        return None;
    }
    let base = decode_record(&bytes[..size_of::<EventRecord>()])?;
    if base.event.event_type != event_type::CALL {
        return None;
    }
    let index = u32::from_le_bytes(bytes[372..376].try_into().ok()?);
    if index == 0 || index >= MAX_DESCRIPTORS {
        return None;
    }
    let object = ValidatedObjectCall::validate(
        &bytes[size_of::<EventRecord>()..],
        &descriptors[index as usize],
    )?;
    Some(DecodedEventRecord {
        base,
        object: Some(object),
        joint_resource: None,
    })
}

pub(super) type ObjectTransportRows = Arc<[ObjectDescriptorWire; MAX_DESCRIPTORS as usize]>;

/// Ordinary consumers receive the base only after the entire producer record
/// validates. Transport rows authorize its wire form, never semantic admission.
pub(super) fn decode_transport_record(
    bytes: &[u8],
    descriptors: Option<&[ObjectDescriptorWire; MAX_DESCRIPTORS as usize]>,
) -> Option<EventRecord> {
    match descriptors {
        Some(rows) => decode_object_record(bytes, rows).map(|record| record.base),
        None => decode_record(bytes),
    }
}

/// Reconstruct the exact completed payload already validated inside one END.
/// This is plain transport decoding, not routing/admission authority. An absent
/// object tail keeps the existing base-only semantics; full and compact ENDs
/// validate their reconstructed tail against the same frozen descriptor rows.
pub(crate) fn project_journal_end_payload(
    end: &ValidatedJournalEnd,
    descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
) -> Option<DecodedEventRecord> {
    let payload = end.payload_bytes();
    if end.tail_absent() {
        decode_record(&payload[..size_of::<EventRecord>()]).map(|base| DecodedEventRecord {
            base,
            object: None,
            joint_resource: None,
        })
    } else {
        decode_object_record(&payload, descriptors)
    }
}
