//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: tests/native_journal_roots.rs

use super::root_writers;

#[test]
fn frozen_class_context_never_promotes_unknown_and_preserves_target_abi() {
    use p11scope_ebpf_common::{LinuxLayout, MAX_DESCRIPTORS};
    for (layout, code) in [(LinuxLayout::Lp64, 1), (LinuxLayout::Ilp32, 2)] {
        for (configured, normalized) in [(1, 0), (2, 1), (3, 2)] {
            let context = root_writers::entry_context(21, configured, layout).unwrap();
            assert_eq!(context.descriptor, 21);
            assert_eq!(context.class_bits, normalized);
            assert_eq!(context.layout, code);
            assert_eq!(context.reserved, 0);
        }
        for unknown in [0, 4, u32::MAX] {
            assert!(root_writers::entry_context(21, unknown, layout).is_none());
        }
        for descriptor in [0, MAX_DESCRIPTORS, u32::MAX] {
            assert!(root_writers::entry_context(descriptor, 2, layout).is_none());
        }
    }
}

#[test]
fn begin_decision_calls_every_valid_context_and_gaps_the_rest() {
    use p11scope_ebpf_common::{LinuxLayout, MAX_DESCRIPTORS};
    use root_writers::BeginDecision;
    for (layout, code) in [(LinuxLayout::Lp64, 1), (LinuxLayout::Ilp32, 2)] {
        for (configured, normalized) in [(1, 0), (2, 1), (3, 2)] {
            let BeginDecision::Call(context) = root_writers::begin_decision(21, configured, layout)
            else {
                panic!("configured {configured} must decide Call");
            };
            assert_eq!(context.descriptor, 21);
            assert_eq!(context.class_bits, normalized);
            assert_eq!(context.layout, code);
            assert_eq!(context.reserved, 0);
        }
        for unknown in [0, 4, u32::MAX] {
            assert!(matches!(
                root_writers::begin_decision(21, unknown, layout),
                BeginDecision::Gap
            ));
        }
        for descriptor in [0, MAX_DESCRIPTORS, u32::MAX] {
            assert!(matches!(
                root_writers::begin_decision(descriptor, 2, layout),
                BeginDecision::Gap
            ));
        }
    }
}

/// In-place downgrade (A′): the shared BEGIN custody decision. A
/// switched slot skips silently only for a proved-irrelevant class;
/// an affecting (or unknown) class marks its history honestly
/// incomplete with a scope gap but no semantic-capture-failure
/// count. An unswitched call keeps today's decision, including the
/// Gap (with evidence) for a planned descriptor 0 — and a set bit
/// with descriptor 0 (a planned slot over a stale switch) keeps the
/// same Gap, since only a downgraded cookie descriptor narrows.
#[test]
fn begin_action_narrows_only_switched_slots() {
    use p11scope_ebpf_common::LinuxLayout;
    use root_writers::{BeginAction, BeginDecision};
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        assert_eq!(
            root_writers::begin_action(true, 21, 1, layout),
            BeginAction::Skip,
            "a switched proved-irrelevant call skips silently"
        );
        assert_eq!(
            root_writers::begin_action(true, 0, 1, layout),
            BeginAction::Gap { evidence: true },
            "a planned descriptor 0 keeps its Gap even with the bit set"
        );
        for configured in [0, 2, 3, 4, u32::MAX] {
            assert_eq!(
                root_writers::begin_action(true, 21, configured, layout),
                BeginAction::Gap { evidence: false },
                "a switched affecting call gaps without evidence (class {configured})"
            );
        }
        for (configured, normalized) in [(1, 0), (2, 1), (3, 2)] {
            let BeginAction::Call(context) =
                root_writers::begin_action(false, 21, configured, layout)
            else {
                panic!("unswitched configured {configured} must decide Call");
            };
            assert_eq!(context.descriptor, 21);
            assert_eq!(context.class_bits, normalized);
        }
        for (descriptor, configured) in [(0, 1), (0, 2), (21, 0), (21, 4), (u32::MAX, 2)] {
            assert_eq!(
                root_writers::begin_action(false, descriptor, configured, layout),
                BeginAction::Gap { evidence: true },
                "unswitched descriptor {descriptor} class {configured} keeps Gap with evidence"
            );
        }
        // The unswitched arm is exactly the frozen decision: Call maps
        // to Call, Gap maps to Gap with evidence.
        for descriptor in [0, 1, 21] {
            for configured in [0, 1, 2, 3, 4] {
                match root_writers::begin_decision(descriptor, configured, layout) {
                    BeginDecision::Call(expected) => assert_eq!(
                        root_writers::begin_action(false, descriptor, configured, layout),
                        BeginAction::Call(expected),
                    ),
                    BeginDecision::Gap => assert_eq!(
                        root_writers::begin_action(false, descriptor, configured, layout),
                        BeginAction::Gap { evidence: true },
                    ),
                }
            }
        }
    }
}

#[test]
fn completion_reason_names_result_lost_only_on_unjournaled() {
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_END_TAIL_ABSENT, JOURNAL_END_UNJOURNALED, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
    };
    for (flags, expected) in [
        (0, 0),
        (u32::from(JOURNAL_END_TAIL_ABSENT), 0),
        (
            u32::from(JOURNAL_END_UNJOURNALED),
            JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
        ),
        (
            u32::from(JOURNAL_END_TAIL_ABSENT | JOURNAL_END_UNJOURNALED),
            JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
        ),
    ] {
        let words = root_writers::ReturnWords {
            flags,
            ..root_writers::ReturnWords::default()
        };
        assert_eq!(root_writers::completion_reason(&words), expected);
    }
}

#[test]
fn end_header_and_absent_tail_initialize_every_byte_in_poisoned_storage() {
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_END_FULL_BYTES, JOURNAL_END_TAIL_ABSENT, JOURNAL_END_UNJOURNALED, JOURNAL_KIND_END,
        JOURNAL_VERSION, JournalEndFull,
    };
    for absent in [false, true] {
        for tracked in [false, true] {
            let mut storage = std::mem::MaybeUninit::<JournalEndFull>::uninit();
            unsafe {
                storage
                    .as_mut_ptr()
                    .cast::<u8>()
                    .write_bytes(0xa5, JOURNAL_END_FULL_BYTES)
            };
            let words = root_writers::ReturnWords {
                thread: if tracked { 41 } else { 0 },
                sequence: if tracked { 7 } else { 0 },
                flags: if tracked {
                    0
                } else {
                    u32::from(JOURNAL_END_UNJOURNALED)
                },
                pad: 0,
            };
            unsafe { root_writers::initialize_end(storage.as_mut_ptr(), &words, absent) };
            let bytes = unsafe {
                std::slice::from_raw_parts(storage.as_ptr().cast::<u8>(), JOURNAL_END_FULL_BYTES)
            };
            let mut expected = [0u8; 24];
            expected[..2].copy_from_slice(&JOURNAL_VERSION.to_ne_bytes());
            expected[2..4].copy_from_slice(&(JOURNAL_END_FULL_BYTES as u16).to_ne_bytes());
            expected[4] = JOURNAL_KIND_END;
            expected[5] = words.flags as u8 | if absent { JOURNAL_END_TAIL_ABSENT } else { 0 };
            expected[8..16].copy_from_slice(&words.thread.to_ne_bytes());
            expected[16..24].copy_from_slice(&words.sequence.to_ne_bytes());
            assert_eq!(&bytes[..24], &expected);
            assert!(bytes[24..392].iter().all(|byte| *byte == 0xa5));
            assert!(
                bytes[392..]
                    .iter()
                    .all(|byte| *byte == if absent { 0 } else { 0xa5 })
            );
        }
    }
}

#[test]
fn end_length_header_trailer_and_absent_tail_initialize_in_poisoned_storage() {
    use p11scope_ebpf_common::evidence_table::{
        LENGTH_KIND_SCELL, LENGTH_STATUS_OK, LENGTH_TRAILER_VERSION,
    };
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_END_FULL_BYTES, JOURNAL_END_LENGTH_BYTES, JOURNAL_END_TAIL_ABSENT,
        JOURNAL_END_UNJOURNALED, JOURNAL_KIND_END, JOURNAL_VERSION, JournalEndLength,
        LengthTrailer,
    };
    // v0.8.0 keymeta Task 2: the 648-byte writer shares the header and
    // absent-tail rules with the 632-byte writer, corrects the length
    // field, and stores the carried trailer verbatim.
    for absent in [false, true] {
        for tracked in [false, true] {
            let mut storage = std::mem::MaybeUninit::<JournalEndLength>::uninit();
            unsafe {
                storage
                    .as_mut_ptr()
                    .cast::<u8>()
                    .write_bytes(0xa5, JOURNAL_END_LENGTH_BYTES)
            };
            let words = root_writers::ReturnWords {
                thread: if tracked { 41 } else { 0 },
                sequence: if tracked { 7 } else { 0 },
                flags: if tracked {
                    0
                } else {
                    u32::from(JOURNAL_END_UNJOURNALED)
                },
                pad: 0,
            };
            let trailer = LengthTrailer {
                version: LENGTH_TRAILER_VERSION,
                kind: LENGTH_KIND_SCELL,
                status: LENGTH_STATUS_OK,
                reserved: [0; 4],
                value: 256,
            };
            let wrote = unsafe {
                root_writers::initialize_end_length(storage.as_mut_ptr(), &words, absent, &trailer)
            };
            assert!(wrote);
            let bytes = unsafe {
                std::slice::from_raw_parts(storage.as_ptr().cast::<u8>(), JOURNAL_END_LENGTH_BYTES)
            };
            let mut expected = [0u8; 24];
            expected[..2].copy_from_slice(&JOURNAL_VERSION.to_ne_bytes());
            expected[2..4].copy_from_slice(&(JOURNAL_END_LENGTH_BYTES as u16).to_ne_bytes());
            expected[4] = JOURNAL_KIND_END;
            expected[5] = words.flags as u8 | if absent { JOURNAL_END_TAIL_ABSENT } else { 0 };
            expected[8..16].copy_from_slice(&words.thread.to_ne_bytes());
            expected[16..24].copy_from_slice(&words.sequence.to_ne_bytes());
            assert_eq!(&bytes[..24], &expected);
            assert!(bytes[24..392].iter().all(|byte| *byte == 0xa5));
            assert!(
                bytes[392..JOURNAL_END_FULL_BYTES]
                    .iter()
                    .all(|byte| *byte == if absent { 0 } else { 0xa5 })
            );
            let mut expected_trailer = [0u8; 16];
            expected_trailer[..2].copy_from_slice(&LENGTH_TRAILER_VERSION.to_ne_bytes());
            expected_trailer[2] = LENGTH_KIND_SCELL;
            expected_trailer[3] = LENGTH_STATUS_OK;
            expected_trailer[8..16].copy_from_slice(&256u64.to_ne_bytes());
            assert_eq!(&bytes[JOURNAL_END_FULL_BYTES..], &expected_trailer);
        }
    }
    // A refused flag conversion writes no byte (the reservation stays
    // poisoned) and reports false.
    let mut storage = std::mem::MaybeUninit::<JournalEndLength>::uninit();
    unsafe {
        storage
            .as_mut_ptr()
            .cast::<u8>()
            .write_bytes(0xa5, JOURNAL_END_LENGTH_BYTES)
    };
    let words = root_writers::ReturnWords {
        thread: 41,
        sequence: 7,
        flags: 0x100,
        pad: 0,
    };
    let trailer = LengthTrailer {
        version: LENGTH_TRAILER_VERSION,
        kind: LENGTH_KIND_SCELL,
        status: LENGTH_STATUS_OK,
        reserved: [0; 4],
        value: 256,
    };
    let wrote = unsafe {
        root_writers::initialize_end_length(storage.as_mut_ptr(), &words, false, &trailer)
    };
    assert!(!wrote);
    let bytes = unsafe {
        std::slice::from_raw_parts(storage.as_ptr().cast::<u8>(), JOURNAL_END_LENGTH_BYTES)
    };
    assert!(bytes.iter().all(|byte| *byte == 0xa5));
}

#[test]
fn routing_words_are_sampled_once_and_stored_before_the_next_sampler() {
    use p11scope_ebpf_common::Event;
    use root_writers::RoutingWord;
    let mut storage = std::mem::MaybeUninit::<Event>::uninit();
    let raw = storage.as_mut_ptr();
    unsafe {
        raw.cast::<u8>()
            .write_bytes(0xa5, std::mem::size_of::<Event>())
    };
    let mut order = Vec::new();
    unsafe {
        root_writers::fill_routing(raw, |word| {
            order.push(word);
            match word {
                RoutingWord::PidTgid => 11,
                RoutingWord::Cgroup => {
                    assert_eq!((*raw).pid_tgid, 11);
                    22
                }
                RoutingWord::RootAffiliation => {
                    assert_eq!((*raw).pid_tgid, 11);
                    assert_eq!((*raw).cgroup_id, 22);
                    1
                }
            }
        });
    }
    assert_eq!(
        order,
        [
            RoutingWord::PidTgid,
            RoutingWord::Cgroup,
            RoutingWord::RootAffiliation
        ]
    );
    let bytes =
        unsafe { std::slice::from_raw_parts(raw.cast::<u8>(), std::mem::size_of::<Event>()) };
    let mut expected = vec![0xa5; std::mem::size_of::<Event>()];
    for (offset, value) in [
        (std::mem::offset_of!(Event, pid_tgid), 11u64),
        (std::mem::offset_of!(Event, cgroup_id), 22),
        (std::mem::offset_of!(Event, root_affiliation), 1),
    ] {
        expected[offset..offset + 8].copy_from_slice(&value.to_ne_bytes());
    }
    assert_eq!(bytes, expected);
}
