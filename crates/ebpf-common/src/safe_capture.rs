//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/ebpf-common/src/lib.rs

use super::*;

#[test]
fn mechanism_capture_is_allowed_only_after_ok_or_pending() {
    assert!(return_allows_mechanism(0));
    assert!(return_allows_mechanism(0x204));
    assert!(!return_allows_mechanism(0x7));
    assert!(!return_allows_mechanism(u64::MAX));
}

#[test]
fn function_name_key_is_exact_zero_filled_and_bounded() {
    let expected = FunctionNameKey {
        len: 9,
        bytes: [
            b'C', b'_', b'E', b'n', b'c', b'r', b'y', b'p', b't', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0,
        ],
    };
    assert_eq!(FunctionNameKey::from_bytes(b"C_Encrypt\0"), Some(expected));
    assert_eq!(FunctionNameKey::from_bytes(b"\0").unwrap().len, 0);
    assert_eq!(FunctionNameKey::from_bytes(b"C_Encrypt"), None);
    assert_eq!(
        FunctionNameKey::from_bytes(b"1234567890123456789012345678\0"),
        None
    );
    assert_eq!(core::mem::size_of::<FunctionNameKey>(), 32);
    assert_eq!(core::mem::align_of::<FunctionNameKey>(), 4);
}

#[test]
fn exact_catalog_key_rejects_unknown_name_even_with_a_shared_candidate_id() {
    let exact = FunctionNameKey::from_bytes(b"C_Encrypt\0").unwrap();
    let unknown = FunctionNameKey::from_bytes(b"C_EncryptX\0").unwrap();
    let same_length_unknown = FunctionNameKey::from_bytes(b"C_Encrypu\0").unwrap();
    let catalog = [(exact, 30u32)];

    assert_eq!(
        catalog.iter().find(|(key, _)| *key == exact).map(|x| x.1),
        Some(30)
    );
    assert_eq!(
        catalog.iter().find(|(key, _)| *key == unknown).map(|x| x.1),
        None
    );
    assert_eq!(
        catalog
            .iter()
            .find(|(key, _)| *key == same_length_unknown)
            .map(|x| x.1),
        None
    );
}

#[test]
fn valid_config_accepts_exactly_one_of_three_scopes_with_one_policy() {
    for scope in [FLAG_PID_FILTER, FLAG_CGROUP_FILTER, FLAG_SYSTEM_FILTER] {
        for policy in [
            FLAG_POLICY_ALLOWLISTED,
            FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA,
            FLAG_POLICY_AGGREGATE,
        ] {
            assert!(valid_config(scope | policy), "scope {scope:#x}");
        }
    }
    for invalid in [
        0,
        FLAG_SYSTEM_FILTER,
        FLAG_POLICY_ALLOWLISTED,
        FLAG_PID_FILTER | FLAG_SYSTEM_FILTER | FLAG_POLICY_ALLOWLISTED,
        FLAG_CGROUP_FILTER | FLAG_SYSTEM_FILTER | FLAG_POLICY_ALLOWLISTED,
        FLAG_PID_FILTER | FLAG_CGROUP_FILTER | FLAG_SYSTEM_FILTER | FLAG_POLICY_ALLOWLISTED,
        FLAG_SYSTEM_FILTER | FLAG_POLICY_ALLOWLISTED | FLAG_POLICY_AGGREGATE,
        FLAG_SYSTEM_FILTER | FLAG_POLICY_ALLOWLISTED | (1 << 63),
    ] {
        assert!(
            !valid_config(invalid),
            "accepted invalid CONFIG {invalid:#x}"
        );
    }
}

/// Run-tree sessions pause only the owned child while the cgroup
/// admits its descendants: PAUSE rides beside CGROUP_FILTER with
/// the child's PID_FILTER row as the token. System scope still
/// refuses pause: no one process owns a machine-wide receipt.
#[test]
fn pause_accepts_cgroup_beside_pid_while_system_stays_refused() {
    assert!(valid_config(
        FLAG_PID_FILTER | FLAG_POLICY_ALLOWLISTED | FLAG_PAUSE_ENABLED
    ));
    assert!(valid_config(
        FLAG_CGROUP_FILTER | FLAG_POLICY_ALLOWLISTED | FLAG_PAUSE_ENABLED
    ));
    assert!(!valid_config(
        FLAG_SYSTEM_FILTER | FLAG_POLICY_ALLOWLISTED | FLAG_PAUSE_ENABLED
    ));
    assert!(!valid_config(FLAG_PAUSE_ENABLED | FLAG_POLICY_ALLOWLISTED));
}

/// The system-scope half of the pause matrix, kept beside the
/// run-tree acceptance test so a regression names its scope.
#[test]
fn pause_stays_off_system_scope() {
    assert!(!valid_config(
        FLAG_SYSTEM_FILTER | FLAG_POLICY_ALLOWLISTED | FLAG_PAUSE_ENABLED
    ));
    assert!(!valid_config(
        FLAG_SYSTEM_FILTER | FLAG_POLICY_AGGREGATE | FLAG_PAUSE_ENABLED
    ));
}

#[test]
fn full_width_mechanism_uses_capture_state_not_the_numeric_sentinel() {
    let event = Event {
        mechanism: u64::MAX,
        capture: capture::MECHANISM_VALUE,
        ..Event::default()
    };
    assert_eq!(event.mechanism, u64::MAX);
    assert_eq!(
        event.capture & capture::MECHANISM_MASK,
        capture::MECHANISM_VALUE
    );
}

#[test]
fn mechanism_unregistered_bit_sits_outside_every_capture_state() {
    // The unregistered flag is orthogonal to the mechanism/output
    // state enums: every existing masked comparison keeps working
    // with the bit set.
    assert_eq!(
        capture::MECHANISM_UNREGISTERED
            & (capture::MECHANISM_MASK
                | capture::OUTPUT_MASK
                | capture::ARG_READ_FAILURE
                | capture::ASYNC_SESSION
                | capture::ASYNC_VALUE_UNREADABLE),
        0
    );
    assert_eq!(
        (capture::MECHANISM_VALUE | capture::MECHANISM_UNREGISTERED) & capture::MECHANISM_MASK,
        capture::MECHANISM_VALUE
    );
}

#[test]
fn count_only_switch_bit_is_disjoint_transport() {
    // The entry-stored count-only bit is transport-only: outside
    // every capture state and flag, so every existing masked
    // comparison keeps working with the bit set, and outside the
    // frozen H7 capture mask, so a switched call never reaches
    // the native BEGIN capture check (switched calls Skip or Gap
    // in `begin_action`, never Call).
    assert_eq!(capture::COUNT_ONLY_SWITCHED, 1 << 8);
    assert_eq!(
        capture::COUNT_ONLY_SWITCHED
            & (capture::MECHANISM_MASK
                | capture::OUTPUT_MASK
                | capture::ARG_READ_FAILURE
                | capture::ASYNC_SESSION
                | capture::ASYNC_VALUE_UNREADABLE
                | capture::MECHANISM_UNREGISTERED),
        0
    );
    assert_eq!(
        (capture::MECHANISM_VALUE | capture::COUNT_ONLY_SWITCHED) & capture::MECHANISM_MASK,
        capture::MECHANISM_VALUE
    );
}

#[test]
fn switch_flag_helpers_round_trip_exactly_one_bit() {
    fn check(word: u32) {
        let stored = capture::switched_at_entry(word);
        assert_eq!(stored, word & capture::COUNT_ONLY_SWITCHED != 0);
        assert_eq!(
            capture::switched_flag(stored),
            word & capture::COUNT_ONLY_SWITCHED
        );
        // Masking clears exactly the transport bit: the emitted
        // capture word never carries it.
        assert_eq!(
            capture::without_switch_bit(word),
            word & !capture::COUNT_ONLY_SWITCHED
        );
        assert_eq!(
            capture::without_switch_bit(word) | capture::switched_flag(stored),
            word
        );
    }
    for word in [
        0u32,
        u32::MAX,
        capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL | capture::ASYNC_SESSION,
        capture::MECHANISM_UNREADABLE | capture::ARG_READ_FAILURE,
    ] {
        check(word);
    }
    for bit in 0..32 {
        check(1 << bit);
    }
}

/// Entry/return pairing twin (C_OpenSession): the return resolves
/// the slot's count-only bit from the entry's stored bit, never a
/// live re-read. The cell flips between entry and return in both
/// directions; the resolved lifecycle follows the entry in all
/// four cells, so a successful open keeps its session-handle read
/// exactly when the entry saw the slot unswitched. The BPF wiring
/// (store at entry, resolve at return) is pinned by the
/// count-only contract suite; this pins the pairing invariant on
/// the production bit helpers.
#[test]
fn open_session_return_follows_the_entry_bit_across_a_flip() {
    for entry_cell in [0u32, 1u32] {
        for live_cell in [0u32, 1u32] {
            // Entry stores its observed bit (the mock cell stands
            // in for the SLOT_COUNT_ONLY map cell).
            let capture = capture::MECHANISM_NONE
                | capture::OUTPUT_NONE
                | capture::switched_flag(entry_cell != 0);
            // The userspace flip lands between entry and return;
            // the return ignores the live cell.
            if live_cell != entry_cell {
                assert_ne!(
                    capture::switched_at_entry(capture),
                    live_cell != 0,
                    "the flip must not move the return"
                );
            }
            let stored = capture::switched_at_entry(capture);
            assert_eq!(stored, entry_cell != 0);
            let lifecycle = if stored {
                SlotSemantics::COUNT_ONLY.lifecycle
            } else {
                lifecycle::OPEN_SESSION
            };
            assert_eq!(
                lifecycle,
                if entry_cell != 0 {
                    lifecycle::NONE
                } else {
                    lifecycle::OPEN_SESSION
                },
                "entry cell {entry_cell}, live cell {live_cell}"
            );
        }
    }
}

/// Entry/return pairing twin (C_GetAsyncID): the same flip in
/// both directions; the resolved lifecycle follows the entry, so
/// the async-id scalar read runs exactly when the entry saw the
/// slot unswitched.
#[test]
fn async_get_id_return_follows_the_entry_bit_across_a_flip() {
    for entry_cell in [0u32, 1u32] {
        for live_cell in [0u32, 1u32] {
            let capture = capture::MECHANISM_NONE
                | capture::OUTPUT_NONE
                | capture::switched_flag(entry_cell != 0);
            if live_cell != entry_cell {
                assert_ne!(
                    capture::switched_at_entry(capture),
                    live_cell != 0,
                    "the flip must not move the return"
                );
            }
            let stored = capture::switched_at_entry(capture);
            assert_eq!(stored, entry_cell != 0);
            let lifecycle = if stored {
                SlotSemantics::COUNT_ONLY.lifecycle
            } else {
                lifecycle::ASYNC_GET_ID
            };
            assert_eq!(
                lifecycle,
                if entry_cell != 0 {
                    lifecycle::NONE
                } else {
                    lifecycle::ASYNC_GET_ID
                },
                "entry cell {entry_cell}, live cell {live_cell}"
            );
        }
    }
}
