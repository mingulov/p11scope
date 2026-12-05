//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::*;
use p11scope_ebpf_common::object_wire::{
    OBJECT_ACTION_CREATE, OBJECT_CALL_BYTES, OBJECT_CALL_VERSION, OBJECT_LAYOUT_LP64,
    OBJECT_TAIL_BYTES, publish_object_descriptors,
};

fn create_tail() -> ValidatedObjectCall {
    let table = publish_object_descriptors();
    let mut tail = [0u8; OBJECT_TAIL_BYTES];
    tail[0..2].copy_from_slice(&OBJECT_CALL_VERSION.to_le_bytes());
    tail[2..4].copy_from_slice(&OBJECT_CALL_BYTES.to_le_bytes());
    tail[4..8].copy_from_slice(&21u32.to_le_bytes());
    tail[12] = OBJECT_LAYOUT_LP64;
    tail[13] = OBJECT_ACTION_CREATE;
    tail[32..40].copy_from_slice(&0x1234u64.to_le_bytes());
    tail[114] = 1;
    ValidatedObjectCall::validate(&tail, &table[21]).expect("scripted tail validates")
}

#[test]
fn object_producer_admission_binds_tail_to_attested_descriptor() {
    let tail = create_tail();
    assert_eq!(tail.descriptor_index(), 21);
    // The attested Create slot keeps its exact tail bytes.
    let kept = bound_object_tail("C_CreateObject", Some(tail)).expect("matching tail survives");
    assert_eq!(kept.tail_bytes(), tail.tail_bytes());
    // Any other slot (or none) drops the tail; the base call still
    // admits through the unchanged path.
    assert!(bound_object_tail("C_DestroyObject", Some(tail)).is_none());
    assert!(bound_object_tail("C_NoSuchFunction", Some(tail)).is_none());
    assert!(bound_object_tail("C_CreateObject", None).is_none());
}
