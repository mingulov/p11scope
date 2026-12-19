//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/tests.rs

use super::{SlotSemantics, group_slot};

pub(super) fn length_group_slot(index: u32, function: &str) -> crate::plan::Slot {
    let mut slot = group_slot(index, 0, SlotSemantics::COUNT_ONLY);
    slot.descriptor_index = crate::kinds::function_id(function).unwrap() + 1;
    // Production slots always carry their names beside the
    // descriptor; the length pair needs both to agree.
    slot.names = vec![function.to_string()];
    slot
}

pub(super) fn length_group_slot_aliased(
    index: u32,
    descriptor_name: &str,
    names: &[&str],
) -> crate::plan::Slot {
    let mut slot = length_group_slot(index, descriptor_name);
    slot.names = names.iter().map(ToString::to_string).collect();
    slot.aliased = slot.names.len() >= 2;
    slot
}
