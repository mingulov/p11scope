//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/tests.rs

use super::{BTreeMap, ElfAbi, PathBuf, PinnedObjectId, SlotSemantics, StaticGroup};

pub(super) fn test_slot(index: u32) -> crate::plan::Slot {
    crate::plan::Slot {
        index,
        descriptor_index: 0,
        object: crate::plan::TEST_PINNED_OBJECT,
        object_path: "/proc/self/fd/42".into(),
        file_offset: 0x10 + u64::from(index) * 8,
        names: vec!["C_Sign".into()],
        aliased: false,
        semantics: SlotSemantics::COUNT_ONLY,
        semantic_authorized: false,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![crate::plan::ModuleId(0)],
    }
}

pub(super) fn group_slot(index: u32, object: u32, semantics: SlotSemantics) -> crate::plan::Slot {
    let mut slot = test_slot(index);
    slot.object = PinnedObjectId(object);
    slot.semantics = semantics;
    slot
}

pub(super) fn group_targets(entries: &[(u32, &str, ElfAbi)]) -> BTreeMap<u32, (PathBuf, ElfAbi)> {
    entries
        .iter()
        .map(|(index, path, abi)| (*index, (PathBuf::from(path), *abi)))
        .collect()
}

pub(super) fn group_member_indices(group: &StaticGroup) -> Vec<u32> {
    group.members.iter().map(|m| m.slot.index).collect()
}

pub(super) fn grouped_offset(groups: &[StaticGroup], index: u32) -> u64 {
    groups
        .iter()
        .flat_map(|group| &group.members)
        .find(|member| member.slot.index == index)
        .unwrap_or_else(|| panic!("slot {index} is grouped"))
        .offset
}
