// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov

// The protocol tests drive the production adapters through these: each builds
// the row state an adapter expects and reads back what the adapter left.

const DESCRIPTOR: u32 = 23;

fn wire_row(action: u8, result_args: [u8; 2]) -> ObjectDescriptorWire {
    ObjectDescriptorWire {
        function: DESCRIPTOR - 1,
        result_args,
        action,
        guard: OBJECT_GUARD_NAMED,
        ..crate::object_wire::none_object_wire()
    }
}

/// Which template pairs the entry adapter fetches for `function`, as the
/// scalars it would inspect.
fn authorize_entry_templates(
    function: u32,
    template_scalars: [(u64, u64); 2],
    derive: DeriveEntry,
) -> [Option<(u64, u64)>; 2] {
    let row = crate::object_wire::canonical_object_wire(function);
    let mut side = ObjectStart {
        derive: derive.code(),
        ..Default::default()
    };
    let mut fetched = [false; 256];
    let scalar = |arg: u8| {
        (0..2).find_map(|pair| {
            if row.template_args[2 * pair] == arg {
                Some(template_scalars[pair].0)
            } else if row.template_args[2 * pair + 1] == arg {
                Some(template_scalars[pair].1)
            } else {
                None
            }
        })
    };
    crate::object_flow::adapter_attributes_entry(
        Some(&mut side),
        function.wrapping_add(1),
        Some(&row),
        LinuxLayout::Lp64,
        &mut |arg| {
            fetched[usize::from(arg)] = true;
            scalar(arg)
        },
        UnreadableWords,
        |_, _| Err(()),
    );
    core::array::from_fn(|pair| {
        let pointer = row.template_args[2 * pair];
        (pointer != ARG_NONE && fetched[usize::from(pointer)]).then_some(template_scalars[pair])
    })
}

struct UnreadableWords;

impl crate::WordReader for UnreadableWords {
    fn read_word(&mut self, _: u64, _: LinuxLayout) -> Result<u64, ()> {
        Err(())
    }
}

#[derive(Debug)]
struct ReturnHandlesVerdict {
    statuses: [u8; 2],
    object_flags: u32,
}

/// The result handles the return adapter keeps. A present result that is not
/// authorized is a Derive without accepted entry evidence. A refused join
/// keeps nothing.
fn capture_return_handles(
    present: [bool; 2],
    authorized: [bool; 2],
    result_ptrs: [u64; 2],
    rv: u64,
    authority: ReturnAuthority,
    layout: LinuxLayout,
    reader: impl crate::WordReader,
) -> (ReturnHandlesVerdict, [u64; 2]) {
    let refused = (0..2).any(|i| present[i] && !authorized[i]);
    assert!(
        !refused || (0..2).all(|i| !(present[i] && authorized[i])),
        "the adapter authorizes both results or neither"
    );
    let row = wire_row(
        if refused {
            OBJECT_ACTION_DERIVE
        } else {
            OBJECT_ACTION_CREATE
        },
        core::array::from_fn(|i| if present[i] { 3 } else { ARG_NONE }),
    );
    let mut side = ObjectStart {
        descriptor_index: DESCRIPTOR,
        phase: 2,
        result_ptrs,
        ..Default::default()
    };
    let filled = crate::object_flow::adapter_fill_return(
        Some(&mut side),
        DESCRIPTOR,
        Some(&row),
        rv,
        layout,
        capture::MECHANISM_NONE,
        0,
        authority.is_authorized(),
        reader,
    );
    assert_eq!(filled, authority.is_authorized());
    let words = if filled { side.result_ptrs } else { [0; 2] };
    (
        ReturnHandlesVerdict {
            statuses: side.result_statuses,
            object_flags: u32::from(side.flags),
        },
        words,
    )
}

#[derive(Debug)]
struct FindVerdict {
    statuses: [u8; 8],
    len: u8,
    valid: bool,
    flags: u8,
}

/// The Find section the emission adapter writes into a zeroed record.
fn capture_find_return(
    array_ptr: u64,
    capacity: u64,
    count_ptr: u64,
    rv: u64,
    authority: ReturnAuthority,
    layout: LinuxLayout,
    reader: impl crate::WordReader,
) -> (FindVerdict, [u64; 8]) {
    let side = ObjectStart {
        descriptor_index: DESCRIPTOR,
        phase: 3,
        find_count_ptr: count_ptr,
        find_capacity: capacity,
        result_ptrs: [array_ptr, 0],
        ..Default::default()
    };
    let row = wire_row(OBJECT_ACTION_FIND, [ARG_NONE; 2]);
    let mut tail = ObjectCallWire::default();
    // SAFETY: `tail` is this function's own row.
    let emitted = unsafe {
        crate::object_flow::adapter_emit_find(
            &mut tail,
            Some(&side),
            DESCRIPTOR,
            Some(&row),
            layout,
            rv,
            authority.is_authorized(),
            reader,
        )
    };
    assert_eq!(emitted, authority.is_authorized());
    (
        FindVerdict {
            statuses: tail.find_status,
            len: tail.find_len,
            valid: tail.find_valid == 1,
            flags: tail.find_flags,
        },
        tail.find_handles,
    )
}
