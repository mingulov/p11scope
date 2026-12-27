// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov

// The code the kernel program runs, called with fake target memory and
// handed back in the shapes the tests compare.

use crate::object_flow::{
    adapter_derive_entry, production_capture_get_entry, production_capture_get_return,
    production_inspect_request_template,
};
use crate::object_wire::{canonical_object_wire, ObjectStart};

/// One classified cell and one list of eight, comparable and printable.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct AttrCell {
    kind: u8,
    status: u8,
    value: u16,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct AttributeListOutcome {
    cells: [AttrCell; 8],
    inspected: u8,
    flags: u8,
    object_flags: u32,
}

/// A list as an earlier record would leave it, so every test also proves
/// that the running code clears what it does not write.
fn stale_list() -> ObjectAttributeListWire {
    ObjectAttributeListWire {
        cells: [ObjectAttributeWire {
            kind: 0xAA,
            status: 0xAA,
            value: 0xAAAA,
        }; 8],
        inspected: 0xAA,
        flags: 0xAA,
        reserved: 0xAAAA,
    }
}

fn listed(list: &ObjectAttributeListWire, object_flags: u32) -> AttributeListOutcome {
    assert_eq!(list.reserved, 0);
    let mut cells = [AttrCell::default(); 8];
    for (cell, wire) in cells.iter_mut().zip(list.cells) {
        *cell = AttrCell {
            kind: wire.kind,
            status: wire.status,
            value: wire.value,
        };
    }
    AttributeListOutcome {
        cells,
        inspected: list.inspected,
        flags: list.flags,
        object_flags,
    }
}

fn inspect_request_template(
    template_ptr: u64,
    count: u64,
    peer: Option<(u64, u64)>,
    layout: LinuxLayout,
    reader: impl crate::WordReader,
    read_bytes: impl FnMut(u64, &mut [u8]) -> Result<(), ()>,
) -> AttributeListOutcome {
    let mut out = stale_list();
    let flags = production_inspect_request_template(
        template_ptr,
        count,
        peer,
        layout,
        &mut out,
        reader,
        read_bytes,
    );
    listed(&out, flags)
}

fn capture_get_entry(
    template_ptr: u64,
    count: u64,
    layout: LinuxLayout,
    side: &mut ObjectStart,
    reader: impl crate::WordReader,
) -> GetEntryVerdict {
    production_capture_get_entry(template_ptr, count, layout, side, reader)
}

fn capture_get_return(
    side: &ObjectStart,
    rv: u64,
    authority: ReturnAuthority,
    layout: LinuxLayout,
    reader: impl crate::WordReader,
    read_bytes: impl FnMut(u64, &mut [u8]) -> Result<(), ()>,
) -> AttributeListOutcome {
    let mut out = stale_list();
    let flags =
        production_capture_get_return(side, rv, authority, layout, &mut out, reader, read_bytes);
    listed(&out, flags)
}

/// Selected headers kept at entry: the leading used slots.
fn retained_slots(side: &ObjectStart) -> u8 {
    side.slots.iter().take_while(|slot| slot.kind != 0).count() as u8
}

/// The Derive entry adapter on a `C_DeriveKey` row: the entry evidence and
/// the result pointer it kept, which only an accepted mechanism may fetch.
fn capture_derive_entry(
    mechanism_ptr: u64,
    out5_ptr: u64,
    layout: LinuxLayout,
    reader: impl crate::WordReader,
) -> (DeriveEntry, Option<u64>) {
    let function = fid("C_DeriveKey");
    let row = canonical_object_wire(function);
    let mut side = ObjectStart::default();
    let mut fetched = [false; 2];
    let mut fetch = |arg| match arg {
        1 => {
            fetched[0] = true;
            Some(mechanism_ptr)
        }
        5 => {
            fetched[1] = true;
            Some(out5_ptr)
        }
        _ => panic!("argument {arg} is not part of the guard"),
    };
    assert!(adapter_derive_entry(
        Some(&mut side),
        function + 1,
        Some(&row),
        layout,
        &mut fetch,
        reader,
    ));
    let entry = DERIVE_POSITIVES
        .iter()
        .map(|(_, mechanism, _)| DeriveEntry::Accepted(*mechanism))
        .find(|entry| entry.code() == side.derive)
        .unwrap_or_else(|| {
            assert_eq!(side.derive, DeriveEntry::Unavailable.code());
            DeriveEntry::Unavailable
        });
    let accepted = entry != DeriveEntry::Unavailable;
    assert_eq!(fetched, [true, accepted]);
    assert_eq!(side.result_ptrs[1], 0);
    let kept = accepted.then_some(side.result_ptrs[0]);
    if !accepted {
        assert_eq!(side.result_ptrs[0], 0);
    }
    (entry, kept)
}
