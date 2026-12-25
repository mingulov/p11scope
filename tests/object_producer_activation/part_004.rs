/// Drive one creation-template vector through the PRODUCTION entry path:
/// the shared `adapter_attributes_entry` the BPF entry adapter calls,
/// programmed with the pair scalars at the row's template args — then the
/// COMPLETE production emission sequence the return root executes, in
/// root order (tail fill, Find emission, Get emission). Returns the side
/// row AFTER the production entry store plus the emitted tail. The
/// harness never writes `side.requested` itself: a missing production
/// entry-store operation observes zero cells here. G05(e): stopping
/// after the tail fill would blind the harness to any construction
/// finalizing request state in a later stage, so the driver runs every
/// stage (Find and Get emissions are trivially true on request vectors,
/// which are neither Find nor Get calls).
#[allow(clippy::type_complexity)]
fn run_production_request_path(
    target: &std::cell::RefCell<adapter::FakeTarget>,
    layout: p11scope_ebpf_common::LinuxLayout,
    action: u8,
    pairs: [(u64, u64); 2],
    template_args: [u8; 4],
) -> (
    p11scope_ebpf_common::object_wire::ObjectStart,
    p11scope_ebpf_common::object_wire::ObjectCallWire,
) {
    use p11scope_ebpf_common::ARG_NONE;
    use p11scope_ebpf_common::object_flow::{
        adapter_attributes_entry, adapter_emit_find, adapter_emit_get_attributes, adapter_tail_fill,
    };
    use p11scope_ebpf_common::object_wire::{
        OBJECT_LAYOUT_ILP32, OBJECT_LAYOUT_LP64, ObjectCallWire,
    };
    let mut row = harness_row(23, action, [5, ARG_NONE]);
    row.template_args = template_args;
    let mut side = p11scope_ebpf_common::object_wire::ObjectStart {
        descriptor_index: 23,
        layout: if layout == p11scope_ebpf_common::LinuxLayout::Lp64 {
            OBJECT_LAYOUT_LP64
        } else {
            OBJECT_LAYOUT_ILP32
        },
        ..Default::default()
    };
    // Argument acquisition is counted at the seam: every call below is
    // a probe register/stack read on BPF.
    let mut fetches = 0u32;
    let mut fetch_arg = |arg: u8| {
        fetches += 1;
        if arg == template_args[0] {
            Some(pairs[0].0)
        } else if arg == template_args[1] {
            Some(pairs[0].1)
        } else if arg == template_args[2] {
            Some(pairs[1].0)
        } else if arg == template_args[3] {
            Some(pairs[1].1)
        } else {
            None
        }
    };
    let (reader, bytes) = adapter::readers(target);
    assert!(
        adapter_attributes_entry(
            Some(&mut side),
            23,
            Some(&row),
            layout,
            &mut fetch_arg,
            reader,
            bytes,
        ),
        "{layout:?} production entry adapter accepts the vector"
    );
    // Wired, the production path acquires exactly the present template
    // arguments: every call here is a probe register/stack read on BPF,
    // so reintroduced, dropped or duplicated fetches fail here on every
    // vector, before any store assert. Full pairs only: a half-present
    // pair acquires nothing (the adapter refuses it before any target
    // read).
    let present_pairs = u32::from(template_args[0] != ARG_NONE && template_args[1] != ARG_NONE)
        + u32::from(template_args[2] != ARG_NONE && template_args[3] != ARG_NONE);
    assert_eq!(
        fetches,
        2 * present_pairs,
        "{layout:?} wired entry acquires exactly its present template arguments"
    );
    // RETURNING arrival state (harness sequencing, as the fill adapter
    // would leave it); the inspected pair lists arrive only via the
    // production entry store above.
    side.phase = 3;
    let mut tail = ObjectCallWire::default();
    let tailed = unsafe { adapter_tail_fill(&mut tail as *mut _, Some(&side), 23, Some(&row)) };
    assert!(tailed, "{layout:?} production tail fills");
    // Root order continues: Find emission, then Get establishment — the
    // same stage chain `run_production_return_arm` executes. Both succeed
    // trivially on request vectors (non-Find, non-Get) with zero reads;
    // they execute so any E4 construction finalizing request state in a
    // later stage is observed, exactly as the root would emit it.
    let (reader, _) = adapter::readers(target);
    let find_emitted = tailed
        && unsafe {
            adapter_emit_find(
                &mut tail as *mut _,
                Some(&side),
                23,
                Some(&row),
                layout,
                adapter::rv_ok(),
                true,
                reader,
            )
        };
    assert!(
        find_emitted,
        "{layout:?} production Find emission accepts the vector"
    );
    let (reader, bytes) = adapter::readers(target);
    let emitted = find_emitted
        && unsafe {
            adapter_emit_get_attributes(
                &mut tail as *mut _,
                Some(&side),
                23,
                Some(&row),
                layout,
                adapter::rv_ok(),
                true,
                reader,
                bytes,
            )
        };
    assert!(
        emitted,
        "{layout:?} production Get emission accepts the vector"
    );
    (side, tail)
}

/// Drive one Get vector through the PRODUCTION Get path: entry retention
/// via the shared `adapter_attributes_entry` the BPF entry adapter
/// calls, then the COMPLETE production emission sequence the return
/// root executes, in root order (tail fill, Find emission, Get
/// establishment). Returns the side row after retention plus the emitted
/// tail. The harness never writes the Get fields or the emitted list
/// itself.
#[allow(clippy::type_complexity)]
fn run_production_get_path(
    target: &std::cell::RefCell<adapter::FakeTarget>,
    layout: p11scope_ebpf_common::LinuxLayout,
    template_base: u64,
    count: u64,
) -> (
    p11scope_ebpf_common::object_wire::ObjectStart,
    p11scope_ebpf_common::object_wire::ObjectCallWire,
) {
    use p11scope_ebpf_common::ARG_NONE;
    use p11scope_ebpf_common::object_flow::{
        adapter_attributes_entry, adapter_emit_find, adapter_emit_get_attributes, adapter_tail_fill,
    };
    use p11scope_ebpf_common::object_wire::{
        OBJECT_ACTION_GET, OBJECT_LAYOUT_ILP32, OBJECT_LAYOUT_LP64, ObjectCallWire,
    };
    let mut row = harness_row(23, OBJECT_ACTION_GET, [ARG_NONE, ARG_NONE]);
    row.template_args = [2, 3, ARG_NONE, ARG_NONE];
    let mut side = p11scope_ebpf_common::object_wire::ObjectStart {
        descriptor_index: 23,
        layout: if layout == p11scope_ebpf_common::LinuxLayout::Lp64 {
            OBJECT_LAYOUT_LP64
        } else {
            OBJECT_LAYOUT_ILP32
        },
        ..Default::default()
    };
    // Argument acquisition is counted at the seam (see the request
    // driver): every call below is a probe register/stack read on BPF.
    let mut fetches = 0u32;
    let mut fetch_arg = |arg: u8| {
        fetches += 1;
        match arg {
            2 => Some(template_base),
            3 => Some(count),
            _ => None,
        }
    };
    let (reader, bytes) = adapter::readers(target);
    assert!(
        adapter_attributes_entry(
            Some(&mut side),
            23,
            Some(&row),
            layout,
            &mut fetch_arg,
            reader,
            bytes,
        ),
        "{layout:?} production Get entry accepts the vector"
    );
    // Wired, the production Get entry acquires exactly its template
    // pointer and count: every call here is a probe register/stack read
    // on BPF, so reintroduced, dropped or duplicated fetches fail here.
    assert_eq!(
        fetches, 2,
        "{layout:?} wired Get entry acquires exactly its template arguments"
    );
    // RETURNING arrival state (harness sequencing); retention arrives
    // only via the production entry store above.
    side.phase = 3;
    let mut tail = ObjectCallWire::default();
    let tailed = unsafe { adapter_tail_fill(&mut tail as *mut _, Some(&side), 23, Some(&row)) };
    assert!(tailed, "{layout:?} production Get tail fills");
    // Root order: Find emission precedes Get establishment (trivially
    // true on Get vectors with zero reads; executes for root fidelity,
    // like the request driver's chain above).
    let (reader, _) = adapter::readers(target);
    let find_emitted = tailed
        && unsafe {
            adapter_emit_find(
                &mut tail as *mut _,
                Some(&side),
                23,
                Some(&row),
                layout,
                adapter::rv_ok(),
                true,
                reader,
            )
        };
    assert!(
        find_emitted,
        "{layout:?} production Find emission accepts the vector"
    );
    let (reader, bytes) = adapter::readers(target);
    assert!(
        unsafe {
            adapter_emit_get_attributes(
                &mut tail as *mut _,
                Some(&side),
                23,
                Some(&row),
                layout,
                adapter::rv_ok(),
                true,
                reader,
                bytes,
            )
        },
        "{layout:?} production Get emission accepts the vector"
    );
    (side, tail)
}

/// Retained Get slots pack densely (the shared protocol only appends),
/// so the retained count is the leading selected-slot prefix.
fn retained_get_prefix_count(side: &p11scope_ebpf_common::object_wire::ObjectStart) -> u8 {
    let mut count = 0;
    while count < 8 && side.slots[count as usize].kind != 0 {
        count += 1;
    }
    count
}
