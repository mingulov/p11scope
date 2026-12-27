/// Privacy (allowlist policy): the object marker, without which no object
/// argument is read, arms only when the policy allows it and never for a
/// count-only call; the KEM arguments are read only behind it, through the
/// shared adapter with the build's gate, and by no generic path.
///
/// This reads the source: which branch guards which read is not visible in
/// the built object at a sensible cost.
#[test]
fn object_arguments_are_read_only_behind_the_allowlisted_marker() {
    let code = bpf_source()
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("//"))
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(code.matches("seed.object_required =").count(), 1);
    assert!(code.contains("object_required: 0, };"), "the seed starts ordinary");
    assert!(code.contains(
        "if flags & FLAG_POLICY_ALLOWLISTED != 0 { seed.object_required = if count_only \
         { 0 } else { object_marker_for(cookie_of(&ctx)) }; }"
    ));
    let behind = source_between(&code, "if object_required != 0 {", "fn p11_return_impl<");
    assert_eq!(behind.matches("object_entry_kem(").count(), 1);
    assert_eq!(code.matches("object_entry_kem(").count(), 2, "definition and one call");
    let kem = source_between(&code, "fn object_entry_kem(", "fn object_entry_results(");
    assert!(kem.contains(
        "let output_non_null = entry_capture & capture::OUTPUT_MASK == capture::OUTPUT_NON_NULL;"
    ));
    assert!(kem.contains("adapter_kem_entry( side, descriptor, row, layout, stack_pointer, KEM_CAPTURE_WIRED, output_non_null,"));
    let skip = "if row.action == OBJECT_ACTION_ENCAPSULATE || row.action == \
                OBJECT_ACTION_DECAPSULATE { return true; }";
    for (from, to) in [
        ("fn object_fill_entry(", "fn object_entry_derive("),
        ("fn object_entry_results(", "fn object_entry_find("),
    ] {
        let body = source_between(&code, from, to);
        let skip = body.find(skip).unwrap_or_else(|| panic!("{from} skips the KEM actions"));
        assert!(skip < body.find("arg_u64(").expect("a generic read"), "{from}");
    }
}

/// KEM acquisition happens only under the selected FULL allowlisted gate.
/// The shared entry adapter runs with this build's own gate (P0 refuses
/// without a single fetch or read; FULL fetches exactly the named arguments),
/// and the counter bank objects carry no object-entry code.
///
/// The host `KEM_CAPTURE_WIRED` const is not the cell gate: root features
/// never reach the host common crate, so P0 reaches only the Detailed BPF
/// bytes. The gate here is the root selection itself.
#[test]
fn object_kem_policy_and_flavor_zero_new_reads() {
    use p11scope_ebpf_common::object_flow::adapter_kem_entry;
    use p11scope_ebpf_common::object_wire::{ObjectStart, canonical_object_wire};
    use p11scope_ebpf_common::{ImageIdentity, LinuxLayout};

    // The actual selected switches drive every leg below.
    let p0 = cfg!(feature = "stub-object-attributes");
    let gate = !p0;

    // Real gating seam: healthy vectors for both functions through the
    // shared entry adapter with the cell's own gate.
    fn entry_side(descriptor: u32, action: u8) -> ObjectStart {
        ObjectStart {
            image: ImageIdentity {
                task_cookie: 0xC0FF_EE00_C0FF_EE00,
                exec_id: 0xDEAD_BEEF_DEAD_BEEF,
            },
            entry_ns: 0x1111_2222_3333_4444,
            descriptor_index: descriptor,
            action,
            phase: 1,
            ..ObjectStart::default()
        }
    }
    for (function, non_null_fetches) in
        [(92u32, vec![2u8, 3, 4, 6, 5]), (93u32, vec![2u8, 3, 4, 5])]
    {
        let row = canonical_object_wire(function);
        let descriptor = function + 1;
        for output_non_null in [false, true] {
            let mut side = entry_side(descriptor, row.action);
            let mut fetches = Vec::new();
            let mut reads: Vec<u64> = Vec::new();
            let table: [(u8, Option<u64>); 7] = [
                (2, Some(0x1111)),
                (3, Some(0x5000)),
                (4, Some(2)),
                (5, Some(if output_non_null { 0x8000 } else { 0 })),
                (6, Some(0x6000)),
                (7, None),
                (0, None),
            ];
            let ok = adapter_kem_entry(
                Some(&mut side),
                descriptor,
                Some(&row),
                LinuxLayout::Lp64,
                0x1000,
                gate,
                output_non_null,
                false,
                &mut |index| {
                    fetches.push(index);
                    if index == 7 {
                        return None;
                    }
                    table
                        .iter()
                        .find_map(|slot| (slot.0 == index).then_some(slot.1).flatten())
                },
                p11scope_ebpf_common::FnReader(|address, _layout| {
                    reads.push(address);
                    Ok(0x7000)
                }),
            );
            if p0 {
                // P0 is blind to the S1 verdict: the gate refuses first
                // as a successful finite refusal — READY with unavailable
                // verdicts, zero fetches, zero reads.
                use p11scope_ebpf_common::object_capture::handle_status as hst;
                assert!(
                    ok && fetches.is_empty() && reads.is_empty(),
                    "P0 function {function} non_null={output_non_null}: finite refusal, no acquisition"
                );
                assert_eq!(side.inputs, [0, 0]);
                assert_eq!(
                    side.input_statuses,
                    [hst::PROTOCOL_UNAVAILABLE, hst::ABSENT]
                );
                assert_eq!(side.result_ptrs, [0, 0]);
                assert_eq!(side.phase, 2, "P0 finite refusal reaches READY");
            } else if output_non_null {
                // FULL allowlisted positive: the exact allowlisted S1
                // fields flow — no less (control), no more (no new reads).
                assert!(ok, "FULL function {function}: healthy entry acquires");
                assert_eq!(
                    fetches, non_null_fetches,
                    "FULL function {function}: exact fetches"
                );
                assert_eq!(
                    reads,
                    vec![0x1010],
                    "FULL function {function}: exactly the cell read"
                );
                assert_eq!(side.inputs, [0x1111, 0]);
                assert_eq!(side.result_ptrs, [0x7000, 0]);
                assert_eq!(side.phase, 2, "FULL reaches READY");
            } else if function == 92 {
                // FULL encap query: enters, retains nothing, reads
                // nothing. A null ciphertext probe performs no
                // cryptographic operation (entry + model guards).
                assert!(ok, "FULL encap: query enters");
                assert_eq!(
                    side.result_ptrs,
                    [0, 0],
                    "FULL encap: query retains nothing"
                );
                assert!(reads.is_empty(), "FULL encap: query reads nothing");
            } else {
                // FULL decap under a null secret-output verdict: the key
                // output is independent of secret sizing, so entry still
                // acquires and retains the provider-written key cell
                // exactly as the non-null leg. No over-refusal: the
                // query guards are encap-only by design.
                assert!(ok, "FULL decap: null-secret verdict still enters");
                assert_eq!(
                    fetches, non_null_fetches,
                    "FULL decap: null-secret verdict fetches identically"
                );
                assert_eq!(
                    reads,
                    vec![0x1010],
                    "FULL decap: null-secret verdict reads the cell"
                );
                assert_eq!(side.result_ptrs, [0x7000, 0]);
                assert_eq!(
                    side.phase, 2,
                    "FULL decap: null-secret verdict reaches READY"
                );
            }
        }
    }

    // Counter modes: selection-consistent, and no object-entry code in
    // any bank object (aggregate roots only). The bank maps/objects
    // share definitions with main; acquisition is code, and the code
    // is absent. The main object is the positive control.
    if !counter_objects_enabled() {
        assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"), "");
        for token in COUNTER_BANK_TOKENS {
            assert!(
                counter_object_bytes(token).is_empty(),
                "{token} must be omitted when disabled"
            );
        }
        return;
    }
    let directory = tempfile::tempdir().expect("counter KEM-absence check");
    let main = embedded_object(directory.path());
    let mut paths = vec![main];
    for token in COUNTER_BANK_TOKENS {
        paths.push(write_counter_object(token, directory.path()));
    }
    let output = Command::new("python3")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["-I", "-c", KEM_COUNTER_CHECKER])
        .args(&paths)
        .output()
        .expect("inspect counter objects for KEM acquisition");
    assert!(
        output.status.success(),
        "counter KEM-absence failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    println!("{}", String::from_utf8_lossy(&output.stdout));
}

/// Counter-bank KEM absence: argv[1] is the main object (positive
/// control: KEM acquisition code present), the rest are bank objects
/// (aggregate roots only, no object-entry code).
const KEM_COUNTER_CHECKER: &str = r##"
from pathlib import Path
import sys

sys.path.insert(0, str(Path('scripts').resolve()))
from _loader import load_path

checker = load_path(Path('scripts/check-bpf-map-defs.py'), 'kem_counter_checker')

main = Path(sys.argv[1])
names = [s[0] for s in checker.Elf(main.read_bytes()).symbols]
assert names, 'main object has no symbols (vacuous)'
assert any('object_entry_kem' in n for n in names), 'main object lacks object_entry_kem (positive control)'
assert 'p11_object_side_get' in names, 'main object lacks p11_object_side_get (positive control)'
assert 'p11_owner_start_begin' in names, 'main object lacks p11_owner_start_begin (positive control)'
print(f'main: {len(names)} symbols, KEM acquisition present (positive control)')

for path in sys.argv[2:]:
    names = [s[0] for s in checker.Elf(Path(path).read_bytes()).symbols]
    assert names, f'{path}: no symbols (vacuous)'
    assert 'p11_owner_start_aggregate' in names, f'{path}: no aggregate root (vacuous)'
    bad = [n for n in names
           if 'object_entry' in n or 'object_fill' in n
           or n in ('p11_object_side_get', 'p11_owner_start_begin')]
    assert not bad, f'{path}: object acquisition code present: {bad}'
    print(f'{path}: {len(names)} symbols, aggregate-only, no object acquisition')
"##;

/// The outlined emission helpers survive in the embedded object next to
/// the five adapter helpers; no monolithic native drain appears.
#[test]
fn object_producer_emission_helpers_in_elf() {
    let directory = tempfile::tempdir().expect("temporary emission ELF check");
    let object = embedded_object(directory.path());
    let output = Command::new("nm")
        .arg("--defined-only")
        .arg(&object)
        .output()
        .expect("run nm on embedded object");
    assert!(
        output.status.success(),
        "nm failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let symbols = String::from_utf8_lossy(&output.stdout).into_owned();
    for helper in ["object_tail_fill", "object_emit_find"] {
        let hits: Vec<&str> = symbols
            .lines()
            .filter(|line| line.contains(helper) && (line.contains(" T ") || line.contains(" t ")))
            .collect();
        assert_eq!(
            hits.len(),
            1,
            "expected one .text {helper}, saw {}: {hits:?}",
            hits.len()
        );
    }
    assert!(
        !symbols.contains("p11_object_return_remove"),
        "no monolithic native drain"
    );
}

/// A joinable entry/return stamp pair: equal epochs, a watched file, the
/// VALID bit and no refusal flag.
fn clean_stamps() -> (
    p11scope_ebpf_common::InstanceStamp,
    p11scope_ebpf_common::InstanceStamp,
) {
    let stamp = p11scope_ebpf_common::InstanceStamp {
        epoch: 7,
        global: 9,
        fault: 11,
        file_slot_plus1: 3,
        flags: p11scope_ebpf_common::instance::STAMP_VALID,
    };
    (stamp, stamp)
}

/// Every continuity refusal the return gate must enforce: absent entry
/// (all-zero stamp), straddled epoch/global/fault/file-slot, missing
/// VALID, and each blocking flag.
fn refused_stamp_pairs() -> Vec<(
    &'static str,
    p11scope_ebpf_common::InstanceStamp,
    p11scope_ebpf_common::InstanceStamp,
)> {
    use p11scope_ebpf_common::instance;
    let (entry, ret) = clean_stamps();
    let zero = p11scope_ebpf_common::InstanceStamp::default();
    let mut cases = Vec::new();
    cases.push(("absent entry", zero, ret));
    for (name, mutate) in [
        ("epoch straddle", 0u8),
        ("global straddle", 1u8),
        ("fault straddle", 2u8),
        ("file-slot straddle", 3u8),
    ] {
        let mut moved = ret;
        match mutate {
            0 => moved.epoch = moved.epoch.wrapping_add(1),
            1 => moved.global = moved.global.wrapping_add(1),
            2 => moved.fault = moved.fault.wrapping_add(1),
            _ => moved.file_slot_plus1 = moved.file_slot_plus1.wrapping_add(1),
        };
        cases.push((name, entry, moved));
    }
    let mut no_valid = ret;
    no_valid.flags &= !instance::STAMP_VALID;
    cases.push(("missing VALID", entry, no_valid));
    for (name, flag) in [
        ("NO_FILE", instance::STAMP_NO_FILE),
        ("NO_TASK", instance::STAMP_NO_TASK),
        ("SHARED_MM", instance::STAMP_SHARED_MM),
        ("OVERFLOW", instance::STAMP_OVERFLOW),
        ("LOCAL_FAULT", instance::STAMP_LOCAL_FAULT),
    ] {
        let mut flagged = entry;
        flagged.flags |= flag;
        cases.push((name, flagged, flagged));
    }
    cases
}

/// H7-E1 return-arm harness. Executes the REAL production adapter bodies
/// (`object_flow::{continuity_joins, adapter_fill_return, adapter_tail_fill,
/// adapter_emit_find, adapter_emit_get_attributes}` — the same functions the
/// BPF wrappers call) in the root's order (gate → fill → tail → find → get,
/// each `&&` short-circuiting like the root) with instrumented readers and
/// a caller-owned side row. Every outcome below is computed by production
/// code; the only modeled input is the native retirement result (the C
/// fixture executes the real removal; see G03). The order pins below bind
/// the harness sequence to the root.
struct EmissionOutcome {
    joined: bool,
    filled: bool,
    tailed: bool,
    emitted: bool,
    fault_required: bool,
    base_emitted: bool,
    base_output_attempts: usize,
    side: p11scope_ebpf_common::object_wire::ObjectStart,
    tail: p11scope_ebpf_common::object_wire::ObjectCallWire,
}

/// A frozen descriptor row for the harness: `descriptor` names function
/// `descriptor - 1`, one result arg, no templates, valid action/guard.
fn harness_row(
    descriptor: u32,
    action: u8,
    result_args: [u8; 2],
) -> p11scope_ebpf_common::object_wire::ObjectDescriptorWire {
    use p11scope_ebpf_common::ARG_NONE;
    use p11scope_ebpf_common::object_wire::{OBJECT_GUARD_NAMED, ObjectDescriptorWire};
    ObjectDescriptorWire {
        function: descriptor.wrapping_sub(1),
        input_args: [ARG_NONE; 2],
        result_args,
        template_args: [ARG_NONE; 4],
        find_capacity_arg: ARG_NONE,
        find_count_arg: ARG_NONE,
        action,
        guard: OBJECT_GUARD_NAMED,
    }
}

/// A READY (phase 2) caller-owned side row, as the required=1 return query
/// hands it to the fill adapter.
fn ready_side(descriptor: u32) -> p11scope_ebpf_common::object_wire::ObjectStart {
    p11scope_ebpf_common::object_wire::ObjectStart {
        descriptor_index: descriptor,
        phase: 2,
        ..Default::default()
    }
}

#[allow(clippy::too_many_arguments)]
fn run_production_return_arm(
    target: &std::cell::RefCell<adapter::FakeTarget>,
    layout: p11scope_ebpf_common::LinuxLayout,
    mut side: p11scope_ebpf_common::object_wire::ObjectStart,
    row: &p11scope_ebpf_common::object_wire::ObjectDescriptorWire,
    rv: u64,
    continuity: &p11scope_ebpf_common::InstanceContinuity,
    mech_status: u32,
    mech: u64,
    retire_ok: bool,
) -> EmissionOutcome {
    use p11scope_ebpf_common::object_flow::{
        RefusedBaseOutcome, adapter_emit_find, adapter_emit_get_attributes, adapter_fill_return,
        adapter_tail_fill, continuity_joins, emission_finalize, preserve_refused_base,
    };
    use p11scope_ebpf_common::object_wire::ObjectCallWire;
    let descriptor = side.descriptor_index;
    // Gate: the production predicate on the reserved record's stamps.
    let joined = continuity_joins(continuity);
    if !joined {
        let outputs = std::cell::Cell::new(0);
        let outcome = preserve_refused_base(
            || retire_ok,
            || {},
            || {
                outputs.set(outputs.get() + 1);
                true
            },
        );
        return EmissionOutcome {
            joined,
            filled: false,
            tailed: false,
            emitted: false,
            fault_required: true,
            base_emitted: outcome == RefusedBaseOutcome::Emitted,
            base_output_attempts: outputs.get(),
            side,
            tail: ObjectCallWire::default(),
        };
    }
    // Fills in root order; each stage short-circuits like the root, so a
    // refused fill runs no later adapter and touches no tail.
    let (reader, _) = adapter::readers(target);
    let filled = adapter_fill_return(
        Some(&mut side),
        descriptor,
        Some(row),
        rv,
        layout,
        mech_status,
        mech,
        joined,
        reader,
    );
    let mut tail = ObjectCallWire::default();
    let tailed = filled
        && unsafe { adapter_tail_fill(&mut tail as *mut _, Some(&side), descriptor, Some(row)) };
    let (reader, _) = adapter::readers(target);
    let emitted = tailed
        && unsafe {
            adapter_emit_find(
                &mut tail as *mut _,
                Some(&side),
                descriptor,
                Some(row),
                layout,
                rv,
                joined,
                reader,
            )
        };
    // The root's fourth emission stage: Get result establishment. The G02
    // vectors are all non-Get rows, so this stage succeeds trivially with
    // zero reads here; it executes for root fidelity.
    let (reader, bytes) = adapter::readers(target);
    let emitted = emitted
        && unsafe {
            adapter_emit_get_attributes(
                &mut tail as *mut _,
                Some(&side),
                descriptor,
                Some(row),
                layout,
                rv,
                joined,
                reader,
                bytes,
            )
        };
    // The fault decision is production's `emission_finalize` (the same
    // function the BPF return root calls); only the native `retire_ok`
    // input is modeled here.
    let outcome = emission_finalize(emitted, || retire_ok);
    EmissionOutcome {
        joined,
        filled,
        tailed,
        emitted,
        fault_required: !joined || outcome.faulted,
        base_emitted: false,
        base_output_attempts: 0,
        side,
        tail,
    }
}

/// Wrap an entry/return stamp pair the way the reserved record carries it.
fn continuity_of(
    entry: p11scope_ebpf_common::InstanceStamp,
    ret: p11scope_ebpf_common::InstanceStamp,
) -> p11scope_ebpf_common::InstanceContinuity {
    p11scope_ebpf_common::InstanceContinuity {
        entry_ip: 0,
        entry_stamp: entry,
        return_stamp: ret,
    }
}


/// The running code may read the headers of the named templates and the
/// named values, each with that exact size, and nothing else.
fn assert_reads_within(
    target: &std::cell::RefCell<adapter::FakeTarget>,
    w: u64,
    templates: &[(u64, u64)],
    values: &[(u8, u64, u64)],
    what: &str,
) {
    for &(kind, addr, len) in target.borrow().log() {
        let header = kind == adapter::READ_WORD
            && len == w
            && templates.iter().any(|&(base, slots)| {
                (base..base + slots * 3 * w).contains(&addr) && (addr - base) % w == 0
            });
        assert!(
            header || values.contains(&(kind, addr, len)),
            "{what}: read {addr:#x} of {len} bytes is outside the allowed set"
        );
    }

}
