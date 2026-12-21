
/// Precondition (d): Derive return is currently gated on entry evidence
/// only. Emission wires the full S1 return match (existing
/// MECHANISM_VALUE evidence exactly equal to the entry code) into the
/// gate before any phKey read.
#[test]
fn object_producer_derive_return_requires_s1_match() {
    let source = bpf_source();
    let returned = source_between(
        &source,
        "fn p11_return_impl<const JOURNAL: bool, const LENGTH: bool>(ctx: RetProbeContext) -> u32 {",
        "pub extern \"C\" fn p11_link_fork_allowed",
    );
    // The S1 return-time mechanism read supplies Derive return evidence,
    // so it must precede emission (which precedes the drain retire).
    let mechanism_read = returned
        .find("MECHANISM_VALUE")
        .expect("return must read S1 return-time mechanism evidence");
    let fill_site = returned
        .find("object_fill_return(")
        .expect("emission fills");
    assert!(
        mechanism_read < fill_site,
        "S1 mechanism evidence must precede emission"
    );
    // The shared Derive gate wires the full S1 match; a bare
    // entry-nonzero check no longer authorizes the result read.
    let flow = std::fs::read_to_string("crates/ebpf-common/src/object_flow.rs")
        .expect("read shared adapter flow");
    let fill = source_between(
        &flow,
        "pub fn adapter_fill_return(",
        "pub unsafe fn adapter_tail_fill(",
    );
    assert!(
        fill.contains("authorize_derive_return"),
        "Derive return must wire the full S1 mechanism match"
    );
    assert!(
        !fill.contains("side.derive != 0"),
        "Derive return must not gate on entry evidence alone"
    );
}

/// Slice D lifts the production gate ONLY on the reviewed allowlisted
/// attested lane: marker-bound calls emit 608-byte records through the
/// frozen descriptor row; everything else keeps the ordinary form.
#[test]
fn object_producer_publication_lifts_gate_only_on_attested_lane() {
    let source = bpf_source();
    // Emission exists now: the return path constructs the object tail.
    assert!(
        source.contains("ObjectCallWire")
            || source.contains("object: ObjectCallWire")
            || source.contains("ObjectEventRecord"),
        "slice D must construct the object tail on the return path"
    );
    // ... behind the required-object marker: ordinary calls keep one
    // 368-byte reservation and never touch the tail.
    let returned = source_between(
        &source,
        "fn p11_return_impl<const JOURNAL: bool, const LENGTH: bool>(ctx: RetProbeContext) -> u32 {",
        "pub extern \"C\" fn p11_link_fork_allowed",
    );
    assert!(
        returned.contains("object_required"),
        "emission stays behind the required-object marker"
    );
    // Each return implementation reserves exactly its own record form:
    // the ordinary half its 368-byte record, each object copy its own
    // 608-byte record. The whole-region count guards against added
    // sites.
    for (name, start, end) in [
        (
            "ordinary return",
            "fn ordinary_return(",
            "fn object_return_ordinary(",
        ),
        (
            "ordinary object copy",
            "fn object_return_ordinary(",
            "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
        ),
        (
            "generic object copy",
            "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
            "pub extern \"C\" fn p11_link_fork_allowed",
        ),
    ] {
        let body = source_between(&source, start, end);
        assert_eq!(
            body.matches("EVENTS.reserve").count(),
            1,
            "{name} reserves exactly its own record form"
        );
    }
    assert_eq!(
        returned.matches("EVENTS.reserve").count(),
        3,
        "return reserves exactly the ordinary and the two object record forms"
    );
    // The userspace decode gate needs the receipt-bound table: the
    // session freezes object rows against its attested receipt.
    let attach = split_sources::read("src/attach.rs").to_owned();
    assert!(
        attach.contains("object_decode_table") || attach.contains("ObjectDecodeTable"),
        "the session must freeze object rows for the attested decode lane"
    );
}

/// The required-object marker arms only under the allowlisted policy:
/// entry seeds `object_required` to zero (ordinary) and calls
/// `object_marker_for` exactly once, inside the allowlisted-policy
/// branch. Aggregate-only (`metrics`), unsafe-unvalidated-metadata and
/// the count-only inventory object therefore arm no marker. P0 arms it
/// for the slice-D handle, Find and Derive-mechanism reads, but
/// performs no attribute read.
#[test]
fn object_marker_arms_only_under_allowlisted_policy() {
    let source = bpf_source();
    let entry = source_between(
        &source,
        "fn p11_entry_impl<const TEMPLATE_MODE: u8, const ENTRY_ABI: u8, const JOURNAL: bool>(",
        "fn p11_return_impl<const JOURNAL: bool, const LENGTH: bool>(ctx: RetProbeContext) -> u32 {",
    );
    // The seed starts ordinary: no marker without the policy branch.
    assert!(
        entry.contains("object_required: 0,"),
        "entry must seed object_required to zero (ordinary)"
    );
    // Exactly one arming site in entry, and it names the marker helper.
    assert_eq!(
        entry.matches("object_marker_for").count(),
        1,
        "entry must arm the object marker at exactly one site"
    );
    // No other write arms the seed.
    assert_eq!(
        entry.matches("seed.object_required =").count(),
        1,
        "entry must assign seed.object_required exactly once (the guarded arm)"
    );
    // That site is exactly the allowlisted-policy branch body: match
    // the full branch block so moving the call below the `if`
    // block's closing brace fails. Count-only calls keep the zero
    // seed (no marker); only ordinary calls arm it.
    assert!(
        entry.contains(
            "if flags & FLAG_POLICY_ALLOWLISTED != 0 {\n        seed.object_required = if count_only {\n            0\n        } else {\n            object_marker_for(cookie_of(&ctx))\n        };\n    }"
        ),
        "the marker call must be the body of the allowlisted-policy branch"
    );
}

/// KEM entry acquisition runs only through the shared KEM adapter:
/// the generic input/result paths skip both KEM actions, and the one
/// KEM wrapper binds the build's FULL gate plus the owned call's
/// validated S1 output verdict. No direct arg-7 or template read may
/// bypass the adapter.
#[test]
fn object_kem_entry_runs_only_through_the_shared_adapter() {
    let source = bpf_source();
    let fill = source_between(&source, "fn object_fill_entry(", "fn object_entry_derive(");
    assert!(
        fill.contains("OBJECT_ACTION_ENCAPSULATE") && fill.contains("OBJECT_ACTION_DECAPSULATE"),
        "generic input acquisition must skip both KEM actions"
    );
    let results = source_between(&source, "fn object_entry_results(", "fn object_entry_find(");
    assert!(
        results.contains("OBJECT_ACTION_ENCAPSULATE")
            && results.contains("OBJECT_ACTION_DECAPSULATE"),
        "generic result retention must skip both KEM actions"
    );
    let kem = source_between(&source, "fn object_entry_kem(", "fn object_entry_results(");
    assert!(
        kem.contains("adapter_kem_entry"),
        "the KEM wrapper must call the shared adapter"
    );
    assert!(
        kem.contains("KEM_CAPTURE_WIRED"),
        "the KEM wrapper must pass the build FULL gate, never a literal"
    );
    assert!(
        kem.contains("OUTPUT_MASK") && kem.contains("OUTPUT_NON_NULL"),
        "the KEM wrapper must derive the query verdict from the owned S1 output state"
    );
    let entry = source_between(
        &source,
        "fn p11_entry_impl<const TEMPLATE_MODE: u8, const ENTRY_ABI: u8, const JOURNAL: bool>(",
        "fn p11_return_impl<const JOURNAL: bool, const LENGTH: bool>(ctx: RetProbeContext) -> u32 {",
    );
    assert_eq!(
        entry.matches("object_entry_kem(").count(),
        1,
        "entry must call the KEM wrapper at exactly one site"
    );
}

/// Finding 4 (policy/flavor selection): KEM acquisition activates only
/// under the selected FULL allowlisted gate. This witness consumes the
/// actual selected build switches and executes the real gating seam in
/// every configuration cell (default FULL, Host P0, unsafe): the marker
/// arm (allowlisted policy only), the behind-required wrapper call, the
/// aggregate constructor (never a side), the shared entry adapter driven
/// with the cell's own gate, and the counter bank objects (aggregate
/// roots only, no object-entry code). P0, every counter mode, aggregate,
/// unsafe policy and unknown/count-only providers select no new KEM
/// acquisition. The FULL exact fetch lists are the S1 control: the
/// allowlisted S1 fields flow (no less), nothing new reads (no more).
///
/// The host `KEM_CAPTURE_WIRED` const is deliberately NOT the cell gate:
/// root features never forward to the host common crate, so it stays
/// FULL in every root cell; P0 reaches only the Detailed BPF bytes via
/// build.rs. The cell gate here is the root selection itself.
#[test]
fn object_kem_policy_and_flavor_zero_new_reads() {
    use p11scope_ebpf_common::object_flow::adapter_kem_entry;
    use p11scope_ebpf_common::object_wire::{ObjectStart, canonical_object_wire};
    use p11scope_ebpf_common::{ImageIdentity, LinuxLayout};

    // The actual selected switches drive every leg below.
    let p0 = cfg!(feature = "stub-object-attributes");
    let unsafe_build = cfg!(feature = "unsafe-unvalidated-metadata");
    let gate = !p0;

    // Marker arm (every cell, including unsafe/P0): ordinary seed,
    // exactly one arm site, exactly the allowlisted branch. Unsafe and
    // unknown/count-only providers keep the zero seed.
    let source = bpf_source();
    let entry = source_between(
        &source,
        "fn p11_entry_impl<const TEMPLATE_MODE: u8, const ENTRY_ABI: u8, const JOURNAL: bool>(",
        "fn p11_return_impl<const JOURNAL: bool, const LENGTH: bool>(ctx: RetProbeContext) -> u32 {",
    );
    assert!(
        entry.contains("object_required: 0,"),
        "entry must seed object_required to zero (ordinary)"
    );
    assert_eq!(
        entry.matches("object_marker_for").count(),
        1,
        "entry must arm the object marker at exactly one site"
    );
    assert!(
        entry.contains(
            "if flags & FLAG_POLICY_ALLOWLISTED != 0 {\n        seed.object_required = if count_only {\n            0\n        } else {\n            object_marker_for(cookie_of(&ctx))\n        };\n    }"
        ),
        "the marker call must be the body of the allowlisted-policy branch"
    );

    // KEM-behind-required: no KEM acquisition before the required gate;
    // exactly one wrapper call behind it, passing the build gate.
    let before_required = source_between(
        &source,
        "fn p11_entry_impl<const TEMPLATE_MODE: u8, const ENTRY_ABI: u8, const JOURNAL: bool>(",
        "if object_required != 0 {",
    );
    assert!(
        !before_required.contains("object_entry_kem("),
        "no KEM acquisition before the required gate (unsafe={unsafe_build})"
    );
    let required_region =
        source_between(&source, "if object_required != 0 {", "fn p11_return_impl<");
    assert_eq!(
        required_region.matches("object_entry_kem(").count(),
        1,
        "the KEM wrapper runs at exactly one site behind the required gate"
    );
    let kem = source_between(&source, "fn object_entry_kem(", "fn object_entry_results(");
    assert!(
        kem.contains("KEM_CAPTURE_WIRED"),
        "the KEM wrapper must pass the build gate, never a literal"
    );

    // Aggregate constructor (native): accounting-only delegation with a
    // null side source; no side allocation for any call including KEM.
    // The runtime no-side proof is the aggregate neighbor (owner suite).
    let native =
        std::fs::read_to_string("crates/ebpf/native/task_owner.c").expect("read native owner");
    let aggregate = source_between(
        &native,
        "u32 p11_owner_start_aggregate(",
        "/* Validated live subordinate row, or NULL.",
    );
    assert!(
        aggregate.contains("begin_owned_start(key, (void *)0, timestamp, 1)"),
        "aggregate must delegate with a null side source"
    );
    assert!(
        !aggregate.contains("object_side_alloc") && !aggregate.contains("OBJECT_START"),
        "aggregate must name no side allocation"
    );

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

/// The private validated tail accompanies the owned H3 routed call into
/// the consuming admission result, but it cannot construct the H9 model:
/// no ObjectDomain, OriginFact, RefCut, CallToken, CompleteInputPrefix,
/// and no ObjectSemantics::{begin,complete,settle} in the transport. Only the
/// three exact borrowed model parameters on Joint delivery callbacks may name
/// ObjectSemantics; their bodies and other transport remain construction-free.
#[test]
fn object_producer_tail_builds_no_model() {
    // Existence: the transport carries the tail end to end.
    let capture = split_sources::read("src/semantic_capture.rs").to_owned();
    assert!(
        capture.contains("decoded: DecodedEventRecord"),
        "RoutedCall must carry the decoded envelope with its tail"
    );
    assert!(
        capture.contains("fn into_object_tail(self) -> Option<ValidatedObjectCall>"),
        "RoutedCall must hand its tail move-only to the sole consumer"
    );
    let input = split_sources::read("src/discovery/caller_registry/instance_input.rs").to_owned();
    assert!(
        input.contains("fn apply_instance"),
        "adapter read covers split children, not just the residual root"
    );
    assert!(
        input.matches("object: Option<ValidatedObjectCall>").count() >= 2,
        "CallEvidence and the admission result must carry the tail"
    );
    // Absence: no model construction in the H7 transport windows.
    for (name, body) in [
        (
            "src/events.rs",
            split_sources::read("src/events.rs").to_owned(),
        ),
        ("src/semantic_capture.rs", capture),
        ("src/discovery/caller_registry/instance_input.rs", input),
    ] {
        assert_eq!(
            transport_boundaries::model_marker(name, &body),
            None,
            "{name} transport must not name the H9 model outside sanctioned borrowed parameters"
        );
    }
    let coordinator =
        split_sources::read("src/discovery/inventory_coordinator/semantics.rs").to_owned();
    assert_eq!(
        transport_boundaries::model_marker(
            "src/discovery/inventory_coordinator/semantics.rs",
            &coordinator
        ),
        None,
        "coordinator transport must not name the H9 model"
    );
}

/// The tail and its envelopes carry raw target words: no raw-value
/// Debug/Serialize anywhere on the H7 transport path.
#[test]
fn object_producer_tail_has_no_raw_debug_or_serialize() {
    let wire =
        std::fs::read_to_string("crates/ebpf-common/src/object_wire.rs").expect("read object wire");
    let validated = source_between(
        &wire,
        "pub struct ValidatedObjectCall {",
        "/// Meaning of a START `object_required` marker word against the frozen",
    );
    // No Debug derive/impl and no Serialize: only the doc comment names
    // the deliberately absent Debug.
    assert!(
        !validated.contains("Serialize")
            && !validated.contains("Debug for ValidatedObjectCall")
            && !validated.contains("derive("),
        "ValidatedObjectCall must stay Debug/Serialize-free"
    );
    let head = wire
        .find("pub struct ValidatedObjectCall {")
        .expect("validated tail struct");
    assert!(
        wire[head.saturating_sub(200)..head].contains("#[derive(Clone, Copy)]"),
        "ValidatedObjectCall derives only Clone and Copy"
    );
    // Existence: the envelopes that must stay redacted.
    let adapter = split_sources::read("src/discovery/caller_registry/instance_input.rs").to_owned();
    assert!(
        adapter.contains("fn apply_instance"),
        "adapter read covers split children, not just the residual root"
    );
    for (path, body, redacted) in [
        (
            "src/events.rs",
            std::fs::read_to_string("src/events.rs").expect("read events"),
            "pub(crate) struct DecodedEventRecord {",
        ),
        (
            "src/discovery/caller_registry/instance_input.rs",
            adapter,
            "pub(crate) struct CallEvidence {",
        ),
    ] {
        assert!(
            body.contains("Option<ValidatedObjectCall>"),
            "{path} must carry the private validated tail"
        );
        assert!(
            transport_boundaries::transport_has_no_serialize(&body),
            "{path} transport must not Serialize raw tails"
        );
        let _ = redacted;
    }
    let input = split_sources::read("src/discovery/caller_registry/instance_input.rs").to_owned();
    assert!(
        input.contains("fn apply_instance"),
        "adapter read covers split children, not just the residual root"
    );
    assert!(
        input.contains("CallEvidence(<private>)"),
        "CallEvidence Debug must stay redacted"
    );
}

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

/// Every production attribute read must be a read the oracle also
/// performs: the production path may read less (nothing, while E4 is
/// unwired) but never more. Guards a wired E4 against over-reading.
fn assert_reads_subset(
    prod: &std::cell::RefCell<adapter::FakeTarget>,
    oracle: &std::cell::RefCell<adapter::FakeTarget>,
    what: &str,
) {
    for entry in prod.borrow().log().iter() {
        assert!(
            oracle.borrow().log().contains(entry),
            "{what}: production read {entry:?} is outside the oracle set"
        );
    }
}
