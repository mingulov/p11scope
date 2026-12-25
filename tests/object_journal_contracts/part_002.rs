/// P1 executes the real journal-selected native globals. No production
/// define, BPF load or live authority is enabled by this host fixture.
#[test]
fn object_journal_native_producer_preserves_wire_and_custody() {
    use p11scope_ebpf_common::object_journal::{JournalRecord, decode_journal_record};
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    use std::process::Command;
    let work = tempfile::tempdir().expect("native producer fixture");
    for (name, defines) in [
        ("default", vec![]),
        ("small", vec!["-DP11SCOPE_SMALL_STATE_MAPS"]),
        ("wide", vec!["-DP11SCOPE_OWNER_SLOT_BOUND=2112U"]),
    ] {
        let executable = work.path().join(name);
        let output = Command::new("clang-18")
            .args([
                "-O2",
                "-g",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-pthread",
                "-DP11SCOPE_OBJECT_JOURNAL",
                "-I",
                "crates/ebpf/native",
                "tests/fixtures/object-journal/journal_owner_tests.c",
                "-o",
            ])
            .arg(&executable)
            .args(defines)
            .output()
            .expect("compile producer fixture");
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let dump = work.path().join(format!("dump-{name}"));
        std::fs::create_dir(&dump).unwrap();
        let output = Command::new(executable)
            .arg("producer")
            .env("P11_JOURNAL_PRODUCER_DUMP_DIR", &dump)
            .output()
            .expect("run producer fixture");
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let descriptors = publish_object_descriptors();
        let mut counts = [0usize; 3];
        for entry in std::fs::read_dir(&dump).unwrap() {
            let path = entry.unwrap().path();
            let bytes = std::fs::read(&path).unwrap();
            let record = decode_journal_record(&bytes, &descriptors).unwrap_or_else(|| {
                panic!(
                    "{name}: {} ({} bytes) does not validate",
                    path.display(),
                    bytes.len()
                )
            });
            counts[match record {
                JournalRecord::Begin(_) => 0,
                JournalRecord::End(_) => 1,
                JournalRecord::Abandon(_) => 2,
            }] += 1;
        }
        // The small flavor's one-entry side map admits one fewer live
        // BEGIN (and its cleanup ABANDON) in the multi-slot cleanup case.
        // The two single-slot stop-gate sections run only through the
        // FFI batteries (production admission verdicts need the Rust
        // driver), so this battery carries no closed-gate BEGIN and no
        // open-gate BEGIN/ABANDON pair.
        let expected = if name == "small" {
            [33, 1, 20]
        } else {
            [34, 1, 21]
        };
        assert_eq!(counts, expected, "exact producer record selection");
    }
    assert_eq!(
        std::mem::size_of::<p11scope_ebpf_common::SlotSemantics>(),
        18
    );
    assert_eq!(
        std::mem::offset_of!(p11scope_ebpf_common::SlotSemantics, session_arg),
        6
    );
    assert_eq!(
        std::mem::size_of::<p11scope_ebpf_common::InstanceEntry>(),
        24
    );
    assert_eq!(
        std::mem::offset_of!(p11scope_ebpf_common::InstanceEntry, entry_stamp),
        8
    );
    use p11scope_ebpf_common::CallStart;
    assert_eq!(std::mem::size_of::<CallStart>(), 288);
    assert_eq!(
        [
            std::mem::offset_of!(CallStart, ts_ns),
            std::mem::offset_of!(CallStart, session),
            std::mem::offset_of!(CallStart, slot_id),
            std::mem::offset_of!(CallStart, mechanism),
            std::mem::offset_of!(CallStart, flags),
            std::mem::offset_of!(CallStart, user_type),
            std::mem::offset_of!(CallStart, capture),
            std::mem::offset_of!(CallStart, object_required),
            std::mem::offset_of!(CallStart, image),
        ],
        [0, 8, 16, 24, 40, 56, 256, 264, 272],
        "actual retained START words copied by the native producer"
    );
}

/// N4: the journal unit's BPF-subprogram call shape is covered, not
/// just its host behavior. The real pipeline compiles native units
/// with `-emit-llvm` (no backend), which cannot see the BPF
/// five-scalar-argument limit — a six-argument noinline leaf passed
/// both the real build and the host suite. Full backend codegen per
/// object flavor fails such leaves here instead. task_owner.c stays
/// out: its standalone backend stack estimate is stricter than the
/// real -emit-llvm pipeline it ships through (pre-existing,
/// unrelated to this restriction).
///
/// The same objects show what the journal may ask of the kernel: map
/// lookups, updates, deletes and ring records, so no target read, no task
/// read and no clock of its own.
#[test]
fn object_journal_bpf_call_shape() {
    use std::process::Command;

    let temporary = tempfile::tempdir().expect("native BPF shape directory");
    let matrix: &[(&str, &[&str])] = &[
        ("default", &[]),
        ("small", &["-DP11SCOPE_SMALL_STATE_MAPS"]),
        ("wide", &["-DP11SCOPE_OWNER_SLOT_BOUND=2112"]),
        ("inventory", &["-DP11SCOPE_INVENTORY_ONLY"]),
        (
            "small-inventory",
            &["-DP11SCOPE_SMALL_STATE_MAPS", "-DP11SCOPE_INVENTORY_ONLY"],
        ),
    ];
    for (name, defines) in matrix {
        let object = temporary.path().join(format!("object-journal-{name}.o"));
        let mut compiler = Command::new("clang-18");
        compiler
            .args([
                "-target",
                "bpf",
                "-O2",
                "-g",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-c",
                "-I",
                "crates/ebpf/native",
                "crates/ebpf/native/object_journal.c",
                "-o",
            ])
            .arg(&object)
            .args(*defines);
        let output = compiler.output().expect("execute clang-18");
        assert!(
            output.status.success(),
            "native BPF codegen [{name}]: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let bytes = std::fs::read(&object).expect("read the native object");
        let parsed = aya_obj::Object::parse(&bytes).expect("parse the native object");
        let helpers: std::collections::BTreeSet<i32> = parsed
            .functions
            .values()
            .flat_map(|function| &function.instructions)
            .filter(|instruction| instruction.code == 0x85 && instruction.src_reg() == 0)
            .map(|instruction| instruction.imm)
            .collect();
        // lookup, update, delete, ringbuf reserve/submit/discard.
        let allowed = [1, 2, 3, 131, 132, 133];
        // The inventory flavors compile the producer out.
        assert!(
            !helpers.is_empty() || name.ends_with("inventory"),
            "{name}: the object calls no helper"
        );
        assert!(
            helpers.iter().all(|helper| allowed.contains(helper)),
            "{name}: the journal calls a helper outside {allowed:?}: {helpers:?}"
        );
    }
}

/// H8-D atomic birth marker: the native publication/dirty/readback/
/// admission implementation compiles and its actual fixture passes
/// unprivileged. This host fixture enables no production define or load.
/// The ruled budget is 2^24 admissions per recording, and the native cap
/// is the shared one (asserted while the fixture compiles).
#[test]
fn object_journal_birth_marker() {
    use std::process::Command;

    let temporary = tempfile::tempdir().expect("native marker test directory");
    let binary = temporary.path().join("journal-marker");
    let cap = p11scope_ebpf_common::journal_marker::MARKER_ADMIT_CAP;
    assert_eq!(cap, 1 << 24, "the ruled marker budget per recording");
    let output = Command::new("clang-18")
        .args([
            "-O2",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pthread",
            "-I",
            "crates/ebpf/native",
            "tests/fixtures/object-journal/journal_marker_tests.c",
            "-o",
        ])
        .arg(&binary)
        .arg(format!("-DP11SCOPE_TEST_ADMIT_CAP={cap}ULL"))
        .output()
        .expect("execute clang-18");
    assert!(
        output.status.success(),
        "native marker compile: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = Command::new(binary)
        .output()
        .expect("execute native marker test");
    assert!(
        output.status.success(),
        "native marker test: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Independent build-selection expectations from the switch requests and
/// the build inputs, never from the build's own output.
fn small_build_requested() -> bool {
    option_env!("P11SCOPE_SMALL_RING").is_some_and(|value| value == "1" || value == "true")
        || option_env!("P11SCOPE_SMALL_STATE_MAPS")
            .is_some_and(|value| value == "1" || value == "true")
        || option_env!("P11SCOPE_SMALL_DISCOVERY_RING")
            .is_some_and(|value| value == "1" || value == "true")
}

fn expected_journal_selected() -> bool {
    let carriable = !cfg!(feature = "unsafe-unvalidated-metadata")
        && !small_build_requested()
        && option_env!("P11SCOPE_JOURNAL_PROOF") != Some("1")
        && option_env!("P11SCOPE_COUNTER_ARTIFACTS") != Some("1");
    match option_env!("P11SCOPE_JOURNAL") {
        None => carriable,
        Some("1") => true,
        Some("0") => false,
        Some(other) => panic!("malformed P11SCOPE_JOURNAL request {other:?}"),
    }
}

fn expected_marker_enabled() -> bool {
    match option_env!("P11SCOPE_BIRTH_MARKER") {
        None => expected_journal_selected(),
        Some("1") => true,
        Some("0") => false,
        Some(other) => panic!("malformed P11SCOPE_BIRTH_MARKER request {other:?}"),
    }
}

/// H8-D marker host selection: this compilation's cfg and build receipt
/// track the marker request and the build inputs exactly, so the default
/// carriable build stays marker-on, incompatible and `=0` builds stay
/// marker-off, and the opt-in build flips on.
#[test]
fn object_journal_birth_marker_host_selection_tracks_request() {
    let expected = expected_marker_enabled();
    assert_eq!(
        cfg!(p11scope_birth_marker),
        expected,
        "host cfg must track the request and the build inputs"
    );
    assert_eq!(
        env!("P11SCOPE_BIRTH_MARKER_ENABLED"),
        if expected { "1" } else { "0" },
        "host receipt must track the request and the build inputs"
    );
}

/// H8-D marker BPF selection: the Detailed rustflags carry the marker cfg
/// exactly when requested; inventory and counter flavors never carry it,
/// so no Inventory/counter build mints births in either mode.
#[test]
fn object_journal_birth_marker_detailed_flags_tracks_request() {
    const FLAG: &str = "--cfg=p11scope_birth_marker";
    let expected = expected_marker_enabled();
    assert_eq!(
        env!("P11SCOPE_BPF_RUSTFLAGS_DETAILED").contains(FLAG),
        expected,
        "Detailed BPF flags must track the request and the build inputs"
    );
    let mut plain = vec![
        ("inventory", env!("P11SCOPE_BPF_RUSTFLAGS_INVENTORY")),
        (
            "inventory-callers",
            env!("P11SCOPE_BPF_RUSTFLAGS_INVENTORY_CALLERS"),
        ),
    ];
    for (name, flags) in [
        (
            "counter-counts",
            option_env!("P11SCOPE_BPF_RUSTFLAGS_COUNTER_COUNTS"),
        ),
        (
            "counter-timestamps",
            option_env!("P11SCOPE_BPF_RUSTFLAGS_COUNTER_TIMESTAMPS"),
        ),
        (
            "counter-latency",
            option_env!("P11SCOPE_BPF_RUSTFLAGS_COUNTER_LATENCY"),
        ),
        (
            "counter-counts-proof",
            option_env!("P11SCOPE_BPF_RUSTFLAGS_COUNTER_COUNTS_PROOF"),
        ),
        (
            "counter-timestamps-proof",
            option_env!("P11SCOPE_BPF_RUSTFLAGS_COUNTER_TIMESTAMPS_PROOF"),
        ),
        (
            "counter-latency-proof",
            option_env!("P11SCOPE_BPF_RUSTFLAGS_COUNTER_LATENCY_PROOF"),
        ),
    ] {
        if let Some(flags) = flags {
            plain.push((name, flags));
        }
    }
    for (name, flags) in plain {
        assert!(
            !flags.contains(FLAG),
            "{name} BPF flags must never carry the marker cfg"
        );
    }
}

/// H8-D marker object bytes: the built Detailed object carries the
/// control map and both marker globals exactly when requested;
/// inventory objects carry neither in either mode.
#[test]
fn object_journal_birth_marker_detailed_object_tracks_request() {
    const MAP: &str = "JOURNAL_MARKER_CTL";
    const GLOBALS: [&str; 2] = ["p11_instance_exec_birth", "p11_instance_scope_gap"];
    let expected = expected_marker_enabled();
    let object = aya_obj::Object::parse(p11scope::EBPF_OBJECT).expect("parse Detailed object");
    assert_eq!(
        object.maps.contains_key(MAP),
        expected,
        "Detailed marker map must track the request and the build inputs"
    );
    for global in GLOBALS {
        assert_eq!(
            object
                .functions
                .values()
                .any(|function| function.name == global),
            expected,
            "Detailed {global} must track the request and the build inputs"
        );
    }
    for (name, bytes) in [
        ("inventory", p11scope::EBPF_INVENTORY_OBJECT),
        ("inventory-callers", p11scope::EBPF_INVENTORY_CALLERS_OBJECT),
    ] {
        let object = aya_obj::Object::parse(bytes).expect("parse inventory object");
        assert!(
            !object.maps.contains_key(MAP),
            "{name} must not allocate the marker control map"
        );
        for global in GLOBALS {
            assert!(
                !object
                    .functions
                    .values()
                    .any(|function| function.name == global),
                "{name} must not retain {global}"
            );
        }
    }
}
