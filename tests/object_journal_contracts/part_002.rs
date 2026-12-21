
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
    let source = include_str!("../../crates/ebpf/native/object_journal.c");
    for forbidden in [
        "probe_read",
        "core_read",
        "preserve_access_index",
        "get_current_task",
        "get_current_pid_tgid",
        "ktime_get_ns",
    ] {
        assert!(!source.contains(forbidden), "new target read: {forbidden}");
    }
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
    }
}

/// N8/C4/N9: the reserve/fault/cleanup/submit matrix is pinned by
/// ORDERING, not names. Combined transactions and their helpers never
/// discard. The historical root handles uncommitted reservations; the new
/// outer P1 BEGIN handles its own reservation after raising gap/loss,
/// checked by the fixture's discard callback. Each combined transaction reports
/// its fault cell BEFORE handing its uncommitted reservation back;
/// terminals submit only after their required cleanup commits; and
/// each operation accepts only its own publication kind.
#[test]
fn object_journal_transaction_ordering_matrix() {
    let source = std::fs::read_to_string("crates/ebpf/native/object_journal.c")
        .expect("read native journal transactions");
    let lines: Vec<&str> = source.lines().collect();
    // This file opens every function body with a lone `{` (control-flow
    // braces stay same-line): the nearest signature above a lone `{`
    // names the enclosing function.
    let mut current = String::from("none");
    let mut functions: std::collections::HashMap<String, Vec<(usize, &str)>> =
        std::collections::HashMap::new();
    for (index, line) in lines.iter().enumerate() {
        if line.trim() == "{" {
            for candidate in lines[..index].iter().rev() {
                if let Some(paren) = candidate.rfind('(') {
                    let before = candidate[..paren].trim_end();
                    if let Some(name) = before
                        .split(|c: char| !c.is_alphanumeric() && c != '_')
                        .next_back()
                    {
                        current = name.to_string();
                    }
                    break;
                }
            }
            continue;
        }
        functions
            .entry(current.clone())
            .or_default()
            .push((index + 1, line.trim_start()));
    }
    // N8: only the ring delegation and the new outer P1 BEGIN may discard.
    // Combined transactions and their helpers still return reservations.
    for (name, body) in &functions {
        for (number, text) in body {
            if !(text.starts_with("p11_journal_discard(")
                || text.starts_with("journal_ring_discard("))
            {
                continue;
            }
            assert!(
                name == "p11_journal_discard" || name == "p11_journal_begin",
                "discard site in {name} (line {number}): combined transactions never discard",
            );
        }
    }
    for operation in [
        "p11_journal_combined_entry",
        "p11_journal_combined_return",
        "p11_journal_combined_remove",
    ] {
        let body = functions.get(operation).expect("combined body present");
        // N8: the fault cell reports BEFORE every handoff: each
        // `uncommitted = record` line has a fault-cell store above it
        // in the same body.
        let handoffs: Vec<usize> = body
            .iter()
            .filter(|(_, text)| text.contains("uncommitted = record"))
            .map(|(number, _)| *number)
            .collect();
        assert!(
            !handoffs.is_empty(),
            "{operation} must hand its reservation back to the root"
        );
        let stores: Vec<usize> = body
            .iter()
            .filter(|(_, text)| text.contains("*txn->fault_out =") && !text.contains("=="))
            .map(|(number, _)| *number)
            .collect();
        for handoff in &handoffs {
            assert!(
                stores.iter().any(|store| store < handoff),
                "{operation} line {handoff}: handoff without a fault store above it"
            );
        }
    }
    // N9: END submits only after the START leg commits; ABANDON only
    // after the START leg runs (past the `start_leg` label).
    let body = functions
        .get("p11_journal_combined_return")
        .expect("return body present");
    let submit = body
        .iter()
        .find(|(_, text)| text.starts_with("p11_journal_submit("))
        .map(|(number, _)| *number)
        .expect("return submits its terminal");
    let retired = body
        .iter()
        .find(|(_, text)| text.contains("p11_owner_start_remove"))
        .map(|(number, _)| *number)
        .expect("return retires its START leg");
    assert!(
        retired < submit,
        "return submits END (line {submit}) before its START leg commits (line {retired})"
    );
    let body = functions
        .get("p11_journal_combined_remove")
        .expect("remove body present");
    let submit = body
        .iter()
        .filter(|(_, text)| text.starts_with("p11_journal_submit("))
        .map(|(number, _)| *number)
        .collect::<Vec<_>>();
    assert_eq!(
        submit.len(),
        1,
        "remove holds exactly one terminal submit, found {submit:?}"
    );
    let leg = body
        .iter()
        .find(|(_, text)| text.starts_with("start_leg:"))
        .map(|(number, _)| *number)
        .expect("remove sequences its START leg");
    assert!(
        leg < submit[0],
        "remove submits ABANDON (line {}) before its START leg (line {leg})",
        submit[0]
    );
    // C4: each operation gates its own publication kind at its entry
    // point — a wrong-kind template never reaches the shared fill.
    for (operation, kind) in [
        ("p11_journal_combined_entry", "JOURNAL_KIND_BEGIN"),
        ("p11_journal_combined_return", "JOURNAL_KIND_END"),
        ("p11_journal_combined_remove", "JOURNAL_KIND_ABANDON"),
    ] {
        let body = functions.get(operation).expect("combined body present");
        assert!(
            body.iter().any(|(_, text)| text.contains(kind)),
            "{operation} must gate its {kind} publication kind"
        );
    }
}

/// Ordinary roots stay journal-free: no ordinary BPF root wires the
/// journal transaction leaves; only the cfg-gated journal roots module
/// reaches the producer. The slice-D birth marker globals are live
/// (wired from the exec, entry and return roots through
/// `p11_instance_*` names that carry none of these literals). The ban
/// covers the whole file text, including comments and extern names, so
/// marker call sites must keep those words out of their spellings. The
/// positive control below pins the one gated module that does wire the
/// producer, so this contract cannot pass by deleting the producer.
#[test]
fn object_journal_leaves_are_inactive() {
    for program in ["main.rs", "inventory.rs", "inventory_callers.rs"] {
        let path = format!("crates/ebpf/src/{program}");
        let source = std::fs::read_to_string(&path).expect("read BPF program");
        // Pure shared wire types/reason constants carry no native producer.
        // The only root module inclusion is independently private-gated;
        // actual OFF/ON object isolation is checked by the private ELF suite.
        let source = if program == "main.rs" {
            assert!(source.contains("#[cfg(p11scope_journal_roots)]\nmod journal_roots;"));
            source.replace(
                "p11scope_ebpf_common::object_journal",
                "SHARED_JOURNAL_WIRE",
            )
        } else {
            source
        };
        for symbol in [
            "p11_journal_",
            "JOURNAL_START",
            "journal_thread",
            "journal_sequence",
            "journal_bootstrap",
            "journal_marker",
            "JOURNAL_MARKER_CTL",
            "object_journal",
        ] {
            assert!(
                !source.contains(symbol),
                "{program} must not wire journal custody ({symbol})"
            );
        }
    }
    let roots = std::fs::read_to_string("crates/ebpf/src/journal_roots.rs")
        .expect("read journal roots module");
    for symbol in [
        "p11_journal_begin",
        "p11_journal_returning",
        "p11_owner_start_remove_reason",
        "p11_entry_journal",
        "p11_return_journal",
    ] {
        assert!(
            roots.contains(symbol),
            "journal roots must wire the real producer ({symbol})"
        );
    }
}

/// H8-D atomic birth marker: the native publication/dirty/readback/
/// admission implementation compiles and its actual fixture passes
/// unprivileged. This host fixture enables no production define or load.
#[test]
fn object_journal_birth_marker() {
    use std::process::Command;

    let temporary = tempfile::tempdir().expect("native marker test directory");
    let binary = temporary.path().join("journal-marker");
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

/// H8-D birth marker budget: the native cap and the shared Rust cap are
/// one number, so a later budget change is a single small commit. The
/// ruled budget is 2^24 admissions per recording.
#[test]
fn object_journal_marker_cap_matches_native() {
    let header = std::fs::read_to_string("crates/ebpf/native/journal_marker.h")
        .expect("read native marker header");
    let define = "#define P11_JOURNAL_MARKER_ADMIT_CAP";
    let line = header
        .lines()
        .find(|line| line.starts_with(define))
        .expect("native cap define");
    let literal = line[define.len()..].trim().trim_end_matches("ULL").trim();
    let native: u64 = literal.parse().expect("native cap parses");
    assert_eq!(
        native,
        p11scope_ebpf_common::journal_marker::MARKER_ADMIT_CAP,
        "native and Rust marker caps must match"
    );
    assert_eq!(
        p11scope_ebpf_common::journal_marker::MARKER_ADMIT_CAP,
        1 << 24,
        "the ruled marker budget is 2^24 per recording"
    );
}

/// Abandoned-call signal: the native cleanup outcome and the exit root's
/// copy are one number, so a later renumbering is a single small commit.
/// 2 means a healthy settle abandoned at least one live START; only 1 is
/// failure.
#[test]
fn object_journal_cleanup_abandoned_code_matches_native() {
    let header = std::fs::read_to_string("crates/ebpf/native/task_owner.h")
        .expect("read native owner header");
    let define = "#define P11_OWNER_CLEANUP_ABANDONED_START";
    let line = header
        .lines()
        .find(|line| line.starts_with(define))
        .expect("native abandoned-start code define");
    let literal = line[define.len()..].trim().trim_end_matches('U').trim();
    let native: u32 = literal.parse().expect("native code parses");
    let source = std::fs::read_to_string("crates/ebpf/src/main.rs").expect("read BPF roots");
    let binding = "const OWNER_CLEANUP_ABANDONED_START: u32 = ";
    let line = source
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with(binding))
        .expect("exit root abandoned-start code");
    let literal = line[binding.len()..].trim().trim_end_matches(';').trim();
    let bound: u32 = literal.parse().expect("bound code parses");
    assert_eq!(
        native, bound,
        "native and exit-root abandoned-start codes must match"
    );
    assert_eq!(bound, 2, "the abandoned-start code is 2 (only 1 fails)");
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
        && option_env!("P11SCOPE_IMAGE_BANK_PROOF") != Some("1")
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

/// H8-D marker build gate: `P11SCOPE_BIRTH_MARKER` (unset follows the
/// journal decision, 0 = off, 1 = on) derives one decision; the native
/// unit, the instance-epoch define, the Rust cfg and the two global
/// exports share one predicate, so a future Detailed bank object cannot
/// half-link the marker (unit without exports, or the reverse).
#[test]
fn object_journal_marker_build_uses_one_gate() {
    let build = std::fs::read_to_string("build.rs").expect("read build script");
    let lines: Vec<&str> = build.lines().collect();
    let binding = "let journal_marker =";
    let predicates: Vec<&&str> = lines
        .iter()
        .filter(|line| line.trim_start().starts_with(binding))
        .collect();
    assert_eq!(
        predicates.len(),
        1,
        "the marker build must share one predicate"
    );
    assert!(
        !build.contains("const BIRTH_MARKER_ENABLED"),
        "the marker const is replaced by the P11SCOPE_BIRTH_MARKER derivation"
    );
    let at = lines
        .iter()
        .position(|line| line.contains("fn birth_marker_requested() -> BirthMarkerRequest"))
        .expect("marker derivation");
    let derivation = lines[at..at + 8].join("\n");
    for arm in [
        "P11SCOPE_BIRTH_MARKER",
        "NotPresent) => BirthMarkerRequest::Unset",
        "Ok(\"1\") => BirthMarkerRequest::Enabled",
        "Ok(\"0\") => BirthMarkerRequest::Disabled",
        "P11SCOPE_BIRTH_MARKER must be unset, 0 or 1",
    ] {
        assert!(
            derivation.contains(arm),
            "the marker derivation must map unset/1/0 to Unset/Enabled/Disabled: {arm}"
        );
    }
    assert!(
        build.contains("BirthMarkerRequest::Unset => production_journal"),
        "an unset marker must follow the journal decision"
    );
    assert!(
        build.contains("cargo:rerun-if-env-changed=P11SCOPE_BIRTH_MARKER"),
        "the marker derivation must declare its environment input"
    );
    let predicate = build
        .split_once(binding)
        .expect("single marker predicate")
        .1
        .split(';')
        .next()
        .expect("terminated marker predicate");
    assert!(
        predicate.contains("birth_marker")
            && predicate.contains("BpfFlavor::Detailed")
            && predicate.contains("!counter_bank_proof")
            && !predicate.contains("BIRTH_MARKER"),
        "the shared gate must select Detailed non-bank builds: {}",
        predicate
    );
    for anchor in [
        "selected_native_units.push(\"journal_marker\")",
        "\"-DP11SCOPE_JOURNAL_MARKER\"",
        "\"link-arg=--export=p11_instance_scope_gap\"",
        "\"--cfg=p11scope_birth_marker\"",
    ] {
        let at = lines
            .iter()
            .position(|line| line.contains(anchor))
            .unwrap_or_else(|| panic!("marker build site is missing: {anchor}"));
        let guard = lines[at.saturating_sub(8)..at]
            .iter()
            .rev()
            .find(|line| line.trim_start().starts_with("if "))
            .unwrap_or_else(|| panic!("marker build site has no gate: {anchor}"));
        assert!(
            guard.contains("journal_marker") && !guard.contains("matches!"),
            "marker build site must use the shared gate: {anchor} under {guard}"
        );
    }
    let host = build
        .split("cargo:rustc-cfg=p11scope_birth_marker")
        .next()
        .expect("host cfg site");
    assert!(build.contains("cargo:rustc-cfg=p11scope_birth_marker"));
    assert!(
        host.lines()
            .rev()
            .take(2)
            .any(|line| line.contains("if birth_marker"))
    );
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

#[test]
fn object_journal_marker_calls_and_declarations_share_the_gate() {
    let source = std::fs::read_to_string("crates/ebpf/src/main.rs").expect("read BPF roots");
    let lines: Vec<_> = source.lines().collect();
    // Each return implementation is bounded separately: the head (entry
    // roots, native shims, declarations), the entry root (ABI, identity,
    // START and untracked tail-wrapper drop arms), the return dispatch,
    // the ordinary half and the ordinary and generic object copies (one
    // ring-loss gap arm each). The whole-file total below guards against
    // added sites; every site is justified in its own region.
    let boundaries: &[(&str, &str)] = &[
        ("head", ""),
        ("entry", "fn p11_entry_impl"),
        ("dispatch", "fn p11_return_impl"),
        ("ordinary", "fn ordinary_return("),
        ("object_ordinary", "fn object_return_ordinary("),
        (
            "generic",
            "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
        ),
    ];
    let mut starts = Vec::new();
    for (name, anchor) in boundaries {
        if anchor.is_empty() {
            starts.push((*name, 0));
            continue;
        }
        let at = lines
            .iter()
            .position(|line| line.trim_start().starts_with(anchor))
            .unwrap_or_else(|| panic!("marker region {name} must start at {anchor}"));
        starts.push((*name, at));
    }
    let region_of = |index: usize| -> &str {
        let mut region = "head";
        for (name, at) in &starts {
            if *at <= index {
                region = *name;
            } else {
                break;
            }
        }
        region
    };
    let mut calls = 0;
    let mut declarations = 0;
    let mut private_gap_calls = 0;
    let mut combined_birth_calls = 0;
    let mut region_calls = std::collections::BTreeMap::new();
    for (index, line) in lines.iter().enumerate() {
        let line = line.trim();
        let call = matches!(
            line,
            "p11_instance_exec_birth(pid_scope_tgid(&scope));" | "p11_instance_scope_gap();"
        );
        let declaration = line.starts_with("fn p11_instance_exec_birth(")
            || line.starts_with("fn p11_instance_scope_gap(");
        if call || declaration {
            let prefix = &lines[index.saturating_sub(6)..index];
            let combined = prefix.iter().any(|line| {
                line.trim() == "#[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]"
            });
            if line.starts_with("fn p11_instance_scope_gap(")
                || line.starts_with("fn p11_instance_exec_birth(")
            {
                assert!(combined, "marker declaration needs both private selectors");
            } else if combined {
                if line == "p11_instance_scope_gap();" {
                    assert!(
                        prefix
                            .iter()
                            .any(|line| line.contains("JOURNAL || cfg!(p11scope_birth_marker)")),
                        "ordinary specialization must retain its birth-only gate"
                    );
                    private_gap_calls += 1;
                } else {
                    assert_eq!(
                        line, "p11_instance_exec_birth(pid_scope_tgid(&scope));",
                        "combined gate enables only the two marker calls"
                    );
                    assert!(
                        !prefix
                            .iter()
                            .any(|line| line.contains("JOURNAL || cfg!(p11scope_birth_marker)")),
                        "the exec-root birth call is compile-time gated, never runtime gated"
                    );
                    combined_birth_calls += 1;
                }
            } else {
                assert!(
                    prefix
                        .iter()
                        .any(|line| line.trim() == "#[cfg(p11scope_birth_marker)]"),
                    "marker site must retain its compile-time gate: {line}"
                );
            }
            calls += usize::from(call);
            declarations += usize::from(declaration);
            if call {
                *region_calls.entry(region_of(index)).or_insert(0) += 1;
            }
        }
    }
    for (region, expected) in [
        ("head", 3),
        ("entry", 7),
        ("dispatch", 3),
        ("ordinary", 2),
        ("object_ordinary", 1),
        ("generic", 1),
    ] {
        assert_eq!(
            region_calls.get(region).copied().unwrap_or(0),
            expected,
            "{region} must hold exactly its documented marker calls"
        );
    }
    assert_eq!(calls, 17);
    assert_eq!(declarations, 2);
    assert_eq!(private_gap_calls, 11);
    assert_eq!(combined_birth_calls, 1);
}
