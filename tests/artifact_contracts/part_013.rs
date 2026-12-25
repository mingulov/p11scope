
#[test]
fn prearm_witness_native_harness_covers_every_path() {
    let directory = tempfile::tempdir().expect("temporary native witness test");
    let binary = directory.path().join("prearm-witness-tests");
    let mut compiler = Command::new("clang-18");
    compiler.args([
        "-O2",
        "-g",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wno-unknown-attributes",
        "-I",
        "crates/ebpf/native",
        "tests/fixtures/prearm-witness/harness.c",
    ]);
    let compile = compiler
        .arg("-o")
        .arg(&binary)
        .output()
        .expect("execute clang-18 for native witness regression");
    assert!(
        compile.status.success(),
        "native witness compile failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let run = Command::new(&binary)
        .output()
        .expect("execute native witness regression");
    assert!(
        run.status.success(),
        "native witness regression failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        String::from_utf8_lossy(&run.stdout)
            .contains("prearm witness harness: all controls verified")
    );
}

#[test]
fn instance_epoch_journal_gap_selector_keeps_birth_and_exec_reads_separate() {
    let directory = tempfile::tempdir().expect("native selector objects");
    for (mode, flag, gap, birth) in [
        ("ordinary", None, false, false),
        ("gap", Some("-DP11SCOPE_JOURNAL_GAP"), true, false),
        ("marker", Some("-DP11SCOPE_JOURNAL_MARKER"), true, true),
    ] {
        let preprocessed = Command::new("clang-18")
            .args([
                "-target",
                "bpf",
                "-E",
                "-P",
                "-dD",
                "-I",
                "crates/ebpf/native",
            ])
            .args(flag)
            .arg("crates/ebpf/native/instance_epoch.c")
            .output()
            .expect("preprocess actual native selector");
        assert!(preprocessed.status.success());
        let source = String::from_utf8(preprocessed.stdout).unwrap();
        for (name, expected) in [
            ("u32 p11_instance_scope_gap(void)", gap),
            ("void marker_latch(", gap),
            ("extern unsigned char JOURNAL_MARKER_CTL;", gap),
            ("u32 p11_instance_exec_birth(u32 pid_scope_tgid)", birth),
            ("extern unsigned char PID_START_TICK;", birth),
            ("start_boottime", birth),
            ("self_exec_id", birth),
            ("#define INST_MARKER_EXEC_ID(", birth),
        ] {
            assert_eq!(source.contains(name), expected, "{mode}: {name}");
        }
        assert!(!source.contains("probe_read_user"), "{mode}: new user read");
        let object = directory.path().join(format!("instance-{mode}.o"));
        let compiled = Command::new("clang-18")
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
            ])
            .args(flag)
            .arg("crates/ebpf/native/instance_epoch.c")
            .arg("-o")
            .arg(&object)
            .output()
            .expect("compile actual native selector object");
        assert!(
            compiled.status.success(),
            "{mode}: {}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let names = |selection: &str| {
            let output = Command::new("llvm-nm")
                .arg(selection)
                .arg(&object)
                .output()
                .expect("inspect actual native selector symbols");
            assert!(output.status.success());
            String::from_utf8(output.stdout)
                .unwrap()
                .lines()
                .filter_map(|line| line.split_whitespace().last().map(str::to_owned))
                .collect::<BTreeSet<_>>()
        };
        let defined = names("--defined-only");
        let undefined = names("--undefined-only");
        assert_eq!(defined.contains("p11_instance_scope_gap"), gap, "{mode}");
        assert_eq!(defined.contains("p11_instance_exec_birth"), birth, "{mode}");
        for (name, expected) in [
            ("JOURNAL_MARKER_CTL", gap),
            ("p11_journal_marker_reserve", gap),
            ("p11_journal_marker_dirty", gap),
            ("p11_journal_marker_publish", birth),
        ] {
            assert_eq!(undefined.contains(name), expected, "{mode}: {name}");
        }
        // Actual emitted type/debug strings corroborate the preprocessor:
        // GAP has neither an exec-id field nor a path to the READY publisher.
        let bytes = fs::read(&object).unwrap();
        assert_eq!(
            bytes
                .windows(b"self_exec_id\0".len())
                .any(|part| part == b"self_exec_id\0"),
            birth,
            "{mode}"
        );
    }
}

/// The actual production constructors, run natively: full-byte comparisons
/// cover the whole row, padding included. Aggregate is zero except the
/// timestamp; a normal start binds its immutable seed; failure and rollback
/// controls go through the same code.
#[test]
fn native_start_constructors_build_the_expected_rows() {
    let directory = tempfile::tempdir().expect("seeded START constructor fixture");
    let binary = directory.path().join("seeded-start");
    let compile = Command::new("clang-18")
        .args([
            "-O2",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pthread",
            "-I",
            "crates/ebpf/native",
            "tests/fixtures/task-owner/helper_tests.c",
            "-o",
        ])
        .arg(&binary)
        .output()
        .expect("compile actual native constructor");
    assert!(
        compile.status.success(),
        "{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    for case in [
        "object_seeded_start_construction",
        "object_seeded_start_failures",
        "object_aggregate_start_construction",
    ] {
        let run = Command::new(&binary)
            .arg(case)
            .output()
            .expect("run constructor control");
        assert!(
            run.status.success(),
            "{case}: {}",
            String::from_utf8_lossy(&run.stderr)
        );
    }
}

#[test]
fn unregistered_publication_bound_to_32bit_ids_at_return_path() {
    // Per-id publication covers only ids <= 0xFFFFFFFF — the whole
    // defined and portable mechanism space. A provider-accepted wider
    // word on a 64-bit target is counted in
    // `evidence.unregistered_mechanisms`, never published.
    // A text search: the bound is inside a BPF program and no workload
    // of ours returns success for a mechanism id above 32 bits.
    let source = read("crates/ebpf/src/main.rs");
    let facts = between(
        &source,
        "fn capture_return_facts<const DEFER_ROUTING: bool>(",
        "fn ordinary_return(",
    );
    let flat: String = facts.chars().filter(|c| !c.is_whitespace()).collect();
    let bound = flat
        .find("ifmember||(!DEFER_ROUTING&&value<=0xFFFF_FFFF){")
        .expect("return-path publication must bound unregistered ids to 32 bits");
    let bump = flat
        .find("if!member{bump_evidence(EVIDENCE_UNREGISTERED_MECHANISMS);}")
        .expect("membership-keyed evidence bump");
    assert!(
        bound < bump,
        "the bound gates publication; the total counts every occurrence"
    );
}

/// An export entry whose argument read fails drops the older pairing state
/// of the same key, or its return would be joined with an earlier call. A
/// text search: the read cannot be made to fail from a workload.
#[test]
fn failed_export_arguments_invalidate_older_pairing_state() {
    let source = read("crates/ebpf/src/main.rs");
    for (start, end, key) in [
        (
            "pub fn function_list_entry(ctx: ProbeContext) -> u32 {",
            "#[uretprobe]\npub fn function_list_return",
            "export_state_key(&ctx)",
        ),
        (
            "pub fn interface_list_entry(ctx: ProbeContext) -> u32 {",
            "#[uretprobe]\npub fn interface_list_return",
            "export_state_key(&ctx)",
        ),
        (
            "pub fn interface_entry(ctx: ProbeContext) -> u32 {",
            "#[uretprobe]\npub fn interface_return",
            "selection_state_key(&ctx)",
        ),
    ] {
        let entry = between(&source, start, end);
        let last_argument = entry.rfind("arg_u64(&ctx").expect("target argument read");
        let cleanup = entry[last_argument..]
            .find("discard_export_state(&key)")
            .map(|offset| last_argument + offset)
            .expect("argument failure must discard an older pairing");
        let counter = entry[last_argument..]
            .find("DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES")
            .map(|offset| last_argument + offset)
            .expect("argument failure must remain disclosed");
        assert!(entry[last_argument..cleanup].contains(key));
        assert!(
            cleanup < counter,
            "pairing cleanup must precede the refusal counter"
        );
    }
}

#[test]
fn live_discovery_checker_rejects_mutations_and_noncanonical_source() {
    let output = Command::new("python3")
        .args(["scripts/check-live-discovery-object.py", "--self-test"])
        .output()
        .expect("run live-discovery checker self-test");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    for marker in [
        "live discovery manifest mutations rejected: OK",
        "live discovery object mutations rejected: OK",
        "unrelated memset positive control: OK",
    ] {
        assert!(stdout.contains(marker), "checker self-test misses {marker}");
    }
    let directory = tempfile::tempdir().expect("temporary checker directory");
    let manifest = directory.path().join("manifest.json");
    let rejected = Command::new("python3")
        .args([
            "scripts/check-live-discovery-object.py",
            "--write-test-manifest",
            "--source",
            "crates/ebpf/src/main.rs",
            "--variant",
            "default",
            "--output",
        ])
        .arg(&manifest)
        .output()
        .expect("reject noncanonical live-discovery source");
    assert!(!rejected.status.success());
    assert!(!manifest.exists());
}
