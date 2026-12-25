
fn embedded_object(directory: &Path) -> PathBuf {
    let object = directory.join("p11scope-ebpf");
    std::fs::write(&object, p11scope::EBPF_OBJECT).expect("write actual embedded BPF object");
    object
}

fn run_object_checker(object: &Path, mode: &str) -> String {
    let output = Command::new("python3")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["-I", "-c", OBJECT_CHECKER])
        .arg(object)
        .arg(mode)
        .output()
        .expect("inspect actual object custody");
    assert!(
        output.status.success(),
        "object custody {mode} failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn object_producer_owner_terminal_matrix() {
    owner_fixture::run_object_subcommand(
        "object_producer_owner_terminal_matrix",
        "object custody terminal matrix passed",
    );
}

#[test]
fn object_seeded_start_construction_preserves_immutable_binding() {
    owner_fixture::run_object_subcommand(
        "object_seeded_start_construction",
        "seeded START construction passed",
    );
}

#[test]
fn object_aggregate_start_preserves_zero_image_marker_and_padding() {
    owner_fixture::run_object_subcommand(
        "object_aggregate_start_construction",
        "aggregate START construction passed",
    );
}

#[test]
fn object_seeded_start_failures_preserve_cleanup_authority() {
    owner_fixture::run_object_subcommand(
        "object_seeded_start_failures",
        "seeded START failure controls passed",
    );
}

#[test]
fn object_seeded_start_emitted_caller_and_causal_mutations() {
    let directory = tempfile::tempdir().expect("seeded START emitted caller");
    let object = embedded_object(directory.path());
    let output = Command::new("python3")
        .args(["-I", "tests/python/test_entry_object.py", "--seeded-object"])
        .arg(object)
        .arg("EntryObjectTests.test_seeded_start_caller_contract")
        .output()
        .expect("run actual seeded START caller and mutations");
    let result = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "seeded START caller: {result}");
    assert!(result.contains("Ran 1 test"), "zero selection: {result}");
    assert!(!result.contains("skipped"), "skipped proof: {result}");
}

#[test]
fn object_producer_side_state_n_and_n_plus_one() {
    owner_fixture::run_object_subcommand(
        "object_producer_side_state_n_and_n_plus_one",
        "object custody side state passed",
    );
}

#[test]
fn object_producer_missing_side_state_faults_before_return() {
    owner_fixture::run_object_subcommand(
        "object_producer_missing_side_state_faults_before_return",
        "object custody missing side state passed",
    );
    let directory = tempfile::tempdir().expect("temporary object custody return check");
    let object = embedded_object(directory.path());
    let report = run_object_checker(&object, "return-fault");
    println!("{report}");
}

#[test]
fn object_producer_valid_config_accepts_exactly_the_listed_words() {
    use p11scope_ebpf_common::{
        FLAG_CGROUP_FILTER, FLAG_COUNT_ONLY_ARMED, FLAG_PAUSE_ENABLED, FLAG_PID_FILTER,
        FLAG_POLICY_AGGREGATE, FLAG_POLICY_ALLOWLISTED, FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA,
        FLAG_SYSTEM_FILTER, FLAG_TRACK_SHORT_LIVED, valid_config,
    };
    let mut valid = Vec::new();
    for scope in [FLAG_PID_FILTER, FLAG_CGROUP_FILTER, FLAG_SYSTEM_FILTER] {
        for policy in [
            FLAG_POLICY_ALLOWLISTED,
            FLAG_POLICY_AGGREGATE,
            FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA,
        ] {
            valid.push(scope | policy);
            valid.push(scope | policy | FLAG_TRACK_SHORT_LIVED);
            valid.push(scope | policy | FLAG_COUNT_ONLY_ARMED);
            valid.push(scope | policy | FLAG_TRACK_SHORT_LIVED | FLAG_COUNT_ONLY_ARMED);
            // Run-tree sessions pause the owned child beside a cgroup
            // scope; system scope never pauses.
            if scope != FLAG_SYSTEM_FILTER {
                valid.push(scope | policy | FLAG_PAUSE_ENABLED);
                valid.push(scope | policy | FLAG_PAUSE_ENABLED | FLAG_TRACK_SHORT_LIVED);
                valid.push(scope | policy | FLAG_PAUSE_ENABLED | FLAG_COUNT_ONLY_ARMED);
                valid.push(
                    scope
                        | policy
                        | FLAG_PAUSE_ENABLED
                        | FLAG_TRACK_SHORT_LIVED
                        | FLAG_COUNT_ONLY_ARMED,
                );
            }
        }
    }
    // Independent finite configuration oracle, including every unknown bit.
    assert!(!valid_config(0));
    for flags in (0..1024).chain((10..64).map(|bit| (1u64 << bit) | valid[0])) {
        assert_eq!(
            valid_config(flags),
            valid.contains(&flags),
            "flags={flags:#x}"
        );
    }
    assert!(valid.iter().all(|flags| *flags != 0));
}
