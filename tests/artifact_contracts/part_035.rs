
#[test]
fn verifier_headroom_probe_unprivileged_controls_fail_closed() {
    // Like every other native suite: tolerate a poisoned gate so one
    // suite's failure cannot misattribute this probe's result.
    let _guard = NATIVE_SUITE_GATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let temporary = std::env::var_os("TMPDIR").unwrap_or_else(|| "/var/tmp/p11scope-ws-tmp".into());
    let directory = tempfile::tempdir_in(temporary).expect("owned verifier probe build directory");
    let output = directory.path().join("verifier-probe");
    let built = run_ok(
        "python3",
        &[
            "-I",
            "scripts/measure-verifier-headroom.py",
            "build",
            output.to_str().unwrap(),
        ],
    );
    assert!(built.contains("stats/BTF refusal controls and native syscall ABI PASS"));
    assert!(built.contains("actual shared-preload syscall forwarding PASS"));
    let probe = output.join("verifier-stats-probe.so");
    let checked = run_ok(
        "python3",
        &[
            "-I",
            "scripts/measure-verifier-headroom.py",
            "self-test",
            "--probe",
            probe.to_str().unwrap(),
        ],
    );
    for marker in [
        "default/diagnostic boundary positives, 46 refusal controls PASS",
        "empty observer: refused; owned child reaped",
        "failed observer: refused; owned child reaped",
        "timeout observer: refused; owned child reaped",
        "descendant-fd observer: refused; owned child reaped",
    ] {
        assert!(checked.contains(marker), "headroom checks omitted {marker}");
    }
}

/// Every `.rs` file of the BPF crate, each as it is on disk.
fn bpf_sources() -> Vec<(String, String)> {
    let mut sources = Vec::new();
    let mut folders = vec![std::path::PathBuf::from("crates/ebpf/src")];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(&folder).expect("list BPF sources") {
            let path = entry.expect("read BPF source entry").path();
            if path.is_dir() {
                folders.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let text = fs::read_to_string(&path).expect("read BPF source");
                sources.push((path.display().to_string(), text));
            }
        }
    }
    sources.sort();
    sources
}

/// The line of the nearest function definition above `index`.
fn enclosing_fn_start(lines: &[&str], index: usize) -> usize {
    (0..index)
        .rev()
        .find(|&at| {
            let line = lines[at].trim_start();
            line.contains('(')
                && (line.starts_with("fn ") || line.starts_with("pub") && line.contains(" fn "))
        })
        .unwrap_or(0)
}

/// Every ring emit counts its record. The per-ring loss cross-check
/// subtracts consumed from produced, so a missing count reads as no loss
/// (`ring_accounting` saturates). A text search: the emits are inside BPF
/// programs and no live cell compares the two counts.
#[test]
fn every_bpf_ring_emit_site_counts_its_produced_record() {
    let mut sites = 0;
    for (path, source) in bpf_sources() {
        let lines: Vec<&str> = source.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            // A submit is followed by its count; the refused-base
            // fallback `output` counts within its success branch.
            let window = if line.contains(".submit(") {
                2
            } else if line.contains(".output::<") {
                6
            } else {
                continue;
            };
            sites += 1;
            assert!(
                lines[index..(index + window).min(lines.len())]
                    .iter()
                    .any(|line| line.contains("bump_produced(PRODUCED_")),
                "{path}:{}: a ring emit without its PRODUCED count",
                index + 1
            );
        }
    }
    assert!(sites > 0, "the scan must see the ring emits");
}

/// The architecture-guard set runs in CI: `tests/architecture_guards.rs`
/// holds the allowlist-v1 sha pin, Cargo auto-discovers it (no `[[test]]`
/// disables it), and the hosted pipeline runs every non-sharded integration
/// target through the `rest` partition, which enumerates `--test` targets
/// from `cargo metadata` (so the guard joins `rest` with no workflow edit).
#[test]
fn architecture_guards_run_in_ci() {
    let manifest = read("Cargo.toml");
    for section in manifest.split("[[test]]").skip(1) {
        let block = section.split("\n[").next().unwrap_or(section);
        if block.contains("architecture_guards") {
            assert!(
                !block.contains("test = false"),
                "Cargo.toml disables the architecture_guards test target"
            );
        }
    }
    let helper = read("scripts/ci-test-partition.py");
    assert!(
        helper.contains("\nSHARDED_TARGET = \"artifact_contracts\"\n"),
        "the partition helper no longer shards only artifact_contracts"
    );
    assert!(
        helper.contains("selection += [\"--test\", name]"),
        "the rest partition no longer enumerates every --test target"
    );
    let ci = read(".github/workflows/ci.yml");
    let expected = format!("{PARTITION_RUN}rest -- {WORKSPACE_TEST_GATE} --no-fail-fast");
    assert!(
        step_calls(job_block(&ci, "tests")).any(|call| call == expected),
        "the tests job no longer runs the rest partition as `{expected}`"
    );
}

/// A discovery record is reserved before its hook time is read. The
/// exit-order ledger relies on it: a record stamped no later than an exit it
/// asks about was reserved before that exit's record, so an empty ring
/// proves it is not still under way. Holds because the only function that
/// stamps is handed an entry already reserved. A text search: the order
/// shows only in a race inside the kernel.
#[test]
fn a_discovery_record_is_reserved_before_its_hook_time_is_read() {
    let mut stamps = 0;
    for (path, source) in bpf_sources() {
        let lines: Vec<&str> = source.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            if !line.contains("addr_of_mut!((*raw).hook_ts_ns)") {
                continue;
            }
            stamps += 1;
            let start = enclosing_fn_start(&lines, index);
            assert!(
                lines[start..index]
                    .iter()
                    .any(|line| line.contains("RingBufEntry<DiscoveryRecord>")),
                "{path}:{}: the hook time is stored by a function that was not handed \
                 a reserved record",
                index + 1
            );
        }
    }
    assert!(stamps > 0, "the scan must see the stamp");
}
