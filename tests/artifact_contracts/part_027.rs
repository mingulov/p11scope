#[test]
fn daemonset_posture_is_hardened_and_documented() {
    // MED (DaemonSet privilege posture): node-root-capable by design, so
    // the manifest ships the cheap hardening (read-only root + a size-capped
    // scratch emptyDir) and documents the least-privilege variant + seccomp backlog.
    let daemonset = read("deploy/k8s/20-daemonset.yaml");
    for marker in [
        "readOnlyRootFilesystem: true",
        "emptyDir:",
        "sizeLimit:",
        "mountPath: /tmp",
        "mountPath: /var/tmp",
        "Least-privilege variant",
        "allowPrivilegeEscalation: false",
        "type: RuntimeDefault",
        "- ALL",
    ] {
        assert!(
            daemonset.contains(marker),
            "deploy/k8s/20-daemonset.yaml is missing: {marker}"
        );
    }
    assert!(
        !daemonset.contains("privileged: true"),
        "the observer must not run privileged"
    );
    let readme = read("deploy/k8s/README.md").to_lowercase();
    assert!(
        readme.contains("read-only root") && readme.contains("least-privilege variant"),
        "deploy/k8s/README.md must document the read-only-root + least-privilege-variant posture"
    );
}

#[test]
fn k8s_entry_hardens_the_scratch_mount() {
    // K1 regression: kubelet creates the scratch emptyDir 0777 without the
    // sticky bit, which the observer's output trust check refuses. The entry
    // script must restore classic /tmp mode before exec, paired with the
    // manifest's scratch mount at the same path.
    let entry = read("scripts/k8s-profile-entry.sh");
    assert!(
        entry.contains("chmod 1777 /tmp /var/tmp"),
        "k8s-profile-entry.sh must harden /tmp and /var/tmp before exec"
    );
    let daemonset = read("deploy/k8s/20-daemonset.yaml");
    assert!(
        daemonset.contains("mountPath: /tmp"),
        "the hardened path must stay the manifest's scratch mount"
    );
    // K3 regression: a direct `kubectl exec ... p11scope inventory --system
    // -o /tmp/...` (the documented inventory command) runs without the entry
    // script, so the pod itself must harden the mount at start.
    assert!(
        daemonset.contains(
            r#"command: ["/bin/sh", "-c", "chmod 1777 /tmp /var/tmp && exec sleep infinity"]"#
        ),
        "the observer container must harden /tmp and /var/tmp at pod start"
    );
}

#[test]
fn production_bpf_toolchain_is_frozen() {
    let toolchain = read("crates/ebpf/rust-toolchain.toml");
    let build = read("build.rs");
    let tools = read("build_support/bpf_tools.rs");
    let ci = read(".github/workflows/ci.yml");

    assert!(toolchain.contains("channel = \"nightly-2026-05-20\""));
    assert!(build.contains("#[path = \"build_support/bpf_tools.rs\"]\nmod bpf_tools;"));
    assert!(build.contains("bpf_tools::bpf_cargo_command_from_env()"));
    assert!(tools.contains("\"+nightly-2026-05-20\""));
    assert!(!tools.contains("\"+nightly\""));
    assert!(ci.contains("toolchain install nightly-2026-05-20 "));
    assert!(!ci.contains("toolchain install nightly "));
}

/// The lines of the YAML block introduced by `header`, up to the next line at the
/// same or shallower indent. Blank lines and comments belong to the block.
///
/// Three guards used to bound the checks job as "everything before
/// `\n  archive-log:\n`", which is not the same thing: inserting a job between the
/// two put it inside, and renaming `archive-log` fell back to the whole file, in
/// both cases silently widening a claim that is about one job. Panicking on a
/// missing header is the point — a silent fallback is what made that invisible.
fn block_under<'a>(source: &'a str, header: &str) -> &'a str {
    let indent = header.len() - header.trim_start().len();
    let opened = format!("\n{header}\n");
    let start = source
        .find(&opened)
        .unwrap_or_else(|| panic!("ci.yml has no {:?} block", header.trim()))
        + opened.len();
    let body = &source[start..];
    let end = body
        .match_indices('\n')
        .map(|(at, _)| at + 1)
        .find(|at| {
            let line = body[*at..].split('\n').next().unwrap_or_default();
            let trimmed = line.trim_start();
            !trimmed.is_empty() && !trimmed.starts_with('#') && line.len() - trimmed.len() <= indent
        })
        .unwrap_or(body.len());
    &body[..end]
}

/// The hosted check jobs that together replaced the single `checks-and-e2e`
/// job. They run on every push and pull request; the BPF comparison follows
/// tests. Every one gates the run: `archive-log` keeps each one's log and `quarantine`
/// fires when any one fails.
const CHECK_JOBS: [&str; 6] = [
    "lint",
    "audit",
    "tests",
    "bpf-noninterference",
    "contracts",
    "scripts",
];

/// Every job that runs project Cargo after reconstructing the pinned
/// dependency sources: the check jobs plus the coverage shards and report.
const CARGO_JOBS: [&str; 8] = [
    "lint",
    "audit",
    "tests",
    "bpf-noninterference",
    "contracts",
    "scripts",
    "coverage",
    "coverage-report-gate",
];

#[test]
fn hosted_pipeline_requires_exact_default_bpf_comparison() {
    let ci = read(".github/workflows/ci.yml");
    let driver = read("scripts/check-bpf-noninterference.py");
    assert_hosted_bpf_noninterference(&ci).unwrap();
    assert_bpf_snapshot_dependency_preparation(&driver).unwrap();
    assert_hosted_bpf_external_lane_calls(&ci).unwrap();
    let comparison = job_block(&ci, "bpf-noninterference");
    let call = r#"python3 -I scripts/check-bpf-noninterference.py \"#;
    for changed in [
        comparison.replacen(
            "set -euo pipefail",
            "set -euo pipefail\n          scripts/verify-inspect-doctor.sh",
            1,
        ),
        comparison.replacen(call, &format!("sudo {call}"), 1),
        comparison.replacen(
            call,
            &format!("{call} && scripts/verify-inspect-doctor.sh"),
            1,
        ),
    ] {
        let changed = ci.replacen(comparison, &changed, 1);
        assert!(
            assert_hosted_bpf_external_lane_calls(&changed).is_err(),
            "an additional or altered external comparison lane must be rejected"
        );
    }
    for marker in [
        "needs: [dedupe, tests]",
        "!cancelled() && needs.dedupe.outputs.run == 'true'",
        "fetch-depth: 0",
        // Pinned baseline v0.6.0 tag: the v0.6.0 release objects, plus
        // the reviewed PQC parameter-set allowed transition for the
        // v0.7.0 line; all enumerated in the ci.yml comment.
        "BASELINE_TAG=v0.6.0",
        "--allowed-change-record \"$GITHUB_WORKSPACE/scripts/bpf-noninterference-allowed.json\"",
        "--repeat-baseline",
        "--candidate \"$GITHUB_SHA\"",
        "--work \"$comparison_root/integration\"\n",
        "test -s \"$comparison_root/integration/comparison.json\"",
        "${{ runner.temp }}/bpf-noninterference/*/candidate/",
    ] {
        let block = job_block(&ci, "bpf-noninterference");
        let changed = ci.replacen(block, &block.replacen(marker, "", 1), 1);
        assert!(
            assert_hosted_bpf_noninterference(&changed).is_err(),
            "removing {marker:?} must reject the comparison job"
        );
    }
    let revived = ci.replacen(
        "--work \"$comparison_root/integration\"\n",
        "--work \"$comparison_root/integration\" --host-compiler-transition\n",
        1,
    );
    assert!(
        assert_hosted_bpf_noninterference(&revived).is_err(),
        "reviving the removed host compiler transition must reject the comparison job"
    );
    let prepare = r#"command(["python3", "-I", "scripts/prepare-dependencies.py"]"#;
    let fetch = r#""fetch", "--locked", "--manifest-path", str(logical / "Cargo.toml")"#;
    for marker in [
        prepare,
        fetch,
        r#""fetch", "--locked", "--manifest-path", str(logical / "crates/ebpf/Cargo.toml")"#,
        r#""fetch", "--locked", "--manifest-path", nightly["manifest"]"#,
        r#"env["CARGO_NET_OFFLINE"] = "true""#,
        r#"host_env["CARGO_NET_OFFLINE"] = "true""#,
        r#"build_log = command([host_cargo, "build", "--locked", "--offline", "--lib""#,
        "with logical_source_alias(source, logical) as verify:",
        "\n        verify()\n        result = run_command(*args, **kwargs)",
        "result = run_command(*args, **kwargs)\n        verify()\n",
        r#""--no-deps", "--format-version", "1", "--manifest-path", str(logical / "Cargo.toml")]"#,
        r#""--no-default-features", "--message-format=json", "--manifest-path", str(logical / "Cargo.toml")]"#,
    ] {
        assert!(
            assert_bpf_snapshot_dependency_preparation(&driver.replacen(marker, "", 1)).is_err(),
            "removing {marker:?} must reject snapshot preparation"
        );
    }
    let moved = driver
        .replacen(prepare, "", 1)
        .replacen(fetch, &format!("{fetch}\n{prepare}"), 1);
    assert!(assert_bpf_snapshot_dependency_preparation(&moved).is_err());
    for manifest in [
        r#"str(logical / "Cargo.toml")"#,
        r#"str(logical / "crates/ebpf/Cargo.toml")"#,
    ] {
        let poisoned = driver.replacen(manifest, r#""/unreviewed/Cargo.toml""#, 1);
        assert!(assert_bpf_snapshot_dependency_preparation(&poisoned).is_err());
    }
}

/// The `scripts` check job: it prints the UNRUN block and runs every
/// validator `--self-test` and every lane this pipeline runs in full, so the
/// UNRUN labels' "in this job" means this block. Bounded by its own header
/// rather than by whatever happens to follow it.
fn checks_job(ci: &str) -> &str {
    block_under(ci, "  scripts:")
}
