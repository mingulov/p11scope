#[test]
fn every_gate_script_self_tests_its_own_validator() {
    let gates = read("scripts/gates.sh");
    let ci = read(".github/workflows/ci-scripts.yml");
    let self_test_loop = between(
        &gates,
        "echo \"=== gate validator self-tests ===\"\nfor gate in ",
        "done\npython3 -I scripts/check-live-discovery-evidence.py --self-test",
    );
    let live_gate_loop = between(
        &gates,
        "# if the CLI cannot even read a target, nothing below is worth waiting for.\nfor gate in ",
        "done\n",
    );
    // The checks job, not a byte-frozen window: the end marker used to be one
    // specific self-test step, so reordering steps inside the block panicked in
    // `between()` on an innocent edit. The set itself is proved two-way by
    // `hosted_pipeline_runs_every_unprivileged_self_test`; this test only needs
    // presence, and "exactly one" still holds job-wide.
    let ci_self_test_block = checks_job(&ci);
    for script in [
        "scripts/verify-inspect-doctor.sh",
        "scripts/verify-attach-e2e.sh",
        "scripts/verify-induced-gaps.sh",
        "scripts/verify-discover-containers.sh",
        "scripts/verify-live-discovery-preflight.sh",
        "scripts/verify-capability-tier.sh",
    ] {
        assert!(
            read(script).contains("--self-test"),
            "{script} has no nonprivileged validator self-test"
        );
        assert!(
            self_test_loop.contains(script),
            "{script} is not wired into scripts/gates.sh"
        );
        let expected_ci_line = format!("- run: {script} --self-test");
        assert!(
            ci_self_test_block
                .lines()
                .map(str::trim)
                .any(|line| line == expected_ci_line),
            "{script} --self-test is not wired into CI's unprivileged block"
        );
    }
    assert!(
        self_test_loop.contains("scripts/verify-capability-tier.sh; do")
            && self_test_loop.contains("\"$gate\" --self-test"),
        "the capability validator is not in the bounded gates.sh self-test loop"
    );
    assert!(
        !live_gate_loop.contains("scripts/verify-capability-tier.sh"),
        "the capability validator must not be added to the existing live gate loop"
    );
    let live_section = between(
        &gates,
        "    \"$gate\"\ndone\n",
        "echo \"=== gates: ALL OK ===\"",
    );
    let live_call = "scripts/verify-capability-tier.sh";
    assert_eq!(
        gates.lines().filter(|line| *line == live_call).count(),
        1,
        "the capability validator must have exactly one standalone live call"
    );
    assert_eq!(
        live_section
            .lines()
            .filter(|line| *line == live_call)
            .count(),
        1,
        "the standalone live capability call must follow the live gate loop"
    );
    let ci_capability_self_test = "- run: scripts/verify-capability-tier.sh --self-test";
    assert_eq!(
        ci_self_test_block
            .lines()
            .map(str::trim)
            .filter(|line| *line == ci_capability_self_test)
            .count(),
        1,
        "CI must have exactly one active capability self-test"
    );
    assert!(
        ci_self_test_block.contains(ci_capability_self_test),
        "CI capability self-test must remain in the unprivileged validator block"
    );
    assert!(
        live_section.contains(
            "echo \"=== scripts/verify-capability-tier.sh ===\"\nscripts/verify-capability-tier.sh"
        ),
        "the live capability-tier validator is not labelled at the root gate boundary"
    );
    // The induced-gaps driver mirrors the capability-tier idiom: one labelled
    // standalone live call carrying its Task 4 receipt-contract argument (an
    // absent path under a fresh private mktemp -d root), never the generic loop.
    let induced_live_call = r#"scripts/verify-induced-gaps.sh "$(mktemp -d "${TMPDIR:-/tmp}/p11scope-gates-XXXXXX")/induced-gaps""#;
    assert_eq!(
        gates
            .lines()
            .filter(|line| *line == induced_live_call)
            .count(),
        1,
        "the induced-gaps driver must have exactly one standalone live call with its \
         mktemp-rooted absent-path argument"
    );
    assert_eq!(
        live_section
            .lines()
            .filter(|line| *line == induced_live_call)
            .count(),
        1,
        "the standalone live induced-gaps call must follow the live gate loop"
    );
    assert!(
        !live_gate_loop.contains("scripts/verify-induced-gaps.sh"),
        "the induced-gaps driver must not be added to the generic live gate loop"
    );
    assert!(
        live_section.contains(concat!(
            "echo \"=== scripts/verify-induced-gaps.sh ===\"\n",
            r#"scripts/verify-induced-gaps.sh "$(mktemp -d "#
        )),
        "the live induced-gaps driver is not labelled at the root gate boundary"
    );
    assert!(
        ci.contains("python3 -I scripts/check-live-discovery-evidence.py --self-test"),
        "the frozen evidence validator self-test is not wired into CI"
    );
    // The hosted SoftHSM live-discovery lane is Task 9 Step 2, not this step.
    assert!(
        !ci.contains("--run "),
        "no privileged live-discovery lane may be enabled before the review checkpoint"
    );
}

/// An affected kernel captures perfectly from every unconfined target, so the
/// hazard is a property of the kernel/target pairing, not a capability this
/// host lacks: a failing row is shown and leaves the tier where it was.
#[test]
fn the_uretprobe_hazard_row_does_not_lower_the_capability_tier() {
    use p11scope::doctor::{Check, Status, render};
    let mut checks = [
        "BPF map create",
        "uprobe attach (self)",
        "host program preflight",
        "target readability",
        "lifecycle preflight",
        "scope preflight",
        "uprobe-multi attach (own libc)",
    ]
    .map(|name| Check {
        name: name.into(),
        status: Status::Ok("proven".into()),
    })
    .to_vec();
    checks.push(Check {
        name: "uretprobe vs seccomp".into(),
        status: Status::Fail("affected kernel".into()),
    });
    let text = render(&checks);
    assert!(text.contains("capability tier: T4 current full"), "{text}");
    assert!(text.contains("uretprobe vs seccomp"), "{text}");
}

/// Host eligibility is independent of the selected static backend and version.
#[test]
fn the_multi_host_row_gates_capability_tier_and_exit() {
    use p11scope::doctor::{Check, Status, render, verdict};
    let mut checks = [
        "BPF map create",
        "uprobe attach (self)",
        "host program preflight",
        "target readability",
        "lifecycle preflight",
        "scope preflight",
        "uprobe-multi attach (own libc)",
    ]
    .map(|name| Check {
        name: name.into(),
        status: Status::Ok("proven".into()),
    })
    .to_vec();
    checks.push(Check {
        name: "kernel release".into(),
        status: Status::Ok("5.14 with a working Multi backport".into()),
    });
    assert_eq!(verdict(&checks), 0);
    assert!(render(&checks).contains("capability tier: T4 current full"));
    for cause in ["unavailable", "permission or policy denied", "unproven"] {
        checks[6].status = Status::Fail(format!("uprobe-multi-required: {cause}"));
        assert_eq!(verdict(&checks), 1);
        let text = render(&checks);
        assert!(text.contains("capability tier: T0 offline"));
        assert!(text.contains("capture unavailable"));
    }
}

fn run_native_python_suite(script: &str, class: &str) {
    let _native_suite_guard = NATIVE_SUITE_GATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let output = run_group("python3", &["-I", script, class]);
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "native suite {script}::{class}: {report}"
    );
    let count = report
        .lines()
        .find_map(|line| {
            line.strip_prefix("Ran ")?
                .split_whitespace()
                .next()?
                .parse::<usize>()
                .ok()
        })
        .unwrap_or(0);
    assert!(
        count > 0 && !report.contains("skipped="),
        "native suite {script}::{class} must run nonempty without skips: {report}"
    );
}

#[test]
fn prepared_release_drivers_bind_admission_and_finalization() {
    run_native_python_suite(
        "tests/python/test_prepared_release_drivers.py",
        "PreparedReleaseDriverTests",
    );
}

#[test]
fn prepared_four_callers_bind_admission_build_handoff_and_finalization() {
    run_native_python_suite(
        "tests/python/test_prepared_four_callers.py",
        "PreparedFourCallersTests",
    );
}

#[test]
fn product_build_preserves_explicit_build_context() {
    run_native_python_suite("tests/python/test_product_build.py", "ProductBuildTests");
}

#[test]
fn dual_build_callers_preserve_ordinary_and_prepared_contexts() {
    run_native_python_suite(
        "tests/python/test_dual_build_callers.py",
        "DualBuildCallerTests",
    );
}

#[test]
fn ordinary_build_callers_prepare_before_build_and_privilege() {
    run_native_python_suite(
        "tests/python/test_ordinary_build_callers.py",
        "OrdinaryBuildCallerTests",
    );
}

#[test]
fn offline_dependencies_bind_complete_sources_and_final_inputs() {
    run_native_python_suite(
        "tests/python/test_offline_dependencies.py",
        "OfflineDependenciesTests",
    );
}

#[test]
fn capability_driver_binds_prepared_dependencies_after_cleanup() {
    run_native_python_suite(
        "tests/python/test_capability_prepared_dependencies.py",
        "CapabilityPreparedDependenciesTests",
    );
}

#[test]
fn lane02_driver_binds_prepared_dependencies_after_cleanup() {
    run_native_python_suite(
        "tests/python/test_lane02_prepared_dependencies.py",
        "Lane02PreparedDependenciesTests",
    );
}

#[test]
fn export_source_contracts_hold() {
    run_native_python_suite("tests/python/test_export_source.py", "ExportSourceTests");
}

#[test]
fn build_offline_contracts_hold() {
    run_native_python_suite("tests/python/test_build_offline.py", "BuildOfflineTests");
}

/// Metrics mode is aggregate only: the kernel side submits no per-call
/// event. Each function that reserves an EVENTS record tests the aggregate
/// policy before it; the fork record is refused by the gate its native
/// caller asks first. A text search: the gates are inside BPF programs and
/// no live cell counts EVENTS records under metrics.
#[test]
fn aggregate_policy_returns_before_every_events_reserve() {
    let mut reserves = 0;
    for (path, source) in bpf_sources() {
        let lines: Vec<&str> = source.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            if !line.contains("EVENTS.reserve") {
                continue;
            }
            reserves += 1;
            let start = enclosing_fn_start(&lines, index);
            assert!(
                lines[start].contains("fn p11_link_emit_fork(")
                    || lines[start..index]
                        .iter()
                        .any(|line| line.contains("flags & FLAG_POLICY_AGGREGATE != 0")),
                "{path}:{}: EVENTS.reserve without the aggregate gate",
                index + 1
            );
        }
    }
    assert!(reserves > 0, "the scan must see the EVENTS reserves");
    assert!(
        read("crates/ebpf/src/main.rs").contains("scope.flags & FLAG_POLICY_AGGREGATE == 0"),
        "fork capture must stay disabled under aggregate policy"
    );
    let native = read("crates/ebpf/native/image_identity_fork.c");
    let check = native
        .find("if (!p11_link_fork_allowed())")
        .expect("the native fork path must consult the allow gate");
    let emit = native
        .find("p11_link_emit_fork(child_tgid,")
        .expect("the native fork path must hold the fork emit call");
    assert!(check < emit, "the gate comes before the fork record");
}

// ---- License meta-test (relicense Task 4) ----
//
// In-scope: every tracked *.rs/*.py/*.sh/*.md (Task 2) plus every tracked
// non-fixture *.c/*.h (Task 4 folded scope). Each in-scope file must carry
// its exact SPDX header line:
//
// - Rust: `//! SPDX-License-Identifier: GPL-3.0-or-later` first line, except
//   `crates/ebpf/src/main.rs` which carries `GPL-2.0-only` and
//   `crates/ebpf-common/src/` which carries `GPL-2.0-or-later` (it is compiled
//   into both the GPL-2.0-only BPF object and the GPL-3.0-or-later observer).
// - Python/Shell: `# SPDX-License-Identifier: GPL-3.0-or-later` after the
//   shebang, else first line.
// - Markdown: `<!-- SPDX-License-Identifier: GPL-3.0-or-later -->` first line.
// - C/C header: `/* SPDX-License-Identifier: ... */` first line,
//   `GPL-2.0-only` under `crates/ebpf/native/` (matches the crates/ebpf
//   manifest), the native task-storage dump, and the identity-core canary;
//   `GPL-3.0-or-later` elsewhere.
//
// Documented exemptions: generated third-party source trees remain
// untracked. Internal plans and agent guides live outside the public repository and need no source-tree
// license exemptions. The test-input C fixtures used to be exempt while
// headerless; they now carry the app-domain header like any other `.c`
// source (2026-09-27 license decision) and are checked in scope below.

// Pre-relicense markers. Spelled via concat! so this very file (which the
// scan below reads) never contains them contiguously.
const LICENSE_REMOVED_TEXTS: &[&str] = &[concat!("LICENSE-", "MIT"), concat!("LICENSE-", "APACHE")];
const LICENSE_LEGACY_MARKERS: &[&str] = &[
    concat!("LICENSE-", "MIT"),
    concat!("LICENSE-", "APACHE"),
    concat!("MIT OR ", "Apache"),
];

const LICENSE_MANIFESTS: &[(&str, &str)] = &[
    ("Cargo.toml", "GPL-3.0-or-later"),
    (
        "crates/shared/scopekit-uprobe-multi/Cargo.toml",
        "GPL-3.0-or-later",
    ),
    ("crates/discover/Cargo.toml", "GPL-3.0-or-later"),
    ("crates/ebpf-common/Cargo.toml", "GPL-2.0-or-later"),
    ("crates/ebpf/Cargo.toml", "GPL-2.0-only"),
    ("crates/manifest/Cargo.toml", "GPL-3.0-or-later"),
];

fn license_expected_header(path: &str) -> Option<&'static str> {
    if path.ends_with(".c") || path.ends_with(".h") {
        if path.starts_with("crates/ebpf/native/")
            || path == "scripts/native/dump-task-storage.bpf.c"
            || path == "scripts/native/image-identity-core-canary.c"
        {
            return Some("/* SPDX-License-Identifier: GPL-2.0-only */");
        }
        return Some("/* SPDX-License-Identifier: GPL-3.0-or-later */");
    }
    if path.ends_with(".rs") {
        if path.starts_with("crates/ebpf/src/") {
            return Some("//! SPDX-License-Identifier: GPL-2.0-only");
        }
        if path.starts_with("crates/ebpf-common/src/") {
            return Some("//! SPDX-License-Identifier: GPL-2.0-or-later");
        }
        return Some("//! SPDX-License-Identifier: GPL-3.0-or-later");
    }
    if path.ends_with(".py") || path.ends_with(".sh") {
        return Some("# SPDX-License-Identifier: GPL-3.0-or-later");
    }
    if path.ends_with(".md") {
        return Some("<!-- SPDX-License-Identifier: GPL-3.0-or-later -->");
    }
    None
}

// The header violation for one file, or None when it carries its expected
// header (or is out of scope / exempt). Bytes-based: placement is decided
// on the first line (second after a shebang), tolerating the repo's two
// BOM-prefixed .md files and stray carriage returns, exactly as the
// Task 2 insertion script left them.
fn license_header_error(path: &str, content: &[u8]) -> Option<String> {
    let expected = license_expected_header(path)?;
    let mut lines = content.split(|byte| *byte == b'\n');
    let mut first = lines.next().unwrap_or(b"");
    if first.starts_with(b"\xef\xbb\xbf") {
        first = &first[3..];
    }
    let mut line_no = 1;
    if (path.ends_with(".py") || path.ends_with(".sh")) && first.starts_with(b"#!") {
        first = lines.next().unwrap_or(b"");
        line_no = 2;
    }
    if first.last() == Some(&b'\r') {
        first = &first[..first.len() - 1];
    }
    // In Rust the same line may be a plain comment; `//!` only where it
    // documents the file.
    let plain = expected.replacen("//!", "//", 1);
    if first == expected.as_bytes() || path.ends_with(".rs") && first == plain.as_bytes() {
        return None;
    }
    Some(format!("line {line_no} must be exactly `{expected}`"))
}
