#[test]
fn every_gate_script_self_tests_its_own_validator() {
    let gates = read("scripts/gates.sh");
    let ci = read(".github/workflows/ci.yml");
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

#[test]
fn lane13_evidence_finalizes_only_after_owned_cleanup() {
    let directory = tempfile::tempdir().expect("temporary lane-13 bridge directory");
    let ebpf_object = directory.path().join("p11scope-ebpf");
    fs::write(&ebpf_object, p11scope::EBPF_OBJECT).expect("write real embedded eBPF object");
    let output = Command::new("python3")
        .args([
            "-I",
            "tests/python/test_lane13_evidence.py",
            "--ebpf-object",
        ])
        .arg(&ebpf_object)
        .args(["Lane13EvidenceTests", "Lane13InputLedgerTests"])
        .output()
        .expect("run native lane-13 evidence cases");
    assert!(
        output.status.success(),
        "native lane-13 cases failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn tracked_ignore_rules_cover_agent_state_and_root_binaries() {
    // Agent state and root build outputs must be ignored by rules that travel
    // with the repository. `.git/info/exclude` is local-only: a fresh clone, or
    // a reviewer's checkout, would not inherit it, so a rule living only there
    // is not a control at all.
    for path in [
        ".claude/worktrees/x",
        ".superpowers/x",
        "p11scope",
        "p11scope-discover",
    ] {
        let output = Command::new("git")
            .args(["check-ignore", "-v", path])
            .output()
            .expect("run git check-ignore");
        assert!(output.status.success(), "{path} is not ignored by any rule");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let source = stdout.split(':').next().unwrap_or_default();
        assert_eq!(
            source, ".gitignore",
            "{path} is ignored by {source}, which does not travel with the \
             repository: {stdout:?}"
        );
    }

    let tracked = Command::new("git")
        .args(["ls-files", ".claude/", ".superpowers/"])
        .output()
        .expect("run git ls-files");
    assert!(
        tracked.stdout.is_empty(),
        "agent state is tracked: {:?}",
        String::from_utf8_lossy(&tracked.stdout)
    );
}

#[test]
fn every_view_retirement_settles_its_leader_exit_assessment_first() {
    // A pending leader-exit assessment can only be answered from the retiring
    // view's own pidfd, and `settle_terminal_drain` counts every assessment
    // still pending at capture end as a lost uprobe link. So a retirement that
    // drops the view without settling turns an ordinary target exit into a
    // published capture gap that never happened.
    let items = split_sources::production_items_in("src/discovery/engine.rs");
    let remove = split_sources::item_sig("src/discovery/engine/view_table.rs", "ViewTable::remove");
    // The receipt-less drop is visible to the engine's modules only, and they
    // all live here.
    let mut sources = Vec::new();
    let mut folders = vec![std::path::PathBuf::from("src/discovery")];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(&folder).expect("list discovery sources") {
            let path = entry.expect("read discovery source entry").path();
            if path.is_dir() {
                folders.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let text = fs::read_to_string(&path).expect("read discovery source");
                sources.push((path.to_str().expect("utf-8 path").to_string(), text));
            }
        }
    }
    check_retirements(&items, remove, &sources).unwrap();
}

/// The uretprobe hazard must never be decided by a version comparison.
///
/// Measured 2026-09-05: Ubuntu `6.11.0-17` is affected and `6.11.0-29` is not
/// — same upstream minor, one SRU apart — so any `uname` range is wrong in both
/// directions. That is the same defect `c1e1192` removed from `capability_tier`,
/// and the reason this module forks a child and runs the real mechanism instead.
/// Guarding the source keeps a later "quick fix" from reintroducing it.
#[test]
fn the_uretprobe_hazard_is_never_decided_by_a_kernel_version() {
    let production = split_sources::production("src/uretprobe_hazard.rs");
    // Code only. The module's own prose says it must not consult `uname`, and a
    // guard that cannot tell an explanation from an implementation would fire on
    // the sentence forbidding the thing it is forbidding.
    let code: String = production
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    for banned in ["uname", "KERNEL_FLOOR", "kernel_release", "utsname"] {
        assert!(
            !code.contains(banned),
            "src/uretprobe_hazard.rs must not consult {banned}: the affected set is not a \
             version range (6.11.0-17 affected, 6.11.0-29 clean)"
        );
    }
    // The positive half: it must actually run the mechanism.
    assert!(
        code.contains("crate::process::child::fork()") && code.contains("SECCOMP_SET_MODE_FILTER"),
        "the verdict must come from forking a child and arming a real seccomp filter"
    );
}

/// An affected kernel captures perfectly from every unconfined target, so the
/// hazard is a property of the kernel/target pairing, not a capability this
/// host lacks. Folding it into the tier would repeat `c1e1192` exactly.
#[test]
fn the_uretprobe_hazard_row_is_not_a_capability_tier_input() {
    let source = split_sources::production("src/doctor.rs");
    let tier = split_sources::item_body("src/doctor.rs", "capability_tier");
    assert!(
        !tier.contains("uretprobe"),
        "capability_tier must not read the uretprobe row: an affected kernel is fully capable \
         against an unconfined target"
    );
    assert!(
        source.contains("\"uretprobe vs seccomp\""),
        "doctor must still report the row"
    );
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

#[test]
fn aggregate_policy_returns_before_both_events_reserves() {
    // Metrics mode maps to CapturePolicy::AggregateOnly (see the attach
    // policy-matrix tests), so the BPF side must submit zero EVENTS ring
    // events under FLAG_POLICY_AGGREGATE. This pin fails if a reserve is
    // added, if the return-path gate moves below its reserve, or if the
    // fork path stops honoring the policy.
    let ebpf = read("crates/ebpf/src/main.rs");
    assert_eq!(
        ebpf.matches("EVENTS.reserve::<EventRecord>(0)").count(),
        2,
        "a new EVENTS submit site must be gated for aggregate policy too"
    );

    let returned = between(
        &ebpf,
        "pub fn p11_return(ctx: RetProbeContext) -> u32 {",
        "#[unsafe(no_mangle)]\n#[inline(never)]\npub extern \"C\" fn p11_link_fork_allowed",
    );
    assert_eq!(
        returned.matches("EVENTS.reserve::<EventRecord>(0)").count(),
        1,
        "the return path must hold exactly one EVENTS reserve"
    );
    let gate = returned
        .find("if cfg!(feature = \"counter-broad\") || flags & FLAG_POLICY_AGGREGATE != 0")
        .expect("return path must gate aggregate policy");
    let reserve = returned
        .find("EVENTS.reserve::<EventRecord>(0)")
        .expect("return path must hold its EVENTS reserve");
    assert!(
        gate < reserve,
        "aggregate gate must precede the return-path EVENTS reserve"
    );
    // H7 slice D: each return implementation gates aggregate policy
    // before any submit. ordinary_return retires its START row before
    // its early return (no side row exists there); each object_return
    // copy retires through its own checked removal inside the gate,
    // since dispatch guarantees an object call there. The exact-text
    // pins keep failing on any added submit site.
    let ordinary = between(&ebpf, "fn ordinary_return(", "fn object_return_ordinary(");
    let ordinary_retire = ordinary
        .find("if owned_start_remove(&key, true).is_err()")
        .expect("ordinary return must retire before its aggregate gate");
    let ordinary_gate = ordinary
        .find("if cfg!(feature = \"counter-broad\") || flags & FLAG_POLICY_AGGREGATE != 0")
        .expect("ordinary return must gate aggregate policy");
    let ordinary_reserve = ordinary
        .find("EVENTS.reserve::<EventRecord>(0)")
        .expect("ordinary return must hold its EVENTS reserve");
    assert!(
        ordinary_retire < ordinary_gate && ordinary_gate < ordinary_reserve,
        "ordinary aggregate gate must retire, then return before any submit"
    );
    assert!(
        ordinary.contains("if cfg!(feature = \"counter-broad\") || flags & FLAG_POLICY_AGGREGATE != 0 {\n        return 0;\n    }"),
        "ordinary aggregate gate must return before any submit"
    );
    let object_ordinary = between(
        &ebpf,
        "fn object_return_ordinary(",
        "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
    );
    let object_ordinary_gate = object_ordinary
        .find("if flags & FLAG_POLICY_AGGREGATE != 0")
        .expect("ordinary object return must gate aggregate policy");
    let object_ordinary_reserve = object_ordinary
        .find("EVENTS.reserve::<ObjectEventRecord>(0)")
        .expect("ordinary object return must hold its EVENTS reserve");
    assert!(
        object_ordinary_gate < object_ordinary_reserve,
        "ordinary object aggregate gate must return before any submit"
    );
    assert!(
        object_ordinary.contains("if flags & FLAG_POLICY_AGGREGATE != 0 {\n        if owned_start_remove(&key, true).is_err() {\n            unsafe { p11_object_fault() };\n            bump_evidence(EVIDENCE_UNMATCHED_RETURNS);\n        }\n        return 0;\n    }"),
        "ordinary object aggregate gate must retire, then return before any submit"
    );
    let object = between(
        &ebpf,
        "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
        "pub extern \"C\" fn p11_link_fork_allowed",
    );
    let object_gate = object
        .find("if flags & FLAG_POLICY_AGGREGATE != 0")
        .expect("object return must gate aggregate policy");
    let object_reserve = object
        .find("EVENTS.reserve::<Record>(0)")
        .expect("object return must hold its EVENTS reserve");
    assert!(
        object_gate < object_reserve,
        "object aggregate gate must return before any submit"
    );
    assert!(
        object.contains("if flags & FLAG_POLICY_AGGREGATE != 0 {\n            if start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST)\n                .is_err()\n            {\n                unsafe { p11_object_fault() };\n                bump_evidence(EVIDENCE_UNMATCHED_RETURNS);\n            }\n            if Record::LENGTH {\n                length_return_abandon(&key);\n            }\n            return 0;\n        }"),
        "object aggregate gate must retire, then return before any submit"
    );
    // The journal ordinary_return aggregate gate deletes the stash
    // row too (journal sessions never run aggregate today; the
    // branch stays consistent for the day one does).
    let journal = read("crates/ebpf/src/journal_roots.rs");
    let journal_ordinary = between(
        &journal,
        "pub(crate) fn ordinary_return<Record: ReturnPayload>(",
        "let mut image = ImageIdentity::default();",
    );
    assert!(
        journal_ordinary.contains(
            "if Record::LENGTH {\n                length_return_abandon(&key);\n            }\n            return 0;"
        ),
        "journal aggregate gate must delete the stash row before returning"
    );

    let allowed = between(
        &ebpf,
        "pub extern \"C\" fn p11_link_fork_allowed() -> u32 {",
        "pub unsafe extern \"C\" fn p11_link_emit_fork",
    );
    assert!(
        allowed.contains("scope.flags & FLAG_POLICY_AGGREGATE == 0"),
        "fork capture must stay disabled under aggregate policy"
    );

    let native = read("crates/ebpf/native/image_identity_fork.c");
    assert_eq!(
        native.matches("p11_link_emit_fork(").count(),
        2,
        "one fork-emit declaration plus one call site, no more"
    );
    let check = native
        .find("if (!p11_link_fork_allowed())")
        .expect("native fork path must consult the allow gate");
    let emit = native
        .find("p11_link_emit_fork(child_tgid, clone_flags, &parent_identity, &child_identity)")
        .expect("native fork path must hold the fork emit call");
    assert!(
        check < emit,
        "native fork path must check the allow gate before emitting"
    );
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
// Documented exemptions (each pinned below so it cannot silently rot):
// `include!`d Rust files carry the `//` form with their include site
// pinned (E0753 rejects `//!` across `include!`), and generated
// third-party source trees remain untracked. Internal plans and agent
// guides live outside the public repository and need no source-tree
// license exemptions. The test-input C fixtures used to be exempt while
// headerless; they now carry the app-domain header like any other `.c`
// source (2026-09-27 license decision) and are checked in scope below.

// Rust files joined through `include!` cannot carry the `//!`
// inner-doc header: rustc E0753 rejects it across the macro
// boundary (the comment cannot annotate the enclosing module).
// Each listed file must carry the `//` form on line 1 instead,
// and each entry pins its exact `include!` site, checked below,
// so the exemption cannot silently rot or spread. The list is
// currently empty; generated parts carry no header at all and are
// covered by REUSE.toml instead (see license_check_files).
const LICENSE_RUST_INCLUDE_FILES: &[(&str, &str, &str)] = &[
    // (exempt file, include-site file, exact `include!` snippet).
];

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
        if LICENSE_RUST_INCLUDE_FILES
            .iter()
            .any(|(file, _, _)| *file == path)
        {
            return Some("// SPDX-License-Identifier: GPL-3.0-or-later");
        }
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
    if first == expected.as_bytes() {
        return None;
    }
    Some(format!("line {line_no} must be exactly `{expected}`"))
}
