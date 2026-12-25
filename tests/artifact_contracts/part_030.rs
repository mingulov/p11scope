
/// The observer images ship the smallest runtime with the same behaviour: a
/// scratch final stage, one digest-pinned static busybox installed only as
/// /bin/sh plus the applets the pod needs, the static observer, the entry
/// script and the license texts. No package manager, no TLS/crypto
/// libraries, no shell beyond busybox. The busybox pin, its notice and the
/// applet allowlist stay identical in both files; widening the set is a
/// contract change, not a quiet edit.
#[test]
fn observer_images_run_on_scratch_with_pinned_busybox() {
    // sh runs the entry script, the DaemonSet idle command and the posture
    // probes; cat/chmod/dirname/find/grep/mkdir/mktemp/printf/rm/test/tr are
    // what k8s-profile-entry.sh (including --self-test) invokes; sleep idles
    // the DaemonSet pod; touch proves the read-only root; tar serves
    // `kubectl cp`. `[` is test under its other name. `id` has no in-pod
    // consumer; `exec` is a shell builtin, not an applet.
    let applets = [
        "[", "cat", "chmod", "dirname", "find", "grep", "mkdir", "mktemp", "printf", "rm", "sh",
        "sleep", "tar", "test", "touch", "tr",
    ];
    let busybox_pin = "busybox:1.37.0-musl@sha256:f6a95d611e0a8780fabdb2aec43e31275b2720dfefa3e41b16835bfc42454478";
    for path in [
        "deploy/Dockerfile.observer",
        "deploy/Dockerfile.observer-release",
    ] {
        let dockerfile = read(path);
        let froms: Vec<&str> = dockerfile
            .lines()
            .filter(|line| line.starts_with("FROM "))
            .collect();
        assert!(!froms.is_empty(), "{path} has no FROM line");
        assert_eq!(
            froms[froms.len() - 1],
            "FROM scratch",
            "{path} must run its final stage FROM scratch"
        );
        assert_eq!(
            froms
                .iter()
                .filter(|line| line.contains(busybox_pin))
                .count(),
            1,
            "{path} must pin exactly one busybox base"
        );
        for marker in [
            "COPY --from=",
            "/bin/busybox",
            "notices/BUSYBOX.md",
            "ENV PATH=",
            "BusyBox v1.37.0",
            "mkdir -p /usr/share/licenses/p11scope/notices /tmp /var/tmp",
            "chmod 1777 /tmp /var/tmp",
        ] {
            require_contract_marker(&dockerfile, marker, path)
                .expect("observer scratch runtime contract");
        }
        for banned in ["apk add", "apt-get", "alpine:"] {
            assert!(
                !dockerfile.contains(banned),
                "{path} must not carry {banned:?}"
            );
        }
        let allowlist = dockerfile
            .lines()
            .find_map(|line| line.trim_start().strip_prefix("APPLETS='"))
            .and_then(|rest| rest.split('\'').next());
        assert!(
            allowlist.is_some(),
            "{path} must state its busybox applet allowlist"
        );
        let allowlist: Vec<&str> = allowlist.unwrap_or_default().split_whitespace().collect();
        assert_eq!(
            allowlist, applets,
            "{path} installs exactly the applets the pod needs"
        );
        assert_eq!(
            dockerfile
                .matches("/bin/busybox ls /bin | grep -c .")
                .count(),
            1,
            "{path} must check the /bin entry count exactly once"
        );
    }
}

/// The workspace test gate and the coverage gate each run as one command split
/// across parallel jobs. The split must be a partition, so this pins it from
/// both ends: the contracts matrix names every shard 1..=N of the N its command
/// uses, the coverage matrix is itself a complete partition (rest plus every
/// contracts shard 1..=M of its own M, which may be smaller than N to stay
/// within the hosted concurrency limit), the report unpacks exactly those M
/// shards, and no check job runs the gate in any other form. Inside each job the partition helper
/// fails closed on its own (its `--self-test` runs in the checks job): a
/// contracts shard proves from libtest's summary that it ran exactly its
/// assigned tests, and the unpack refuses a missing or duplicated shard.
#[test]
fn hosted_pipeline_partitions_the_workspace_test_gate() {
    let ci = read(".github/workflows/ci.yml");
    let shards = contracts_shard_count(&ci).unwrap();
    assert!(shards >= 2, "a one-shard split is not a split");
    let coverage_workflow = read(".github/workflows/coverage.yml");
    let coverage = job_block(&coverage_workflow, "coverage");
    let report = job_block(&coverage_workflow, "coverage-report");
    // Coverage retains every shard result.
    assert!(
        coverage.contains("      fail-fast: false\n"),
        "coverage must retain every shard result"
    );
    // Exactly the two shares of the gate, and the gate in no other form.
    let rest = format!("{PARTITION_RUN}rest -- {WORKSPACE_TEST_GATE} --no-fail-fast");
    let shard = format!(
        "{PARTITION_RUN}\"contracts:${{{{ matrix.shard }}}}/{shards}\" -- {WORKSPACE_TEST_GATE}"
    );
    let scripts = read(".github/workflows/ci-scripts.yml");
    for (workflow, job) in [
        (&ci, "advisories"),
        (&ci, "lint"),
        (&ci, "tests"),
        (&ci, "contracts"),
        (&scripts, "scripts"),
    ] {
        let calls: Vec<&str> = step_calls(job_block(workflow, job))
            .filter(|call| call.contains(" test --locked --offline --workspace"))
            .collect();
        let expected: Vec<&str> = match job {
            "tests" => vec![rest.as_str()],
            "contracts" => vec![shard.as_str()],
            _ => vec![],
        };
        assert_eq!(
            calls, expected,
            "{job}: the workspace test gate runs only as its pinned partition"
        );
    }
    // Coverage runs a complete partition of the same gate, each share under
    // llvm-cov --no-report: rest plus contracts shards 1..=M of one M.
    let coverage_partitions = matrix_axis(coverage, "partition").unwrap();
    let coverage_shards = coverage_partitions.len().saturating_sub(1);
    assert!(
        coverage_shards >= 2,
        "a one-shard coverage split is not a split"
    );
    let mut partitions = vec!["rest".to_string()];
    partitions
        .extend((1..=coverage_shards).map(|shard| format!("contracts:{shard}/{coverage_shards}")));
    assert_eq!(
        coverage_partitions, partitions,
        "the coverage matrix must be exactly rest plus contracts:1..=M/M"
    );
    for (block, call) in [
        (
            coverage,
            format!(
                "{PARTITION_RUN}\"${{{{ matrix.partition }}}}\" -- cargo +\"$(cat .release-rust-version)\" llvm-cov --locked --offline --workspace --all-targets --no-report --no-fail-fast"
            ),
        ),
        (
            coverage,
            "python3 -I scripts/ci-test-partition.py coverage-pack --partition \"${{ matrix.partition }}\" --target-dir target/llvm-cov-target --output \"$RUNNER_TEMP/coverage\"".to_string(),
        ),
        (
            report,
            format!(
                "python3 -I scripts/ci-test-partition.py coverage-unpack --contracts-shards {coverage_shards} --target-dir target/llvm-cov-target \"$RUNNER_TEMP/coverage\""
            ),
        ),
        (
            report,
            "cargo +\"$(cat .release-rust-version)\" llvm-cov report --locked --offline --workspace --fail-under-lines \"$(cat .coverage-floor)\"".to_string(),
        ),
    ] {
        assert!(
            step_calls(block).any(|step| step == call),
            "the coverage gate lacks the step {call:?}"
        );
    }
    // Every coverage share is a separate artifact, and the report waits for
    // all of them and downloads exactly those.
    for (block, marker) in [
        (coverage, "name: coverage-shard-${{ strategy.job-index }}\n"),
        (coverage, "if-no-files-found: error\n"),
        (report, "pattern: coverage-shard-*\n"),
    ] {
        assert!(block.contains(marker), "the coverage gate lacks {marker:?}");
    }
    assert!(
        report.starts_with("    needs: coverage\n"),
        "coverage-report must wait for every coverage shard"
    );
    // Line tables only: full DWARF plus coverage pushes the self-inspecting
    // test executable past the scanner's object limit.
    for block in [coverage, report] {
        assert!(block.contains("      CARGO_PROFILE_TEST_DEBUG: line-tables-only\n"));
    }
    // The helper partitions the target the gate is split on.
    let helper = read("scripts/ci-test-partition.py");
    assert!(helper.contains("\nSHARDED_TARGET = \"artifact_contracts\"\n"));
}

/// Every `actions/cache` step (including its `restore`/`save` halves) of a
/// block, as (step id or "", paths, key, whether it has restore-keys).
fn cache_steps(block: &str) -> Vec<(String, Vec<String>, String, bool)> {
    let lines: Vec<&str> = block.lines().collect();
    let mut steps = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        let key = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        if !key.starts_with("uses: actions/cache") {
            continue;
        }
        // The step starts at the nearest `- ` line at or above this one.
        let start = (0..=at)
            .rev()
            .find(|i| lines[*i].trim_start().starts_with("- "))
            .expect("a step item");
        let indent = lines[start].len() - lines[start].trim_start().len();
        let end = (start + 1..lines.len())
            .find(|i| {
                let l = lines[*i];
                let t = l.trim_start();
                !t.is_empty() && l.len() - t.len() <= indent
            })
            .unwrap_or(lines.len());
        let step = &lines[start..end];
        let field = |name: &str| {
            step.iter()
                .map(|l| l.trim_start().trim_start_matches("- "))
                .find_map(|l| l.strip_prefix(name))
                .map(str::trim)
        };
        let id = field("id:").unwrap_or_default().to_string();
        let key = field("key:").unwrap_or_default().to_string();
        let mut paths = Vec::new();
        if let Some(at) = step
            .iter()
            .position(|l| l.trim_start().starts_with("path:"))
        {
            let value = step[at].trim_start()["path:".len()..].trim();
            if value == "|" {
                let deeper = step[at].len() - step[at].trim_start().len();
                paths.extend(
                    step[at + 1..]
                        .iter()
                        .take_while(|l| l.len() - l.trim_start().len() > deeper)
                        .map(|l| l.trim().to_string()),
                );
            } else {
                paths.push(value.to_string());
            }
        }
        let restore_keys = step
            .iter()
            .any(|l| l.trim_start().starts_with("restore-keys:"));
        steps.push((id, paths, key, restore_keys));
    }
    steps
}

/// Caches cut setup time; they must never stand in for a step the offline
/// and source-custody gates rely on. The registry, the Git checkouts and
/// `third-party/` (the reconstructed trees and their archives) are never
/// cached, so a broken fetch or reconstruction still fails before the
/// `--offline` gates and `prepare-dependencies.py --check` run; the coverage
/// build is never cached, so no stale instrumented executable or profile can
/// reach the merged report; test and lane work directories under `target/`
/// are never cached, so no residue carries over between runs. Tool binaries
/// are keyed by the same variable their install step reads, so a version bump
/// cannot be served an older binary, and every key is exact (no
/// `restore-keys` fallback to some other state).
#[test]
fn hosted_caches_hold_only_tool_binaries_and_build_products() {
    let workflows = [
        "ci.yml",
        "ci-scripts.yml",
        "ci-bpf-noninterference.yml",
        "coverage.yml",
    ]
    .map(|file| (file, read(&format!(".github/workflows/{file}"))));
    let text = |file: &str| -> &str {
        &workflows
            .iter()
            .find(|(name, _)| *name == file)
            .expect("a gate workflow")
            .1
    };
    let jobs: Vec<(&str, &str)> = CARGO_JOBS
        .into_iter()
        .chain([
            ("ci.yml", "advisories"),
            ("ci.yml", "quarantine"),
            ("ci-bpf-noninterference.yml", "bpf-noninterference"),
        ])
        .collect();
    let tools = [
        ("bpf-linker", "CI_TOOL_BPF_LINKER"),
        ("cargo-llvm-cov", "CI_TOOL_LLVM_COV"),
        ("cargo-audit", "CI_TOOL_AUDIT"),
        ("cargo-deny", "CI_TOOL_DENY"),
    ];
    let build_products = [
        "target/debug/.fingerprint",
        "target/debug/build",
        "target/debug/deps",
        "target/debug/incremental",
    ];
    let all: Vec<_> = workflows
        .iter()
        .flat_map(|(_, workflow)| cache_steps(workflow))
        .collect();
    assert!(
        !all.is_empty(),
        "the hosted pipeline caches its tool binaries"
    );
    for (id, paths, key, restore_keys) in &all {
        assert!(
            !restore_keys,
            "cache {key}: exact keys only, no restore-keys"
        );
        assert!(
            !key.contains("github.ref") && !key.contains("github.sha"),
            "cache {key}: keys bind inputs, not refs or commits"
        );
        assert!(
            key.contains("${{ steps.keys.outputs.image }}"),
            "cache {key}: every key binds the runner image"
        );
        if paths.as_slice() == build_products {
            continue;
        }
        let [path] = paths.as_slice() else {
            panic!("cache {key}: a tool cache holds exactly one binary, got {paths:?}");
        };
        let (tool, variable) = tools
            .iter()
            .find(|(tool, _)| *path == format!("~/.cargo/bin/{tool}"))
            .unwrap_or_else(|| {
                panic!("cache path {path:?} is neither a pinned tool binary nor a build product")
            });
        assert_eq!(
            id.as_str(),
            *tool,
            "a tool cache step is named after its tool"
        );
        assert!(
            key.starts_with(&format!("{tool}-${{{{ env.{variable} }}}}-"))
                && key.ends_with("-rust-${{ hashFiles('.release-rust-version') }}"),
            "cache {key}: keyed by tool, its version variable, image and building compiler"
        );
    }
    // Each install is skipped only on an exact hit of its own cache, and
    // reads the same version variable as that cache's key.
    for (tool, variable) in tools {
        for (file, job) in &jobs {
            let workflow = text(file);
            let block = job_block(workflow, job);
            if !block.contains(&format!("~/.cargo/bin/{tool}\n")) {
                continue;
            }
            // A reusable workflow gets the variable from its own `env:`.
            assert!(
                workflow.contains("\nenv:\n") && workflow.contains(&format!("\n  {variable}: ")),
                "{file}: {variable} is declared once at workflow level"
            );
            let install = format!(
                "        run: cargo +\"$(cat .release-rust-version)\" install {tool} --version \"${variable}\" --locked\n"
            );
            let before = block
                .split(&install)
                .next()
                .filter(|before| before.len() < block.len())
                .unwrap_or_else(|| panic!("{job}: no {tool} install at the cached version"));
            let condition = before.trim_end().lines().last().unwrap_or_default();
            assert!(
                condition.contains(&format!("steps.{tool}.outputs.cache-hit != 'true'")),
                "{job}: the {tool} install must run on a cache miss"
            );
        }
    }
    // Build products only where cargo's own fingerprints decide freshness:
    // the ordinary debug build of lint, tests and the contracts shards, each
    // under its own role key. Never the coverage build or the scripts lanes.
    for (file, job) in &jobs {
        let block = job_block(text(file), job);
        let targets: Vec<String> = cache_steps(block)
            .into_iter()
            .filter(|(_, paths, _, _)| paths.iter().any(|path| path.starts_with("target")))
            .map(|(_, _, key, _)| key)
            .collect();
        match *job {
            "lint" | "tests" | "contracts" => assert_eq!(
                targets,
                [format!(
                    "target-{job}-${{{{ steps.keys.outputs.image }}}}-cc-${{{{ steps.keys.outputs.cc }}}}-${{{{ hashFiles('.release-rust-version', 'crates/ebpf/rust-toolchain.toml', 'Cargo.lock', 'crates/ebpf/Cargo.lock') }}}}"
                )],
                "{job}: one build-product cache, keyed by role, image, C toolchain, Rust toolchains and lockfiles"
            ),
            _ => assert!(
                targets.is_empty(),
                "{job} must not cache a build: {targets:?}"
            ),
        }
        // Restored only after the sources are reconstructed and fetched.
        if !targets.is_empty() {
            require_before(
                block,
                "run: cargo +nightly-2026-05-20 fetch --locked --manifest-path crates/ebpf/Cargo.toml",
                "            target/debug/.fingerprint\n",
                &format!("{job}: build-product cache after the explicit fetch"),
            )
            .unwrap();
        }
    }
}
