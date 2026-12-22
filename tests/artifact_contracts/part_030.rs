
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

/// A step cannot read its own job's log, and a `tee` wrapper would break every
/// exact-line pin above, so a second job fetches each finished check job's log
/// through the Actions API and keeps them as a run artifact. Its token gets
/// `actions: read` and nothing else; the top-level `contents: read` and the
/// check jobs stay as they are.
#[test]
fn hosted_pipeline_retains_the_job_log() {
    let ci = read(".github/workflows/ci.yml");
    let archive = block_under(&ci, "  archive-log:");
    // Comments and blank lines are not permissions; a trailing comment on one is
    // not part of its value either.
    fn permission_lines(block: &str) -> Vec<&str> {
        block
            .lines()
            .map(|line| {
                line.split_once(" #")
                    .map_or(line, |(code, _)| code.trim_end())
            })
            .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
            .collect()
    }
    assert_eq!(
        permission_lines(block_under(&ci, "permissions:")),
        ["  contents: read"],
        "the workflow default must stay exactly contents: read - the check and coverage \
         jobs have no job-level block, so they inherit this while building third-party crates"
    );
    for job in CARGO_JOBS {
        assert!(
            !job_block(&ci, job).contains("    permissions:"),
            "{job} must not gain a job-level permissions block"
        );
    }
    assert_eq!(
        permission_lines(block_under(archive, "    permissions:")),
        ["      actions: read"],
        "archive-log must hold exactly one permission, actions: read"
    );
    // The archive covers every check job, as the Actions API names them: the
    // job id, except that each contracts shard is its own job, named by the
    // shard. A shard added to the matrix without a log, or a check job added
    // without one, fails here.
    let shards = contracts_shard_count(&ci).unwrap();
    for job in ["lint", "audit", "tests", "bpf-noninterference", "scripts"] {
        assert!(
            !job_block(&ci, job).contains("\n    name:"),
            "{job} must keep its job id as its name: archive-log finds its log by that name"
        );
    }
    assert!(
        job_block(&ci, "contracts").starts_with("    name: contracts-${{ matrix.shard }}\n"),
        "each contracts shard must be named contracts-<shard>: archive-log finds its log by that name"
    );
    let mut names = Vec::new();
    for job in CHECK_JOBS {
        if job == "contracts" {
            names.extend((1..=shards).map(|shard| format!("contracts-{shard}")));
        } else {
            names.push(job.to_string());
        }
    }
    let needs = format!("    needs: [dedupe, {}]\n", CHECK_JOBS.join(", "));
    let listed = format!("      CHECK_JOBS: {}\n", names.join(" "));
    for required in [
        needs.as_str(),
        listed.as_str(),
        "for job in $CHECK_JOBS; do",
        // Not always(): a cancelled run must not publish a truncated log under
        // the same artifact name as a complete one. A deduplicated run skips
        // every check job and has no log to keep.
        "    if: ${{ !cancelled() && !contains(needs.*.result, 'skipped') }}\n",
        "- uses: actions/upload-artifact@",
        "if-no-files-found: error\n",
        "/actions/jobs/$JOB_ID/logs\"",
        "for attempt in ",
        // The jobs-list fetch retries bounded (a transient 502 killed a real
        // run's archive); selection stays exact-name and now fetches
        // id+created_at+conclusion so a rerun's name and cancelled peers stay separable.
        "for list_attempt in 1 2 3; do",
        r#"select(.name == \"$job\") | \"\(.id) \(.created_at) \(.conclusion)\""#,
        // Retry exhaustion fails LOUD with the observed rows, never silent
        // under bash -e.
        r#"echo "job $job: no jobs-list entry after 3 attempts; last rows observed: [${JOB_ROWS:-none}]" >&2"#,
        // Zero numeric rows must reach the loud typed refusal below, so the
        // rows are filtered once with awk (no grep status can abort the
        // pipeline under bash -e before the message) and counted from that
        // filtered set.
        r#"NUMERIC_ROWS=$(printf '%s\n' "$JOB_ROWS" | awk '/^[0-9][0-9]* /')"#,
        r#"JOB_COUNT=$(printf '%s\n' "$NUMERIC_ROWS" | wc -l)"#,
        // After a rerun one name can list twice: keep the latest attempt
        // (greatest created_at, greatest id breaking a tie) and exactly one
        // id - never splice two ids into one URL.
        r#"JOB_ID=$(printf '%s\n' "$NUMERIC_ROWS" | sort -k2,2 -k1,1n | tail -n 1 | cut -d' ' -f1)"#,
        r#"echo "job $job: no numeric job id among rows: [$JOB_ROWS]" >&2"#,
        // Every job echoes the archived id with the listed count/ids, so the
        // next listing-shape surprise is diagnosable from the log itself.
        r#"echo "job $job: archiving job id $JOB_ID ($JOB_COUNT listed: $JOB_IDS)""#,
        // Without this the loop's hardcoded exit number is load-bearing: shortening
        // the attempt list would fall through with the empty file `gh api` created.
        // A simple command, not an `&&` list: only this form aborts the step.
        r#"test -s "$RUNNER_TEMP/checks-logs/$job.log""#,
        // An attempt that wrote nothing must not count as success: the retry
        // window answers 200 with an empty body, and `if-no-files-found: error`
        // only checks that the file exists.
        "&& [ -s \"$RUNNER_TEMP/checks-logs/$job.log\" ]; then",
    ] {
        assert!(archive.contains(required), "archive-log lacks {required:?}");
    }
    // Keep every dependency, but auxiliary flake triage follows test-lane
    // failures. Lint/audit failures keep their required gates red alone.
    let quarantine = job_block(&ci, "quarantine");
    let quarantine_gate = concat!(
        "    if: ${{ failure() && (needs.tests.result == 'failure' || ",
        "needs.contracts.result == 'failure' || needs.scripts.result == 'failure' || ",
        "needs.bpf-noninterference.result == 'failure') }}\n",
    );
    let needs = format!("    needs: [{}]\n", CHECK_JOBS.join(", "));
    assert!(
        quarantine.starts_with(&format!("{needs}{quarantine_gate}")),
        "quarantine must need every check job and run only on a relevant test failure"
    );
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
    let contracts = job_block(&ci, "contracts");
    let coverage = job_block(&ci, "coverage");
    let report = job_block(&ci, "coverage-report-gate");
    // Coverage and full contract diagnostics retain every shard result;
    // only the fast contracts matrix cancels siblings on the first failure.
    assert!(
        contracts.contains(
            "      fail-fast: ${{ needs.dedupe.outputs.tier == 'fast' }}\n      matrix:\n"
        ),
        "contract shards may fail fast only on the fast route"
    );
    assert!(
        coverage.contains("    strategy:\n      fail-fast: false\n      matrix:\n"),
        "coverage must retain every shard result"
    );
    // Exactly the two shares of the gate, and the gate in no other form.
    let rest = format!("{PARTITION_RUN}rest -- {WORKSPACE_TEST_GATE} --no-fail-fast");
    let shard = format!(
        "{PARTITION_RUN}\"contracts:${{{{ matrix.shard }}}}/{shards}\" -- {WORKSPACE_TEST_GATE}"
    );
    for job in CHECK_JOBS {
        let calls: Vec<&str> = step_calls(job_block(&ci, job))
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
        report.starts_with("    needs: [dedupe, coverage]\n"),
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
    let ci = read(".github/workflows/ci.yml");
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
    let all = cache_steps(&ci);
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
        assert!(
            ci.contains("\nenv:\n") && ci.contains(&format!("\n  {variable}: ")),
            "{variable} is declared once at workflow level"
        );
        for job in CARGO_JOBS {
            let block = job_block(&ci, job);
            if !block.contains(&format!("~/.cargo/bin/{tool}\n")) {
                continue;
            }
            assert!(
                block.contains(&format!(
                    "      - if: steps.{tool}.outputs.cache-hit != 'true'\n        run: cargo +\"$(cat .release-rust-version)\" install {tool} --version \"${variable}\" --locked\n"
                )),
                "{job}: the {tool} install must run on a cache miss, at the cached version"
            );
        }
    }
    // Build products only where cargo's own fingerprints decide freshness:
    // the ordinary debug build of lint, tests and the contracts shards, each
    // under its own role key. Never the coverage build or the scripts lanes.
    for job in CARGO_JOBS {
        let targets: Vec<String> = cache_steps(job_block(&ci, job))
            .into_iter()
            .filter(|(_, paths, _, _)| paths.iter().any(|path| path.starts_with("target")))
            .map(|(_, _, key, _)| key)
            .collect();
        match job {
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
                job_block(&ci, job),
                "run: cargo +nightly-2026-05-20 fetch --locked --manifest-path crates/ebpf/Cargo.toml",
                "            target/debug/.fingerprint\n",
                &format!("{job}: build-product cache after the explicit fetch"),
            )
            .unwrap();
        }
    }
}

/// Full pushes may reuse an earlier exact-source full matrix, not a light
/// run. Merge, manual FULL and nightly runs stay isolated; only working
/// pushes to the same rolling ref are superseded.
#[test]
fn hosted_pipeline_runs_one_full_matrix_per_commit() {
    let ci = read(".github/workflows/ci.yml");
    let working_push = "github.event_name == 'push' && startsWith(github.ref, 'refs/heads/dev/v')";
    assert!(
        ci.contains(&format!("\nconcurrency:\n  group: ci-${{{{ {working_push} && format('work-{{0}}', github.ref) || format('run-{{0}}', github.run_id) }}}}\n  cancel-in-progress: ${{{{ {working_push} }}}}\n")),
        "only working pushes may share a cancelling group"
    );
    let gate = "    needs: dedupe\n    if: needs.dedupe.outputs.run == 'true'\n";
    // Coverage additionally requires the full route. Keep the condition exact.
    let coverage_gate = "    needs: dedupe\n    if: ${{ needs.dedupe.outputs.run == 'true' && needs.dedupe.outputs.tier == 'full' }}\n";
    for job in CARGO_JOBS {
        let block = job_block(&ci, job);
        if job == "coverage-report-gate" {
            assert!(block.starts_with("    needs: [dedupe, coverage]\n"));
            assert!(block.contains("needs.dedupe.outputs.tier == 'full' && needs.coverage.result == 'success' && 'coverage-report' || 'coverage-report (not run)'"));
        } else if job == "coverage" {
            assert!(
                block.starts_with(coverage_gate),
                "coverage must run only when dedupe says so and never on fast-lane runs"
            );
        } else if job == "contracts" {
            assert!(block.starts_with(&format!(
                "    name: contracts-${{{{ matrix.shard }}}}\n{gate}"
            )));
        } else if job == "bpf-noninterference" {
            assert_hosted_bpf_noninterference(&ci).unwrap();
        } else {
            assert!(
                block.starts_with(gate),
                "{job} must run only when dedupe says so"
            );
        }
    }
    let dedupe = job_block(&ci, "dedupe");
    assert_eq!(
        block_under(dedupe, "    permissions:")
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect::<Vec<_>>(),
        ["actions: read"],
        "dedupe holds exactly actions: read"
    );
    for marker in [
        // Only push runs deduplicate; pull requests and manual checks run.
        "if [ \"$GITHUB_EVENT_NAME\" != push ]; then",
        // Only earlier push or dispatch runs of this workflow on this commit.
        "/runs?head_sha=$GITHUB_SHA&per_page=100",
        "select(.id < $GITHUB_RUN_ID and (.event == \\\"push\\\" or .event == \\\"workflow_dispatch\\\"))",
        // A covering run ran the matrix itself.
        "select((.name == \"lint\" or .name == \"coverage-report\" or .name == \"bpf-noninterference\") and .conclusion == \"success\")",
        "unique_by(.name) | length",
        "if [ \"$ran\" = 3 ]; then",
        // Only a known full earlier push is waited for, never trusted early.
        "[[ \"$event\" == push && -n \"$branch\" && \"${branch,,}\" != dev/v* ]]",
        "sleep 60",
    ] {
        assert!(dedupe.contains(marker), "dedupe lacks {marker:?}");
    }
    assert!(dedupe.contains("DELIVERY_TASK: ${{ inputs.delivery_task || 'checks' }}"));
    let delivery_only = concat!(
        "          if [ \"$GITHUB_EVENT_NAME\" = workflow_dispatch ]; then\n",
        "            case \"$DELIVERY_TASK\" in\n",
        "              checks) ;;\n",
        "              packages|docker|kubernetes)\n",
        "                tier=delivery\n",
        "                decide false \"delivery task $DELIVERY_TASK selected; ordinary checks were not requested\" ;;\n",
        "              *) echo \"invalid delivery task: $DELIVERY_TASK\" >&2; exit 1 ;;\n",
        "            esac\n",
        "          fi\n",
    );
    assert!(
        dedupe.contains(delivery_only),
        "only the three explicit manual delivery choices may skip ordinary checks"
    );
    assert!(
        dedupe.find(delivery_only).unwrap()
            < dedupe
                .find("if [ \"$GITHUB_EVENT_NAME\" != push ]; then")
                .unwrap(),
        "manual delivery selection must precede the ordinary non-push path"
    );
    let covering = concat!(
        "                if [ \"$ran\" = 3 ]; then\n",
        "                  decide false \"commit $GITHUB_SHA already passed the full check matrix in $GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$id; this run skips it\"\n",
        "                fi\n",
    );
    assert!(
        dedupe.contains(covering),
        "the other skip must remain guarded by the successful ordinary-job proof"
    );
    assert_eq!(
        dedupe.matches("decide false ").count(),
        2,
        "only explicit manual delivery or a covering ordinary run skips the matrix"
    );
}

/// Bind the behavioral capture helpers to production mode-specific callbacks.
/// Completed-root retirement is covered by terminal behavioral tests; capture
/// facts and terminal publication retain their separate provenance checks.
#[allow(clippy::too_many_arguments)]
fn assert_profile_collection_wiring(
    profile: &str,
    fresh: &str,
    terminal: &str,
    acquire: &str,
    fresh_with: &str,
    terminal_with: &str,
    from_counter: &str,
) -> Result<(), String> {
    check_profile_run(profile)?;
    check_projection_bodies(
        fresh,
        terminal,
        acquire,
        fresh_with,
        terminal_with,
        from_counter,
    )
}

#[test]
fn both_capture_loops_wire_behavioral_helpers_and_terminal_publication() {
    // Ordering inside the helpers is exercised by capture_loop_tests, including
    // compiled mutation controls. This guard binds their real production callers
    // and the mode-specific publication callbacks that those tests do not invoke.
    // The loop and the function it seals through, read as one text; the
    // seal keeps its signature, which the profile checks cut at.
    let profile_text = [
        split_sources::item_inner("src/run.rs", "fn capture_profile"),
        split_sources::item_body("src/run.rs", "fn run_terminal"),
    ]
    .concat();
    let profile = profile_text.as_str();
    // The loop and the function it seals through, read as one text.
    let trace_text = ["fn capture_trace", "fn seal_trace_terminal"]
        .map(|item| split_sources::item_inner("src/run.rs", item))
        .concat();
    let trace = trace_text.as_str();
    let fresh = split_sources::item_inner(
        "src/metrics/counter_projection.rs",
        "CaptureCollection::fresh",
    );
    let terminal = split_sources::item_inner(
        "src/metrics/counter_projection.rs",
        "CaptureCollection::terminal",
    );
    // One module deeper than the text the check pins: one `super::` more,
    // and calls the formatter breaks before `.map_err`.
    let mut acquire = String::new();
    for line in split_sources::item_inner(
        "src/metrics/counter_projection.rs",
        "CaptureCollection::acquire",
    )
    .replace("super::super::", "super::")
    .split_inclusive('\n')
    {
        if line.trim_start().starts_with(".map_err(") {
            acquire.truncate(acquire.trim_end().len());
            acquire.push_str(line.trim_start());
        } else {
            acquire.push_str(line);
        }
    }
    let acquire = acquire.as_str();
    let fresh_with = split_sources::item_inner(
        "src/metrics/counter_projection.rs",
        "CaptureCollection::fresh_with",
    );
    let terminal_with = split_sources::item_inner(
        "src/metrics/counter_projection.rs",
        "CaptureCollection::terminal_with",
    );
    let from_counter = split_sources::item_inner(
        "src/metrics/counter_projection.rs",
        "CaptureSnapshot::from_counter",
    );
    assert_profile_collection_wiring(
        profile,
        fresh,
        terminal,
        acquire,
        fresh_with,
        terminal_with,
        from_counter,
    )
    .unwrap();
    for (original, replacement, role) in [
        (
            "collection.fresh(",
            "bare_collection(",
            "profile live collection under cache gate",
        ),
        (
            ".terminal(context.1, context.0.plan(), context.0.pinned(), profile)",
            ".fresh(context.1, context.0.plan(), context.0.pinned(), profile)",
            "profile terminal collection owner",
        ),
    ] {
        let mutant = profile.replacen(original, replacement, 1);
        assert_ne!(mutant, profile, "{role} mutation changes production source");
        let error = assert_profile_collection_wiring(
            &mutant,
            fresh,
            terminal,
            acquire,
            fresh_with,
            terminal_with,
            from_counter,
        )
        .unwrap_err();
        assert!(error.contains(role), "{role}: {error}");
    }
    for (original, replacement, reason, fresh_with_mutant) in [
        (
            "            Ok(None) => {",
            "            Ok(_) => {",
            "Ok(None)",
            true,
        ),
        (
            "            plan, pins, profile, binding, acquire, legacy, generation, kernel,\n        )",
            "            plan, pins, profile, binding, acquire, legacy, generation, kernel,\n        )?",
            "terminal must return the fresh observation directly",
            false,
        ),
        (
            "kernel.ring_loss = 0;",
            "kernel.ring_loss = 1;",
            "ordinary collection preserves legacy mode",
            true,
        ),
        (
            "Err(_) => Err(ReadStage::BankRouting)",
            "Err(_) => legacy()",
            "present counter binding stays closed",
            true,
        ),
    ] {
        let field = if fresh_with_mutant {
            fresh_with
        } else {
            terminal_with
        };
        let mutant = field.replacen(original, replacement, 1);
        assert_ne!(mutant, field, "{reason} mutation changes production source");
        let (fresh_with_arg, terminal_with_arg) = if fresh_with_mutant {
            (mutant.as_str(), terminal_with)
        } else {
            (fresh_with, mutant.as_str())
        };
        let error = assert_profile_collection_wiring(
            profile,
            fresh,
            terminal,
            acquire,
            fresh_with_arg,
            terminal_with_arg,
            from_counter,
        )
        .unwrap_err();
        assert!(error.contains(reason), "{reason}: {error}");
    }
    for (name, source, consumer, drain, snapshot) in [
        (
            "profile",
            profile,
            "tracer: None,",
            "drain_events(",
            "collection.fresh(",
        ),
        (
            "trace",
            trace,
            "tracer: Some(&mut tracer),",
            "drain_trace_events(",
            "report_trace_loss(",
        ),
    ] {
        check_capture_loop_tick(source, name, consumer, drain, snapshot).unwrap();
    }
    check_profile_terminal_extras(profile).unwrap();
    check_trace_terminal_extras(trace).unwrap();
    let trace_idx = split_sources::item_index("src/run.rs", "fn capture_trace");
    let emit = split_sources::item_inner("src/run.rs", "fn emit_trace_terminal");
    let emit_idx = split_sources::item_index("src/run.rs", "fn emit_trace_terminal");
    let accounted = split_sources::item_inner("src/run.rs", "fn emit_trace_terminal_accounted");
    let accounted_idx = split_sources::item_index("src/run.rs", "fn emit_trace_terminal_accounted");
    check_trace_emit_order(trace_idx, emit, emit_idx, accounted, accounted_idx).unwrap();
}
