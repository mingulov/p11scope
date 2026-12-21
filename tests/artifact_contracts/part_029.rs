
/// A green hosted job must never imply a privileged or container lane ran.
/// The pipeline names every such lane verbatim as `UNRUN: <path>` (the
/// `verify-capability-tier.sh` idiom) in the log and the job summary, as its
/// first step after checkout so a later failure cannot suppress the list. The
/// set is derived here — every privileged script under `scripts/` minus the
/// ones the job runs
/// in full — and the label says whether the script's `--self-test` runs in
/// this job, so a lane whose self-test is hosted is not mislabelled as absent.
/// The same test owns the workflow's gate pins: the lint offline gates
/// (including the shipped musl/P0 configurations) and the release preview's
/// FULL and P0 builds.
#[test]
fn hosted_pipeline_names_every_unrun_privileged_lane() {
    let ci = read(".github/workflows/ci.yml");
    let script_roots = script_dirs();
    // A heuristic in both directions: it reads words, so an unprivileged script
    // whose prose happens to say "kind" is flagged, and a lane needing only
    // `setcap` or `runuser` is not. It errs toward declaring more UNRUN, which is
    // the honest direction; the set it produces is pinned exactly below.
    let is_privileged = |script: &str| {
        read(script)
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with('#'))
            .any(|line| {
                line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .any(|word| {
                        matches!(
                            word,
                            "sudo"
                                | "docker"
                                | "podman"
                                // `kind` is deliberately absent. It is the only
                                // English word in this list, so it fires on any
                                // script that reads a field named "kind" -- the
                                // PKCS#11 surface vocabulary uses exactly that,
                                // and the provider matrix lane is unprivileged.
                                // Nothing is lost: kind is Kubernetes IN Docker
                                // and cannot run without `docker` or `podman`,
                                // which both remain, and every lane naming kind
                                // today also names docker, kubectl or sudo.
                                | "kubectl"
                                | "bpftool"
                                | "capsh"
                                | "nsenter"
                                | "unshare"
                        )
                    })
            })
    };
    // A python helper names sudo and bpftool in its docstrings and in the evidence
    // it parses, so scanning its own text calls every validator privileged. What
    // actually makes one privileged is how it is invoked:
    // `sudo python3 -I scripts/dump-owned-bpf-maps.py`.
    let sudo_invoked = |script: &str| {
        // Its own text counts only for a quoted `sudo` argv token; the docstrings
        // and parsed evidence that made a plain word-scan useless never quote it.
        // `scripts/check-known-failing.py` is excluded from that rule: its one
        // quoted "sudo" is a shell-token boundary in COMMAND_BOUNDARY for parsing
        // workflow text, never a sudo argv invocation (it only runs the typed
        // probe, the cargo wrapper and cell --list-cells, all unprivileged).
        // The pin this exclusion relies on is checked by
        // `checker_sudo_exclusion_holds` (one quoted line, full assignment
        // verbatim, bare literal, exactly two literal mentions); a self-test
        // proves it rejects a direct computed reuse of the set.
        // `scripts/lint_fetch_placement.py` is excluded the same way: its one
        // quoted "sudo" is a delegating-wrapper name in DELEGATING_WRAPPERS
        // for resolving shell argv, never a sudo argv invocation (it only runs
        // shfmt --to-json and --version, all unprivileged). The pin this
        // exclusion relies on is checked by `lint_sudo_exclusion_holds`
        // (one quoted line, full assignment verbatim, bare literal,
        // exactly two literal mentions); a self-test proves it rejects a
        // direct computed reuse of the set.
        let own_text_quotes_sudo = read(script).lines().map(str::trim).any(|line| {
            !line.starts_with('#') && (line.contains("\"sudo\"") || line.contains("'sudo'"))
        });
        if script == "scripts/check-known-failing.py" {
            checker_sudo_exclusion_holds(&read(script))
                .expect("check-known-failing.py sudo exclusion pin failed: re-review the sudo_invoked exclusion");
        }
        if script == "scripts/lint_fetch_placement.py" {
            lint_sudo_exclusion_holds(&read(script))
                .expect("lint_fetch_placement.py sudo exclusion pin failed: re-review the sudo_invoked exclusion");
        }
        if own_text_quotes_sudo
            && script != "scripts/check-known-failing.py"
            && script != "scripts/lint_fetch_placement.py"
        {
            return true;
        }
        let file = script.rsplit('/').next().unwrap_or(script).to_string();
        script_roots.iter().any(|dir| {
            fs::read_dir(dir)
                .expect("walk scripts")
                .filter_map(Result::ok)
                .filter(|entry| entry.path().extension().is_some_and(|e| e == "sh"))
                .any(|entry| {
                    let source = read(entry.path().to_str().unwrap_or_default());
                    source.lines().map(str::trim).any(|line| {
                        !line.starts_with('#')
                            && line.contains("sudo")
                            && line.contains(file.as_str())
                    }) || privileged_python_command_invoked(&source, &file)
                })
        })
    };
    // Fail closed. `- run: <script>` is a full lane run and
    // `- run: <script> --self-test` is not. The attach lane's exact
    // `--diagnose-skips` call still runs both full lanes and their oracles;
    // it only adds bounded failure attribution. Every other way of invoking
    // a lane (`bash scripts/x.sh`, `./scripts/x.sh`, a call inside a `run: |`
    // block, an extra argument) is refused rather than quietly treated as "did
    // not run in full", which would leave this job printing `UNRUN:` for a lane
    // that had just run. Comments and the block's own lines are not invocations.
    // Both extensions, because the derivation below covers `.py` too — a `.py`
    // lane run in full would otherwise stay on the UNRUN list. The split is the
    // inverse of a path character rather than a list of separators: enumerating
    // separators is what let `scripts/x.sh;` through, and the list was still
    // missing backtick, brackets and comma one round later.
    fn is_lane(token: &str) -> bool {
        // The CI helper that disables the runner image's broken
        // packages.microsoft.com apt source before `apt-get update` runs no lane.
        token != "scripts/ci/apt-disable-ms-source.sh"
            && token.contains("scripts/")
            && (token.ends_with(".sh") || token.ends_with(".py"))
    }
    fn lane_call(line: &str) -> Option<(&str, bool)> {
        // `- name:` above a step is an ordinary edit, so accept bare `run:` too.
        let call = line
            .strip_prefix("- run: ")
            .or_else(|| line.strip_prefix("run: "))?;
        if call == "scripts/verify-attach-e2e.sh --diagnose-skips" {
            return Some(("scripts/verify-attach-e2e.sh", true));
        }
        // The private-dir wrapper delegates to its inner script: the summary
        // path varies (per-step output file), but the inner call is pinned
        // exactly like an unwrapped one.
        if call.starts_with("scripts/ci/run-private.sh ")
            && call.ends_with(" -- scripts/verify-attach-e2e.sh --diagnose-skips")
        {
            return Some(("scripts/verify-attach-e2e.sh", true));
        }
        let call = call.strip_prefix("python3 -I ").unwrap_or(call);
        let (command, tail) = call.split_once(' ').unwrap_or((call, ""));
        match (command.starts_with("scripts/") && is_lane(command), tail) {
            (true, "") => Some((command, true)),
            (true, "--self-test") => Some((command, false)),
            _ => None,
        }
    }
    // Exercise the same classifier that derives hosted_full below. Broader
    // flag or path matching would silently change the UNRUN/scope claims.
    for (line, command, full) in [
        (
            "- run: scripts/verify-attach-e2e.sh --diagnose-skips",
            "scripts/verify-attach-e2e.sh",
            true,
        ),
        (
            "run: scripts/verify-attach-e2e.sh --diagnose-skips",
            "scripts/verify-attach-e2e.sh",
            true,
        ),
        (
            "run: scripts/verify-attach-e2e.sh",
            "scripts/verify-attach-e2e.sh",
            true,
        ),
        (
            "run: scripts/verify-attach-e2e.sh --self-test",
            "scripts/verify-attach-e2e.sh",
            false,
        ),
        (
            "run: scripts/ci/run-private.sh $RUNNER_TEMP/attach-full.summary -- scripts/verify-attach-e2e.sh --diagnose-skips",
            "scripts/verify-attach-e2e.sh",
            true,
        ),
        (
            "run: python3 -I scripts/run-python-suites.py",
            "scripts/run-python-suites.py",
            true,
        ),
        (
            "run: python3 -I scripts/run-python-suites.py --self-test",
            "scripts/run-python-suites.py",
            false,
        ),
    ] {
        assert_eq!(lane_call(line), Some((command, full)), "{line:?}");
    }
    for line in [
        "run: scripts/verify-attach-e2e.sh --unknown",
        "run: scripts/verify-attach-e2e.sh --diagnose-skips --unknown",
        "run: scripts/verify-attach-e2e.sh --diagnose-skips --self-test",
        "run: scripts/verify-attach-e2e.sh --self-test --diagnose-skips",
        "run: scripts/verify-attach-e2e.sh --diagnose-skips --diagnose-skips",
        "run: scripts/verify-attach-e2e.sh --diagnose-skips && scripts/verify-inspect-doctor.sh",
        "run: echo scripts/verify-attach-e2e.sh --diagnose-skips",
        "name: scripts/verify-attach-e2e.sh --diagnose-skips",
        "scripts/verify-attach-e2e.sh --diagnose-skips",
        "run: ./scripts/verify-attach-e2e.sh --diagnose-skips",
        "run: /elsewhere/scripts/verify-attach-e2e.sh --diagnose-skips",
        "run: scripts/fixtures/verify-attach-e2e.sh --diagnose-skips",
        "run: bash scripts/verify-attach-e2e.sh --diagnose-skips",
        "run: scripts/verify-inspect-doctor.sh --diagnose-skips",
        "run: python3 -I scripts/run-python-suites.py --diagnose-skips",
        "run: python3 -I scripts/verify-attach-e2e.sh --diagnose-skips",
    ] {
        assert_eq!(lane_call(line), None, "unreviewed invocation {line:?}");
    }
    let names_lane = |line: &str| {
        line.split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '.' | '/' | '_' | '-'))
            .any(is_lane)
    };
    let dependency_helpers = [
        "scripts/prepare-dependencies.py",
        "scripts/prepared-dependency-tools.sh",
        "scripts/check-prepared-dependencies.py",
    ];
    let named_scripts = |line: &str| {
        line.split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '.' | '/' | '_' | '-'))
            .filter(|token| is_lane(token))
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    let is_exact_dependency_helper_call = |line: &str| {
        let line = line.strip_prefix("- ").unwrap_or(line);
        matches!(
            line,
            "run: python3 -I scripts/prepare-dependencies.py"
                | "run: python3 -I scripts/prepare-dependencies.py --check"
                | ". scripts/prepared-dependency-tools.sh"
                | r#""$P11SCOPE_PREPARED_PYTHON" -I scripts/check-prepared-dependencies.py \"#
        )
    };
    let named_prepare = "run: python3 -I scripts/prepare-dependencies.py";
    let unnamed_prepare = format!("- {named_prepare}");
    assert!(is_exact_dependency_helper_call(named_prepare));
    assert!(is_exact_dependency_helper_call(&unnamed_prepare));
    let helper_plus_lane = format!("{unnamed_prepare} && scripts/verify-inspect-doctor.sh");
    assert!(!is_exact_dependency_helper_call(&helper_plus_lane));
    assert!(
        named_scripts(&helper_plus_lane)
            .iter()
            .any(|script| !dependency_helpers.contains(&script.as_str()))
    );
    let mut hosted_full: BTreeSet<&str> = BTreeSet::new();
    // Scoped to the checks job: the label says "runs in this job", so a step that
    // exists only in another job must not satisfy it. The full-run sweep below
    // stays on the whole file — a lane run from any job has run.
    let checks = checks_job(&ci);
    let run_calls: BTreeSet<&str> = checks
        .lines()
        .map(str::trim)
        .filter_map(command_of)
        .collect();
    // A lane named anywhere but the checks job is refused rather than credited as
    // a full run: `hosted_full` feeds the `scope:` line, whose text is a claim
    // about THIS job, so the two must be scoped alike.
    // SYSPLAN residual: three jobs outside the checks job may name lanes, each
    // with its gate pinned. None runs on the push/PR success path (manual
    // dispatch or post-failure evidence only), so the checks job's UNRUN and
    // scope: claims keep their exact meaning. A new script in any of these
    // jobs fails here until this table is taught about it first. The required
    // unprivileged comparison job is admitted separately below.
    // ci-speed B adds a fourth entry: skip-summary runs on dev fast-lane
    // pushes, but its only named lane is the unprivileged last-green.py
    // helper (read-only gh queries; never in the UNRUN set), and its gate
    // keeps it off every other ref, so the UNRUN claim still holds.
    let manual_jobs: [(&str, &str, &[&str]); 4] = [
        (
            "privileged-e2e",
            "github.event_name == 'workflow_dispatch'",
            &[
                "scripts/ci/run-private.sh",
                "scripts/ci/system-scope-cells-step.sh",
                "scripts/ci/validate-system-records-step.sh",
            ],
        ),
        (
            "release-preview",
            "github.event_name == 'workflow_dispatch'",
            &[
                "scripts/build-release.sh",
                "scripts/ci/run-private.sh",
                "scripts/ci/assemble-release-step.sh",
                "scripts/ci/release-receipt-summary-step.sh",
            ],
        ),
        (
            "quarantine",
            concat!(
                "if: ${{ failure() && (needs.tests.result == 'failure' || ",
                "needs.contracts.result == 'failure' || needs.scripts.result == 'failure' || ",
                "needs.bpf-noninterference.result == 'failure') }}",
            ),
            &["scripts/run-flake-quarantine.sh"],
        ),
        (
            "skip-summary",
            "needs.dedupe.outputs.tier == 'fast'",
            &["scripts/ci/last-green.py"],
        ),
    ];
    fn manual_job_reference_admitted(
        job: &str,
        line: &str,
        script: &str,
        lanes: &[&str],
        dependency_helpers: &[&str],
    ) -> bool {
        // Schema validation reads these two pinned assignments; it does not
        // execute the Knative lane or add it to the job's runnable lane set.
        let read_only_pin = job == "release-preview"
            && script == "scripts/knative-e2e.sh"
            && matches!(
                line,
                "version=$(sed -n 's/^KNATIVE_VERSION=//p' scripts/knative-e2e.sh)"
                    | "digest=$(sed -n 's/^CRDS_SHA256=//p' scripts/knative-e2e.sh)"
            );
        dependency_helpers.contains(&script) || lanes.contains(&script) || read_only_pin
    }
    let preview_lanes = manual_jobs
        .iter()
        .find(|(job, _, _)| *job == "release-preview")
        .unwrap()
        .2;
    for line in [
        "version=$(sed -n 's/^KNATIVE_VERSION=//p' scripts/knative-e2e.sh)",
        "digest=$(sed -n 's/^CRDS_SHA256=//p' scripts/knative-e2e.sh)",
    ] {
        assert!(manual_job_reference_admitted(
            "release-preview",
            line,
            "scripts/knative-e2e.sh",
            preview_lanes,
            &dependency_helpers,
        ));
        for job in ["checks", "privileged-e2e", "quarantine"] {
            assert!(
                !manual_job_reference_admitted(
                    job,
                    line,
                    "scripts/knative-e2e.sh",
                    preview_lanes,
                    &dependency_helpers,
                ),
                "read-only pin extraction is not admitted in {job}"
            );
        }
    }
    for line in [
        "scripts/knative-e2e.sh",
        "run: scripts/knative-e2e.sh",
        "bash scripts/knative-e2e.sh",
        "source scripts/knative-e2e.sh",
        ". scripts/knative-e2e.sh",
        "version=$(scripts/knative-e2e.sh)",
        "version=$(sed -n 's/^KNATIVE_VERSION=//p' scripts/knative-e2e.sh) && true",
        "version=$(sed -n 's/^KNATIVE_VERSION=//p' scripts/knative-e2e.sh); scripts/knative-e2e.sh",
        "digest=$(sed -n 's/^CRDS_SHA256=//p' scripts/knative-e2e.sh); bash scripts/knative-e2e.sh",
        "version=$(sed -n 's/^KNATIVE_VERSION=//p' ./scripts/knative-e2e.sh)",
        "version=$(sed -n 's/^KNATIVE_VERSION=//p' scripts/other.sh)",
        "version=$(sed -n 's/^CRDS_SHA256=//p' scripts/knative-e2e.sh)",
        "digest=$(sed -n 's/^KNATIVE_VERSION=//p' scripts/knative-e2e.sh)",
        "version=$(sed -n 's/KNATIVE_VERSION=//p' scripts/knative-e2e.sh)",
        "version=$(sed -n 's/^KNATIVE_VERSION=//p' scripts/knative-e2e.sh --run)",
    ] {
        assert!(
            !manual_job_reference_admitted(
                "release-preview",
                line,
                "scripts/knative-e2e.sh",
                preview_lanes,
                &dependency_helpers,
            ),
            "unreviewed Knative reference {line:?}"
        );
    }
    let mut outside = ci.replacen(checks, "", 1);
    for (job, gate, lanes) in manual_jobs {
        let block = block_under(&ci, &format!("  {job}:"));
        assert!(
            block.contains(gate),
            "{job} must carry its {gate} gate: without it the lane would run on the push/PR \
             path and the checks job's UNRUN claim would be false",
        );
        for line in block.lines().map(str::trim) {
            let line = line
                .split_once(" #")
                .map_or(line, |(code, _)| code.trim_end());
            if line.starts_with('#') || !names_lane(line) {
                continue;
            }
            for script in named_scripts(line) {
                assert!(
                    manual_job_reference_admitted(job, line, &script, lanes, &dependency_helpers),
                    "{job} names {script}, outside its documented lane set {lanes:?}: teach the \
                     table about it first",
                );
            }
        }
        for lane in lanes {
            assert!(
                block.lines().map(str::trim).any(|line| {
                    let line = line
                        .split_once(" #")
                        .map_or(line, |(code, _)| code.trim_end());
                    !line.starts_with('#') && line.contains(lane)
                }),
                "{job} never names its documented lane {lane}: the table rotted",
            );
        }
        outside = outside.replacen(block, "", 1);
    }
    // This required job runs an unprivileged build comparison outside checks.
    // Admit only its reviewed gates and two exact driver call lines; do not
    // credit it to this checks job's hosted_full or UNRUN/scope claims.
    assert_hosted_bpf_external_lane_calls(&ci).unwrap();
    let comparison = block_under(&ci, "  bpf-noninterference:");
    outside = outside.replacen(comparison, "", 1);
    // The other check jobs and the coverage jobs name two kinds of script and
    // no lane: the dependency helpers, and the test-gate partition helper,
    // which only narrows the workspace test gate's `--all-targets` (every call
    // of it is pinned verbatim by
    // `hosted_pipeline_partitions_the_workspace_test_gate`; its own
    // `--self-test` is an ordinary step of the checks job).
    let partition_helper = "scripts/ci-test-partition.py";
    let outside_line_admitted = |line: &str| {
        let scripts = named_scripts(line);
        let dependency_only = !scripts.is_empty()
            && scripts.iter().all(|script| {
                dependency_helpers.contains(&script.as_str()) || script == partition_helper
            });
        line.starts_with('#') || !names_lane(line) || dependency_only
    };
    for rejected in [
        "python3 -I scripts/check-bpf-noninterference.py \\",
        "run: scripts/verify-inspect-doctor.sh",
        "run: python3 -I scripts/prepare-dependencies.py && scripts/verify-inspect-doctor.sh",
    ] {
        assert!(
            !outside_line_admitted(rejected),
            "a known comparison or arbitrary lane outside its admitted job must be rejected"
        );
    }
    for line in outside.lines().map(str::trim) {
        let line = line
            .split_once(" #")
            .map_or(line, |(code, _)| code.trim_end());
        assert!(
            outside_line_admitted(line),
            "a lane is named outside the checks job: {line:?}. The UNRUN and scope \
             claims are about that job alone; running a lane elsewhere needs the \
             derivation taught about it first"
        );
    }
    for line in checks.lines().map(str::trim) {
        // Trailing YAML comments are not invocations.
        let line = line
            .split_once(" #")
            .map_or(line, |(code, _)| code.trim_end());
        if line.starts_with('#') || line.starts_with("UNRUN: ") || line.starts_with("scope: ") {
            continue;
        }
        if !names_lane(line) {
            continue;
        }
        let scripts = named_scripts(line);
        if !scripts.is_empty()
            && scripts
                .iter()
                .all(|script| dependency_helpers.contains(&script.as_str()))
        {
            assert!(
                is_exact_dependency_helper_call(line),
                "unreadable dependency preparation invocation {line:?}"
            );
            continue;
        }
        match lane_call(line) {
            Some((command, true)) => {
                hosted_full.insert(command);
            }
            Some((_, false)) => {}
            None => panic!(
                "unreadable lane invocation {line:?}: the UNRUN derivation reads only \
                 `run: <script>` and `run: <script> --self-test`, optionally via \
                 `python3 -I`, plus the exact direct call \
                 `run: scripts/verify-attach-e2e.sh --diagnose-skips`. \
                 If this line does not invoke a lane, keep the script path \
                 out of it; if it does, the derivation cannot tell, and the block would \
                 be wrong about what ran"
            ),
        }
    }
    // WP-1: lanes that run hosted in another workflow, not in ci.yml's
    // checks job, so they are not UNRUN hosted. Each must still be named
    // there, or the exclusion rots and this fails until the UNRUN line
    // returns or the table is taught about the move.
    let hosted_elsewhere = [
        "scripts/system-scope-measure.sh",
        "scripts/matrix/verify-container-image.sh",
        // The privileged provider-matrix cells: privileged-tests.yml runs
        // them as root through scripts/ci/run-cell-script.sh's name
        // dispatch, so the lane body is hosted there, not UNRUN.
        "scripts/ci/provider-matrix-cell.sh",
    ];
    let priv_yml = read(".github/workflows/privileged-tests.yml");
    for lane in &hosted_elsewhere {
        assert!(
            priv_yml.contains(lane),
            "{lane} no longer runs in privileged-tests.yml: re-add its UNRUN line or fix the table"
        );
    }
    let mut expected = BTreeSet::new();
    for dir in &script_roots {
        for entry in fs::read_dir(dir).expect("walk scripts") {
            let path = entry.expect("script entry").path();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            let path = path.to_str().expect("utf-8 script path").to_string();
            // Not just `verify-` lanes, and not just shell: `build-release.sh`
            // (the W8 release receipt), `attach-pod.sh`, `bench-overhead.sh` and
            // `dump-owned-bpf-maps.py` are privileged too, and each has a hosted
            // `--self-test` whose green step would otherwise stand unqualified.
            if (name.ends_with(".sh") || name.ends_with(".py"))
                && !["gates.sh", "lib.sh", "cleanup-traps.sh", "apt-disable-ms-source.sh"]
                    .contains(&name)
                // Lazily: the walk also yields `scripts/fixtures/`, which is a
                // directory and cannot be read as a file.
                && (if name.ends_with(".py") {
                    sudo_invoked(&path)
                } else {
                    is_privileged(&path)
                })
                && !hosted_full.contains(path.as_str())
                && !hosted_elsewhere.contains(&path.as_str())
            {
                expected.insert(path);
            }
        }
    }

    // Match the action, not its version: bumping checkout is an innocent edit,
    // and pinning the tag made it fail here with a message about step order.
    // `- uses:` or, under a `- name:` label, a bare `uses:` — match the key.
    let after_checkout = checks
        .split_once("uses: actions/checkout@")
        .and_then(|(_, rest)| rest.split_once('\n'))
        .map(|(_, rest)| rest)
        .expect("the checks job must check out the repository");
    assert!(
        after_checkout
            .lines()
            .take_while(|line| !line.starts_with("      # UNRUN lanes begin"))
            // checkout's own `with:` block is indented deeper and is not a step.
            .all(|line| line.starts_with("        ")),
        "the UNRUN lanes block must be the first step after checkout"
    );
    let block = between(&ci, "# UNRUN lanes begin", "# UNRUN lanes end");
    let block_lines: Vec<&str> = block.lines().map(str::trim).collect();
    let named: BTreeSet<String> = block_lines
        .iter()
        .filter_map(|line| line.strip_prefix("UNRUN: "))
        .flat_map(|line| {
            line.split_whitespace()
                .filter(|t| t.starts_with("scripts/"))
        })
        .map(str::to_string)
        .collect();
    assert_eq!(
        named, expected,
        "UNRUN lines must name exactly the derived lane set"
    );
    // The block's positive claim is `scope:`, not a status: it is printed before
    // any of the work it names has run, so on a failed run it would otherwise be
    // archived asserting steps that never executed. Its lane list is derived in
    // both directions — it can neither omit a lane the job runs nor claim one it
    // does not.
    let scope_line = block_lines
        .iter()
        .find(|line| line.starts_with("scope: "))
        .expect("the block must also state this job's scope");
    let scope_named: BTreeSet<&str> = scope_line
        .split_whitespace()
        .map(|token| token.trim_end_matches(','))
        .filter(|token| token.starts_with("scripts/"))
        .collect();
    assert_eq!(
        scope_named, hosted_full,
        "the scope: line must name exactly the lanes this job runs in full"
    );
    // The rest of that line is prose, so pin the steps it claims.
    // Full strings: "test --locked" alone was also matched by the diagnostic
    // step, so deleting the workspace test gate left this claim standing.
    assert_hosted_offline_gates(&ci).unwrap();
    assert_release_preview_builds_full_and_p0(&ci).unwrap();
    let dockerfile = read("deploy/Dockerfile.observer");
    assert_release_preview_image_consumes_full_prebuild(&ci, &dockerfile).unwrap();
    // A removed shipped-configuration step must fail, not silently narrow the
    // push gate back to gnu FULL: drop each new lint gate line in turn.
    for gate in [
        "check --locked --offline --workspace --all-targets --target x86_64-unknown-linux-musl",
        "clippy --locked --offline --workspace --all-targets --target x86_64-unknown-linux-musl -- -D warnings",
        "check --locked --offline --workspace --all-targets --no-default-features --features stub-object-attributes",
        "check --locked --offline --workspace --all-targets --no-default-features --features stub-object-attributes --target x86_64-unknown-linux-musl",
    ] {
        let step = format!("- run: cargo +\"$(cat .release-rust-version)\" {gate}\n");
        let dropped = ci.replacen(&step, "", 1);
        assert!(
            assert_hosted_offline_gates(&dropped).is_err(),
            "removing the lint {gate} step must fail"
        );
        let online = gate.replacen(" --offline", "", 1);
        let online_ci = ci.replacen(gate, &online, 1);
        assert!(
            assert_hosted_offline_gates(&online_ci).is_err(),
            "removing --offline from the lint {gate} step must fail"
        );
    }
    // The same for the preview's P0 half: without its own receipt run and
    // packaging the job proves FULL only. The receipt run is still a job
    // step; packaging moved into the assemble step script, so its removal
    // is proved against the script's own assertion.
    let p0_receipt = "scripts/build-release.sh --capture-mode p0";
    let dropped = ci.replacen(p0_receipt, "", 1);
    assert!(
        assert_release_preview_builds_full_and_p0(&dropped).is_err(),
        "removing the preview {p0_receipt:?} step must fail"
    );
    let assemble = read("scripts/ci/assemble-release-step.sh");
    let p0_package = "python3 -I scripts/package-release.py \\\n  --capture-mode p0 \\";
    let dropped_package = assemble.replacen(p0_package, "", 1);
    assert!(
        assert_assemble_step_packages_full_and_p0(&dropped_package).is_err(),
        "removing the assemble {p0_package:?} step must fail"
    );
    // The P0 pre-build must keep its own target dir: without it the P0
    // bytes overwrite the FULL binary the image copies.
    let default_dir = ci.replacen(" --target-dir target/p0-preview", "", 1);
    assert!(
        assert_release_preview_image_consumes_full_prebuild(&default_dir, &dockerfile).is_err(),
        "a P0 pre-build writing the default target dir must fail"
    );
    let bpf_driver = read("scripts/check-bpf-noninterference.py");
    assert_hosted_dependency_preparation(&ci, &bpf_driver).unwrap();
    for marker in [
        "--metadata \"Cargo.toml=$RUNNER_TEMP/root-metadata.json\"",
        "--metadata \"crates/ebpf/Cargo.toml=$RUNNER_TEMP/bpf-metadata.json\" --ledger",
    ] {
        let missing = ci.replacen(marker, "", 1);
        assert!(
            assert_hosted_dependency_preparation(&missing, &bpf_driver).is_err(),
            "removing either metadata context must fail preparation activation"
        );
    }
    let prepare = "run: python3 -I scripts/prepare-dependencies.py";
    let first_project =
        "run: cargo +\"$(cat .release-rust-version)\" fetch --locked --manifest-path Cargo.toml";
    let moved = ci.replacen(prepare, "", 1).replacen(
        first_project,
        &format!("{first_project}\n        {prepare}"),
        1,
    );
    assert!(
        assert_hosted_dependency_preparation(&moved, &bpf_driver).is_err(),
        "dependency reconstruction after the first project operation must fail"
    );
    for gate in ["check", "test", "clippy"] {
        let offline = format!("{gate} --locked --offline --workspace");
        let online = format!("{gate} --locked --workspace");
        let missing_offline = ci.replacen(&offline, &online, 1);
        assert!(
            assert_hosted_offline_gates(&missing_offline).is_err(),
            "removing --offline from the {gate} gate must fail"
        );
    }
    // The test gate runs in two places; dropping --offline from either share
    // must fail, not only from the first one found.
    let contracts = job_block(&ci, "contracts");
    let online_contracts = ci.replacen(
        contracts,
        &contracts.replace(
            "test --locked --offline --workspace",
            "test --locked --workspace",
        ),
        1,
    );
    assert!(
        assert_hosted_offline_gates(&online_contracts).is_err(),
        "removing --offline from the contracts share of the test gate must fail"
    );
    for path in &expected {
        for line in block_lines
            .iter()
            .filter(|line| line.contains(path.as_str()))
        {
            assert!(
                line.starts_with("UNRUN: "),
                "{path} appears in the block without the UNRUN: prefix: {line:?}"
            );
        }
        let interpreter = if path.ends_with(".py") {
            "python3 -I "
        } else {
            ""
        };
        let self_test = format!("{interpreter}{path} --self-test");
        let note = if run_calls.contains(self_test.as_str()) {
            "only its unprivileged self-test runs in this job"
        } else {
            "no self-test"
        };
        let expected_line = if path == "scripts/fips-double-count-cell.sh" {
            format!(
                "UNRUN: {path} (not run by ordinary CI; hosted full browser-cells checks NSS FIPS on its own kernel; no 6.6 guest claim)"
            )
        } else {
            format!(
                "UNRUN: {path} (privileged/container lane body UNRUN hosted; {note}; local run needs owner approval)"
            )
        };
        assert!(
            block_lines.contains(&expected_line.as_str()),
            "missing verbatim lane line: {expected_line}"
        );
    }
    assert!(
        block.contains(">>\"$GITHUB_STEP_SUMMARY\""),
        "the UNRUN block must append to the job summary"
    );
    // Step summaries are not archived; the job log is, and the whole archive-log
    // job exists to retain it. Dropping this `cat` would silently empty it.
    assert!(
        block_lines.contains(&"cat \"$RUNNER_TEMP/lanes.txt\""),
        "the UNRUN block must also print the list to the job log"
    );
    // A command substitution inside the heredoc cannot trip `set -e`, so a failed
    // rev-parse would render the exit anchor blank on a green step.
    assert!(
        block.contains("TREE=$(git rev-parse") && block.contains("tree $TREE"),
        "the tree hash must be assigned before the heredoc, not substituted inside it"
    );
}

/// The published observer image runs the observer by default: `docker run
/// IMAGE <p11scope args>` must reach p11scope, while the in-cluster entry
/// script stays available by explicit name for `kubectl exec`. The image
/// stays minimal (one digest-pinned base plus a scratch runtime, the staged
/// static binary, the entry script, the license texts) and keeps its
/// build-time smoke of the binaries and the licenses.
#[test]
fn observer_image_runs_p11scope_by_default() {
    let dockerfile = read("deploy/Dockerfile.observer");
    for marker in [
        "ENTRYPOINT [\"/usr/local/bin/p11scope\"]",
        "CMD [\"--help\"]",
        "COPY target/x86_64-unknown-linux-musl/release/p11scope /usr/local/bin/p11scope",
        "COPY scripts/k8s-profile-entry.sh /usr/local/bin/k8s-profile-entry",
        "COPY LICENSE /usr/share/licenses/p11scope/LICENSE",
        "COPY LICENSES/ /usr/share/licenses/p11scope/LICENSES/",
        "/usr/local/bin/p11scope --help >/dev/null",
        "/usr/local/bin/k8s-profile-entry --self-test",
        "test -f /usr/share/licenses/p11scope/LICENSE",
        "only effective for uid 0",
        // The image marker `doctor` reads to name `docker run` flags
        // instead of `setcap` (with `/.dockerenv` and
        // `/run/.containerenv` fallbacks).
        "ENV P11SCOPE_IMAGE=1",
    ] {
        require_contract_marker(&dockerfile, marker, "observer image")
            .expect("observer image contract");
    }
    let from = dockerfile
        .lines()
        .find(|line| line.starts_with("FROM "))
        .expect("the observer image has one base");
    assert!(
        from.contains("@sha256:"),
        "the observer base must stay digest-pinned: {from}"
    );
    assert!(
        !dockerfile.contains("ENTRYPOINT [\"/usr/local/bin/k8s-profile-entry\"]"),
        "the cluster entry script must not swallow docker run arguments"
    );
    let release = read("deploy/Dockerfile.observer-release");
    for marker in [
        "ENTRYPOINT [\"/usr/local/bin/p11scope\"]",
        "CMD [\"--help\"]",
        "ARG TARBALL",
        "ARG TARBALL_SHA256",
        "COPY ${TARBALL}",
        "COPY scripts/k8s-profile-entry.sh /usr/local/bin/k8s-profile-entry",
        "sha256sum -c",
        "/usr/local/bin/p11scope --help >/dev/null",
        "/usr/local/bin/k8s-profile-entry --self-test",
        "test -f /usr/share/licenses/p11scope/LICENSE",
        "test -f /usr/share/licenses/p11scope/notices/NOTICES.md",
        "RELEASE.json",
        "org.opencontainers.image.source",
        "only effective for uid 0",
        // The image marker `doctor` reads to name `docker run` flags
        // instead of `setcap` (with `/.dockerenv` and
        // `/run/.containerenv` fallbacks).
        "ENV P11SCOPE_IMAGE=1",
    ] {
        require_contract_marker(&release, marker, "observer release image")
            .expect("observer release image contract");
    }
    let release_from = release
        .lines()
        .find(|line| line.starts_with("FROM "))
        .expect("the release image has one base");
    assert!(
        release_from.contains("@sha256:"),
        "the release base must stay digest-pinned: {release_from}"
    );
    assert!(
        !release.contains("ENTRYPOINT [\"/usr/local/bin/k8s-profile-entry\"]"),
        "the cluster entry script must not swallow docker run arguments"
    );
    // A comment mentioning COPYRIGHT must not satisfy this: the release
    // file needs a real `test -f` for the installed file and the dev file
    // a real COPY instruction. The path is the final-image path, not the
    // build stage: a stage-only check would pass without installing.
    assert!(
        release.lines().any(|line| {
            let trimmed = line.trim_start();
            !trimmed.starts_with('#')
                && trimmed.contains("test -f")
                && trimmed.contains("/usr/share/licenses/p11scope/COPYRIGHT")
        }),
        "observer release image must prove COPYRIGHT at the installed path"
    );
    assert!(
        dockerfile.lines().any(|line| {
            let trimmed = line.trim_start();
            (trimmed.starts_with("COPY ") || trimmed.starts_with("COPY\t"))
                && trimmed.contains("/usr/share/licenses/p11scope/COPYRIGHT")
        }),
        "observer image must COPY COPYRIGHT to the installed path"
    );
}
