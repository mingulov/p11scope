
/// One named job's block.
fn job_block<'a>(ci: &'a str, job: &str) -> &'a str {
    block_under(ci, &format!("  {job}:"))
}

/// The directories the self-test derivation walks, asserted to be all of them:
/// a script in a new subdirectory would otherwise get no hosted self-test.
/// `__pycache__` is generated, never tracked.
fn script_dirs() -> Vec<String> {
    let mut found: Vec<String> = fs::read_dir("scripts")
        .expect("walk scripts")
        .filter_map(Result::ok)
        .filter(|entry| entry.path().is_dir())
        .filter_map(|entry| entry.file_name().to_str().map(str::to_string))
        .filter(|name| name != "__pycache__")
        .collect();
    found.sort();
    assert_eq!(
        found,
        [
            "ci",
            "fixtures",
            "lib",
            "matrix",
            "native",
            "provider-matrix"
        ],
        "a new directory under scripts/: teach the self-test derivation about it, \
         or a script there gets no hosted self-test"
    );
    std::iter::once("scripts".to_string())
        .chain(
            found
                .into_iter()
                .filter(|name| name != "fixtures")
                .map(|name| format!("scripts/{name}")),
        )
        .collect()
}

#[test]
fn every_admitted_script_directory_is_scanned() {
    assert_eq!(
        script_dirs(),
        [
            "scripts",
            "scripts/ci",
            "scripts/lib",
            "scripts/matrix",
            "scripts/native",
            "scripts/provider-matrix"
        ],
        "every admitted non-fixture directory must be searched for self-tests"
    );
}

/// A step's command, with the `- run:` / `run:` shape (a `- name:` label puts the
/// command on its own line) and any trailing YAML comment normalised away, so
/// neither a label nor a comment changes what a test believes ran.
fn command_of(line: &str) -> Option<&str> {
    let line = line
        .split_once(" #")
        .map_or(line, |(code, _)| code.trim_end());
    line.trim()
        .strip_prefix("- run: ")
        .or_else(|| line.trim().strip_prefix("run: "))
}

/// The default embedded object is covered by the ordinary `cargo test` gate;
/// the diagnostic object exists only under `unsafe-unvalidated-metadata`, so it
/// needs its own hosted step — one test, not the whole target
/// (`immutable_policy_maps` correctly asserts `ATTR_BOOL_BITS` is absent).
#[test]
fn hosted_pipeline_checks_the_diagnostic_inventory() {
    let ci = read(".github/workflows/ci.yml");
    // Position is not load-bearing and pinning it made an innocent edit to a
    // neighbouring step panic inside `between()`; the step only has to be in the
    // lint job, after the clippy gate it complements.
    let checks = job_block(&ci, "lint");
    let lines: Vec<&str> = checks.lines().map(str::trim).collect();
    let clippy_at = lines
        .iter()
        .position(|line| {
            command_of(line).is_some_and(|call| {
                call
                    == "cargo +\"$(cat .release-rust-version)\" clippy --locked --offline --workspace --all-targets -- -D warnings"
            })
        })
        .expect("the lint job must run the clippy gate");
    // `--nocapture` so the inventory report the wave cites as exit evidence
    // actually reaches the hosted log.
    let prefix = "cargo +\"$(cat .release-rust-version)\" test --locked --offline --features unsafe-unvalidated-metadata --test artifact_contracts -- ";
    let command_at = lines
        .iter()
        .position(|line| line.starts_with(prefix))
        .expect("the lint job must run the diagnostic-object inventory test");
    assert!(
        command_at > clippy_at,
        "the diagnostic-object inventory test must run after the clippy gate"
    );
    // libtest exits 0 when a filter matches nothing, and a rename, an `#[ignore]`,
    // a `#[cfg]` that excludes the test, or a deleted `#[test]` all empty the
    // filter identically. Guarding the source text against each spelling is
    // whack-a-mole, so the step itself must prove a test ran.
    assert!(
        lines.iter().any(|line| {
            *line
                == r#"grep -q "^test result: ok. 1 passed" "$RUNNER_TEMP/diagnostic-inventory.log""#
        }),
        "the diagnostic-object step must assert that exactly one test ran"
    );
    // `|| true` on that line, or continue-on-error on the step, voids the proof
    // while leaving every pin above satisfied.
    assert!(
        !ci.lines().map(str::trim).any(|line| {
            // As a step's first key it renders `- continue-on-error:`, and YAML
            // allows whitespace before the colon.
            let key = line.strip_prefix("- ").unwrap_or(line);
            !key.starts_with('#')
                && key
                    .split_once(':')
                    .is_some_and(|(name, _)| name.trim() == "continue-on-error")
        }),
        "no step in this workflow may set continue-on-error: it would turn a failed \
         proof into a green job"
    );
    let arguments = lines[command_at].strip_prefix(prefix).unwrap_or_default();
    for token in ["--exact", "--nocapture"] {
        assert!(
            arguments
                .split_whitespace()
                .any(|argument| argument == token),
            "the diagnostic step needs {token}: --nocapture puts the inventory report in \
             the log, --exact stops a future test whose name merely starts with this one \
             from making the step report `2 passed` and turning the job red"
        );
    }
    assert!(
        arguments.ends_with(r#"| tee "$RUNNER_TEMP/diagnostic-inventory.log""#),
        "the report must be teed to the log that the grep proof reads"
    );
    // The filter must still name a real test, so this fails at `cargo test` time
    // rather than only on the runner.
    let filter = lines[command_at]
        .strip_prefix(prefix)
        .unwrap_or_default()
        .split_whitespace()
        .find(|token| !token.starts_with('-'))
        .expect("the diagnostic step carries a test filter");
    let source = read("tests/artifact_contracts.rs");
    let (before, _) = source
        .split_once(&format!("\nfn {filter}()"))
        .unwrap_or_else(|| {
            panic!(
                "ci.yml filters the hosted diagnostic-object step on `{filter}`, \
                 which names no test"
            )
        });
    // Whitelist the attribute rather than blacklisting spellings: `#[ignore]`,
    // `#[ignore = "..."]`, `#[cfg(...)]` and `#[cfg_attr(..., ignore)]` all empty
    // the filter, and enumerating them is a losing game.
    let attributes: Vec<&str> = before
        .rsplit("\n}\n")
        .next()
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("#["))
        .collect();
    assert_eq!(
        attributes,
        ["#[test]"],
        "`{filter}` must carry exactly #[test] and nothing else: a conditional attribute \
         empties the hosted filter, and this whitelist is deliberately strict"
    );
}

/// Owner decision 2026-09-05: every validator self-test runs hosted, by a
/// mechanical rule rather than an enumerated list, so a lane cannot be added
/// without its hosted self-test. The rule keys on the literal `--self-test`, so
/// a validator spelling its flag any other way is invisible to it.
/// `scripts/gates.sh` is the local entry point
/// that only invokes the others; `lib.sh`, `cleanup-traps.sh` and `fixtures/`
/// are not validators.
fn is_self_test_capable(path: &str) -> bool {
    if [
        "scripts/gates.sh",
        "scripts/lib.sh",
        "scripts/cleanup-traps.sh",
        // Strict-runner documentation is not capability: the docstring
        // names the strict runners' `--self-test` modes, but the
        // loader's own argv parsing implements only
        // `ROOT RUNNER MODE SUITE [TEST...]`. Without this exclusion
        // the detector demands a hosted `strict-selftest.py
        // --self-test` step that would fail on the runner, which has
        // no such flag.
        "scripts/strict-selftest.py",
    ]
    .contains(&path)
    {
        return false;
    }
    // The shared part of the CLI cell runners reads their arguments. It is
    // not run itself, so the step belongs to each runner that calls it.
    if path == "scripts/ci/cli-cells.sh" {
        return false;
    }
    // A comment merely mentioning --self-test does not make the
    // script self-test-capable; without this, a line explaining that
    // a script has no self-test would demand a hosted step for it.
    read(path).lines().any(|line| {
        !line.trim_start().starts_with('#')
            && (line.contains("--self-test")
                || line == "cli_cells_main \"$@\""
                || line == "verify_cell_args \"$@\"")
    })
}

#[test]
fn hosted_pipeline_runs_every_unprivileged_self_test() {
    let ci = read(".github/workflows/ci-scripts.yml");
    // The claim is about this job, so only its steps count.
    let ci_lines: Vec<&str> = checks_job(&ci).lines().map(str::trim).collect();
    let mut expected: BTreeSet<String> = BTreeSet::new();
    for dir in script_dirs() {
        for entry in fs::read_dir(dir).expect("walk scripts") {
            let path = entry.expect("script entry").path();
            let path = path.to_str().expect("utf-8 script path");
            let interpreter = match path.rsplit_once('.') {
                Some((_, "sh")) => "",
                Some((_, "py")) => "python3 -I ",
                _ => continue,
            };
            if !is_self_test_capable(path) {
                continue;
            }
            expected.insert(format!("- run: {interpreter}{path} --self-test"));
        }
    }
    // Two-way, so a count floor is not doing the work: a capable script with no
    // step and a step whose script lost its self-test both fail here. The second
    // direction matters — a stale step keeps printing green for an oracle that no
    // longer exists.
    let hosted: BTreeSet<String> = ci_lines
        .iter()
        .map(|line| {
            line.split_once(" #")
                .map_or(*line, |(code, _)| code.trim_end())
        })
        .filter_map(|line| {
            line.strip_prefix("- run: ")
                .or_else(|| line.strip_prefix("run: "))
        })
        .filter(|call| call.ends_with(" --self-test"))
        .map(|call| format!("- run: {call}"))
        .collect();
    assert_eq!(
        hosted, expected,
        "the hosted `--self-test` steps must be exactly the self-test-capable scripts"
    );
}
