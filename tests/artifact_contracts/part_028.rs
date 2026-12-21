
/// One named job's block.
fn job_block<'a>(ci: &'a str, job: &str) -> &'a str {
    block_under(ci, &format!("  {job}:"))
}

/// The directories the lane derivations walk, asserted to be all of them: a lane
/// dropped into a new subdirectory would otherwise get no UNRUN line and no
/// hosted self-test while the block still claims "every privileged script under
/// scripts/". `__pycache__` is generated, never tracked.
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
            "demo",
            "dev",
            "fixtures",
            "lib",
            "matrix",
            "native",
            "provider-matrix"
        ],
        "a new directory under scripts/: teach the UNRUN and self-test derivations \
         about it, or a privileged lane there is invisible to both"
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
            "scripts/demo",
            "scripts/dev",
            "scripts/lib",
            "scripts/matrix",
            "scripts/native",
            "scripts/provider-matrix"
        ],
        "every admitted non-fixture directory must participate in the lane derivations"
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
/// a validator spelling its flag any other way is invisible to it — the one that
/// does (`receipt-fcntl-experiment.py`, positional `self-test`) is covered inside
/// the ordinary `cargo test` gate by `tests/receipt_build_subjects.rs`. `scripts/gates.sh` is the local entry point
/// that only invokes the others; `lib.sh`, `cleanup-traps.sh` and `fixtures/`
/// are not validators. `scripts/run-python-suites.py` is the suite driver whose
/// RUN registry names other suites' flags as data, not its own argv parsing.
fn is_self_test_capable(path: &str) -> bool {
    if [
        "scripts/gates.sh",
        "scripts/lib.sh",
        "scripts/cleanup-traps.sh",
        // Suite-driver registry data is not capability: the RUN row
        // `("test_h4a_prepost_userspace.py", ["--self-test"])` names another
        // file's flag, and the driver's own argv parsing implements only
        // `--list`/`--check` plus suite names. Without this exclusion the
        // detector demands a hosted `run-python-suites.py --self-test` step
        // that would fail on the runner, which has no such flag.
        "scripts/run-python-suites.py",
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
    // A comment merely mentioning --self-test does not make the
    // script self-test-capable; without this, a line explaining that
    // a script has no self-test would demand a hosted step for it.
    read(path)
        .lines()
        .any(|line| !line.trim_start().starts_with('#') && line.contains("--self-test"))
}

#[test]
fn hosted_pipeline_runs_every_unprivileged_self_test() {
    let ci = read(".github/workflows/ci.yml");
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

/// Negative twin of `hosted_pipeline_runs_every_unprivileged_self_test`: a
/// data-only `--self-test` mention must demand no hosted step. Fails pre-fix,
/// when the detector classifies the driver's registry row as capability. The
/// two-way guard lives on in the main test's unchanged `assert_eq`: a capable
/// script with no step and a stale step whose oracle is gone both still fail
/// there.
#[test]
fn hosted_self_test_detector_ignores_registry_data_mentions() {
    // Premise: the registry still carries a non-comment --self-test mention,
    // so this twin is load-bearing rather than vacuous.
    assert!(
        read("scripts/run-python-suites.py")
            .lines()
            .any(|line| { !line.trim_start().starts_with('#') && line.contains("--self-test") }),
        "twin premise: scripts/run-python-suites.py must still carry a \
         data-only --self-test mention"
    );
    // The detector must not classify registry data as capability ...
    assert!(
        !is_self_test_capable("scripts/run-python-suites.py"),
        "registry data naming another file's --self-test flag must not demand \
         a hosted step"
    );
    // ... and the hosted job must carry no such step.
    let ci = read(".github/workflows/ci.yml");
    assert!(
        !checks_job(&ci)
            .lines()
            .any(|line| line.trim().contains("run-python-suites.py --self-test")),
        "no hosted step may invoke the suite driver with --self-test"
    );
    // Positive control: a genuinely capable script is still detected, so the
    // exclusion cannot silently empty the whole derivation.
    assert!(
        is_self_test_capable("scripts/verify-canaries.sh"),
        "positive control: verify-canaries.sh implements --self-test"
    );
}

fn privileged_python_command_invoked(source: &str, file: &str) -> bool {
    // This additional recognizer reads the literal command forms used by the
    // owned launcher. It never executes shell text or treats argv payload as a
    // second command. The existing direct-sudo heuristic remains separate.
    fn words(line: &str) -> Option<Vec<String>> {
        let mut result = Vec::new();
        let mut word = String::new();
        let mut started = false;
        let mut quote = None;
        let mut chars = line.chars().peekable();
        while let Some(ch) = chars.next() {
            if let Some(delimiter) = quote {
                if ch == delimiter {
                    quote = None;
                } else if ch == '\\' && delimiter == '"' {
                    word.push(chars.next()?);
                } else {
                    word.push(ch);
                }
                continue;
            }
            match ch {
                '#' if !started => break,
                '\'' | '"' => {
                    quote = Some(ch);
                    started = true;
                }
                '\\' => {
                    word.push(chars.next()?);
                    started = true;
                }
                ch if ch.is_ascii_whitespace() => {
                    if started {
                        result.push(std::mem::take(&mut word));
                        started = false;
                    }
                }
                '<' | '>' | ';' | '|' | '&' => {
                    if started {
                        result.push(std::mem::take(&mut word));
                        started = false;
                    }
                    let mut operator = ch.to_string();
                    if ch == '<' && chars.peek() == Some(&'<') {
                        operator.push(chars.next()?);
                        if chars.peek() == Some(&'-') {
                            operator.push(chars.next()?);
                        }
                    }
                    result.push(operator);
                }
                _ => {
                    word.push(ch);
                    started = true;
                }
            }
        }
        if quote.is_some() {
            return None;
        }
        if started {
            result.push(word);
        }
        Some(result)
    }

    fn invokes(words: &[String], file: &str) -> bool {
        let mut args = words;
        if args.first().is_some_and(|word| word == "exec") {
            args = &args[1..];
        }
        if args.first().is_some_and(|word| word == "timeout") {
            args = &args[1..];
            while args.first().is_some_and(|word| word.starts_with('-')) {
                let value = matches!(args[0].as_str(), "-s" | "--signal" | "-k" | "--kill-after");
                args = &args[1..];
                if value {
                    let Some((_, rest)) = args.split_first() else {
                        return false;
                    };
                    args = rest;
                }
            }
            let Some((_, rest)) = args.split_first() else {
                return false;
            };
            args = rest; // The literal timeout duration.
        }
        match args.first().map(String::as_str) {
            Some("owned_launch") => {
                if args.get(1).map(String::as_str) != Some("root")
                    || args.get(5).map(String::as_str) != Some("--")
                {
                    return false;
                }
                args = &args[6..];
            }
            Some("sudo") => {
                args = &args[1..];
                while args.first().is_some_and(|word| word.starts_with('-')) {
                    let option = &args[0];
                    let value = matches!(option.as_str(), "-u" | "--user" | "-g" | "--group");
                    let end = option == "--";
                    args = &args[1..];
                    if end {
                        break;
                    }
                    if value {
                        let Some((_, rest)) = args.split_first() else {
                            return false;
                        };
                        args = rest;
                    }
                }
            }
            _ => return false,
        }
        let Some((python, rest)) = args.split_first() else {
            return false;
        };
        if python.rsplit('/').next() != Some("python3") {
            return false;
        }
        args = rest;
        while args
            .first()
            .is_some_and(|word| matches!(word.as_str(), "-I" | "-B" | "-u"))
        {
            args = &args[1..];
        }
        args.first()
            .is_some_and(|script| script.rsplit('/').next() == Some(file))
    }

    let mut command = String::new();
    let mut heredocs = std::collections::VecDeque::new();
    for line in source.lines() {
        if let Some((delimiter, strip_tabs)) = heredocs.front() {
            let candidate = if *strip_tabs {
                line.trim_start_matches('\t')
            } else {
                line
            };
            if candidate == delimiter {
                heredocs.pop_front();
            }
            continue;
        }
        if command.is_empty() && line.trim_start().starts_with('#') {
            continue;
        }
        let continued = line.bytes().rev().take_while(|byte| *byte == b'\\').count() % 2 == 1;
        command.push_str(if continued {
            &line[..line.len() - 1]
        } else {
            line
        });
        if continued {
            command.push(' ');
            continue;
        }
        let Some(parsed) = words(&command) else {
            // A quoted shell word can span physical lines. Keep its context so
            // command-looking text inside it remains data.
            command.push('\n');
            continue;
        };
        command.clear();
        for pair in parsed.windows(2) {
            if matches!(pair[0].as_str(), "<<" | "<<-") {
                heredocs.push_back((pair[1].clone(), pair[0] == "<<-"));
            }
        }
        if invokes(&parsed, file) {
            return true;
        }
    }
    false
}

#[test]
fn hosted_python_privilege_recognizes_continued_sudo() {
    let source = r#"exec sudo -n --preserve-env=SOFTHSM2_CONF \
        python3 -I scripts/system-scope-supervisor.py \
        --receipt "$OWNED_RECEIPT" --root-group -- "$@"
"#;
    assert!(privileged_python_command_invoked(
        source,
        "system-scope-supervisor.py"
    ));
}

#[test]
fn hosted_python_privilege_recognizes_owned_root_launch() {
    for source in [
        r#"owned_launch root - out err -- python3 -I scripts/system-scope-sample.py"#,
        r#"owned_launch root - "$dir/sampler stdout" "$dir/sampler.stderr" -- \
            python3 -I "$PWD/scripts/system-scope-sample.py" \
            --pid "$STARGET_PID" --starttime "$STARGET_STARTTIME"
"#,
    ] {
        assert!(
            privileged_python_command_invoked(source, "system-scope-sample.py"),
            "owned root command was missed: {source}"
        );
    }
}

#[test]
fn hosted_python_privilege_rejects_non_invocations() {
    for source in [
        "# sudo python3 -I scripts/helper.py\n",
        r#"printf '%s\n' 'sudo python3 -I scripts/helper.py'"#,
        r#"message="sudo python3 -I scripts/helper.py""#,
        r#"python3 -I scripts/helper.py --message sudo"#,
        r#"owned_launch user - out err -- python3 -I scripts/helper.py --message sudo"#,
        r#"sudo python3 -I scripts/other.py --message scripts/helper.py"#,
        r#"sudo python3 -I scripts/helper.py.extra"#,
        r#"sudo python3 -c 'print("scripts/helper.py")'"#,
        r#"some_sudo python3 -I scripts/helper.py"#,
        r#"cat <<'BODY'
sudo python3 -I scripts/helper.py
owned_launch root - out err -- python3 -I scripts/helper.py
BODY
"#,
        r#"printf '%s\n' "sudo \
            python3 -I scripts/helper.py""#,
    ] {
        assert!(
            !privileged_python_command_invoked(source, "helper.py"),
            "a name mention became a privileged invocation: {source}"
        );
    }
}

#[test]
fn hosted_python_privilege_rejects_multiline_quoted_data() {
    for source in [
        "message=\"description\nowned_launch root - out err -- python3 -I scripts/helper.py\n\"\n",
        "printf '%s\\n' 'description\nsudo python3 -I scripts/helper.py\n'\n",
    ] {
        assert!(
            !privileged_python_command_invoked(source, "helper.py"),
            "quoted data became a privileged invocation: {source}"
        );
    }
}

#[test]
fn hosted_python_privilege_retains_direct_sudo_forms() {
    for source in [
        "sudo python3 -I scripts/helper.py\n",
        "exec sudo -n python3 -I scripts/helper.py\n",
        r#"timeout --signal=TERM --kill-after=5s 30s \
            sudo -n python3 -I "$PWD/scripts/helper.py" mapping
"#,
        "# This comment does not continue \\\nsudo python3 -I scripts/helper.py\n",
    ] {
        assert!(
            privileged_python_command_invoked(source, "helper.py"),
            "a real sudo command was missed: {source}"
        );
    }
}

#[test]
fn hosted_python_privilege_covers_real_owned_launcher_call_sites() {
    assert!(privileged_python_command_invoked(
        &read("scripts/system-scope-owned.sh"),
        "system-scope-supervisor.py"
    ));
    assert!(privileged_python_command_invoked(
        &read("scripts/system-scope-measure.sh"),
        "system-scope-sample.py"
    ));
    assert!(privileged_python_command_invoked(
        &read("scripts/system-scope-measure.sh"),
        "system-scope-receipt.py"
    ));
}

/// Every predicate the `COMMAND_BOUNDARY` sudo exclusion relies on: one
/// quoted sudo line, the table present, the full assignment verbatim, the
/// quoted line a bare literal, and exactly two literal `COMMAND_BOUNDARY`
/// mentions (definition plus the sole scanner membership use). This pins
/// literal reuse and assignment-shape edits only; a use that constructs
/// the name without the contiguous token is out of scope for this text pin.
fn checker_sudo_exclusion_holds(text: &str) -> Result<(), &'static str> {
    let quoted: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("\"sudo\"") || line.contains("'sudo'"))
        .collect();
    if quoted.len() != 1 {
        return Err("quotes sudo != 1x");
    }
    if !text.contains("COMMAND_BOUNDARY") {
        return Err("lost COMMAND_BOUNDARY");
    }
    if !text.contains(
        "COMMAND_BOUNDARY = {\n    \";\", \"&&\", \"||\", \"|\", \"then\", \"do\", \"done\", \"fi\", \"if\", \"else\", \"elif\",\n    \"python3\", \"sudo\", \"env\", \"PY\", \"EOF\",\n}\n",
    ) {
        return Err("boundary assignment changed");
    }
    if quoted[0].contains('(') || quoted[0].contains('[') || quoted[0].contains('=') {
        return Err("quoted sudo is no longer a bare literal");
    }
    if text.matches("COMMAND_BOUNDARY").count() != 2 {
        return Err("COMMAND_BOUNDARY use count != 2");
    }
    Ok(())
}

fn lint_sudo_exclusion_holds(text: &str) -> Result<(), &'static str> {
    let quoted: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("\"sudo\"") || line.contains("'sudo'"))
        .collect();
    if quoted.len() != 1 {
        return Err("quotes sudo != 1x");
    }
    if !text.contains("DELEGATING_WRAPPERS") {
        return Err("lost DELEGATING_WRAPPERS");
    }
    if !text.contains(
        "DELEGATING_WRAPPERS = frozenset({\n    \"timeout\", \"sudo\", \"command\", \"builtin\", \"exec\", \"env\", \"xargs\",\n    \"setpriv\", \"nice\", \"nohup\", \"stdbuf\", \"flock\",\n})\n",
    ) {
        return Err("wrapper assignment changed");
    }
    if quoted[0].contains('(') || quoted[0].contains('[') || quoted[0].contains('=') {
        return Err("quoted sudo is no longer a bare literal");
    }
    if text.matches("DELEGATING_WRAPPERS").count() != 2 {
        return Err("DELEGATING_WRAPPERS use count != 2");
    }
    Ok(())
}

#[test]
fn sudo_exclusion_pin_rejects_computed_reuse() {
    let text = read("scripts/check-known-failing.py");
    assert!(checker_sudo_exclusion_holds(&text).is_ok());
    let probe = "\n\ndef review_probe_computed_privileged_call():\n    subprocess.run([sorted(COMMAND_BOUNDARY)[12], \"-n\", \"true\"], check=False)\n";
    assert!(
        checker_sudo_exclusion_holds(&(text.clone() + probe)).is_err(),
        "the pin must reject a computed reuse of the boundary set"
    );
}

#[test]
fn fetch_lint_sudo_exclusion_pin_rejects_computed_reuse() {
    let text = read("scripts/lint_fetch_placement.py");
    assert!(lint_sudo_exclusion_holds(&text).is_ok());
    let probe = "\n\ndef review_probe_computed_lint_call():\n    subprocess.run([sorted(DELEGATING_WRAPPERS)[1], \"-n\", \"true\"], check=False)\n";
    assert!(
        lint_sudo_exclusion_holds(&(text.clone() + probe)).is_err(),
        "the pin must reject a computed reuse of the wrapper set"
    );
}
