
fn semantic_capture_private_test_child_references_are_canonical(path: &str, source: &str) -> bool {
    // The newly external root has a common basename. Resolve literal path
    // aliases from each source file instead of banning every `tests.rs`.
    let parent = std::path::Path::new(path)
        .parent()
        .unwrap_or_else(|| std::path::Path::new(""));
    // Inspect both sides of quotes so an unmatched quote in a comment cannot
    // hide a later literal inclusion from this conservative source sentinel.
    for reference in source.split('"') {
        if std::path::Path::new(reference).file_name() != Some(std::ffi::OsStr::new("tests.rs")) {
            continue;
        }
        let mut resolved = std::path::PathBuf::new();
        for component in parent.join(reference).components() {
            match component {
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => match resolved.components().next_back() {
                    Some(std::path::Component::Normal(_)) => {
                        resolved.pop();
                    }
                    Some(std::path::Component::RootDir) => {}
                    _ => resolved.push(".."),
                },
                _ => resolved.push(component.as_os_str()),
            }
        }
        if resolved == std::path::Path::new(SEMANTIC_CAPTURE_TESTS) {
            return false;
        }
    }
    // Strip only the approved source sites. Concrete filename references
    // elsewhere also catch differently named #[path] aliases and include!.
    let remainder = match path {
        "src/semantic_capture.rs" => {
            let remainder = source.replacen("\n#[cfg(test)]\nmod tests;\n", "", 1);
            if remainder.contains("mod tests;") || remainder.contains("tests.rs") {
                return false;
            }
            remainder
        }
        SEMANTIC_CAPTURE_TESTS => source.replacen("\n    mod semantic_validation;\n", "", 1),
        SEMANTIC_VALIDATION_TEST_CHILD => source.replacen(
            "\n#[path = \"owner_admission.rs\"]\nmod owner_admission;\n",
            "",
            1,
        ),
        OWNER_ADMISSION_TEST_CHILD => source.replacen(
            "\n#[path = \"owner_admission/successor_replay.rs\"]\nmod successor_replay;\n",
            "",
            1,
        ),
        _ => source.to_owned(),
    };
    ![
        "semantic_capture/tests.rs",
        "semantic_validation.rs",
        "owner_admission.rs",
        "successor_replay.rs",
        "mod semantic_validation;",
        "mod owner_admission;",
        "mod successor_replay;",
    ]
    .iter()
    .any(|reference| remainder.contains(reference))
}

#[test]
fn successor_replay_record_consumer_requires_exact_test_ancestry() {
    let capture = semantic_capture_chunks();
    let tests = test_child_text("src/semantic_capture/tests.rs");
    let validation =
        test_child_text("src/semantic_capture/tests/custody_chain_tests/semantic_validation.rs");
    let owner =
        test_child_text("src/semantic_capture/tests/custody_chain_tests/owner_admission.rs");
    assert!(successor_replay_test_child_is_isolated_in(
        &capture,
        &tests,
        &validation,
        &owner,
    ));
    let mut ungated = capture.clone();
    for chunk in &mut ungated {
        chunk.text = chunk
            .text
            .replacen("#[cfg(test)]\nmod tests;", "mod tests;", 1);
    }
    for (capture, validation, owner) in [
        (ungated, validation.clone(), owner.clone()),
        (
            capture.clone(),
            validation.replace("mod owner_admission;", ""),
            owner.clone(),
        ),
        (
            capture.clone(),
            validation.clone(),
            owner.replace("mod successor_replay;", ""),
        ),
        (
            capture.clone(),
            validation.clone(),
            owner.replace("owner_admission/successor_replay.rs", "other.rs"),
        ),
        (
            capture.clone(),
            validation.clone(),
            format!("{owner}\n#[path = \"owner_admission/successor_replay.rs\"]\nmod alias;\n"),
        ),
        (
            capture.clone(),
            validation.clone(),
            format!("{owner}\ninclude!(\"owner_admission/successor_replay.rs\");\n"),
        ),
    ] {
        assert!(
            !successor_replay_test_child_is_isolated_in(&capture, &tests, &validation, &owner),
            "an alternate inclusion must not license private-record consumption",
        );
    }
    for path in [
        "src/lib.rs",
        "src/render.rs",
        "src/semantic_capture/tests/custody_chain_tests/owner_admission/other.rs",
    ] {
        for reference in [
            "#[path = \"owner_admission/successor_replay.rs\"]\nmod alias;",
            "include!(\"successor_replay.rs\");",
            "mod successor_replay;",
        ] {
            assert!(
                !semantic_capture_private_test_child_references_are_canonical(path, reference),
                "{path} must refuse alternate replay inclusion {reference:?}",
            );
        }
    }
}

#[test]
fn semantic_capture_private_record_test_children_remain_test_only() {
    let capture = semantic_capture_chunks();
    let tests = test_child_text("src/semantic_capture/tests.rs");
    let validation =
        test_child_text("src/semantic_capture/tests/custody_chain_tests/semantic_validation.rs");
    let owner_admission_present = std::path::Path::new(OWNER_ADMISSION_TEST_CHILD).is_file();
    assert!(
        semantic_capture_private_test_children_are_isolated_in(
            &capture,
            &tests,
            &validation,
            owner_admission_present,
        ),
        "private-record test children must inherit semantic_capture's cfg(test) gate"
    );

    let joined = split_sources::join_chunk_texts(&capture);
    let single = |text: String| {
        vec![split_sources::Chunk {
            file: "src/semantic_capture.rs".to_string(),
            text,
        }]
    };
    let without_cfg = single(joined.replacen("#[cfg(test)]\nmod tests;", "mod tests;", 1));
    assert!(
        !semantic_capture_private_test_children_are_isolated_in(
            &without_cfg,
            &tests,
            &validation,
            owner_admission_present,
        ),
        "removing the actual test-module gate must revoke child exemptions"
    );
    for redirected in [
        single(joined.replace(
            "#[cfg(test)]\nmod tests;",
            "#[path = \"other.rs\"]\n#[cfg(test)]\nmod tests;",
        )),
        single(joined.replace("#[cfg(test)]\nmod tests;", "#[cfg(any())]\nmod tests;")),
        single(format!("{joined}\nmod tests;\n")),
    ] {
        assert!(
            !semantic_capture_private_test_children_are_isolated_in(
                &redirected,
                &tests,
                &validation,
                owner_admission_present,
            ),
            "only the actual, uniquely gated external test module licenses the fixture",
        );
    }
    let outside_custody = format!(
        "{}\nmod semantic_validation;\n",
        tests.replace("    mod semantic_validation;\n", ""),
    );
    assert!(
        !semantic_capture_private_test_children_are_isolated_in(
            &capture,
            &outside_custody,
            &validation,
            owner_admission_present,
        ),
        "the external test file must retain the child's exact custody ancestry",
    );
    let moved_child = single(format!(
        "{joined}\n#[path = \"semantic_capture/tests/custody_chain_tests/semantic_validation.rs\"]\nmod semantic_validation;\n",
    ));
    assert!(
        !semantic_capture_private_test_children_are_isolated_in(
            &moved_child,
            &tests.replace("    mod semantic_validation;\n", ""),
            &validation,
            owner_admission_present,
        ),
        "moving the child outside the cfg(test) module must revoke its exemption"
    );

    // Retaining the canonical cfg(test) chain cannot license a second
    // production inclusion of the same private-field fixture.
    for inclusion in [
        "#[path = \"semantic_capture/tests/custody_chain_tests/semantic_validation.rs\"]\nmod production_validation;",
        "include!(\"semantic_capture/tests/custody_chain_tests/semantic_validation.rs\");",
        "#[path = \"semantic_capture/tests/custody_chain_tests/owner_admission.rs\"]\nmod production_owner;",
        "include!(\"semantic_capture/tests/custody_chain_tests/owner_admission.rs\");",
        "#[path = \"semantic_capture/tests.rs\"]\nmod production_tests;",
        "include!(\"semantic_capture/tests.rs\");",
    ] {
        let alias = single(format!("{joined}\n{inclusion}\n"));
        assert!(
            !semantic_capture_private_test_children_are_isolated_in(
                &alias,
                &tests,
                &validation,
                owner_admission_present,
            ),
            "an alternate production inclusion must revoke the child exemption: {inclusion}"
        );
    }

    for (path, reference) in [
        ("src/semantic_capture/other.rs", "tests.rs"),
        ("src/semantic_capture/other.rs", "./tests.rs"),
        ("src/semantic_capture/tests/other.rs", "../tests.rs"),
        (
            "src/semantic_capture/tests/custody_chain_tests/other.rs",
            "../../tests.rs",
        ),
        (
            "src/lib.rs",
            "semantic_capture/../semantic_capture/./tests.rs",
        ),
    ] {
        for inclusion in [
            format!("#[path = {reference:?}]\nmod alias;"),
            format!("include!({reference:?});"),
            format!("// unmatched quote: \"\n#[path = {reference:?}]\nmod alias;"),
        ] {
            assert!(
                !semantic_capture_private_test_child_references_are_canonical(path, &inclusion),
                "{path} must refuse another inclusion of the external root: {inclusion}",
            );
        }
    }
    for (path, reference) in [
        ("src/lib.rs", "tests.rs"),
        ("src/semantic_capture/other.rs", "other_tests.rs"),
        ("src/semantic_capture/tests/other.rs", "tests.rs"),
        ("src/lib.rs", "../../src/semantic_capture/./tests.rs"),
    ] {
        assert!(
            semantic_capture_private_test_child_references_are_canonical(
                path,
                &format!("#[path = {reference:?}]\nmod ordinary_tests;"),
            )
        );
    }

    for path in [
        "src/lib.rs",
        "src/render.rs",
        "src/semantic_capture.rs",
        SEMANTIC_CAPTURE_TESTS,
        SEMANTIC_VALIDATION_TEST_CHILD,
        OWNER_ADMISSION_TEST_CHILD,
        SUCCESSOR_REPLAY_TEST_CHILD,
    ] {
        for inclusion in [
            "#[path = \"semantic_validation.rs\"]\nmod alias_validation;",
            "#[path = \"owner_admission.rs\"]\nmod alias_owner;",
            "include!(\"../custody_chain_tests/semantic_validation.rs\");",
            "include!(\"../custody_chain_tests/owner_admission.rs\");",
            "mod semantic_validation;",
            "mod owner_admission;",
        ] {
            assert!(
                !semantic_capture_private_test_child_references_are_canonical(path, inclusion),
                "{path} must refuse alternate fixture reference {inclusion:?}"
            );
        }
    }

    // Calibrate the second exact child even before it is integrated. Its path
    // override is relative to semantic_validation.rs, not a new top-level module.
    let owner_parent =
        format!("{validation}\n#[path = \"owner_admission.rs\"]\nmod owner_admission;\n");
    let owner_parent = if owner_admission_present {
        validation.as_str()
    } else {
        owner_parent.as_str()
    };
    assert!(semantic_capture_private_test_children_are_isolated_in(
        &capture,
        &tests,
        owner_parent,
        true,
    ));
    for invalid_parent in [
        owner_parent.replace("mod owner_admission;", ""),
        owner_parent.replace("owner_admission.rs", "other.rs"),
        format!("{owner_parent}\n#[path = \"owner_admission.rs\"]\nmod alias_owner;\n"),
        format!("{owner_parent}\ninclude!(\"owner_admission.rs\");\n"),
    ] {
        assert!(
            !semantic_capture_private_test_children_are_isolated_in(
                &capture,
                &tests,
                &invalid_parent,
                true,
            ),
            "the owner-admission child must retain its exact parent inclusion"
        );
    }
}

/// Task 3 Stage A privacy contract: the private entry IP and the continuity
/// stamps are read from CALL records only by the instance router plumbing and
/// its tests, plus the journal's two exact internal corroboration guards.
/// Other reducer reads and any rendering/reporting use remain leak paths.
#[test]
fn instance_entry_ip_and_stamps_have_no_rendering_consumers() {
    assert!(
        transport_boundaries::native_producer_test_child_is_isolated(
            // Keep block-indented: single-arg overflow would split the helper call.
            &split_sources::read_enumerated("src/semantics_objects/journal.rs"),
        ),
        "the exact native fixture requires its unique direct cfg(test) inclusion"
    );
    assert!(
        transport_boundaries::root_proof_test_child_is_isolated(
            // Keep block-indented: single-arg overflow would split the helper call.
            &split_sources::read_enumerated("src/semantics_objects/journal.rs"),
        ),
        "the root proof fixture requires its unique direct test AND proof inclusion"
    );
    assert!(
        transport_boundaries::joint_d4_births_reach_test_child_is_isolated(
            // Keep block-indented: single-arg overflow would split the helper call.
            &fs::read_to_string("src/inventory/semantics/joint.rs").expect("read joint facade")
        ),
        "the joint d4 births-reach fixture requires its unique cfg(test) inclusion"
    );
    let allowed = [
        "src/attach/instance.rs",
        "src/attach/instance_tests.rs",
        "src/events.rs",
        "src/run/capture_loop_tests.rs",
        // H0's retained evidence adapter owns private CALL routing/continuity;
        // this grants no renderer or public projection a raw-field consumer.
        "src/semantic_capture.rs",
        SEMANTIC_CAPTURE_TESTS,
        // Exact fixtures under its cfg(test) ancestry, guarded below. This
        // grants no sibling directory or production consumer an exemption.
        SEMANTIC_VALIDATION_TEST_CHILD,
        OWNER_ADMISSION_TEST_CHILD,
        SUCCESSOR_REPLAY_TEST_CHILD,
        NATIVE_PRODUCER_TEST_CHILD,
        ROOT_PROOF_TEST_CHILD,
        JOINT_D4_BIRTHS_REACH_TEST_CHILD,
        // Test-only assertions that the public projection omits private fields.
        "src/s1_tests.rs",
    ];
    let journal_facade =
        fs::read_to_string("src/semantics_objects/journal.rs").expect("read journal facade");
    let refuses = |path: &str, source: &str| {
        !allowed.contains(&path)
            && transport_boundaries::uses_private_record_fields(path, source, &journal_facade)
    };
    for path in [
        SEMANTIC_CAPTURE_TESTS,
        SEMANTIC_VALIDATION_TEST_CHILD,
        OWNER_ADMISSION_TEST_CHILD,
        SUCCESSOR_REPLAY_TEST_CHILD,
        NATIVE_PRODUCER_TEST_CHILD,
        ROOT_PROOF_TEST_CHILD,
        JOINT_D4_BIRTHS_REACH_TEST_CHILD,
    ] {
        assert!(
            !refuses(path, "record.entry_ip"),
            "the exact isolated test fixture must be accepted: {path}"
        );
    }
    for path in [
        "src/render.rs",
        "src/output.rs",
        "src/semantic_capture/tests/custody_chain_tests/render.rs",
        "src/semantic_capture/tests/custody_chain_tests/owner_admission_helpers.rs",
        "src/semantic_capture/tests/custody_chain_tests/owner_admission/other.rs",
        "src/semantic_capture/semantic_validation.rs",
        "src/semantic_capture/owner_admission.rs",
        "src/semantics_objects/journal/producer.rs",
        "src/semantics_objects/journal/native_producer_tests_helpers.rs",
        "src/semantics_objects/journal/native_producer_tests/other.rs",
        "src/semantics_objects/journal/root_proof_tests_helpers.rs",
        "src/semantics_objects/journal/root_proof_tests/other.rs",
        "src/inventory/semantics/joint.rs",
        "src/inventory/semantics/joint/machine.rs",
        "src/inventory/semantics/joint/other.rs",
    ] {
        for source in [
            "record.continuity",
            "let data = record.continuity;",
            "render(record.continuity)",
            "render(record.entry_ip)",
            "report.entry_stamp = record.entry_stamp;",
            "report.return_stamp = record.return_stamp;",
            "let records = poll_records(&mut reader);",
            "let record = decode_record(bytes);",
            "render(outcome.continuity_rounds, record.entry_ip)",
            "if engine.continuity_deferred { render(record.continuity); }",
        ] {
            assert!(refuses(path, source), "{path} must refuse {source:?}");
        }
        for source in [
            "let rounds = outcome.continuity_rounds;",
            "if engine.continuity_deferred {}",
            "let cuts = report.continuity_cuts;",
            "let events = poll_records_to_position();",
        ] {
            assert!(!refuses(path, source), "{path} must accept {source:?}");
        }
    }
    assert!(
        read("src/lib.rs").contains("#[cfg(test)]\nmod s1_tests;"),
        "the public projection privacy sentinel must remain test-only"
    );
    let capture = semantic_capture_chunks();
    assert!(
        semantic_capture_private_test_children_are_isolated_in(
            &capture,
            &test_child_text("src/semantic_capture/tests.rs"),
            &test_child_text(
                "src/semantic_capture/tests/custody_chain_tests/semantic_validation.rs"
            ),
            std::path::Path::new(OWNER_ADMISSION_TEST_CHILD).is_file(),
        ),
        "the exact semantic fixture exemptions require their cfg(test) ancestry"
    );
    assert!(
        successor_replay_test_child_is_isolated_in(
            &capture,
            &test_child_text("src/semantic_capture/tests.rs"),
            &test_child_text(
                "src/semantic_capture/tests/custody_chain_tests/semantic_validation.rs"
            ),
            &test_child_text("src/semantic_capture/tests/custody_chain_tests/owner_admission.rs"),
        ),
        "the exact replay consumer requires its whole cfg(test) ancestry",
    );
    // `decode_record`/`poll_records` hand the whole record only to the
    // router; every other consumer gets the bare `Event` from `decode`.
    let events = split_sources::read("src/events.rs").to_owned();
    assert!(events.contains("decode_record(bytes).map(|record| record.event)"));
    assert!(
        events.contains("fn poll_records_to_position"),
        "the sanctioned same-consumer drain spelling must stay deliberate"
    );
    let mut users = Vec::new();
    for (path, source) in split_sources::source_files("src") {
        let source = without_split_header(&source);
        assert!(
            semantic_capture_private_test_child_references_are_canonical(&path, &source,),
            "{} references a private semantic fixture outside its canonical test inclusion",
            path,
        );
        assert!(
            transport_boundaries::native_producer_test_child_references_are_canonical(
                &path, &source,
            ),
            "{} references the native fixture outside its canonical test inclusion",
            path,
        );
        assert!(
            transport_boundaries::root_proof_test_child_references_are_canonical(&path, &source,),
            "{} references the root proof outside its canonical test/proof inclusion",
            path,
        );
        assert!(
            transport_boundaries::joint_d4_births_reach_test_child_references_are_canonical(
                &path, &source,
            ),
            "{} references the joint d4 fixture outside its canonical test inclusion",
            path,
        );
        if transport_boundaries::uses_private_record_fields(&path, &source, &journal_facade) {
            users.push(split_sources::named_owner(&path, &allowed));
        }
    }
    users.sort();
    for user in &users {
        assert!(
            allowed.contains(&user.as_str()),
            "{user} reads the private entry IP or continuity stamps"
        );
    }
    assert!(
        users
            .iter()
            .any(|user| user == "src/run/capture_loop_tests.rs"),
        "the rendering sentinel regression must stay in place"
    );
}

/// The native-suite gate must not misattribute a second failure after a
/// first: every holder takes the lock poison-tolerantly. The static half
/// pins the spelling; the live half really poisons the shared gate and
/// proves it still opens. The poison persists for the rest of the binary,
/// which is harmless — all four holders recover the same way.
#[test]
fn native_suite_gate_survives_a_poisoned_holder() {
    // Static half: no bare `lock().unwrap()` on the gate (the pre-fix
    // shape that turned the h6 native-suite timeout into a verifier
    // misattribution). Spelled dynamically so this pin cannot match
    // itself.
    let source = read("tests/artifact_contracts.rs");
    let bare = ["NATIVE_SUITE_GATE", ".lock().", "unwrap()"].concat();
    assert!(
        !source.contains(&bare),
        "a holder takes the native-suite gate with a bare unwrap"
    );
    // Live half: really poison the shared gate, then recover it the way
    // every holder does. Expected-panic noise from the poisoner thread.
    let poisoner = std::thread::spawn(|| {
        let _held = NATIVE_SUITE_GATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        panic!("poison the shared native-suite gate");
    });
    assert!(poisoner.join().is_err(), "the gate poisoner must panic");
    let _guard = NATIVE_SUITE_GATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
}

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

/// The nearest enclosing function definition above `index`, for naming the
/// BPF emit site a pairing failure points at.
fn enclosing_bpf_fn(lines: &[&str], index: usize) -> String {
    for line in lines[..index].iter().rev() {
        let trimmed = line.trim_start();
        if trimmed.contains('(')
            && (trimmed.starts_with("fn ")
                || trimmed.starts_with("pub") && trimmed.contains(" fn "))
        {
            return trimmed.to_string();
        }
    }
    "top level".to_string()
}

#[test]
fn every_bpf_ring_emit_site_counts_its_produced_record() {
    // The ring cross-check claims PRODUCED covers every submit site: the one
    // discovery submit plus every EVENTS submit and every EVENTS.output
    // refused-base fallback. Each site below must pair its emission with a
    // bump of the matching PRODUCED cell, or userspace consumes records the
    // kernel never counted and the cross-check undercounts silently.
    let files = [
        "crates/ebpf/src/main.rs",
        "crates/ebpf/src/journal_roots.rs",
        // Keymeta Task 7 (spec §17.4): the INFO ring submit pairs
        // its emission with the PRODUCED_INFO bump like every other
        // submit site.
        "crates/ebpf/src/inventory_info.rs",
    ];
    let mut output_sites = Vec::new();
    let mut submit_sites = Vec::new();
    let mut events_bumps = Vec::new();
    let mut discovery_bumps = Vec::new();
    let mut info_bumps = Vec::new();
    let mut other_outputs = Vec::new();
    let mut other_submits = Vec::new();
    for file in files {
        let source = read(file);
        let lines: Vec<&str> = source.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            let number = index + 1;
            if line.contains(".output::<") {
                let site = enclosing_bpf_fn(&lines, index);
                if line.contains(".output::<EventRecord>") {
                    output_sites.push(format!("{file}:{number} ({site})"));
                    let window = lines[index..(index + 6).min(lines.len())].join("\n");
                    assert!(
                        window.contains("bump_produced(PRODUCED_EVENTS)"),
                        "{file}:{number} ({site}): EVENTS.output without a PRODUCED_EVENTS bump in the next 5 lines",
                    );
                } else {
                    other_outputs.push(format!("{file}:{number} ({site}): {line}"));
                }
            }
            if line.contains(".submit(") {
                let site = enclosing_bpf_fn(&lines, index);
                if line.contains(".submit(0)") {
                    submit_sites.push(format!("{file}:{number} ({site})"));
                    let next = lines.get(index + 1).copied().unwrap_or("");
                    assert!(
                        next.contains("bump_produced(PRODUCED_"),
                        "{file}:{number} ({site}): ring submit not followed by a PRODUCED bump: {next:?}",
                    );
                } else {
                    other_submits.push(format!("{file}:{number} ({site}): {line}"));
                }
            }
            if line.contains("bump_produced(PRODUCED_EVENTS)") {
                events_bumps.push(format!("{file}:{number}"));
            }
            if line.contains("bump_produced(PRODUCED_DISCOVERY)") {
                discovery_bumps.push(format!("{file}:{number}"));
                assert_eq!(
                    enclosing_bpf_fn(&lines, index),
                    "fn finish_discovery_record(",
                    "{file}:{number}: the PRODUCED_DISCOVERY bump belongs to the discovery submit",
                );
            }
            if line.contains("bump_produced(PRODUCED_INFO)") {
                info_bumps.push(format!("{file}:{number}"));
                assert_eq!(
                    enclosing_bpf_fn(&lines, index),
                    "fn emit_info_record(",
                    "{file}:{number}: the PRODUCED_INFO bump belongs to the INFO submit",
                );
            }
        }
    }
    assert!(
        other_outputs.is_empty() && other_submits.is_empty(),
        "uncovered emit form: outputs {other_outputs:?}, submits {other_submits:?}",
    );
    for entry in fs::read_dir("crates/ebpf/src").expect("list BPF sources") {
        let entry = entry.expect("read BPF source entry");
        let name = entry
            .file_name()
            .into_string()
            .expect("utf-8 BPF file name");
        if !name.ends_with(".rs") || files.iter().any(|file| file.ends_with(&name)) {
            continue;
        }
        let path = format!("crates/ebpf/src/{name}");
        let source = read(&path);
        assert!(
            !source.contains(".submit(") && !source.contains(".output::<"),
            "{path}: ring emit site outside the paired files",
        );
    }
    assert_eq!(
        output_sites.len(),
        3,
        "EVENTS.output sites must stay exactly the three refused-base fallbacks: {output_sites:?}",
    );
    assert_eq!(
        submit_sites.len(),
        7,
        "ring submits must stay exactly the discovery submit plus the five EVENTS submits plus the INFO submit: {submit_sites:?}",
    );
    assert_eq!(
        events_bumps.len(),
        8,
        "PRODUCED_EVENTS bumps must cover every EVENTS submit and fallback: {events_bumps:?}",
    );
    assert_eq!(
        discovery_bumps.len(),
        1,
        "PRODUCED_DISCOVERY bumps must stay exactly the discovery submit: {discovery_bumps:?}",
    );
    assert_eq!(
        info_bumps.len(),
        1,
        "PRODUCED_INFO bumps must stay exactly the INFO submit: {info_bumps:?}",
    );
}

/// The architecture-guard set runs in CI: `tests/architecture_guards.rs`
/// holds the allowlist-v1 sha pin, Cargo auto-discovers it (no `[[test]]`
/// disables it), and the hosted pipeline runs every non-sharded integration
/// target through the `rest` partition, which enumerates `--test` targets
/// from `cargo metadata` (so the guard joins `rest` with no workflow edit).
#[test]
fn architecture_guards_run_in_ci() {
    let guards = read("tests/architecture_guards.rs");
    assert!(
        guards.contains("fn allowlist_v1_sha256_pin"),
        "tests/architecture_guards.rs lost the allowlist-v1 sha pin test"
    );
    assert!(
        guards.contains("26940546a4962008778650f66550d93e62f6228decc166fe8fba845a70b0df6e"),
        "tests/architecture_guards.rs lost the pinned allowlist-v1 sha256"
    );
    assert!(
        guards.contains("docs/privacy/allowlist-v1.md"),
        "tests/architecture_guards.rs lost the allowlist-v1 path"
    );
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

/// A discovery record is reserved before its hook time is read. The exit-order
/// ledger relies on it: a record stamped no later than an exit it asks about
/// was reserved before that exit's record, so an empty ring proves it is not
/// still under way.
#[test]
fn a_discovery_record_is_reserved_before_its_hook_time_is_read() {
    let mut reserves = Vec::new();
    let mut stamps = Vec::new();
    let mut folders = vec![std::path::PathBuf::from("crates/ebpf/src")];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(&folder).expect("list BPF sources") {
            let path = entry.expect("read BPF source entry").path();
            if path.is_dir() {
                folders.push(path);
                continue;
            }
            if path.extension().is_none_or(|extension| extension != "rs") {
                continue;
            }
            // Each file's own text: `read` would join a parent's split
            // children, and the walk visits those too.
            let source = fs::read_to_string(&path).expect("read BPF source");
            let lines: Vec<&str> = source.lines().collect();
            for (index, line) in lines.iter().enumerate() {
                if line.contains("DISCOVERY.reserve") {
                    reserves.push(enclosing_bpf_fn(&lines, index));
                }
                if line.contains("addr_of_mut!((*raw).hook_ts_ns)") {
                    stamps.push(enclosing_bpf_fn(&lines, index));
                }
            }
        }
    }
    assert_eq!(
        reserves,
        ["fn reserve_discovery() -> Option<RingBufEntry<DiscoveryRecord>> {"],
        "one place reserves"
    );
    assert_eq!(stamps, ["fn finish_discovery_record("], "one place stamps");
    let source = read("crates/ebpf/src/main.rs");
    assert!(
        source.contains(
            "fn finish_discovery_record(\n    mut entry: RingBufEntry<DiscoveryRecord>,"
        ),
        "the stamping function takes an entry already reserved"
    );
}
