
/// MECHANICAL (the fix4 terminal-path sweep): settled
/// aggregates reach the event stream through exactly one
/// funnel — every terminal tail calls the one shared finish
/// function, staging reaches the registry only through it,
/// and no production code follows the test modules. The
/// production scan covers the code before the first test
/// module in each file; this test's own body sits inside the
/// test module, so its literals never self-match.
#[test]
fn every_terminal_path_funnels_through_the_shared_finish_function() {
    let source = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/inventory/mod.rs"),
    )
    .expect("read inventory root source");
    let lines: Vec<&str> = source.lines().collect();
    let tests_open = (0..lines.len())
        .find(|index| crate::test_support::fn_prefix::tests_opener_at(&lines, *index))
        .expect("the test module opens");
    let production_text = crate::test_support::split_sources::production("src/inventory/mod.rs");
    let production_lines: Vec<&str> = production_text.lines().collect();
    let production: &[&str] = &production_lines;
    // A1: exactly two shared-finish call sites in production:
    // the dispatcher leg and the failed-startup guard.
    let settle: Vec<usize> = production
        .iter()
        .enumerate()
        .filter(|(_, line)| sweep_code(line).contains("disclose_settled_aggregates_for_final("))
        .map(|(index, _)| index)
        .collect();
    assert_eq!(settle.len(), 2, "two shared-finish call sites: {settle:?}");
    let mut enclosing: Vec<String> = settle
        .iter()
        .map(|site| sweep_enclosing_fn(production, *site))
        .collect();
    enclosing.sort();
    assert_eq!(
        enclosing,
        vec![
            "commit_settled_aggregate_disclosure",
            "finish_failed_startup_guarded",
        ],
        "the dispatcher leg and the failed-startup guard own the calls"
    );
    // A2: exactly two dispatcher call sites: the classic and
    // dashboard final tails.
    let tails: Vec<usize> = production
        .iter()
        .enumerate()
        .filter(|(_, line)| {
            let code = sweep_code(line);
            code.contains("commit_terminal_disclosures_for_final(")
                && !code.contains("fn commit_terminal_disclosures_for_final")
        })
        .map(|(index, _)| index)
        .collect();
    assert_eq!(tails.len(), 2, "two dispatcher call sites: {tails:?}");
    let mut tail_fns: Vec<String> = tails
        .iter()
        .map(|site| sweep_enclosing_fn(production, *site))
        .collect();
    tail_fns.sort();
    assert_eq!(
        tail_fns,
        vec!["run_dashboard", "run_with_terminal_budget"],
        "the classic and dashboard tails own the dispatcher calls"
    );
    // A3: the dispatcher settle leg sits at body top level,
    // outside the stopped gate an indent deeper would nest it in.
    let legs: Vec<usize> = production
        .iter()
        .enumerate()
        .filter(|(_, line)| **line == "        self.commit_settled_aggregate_disclosure();")
        .map(|(index, _)| index)
        .collect();
    assert_eq!(legs.len(), 1, "one top-level settle leg: {legs:?}");
    // A4: the failed-startup guard settles before its terminal
    // commit, so the failure report carries the disclosure.
    let guard = production
        .iter()
        .position(|line| line.contains("fn finish_failed_startup_guarded"))
        .expect("the failed-startup guard");
    let settled = settle
        .iter()
        .find(|site| **site > guard)
        .expect("the guard settles");
    let committed = production[guard..]
        .iter()
        .position(|line| sweep_code(line).contains("commit_batch("))
        .map(|offset| guard + offset)
        .expect("the guard commits");
    assert!(settled < &committed, "the guard settles before it commits");
    // A5: past the test module only test modules follow — no
    // production tail can hide another terminal path.
    let tail = tail_violations(&lines, tests_open, "the test module");
    if let Some(first) = tail.first() {
        panic!("{first}");
    }
    // B1: staging reaches the registry only through the shared
    // finish function: its body holds the one production call,
    // and the definition is the only other production mention
    // (no Finish arm stages anything).
    let coord = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src/discovery/inventory_coordinator.rs"),
    )
    .expect("read coordinator source");
    let coord_lines: Vec<&str> = coord.lines().collect();
    let coord_tests = (0..coord_lines.len())
        .find(|index| crate::test_support::fn_prefix::tests_opener_at(&coord_lines, *index))
        .expect("the coordinator test module opens");
    let coord_production_text =
        crate::test_support::split_sources::production("src/discovery/inventory_coordinator.rs");
    let coord_production_lines: Vec<&str> = coord_production_text.lines().collect();
    let coord_production: &[&str] = &coord_production_lines;
    let staged: Vec<usize> = coord_production
        .iter()
        .enumerate()
        .filter(|(_, line)| sweep_code(line).contains("stage_settled_aggregates("))
        .map(|(index, _)| index)
        .collect();
    assert_eq!(staged.len(), 1, "one production staging call: {staged:?}");
    assert_eq!(
        sweep_enclosing_fn(coord_production, staged[0]),
        "disclose_settled_aggregates_for_final",
        "staging lives inside the shared finish function"
    );
    let mentions: Vec<usize> = coord_production
        .iter()
        .enumerate()
        .filter(|(_, line)| sweep_code(line).contains("disclose_settled_aggregates_for_final("))
        .map(|(index, _)| index)
        .collect();
    assert_eq!(mentions.len(), 1, "one production mention: {mentions:?}");
    assert!(
        coord_production[mentions[0]].contains("fn "),
        "the one mention is the definition"
    );
    // B2: the coordinator tail past its test module is tests only.
    let coord_tail = tail_violations(&coord_lines, coord_tests, "the coordinator tests");
    if let Some(first) = coord_tail.first() {
        panic!("{first}");
    }
    // B3: staging reaches the registry only through the one
    // definition. The 654-line root holds declarations only, so
    // the check scans the whole split closure's production
    // chunks (test-gated children excluded by the reader).
    let chunks =
        crate::test_support::split_sources::production_chunks("src/discovery/caller_registry.rs");
    let (defs, calls) = registry_staging_sites(&chunks);
    assert_eq!(defs.len(), 1, "one staging definition: {defs:?}");
    assert!(
        calls.is_empty(),
        "production staging calls outside the definition: {calls:?}"
    );
    // B3-tail: the restored clauses. The chunks above truncate at
    // the test-module marker, so the declaration check and the
    // nothing-follows check scan the raw root chunk instead.
    let registry_root =
        crate::test_support::split_sources::read_chunks("src/discovery/caller_registry.rs")
            .into_iter()
            .find(|chunk| chunk.file == "src/discovery/caller_registry.rs")
            .expect("registry root chunk")
            .text;
    let registry_lines: Vec<&str> = registry_root.lines().collect();
    let registry_tail = registry_tail_violations(&registry_lines);
    if let Some(first) = registry_tail.first() {
        panic!("{first}");
    }
    // B4: every staging call in the semantics file sits inside
    // a test-gated module range.
    let semantics = crate::test_support::split_sources::read(
        "src/discovery/inventory_coordinator/semantics.rs",
    );
    let semantics_lines: Vec<&str> = semantics.lines().collect();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for (offset, line) in semantics_lines.iter().enumerate() {
        if crate::test_support::fn_prefix::mod_def_name_col0(line).is_some() && line.ends_with('{')
        {
            let gated = (offset.saturating_sub(3)..offset)
                .any(|above| semantics_lines[above].trim() == "#[cfg(test)]");
            if gated {
                ranges.push((offset, sweep_mod_close(&semantics_lines, offset)));
            }
        }
    }
    assert!(!ranges.is_empty(), "the semantics test ranges exist");
    for (offset, line) in semantics_lines.iter().enumerate() {
        if sweep_code(line).contains("stage_settled_aggregates(")
            && !line.contains("fn stage_settled_aggregates")
        {
            assert!(
                ranges
                    .iter()
                    .any(|(open, close)| *open < offset && offset < *close),
                "a production staging call in semantics at line {}",
                offset + 1
            );
        }
    }
}

/// Killing fixture for the tail tripwires (F2-7..F2-10): a
/// production function and an ungated module past the opener both
/// report; blind finders report neither.
#[test]
fn tail_violations_catches_planted_production_tail() {
    let text = "#[cfg(test)]\nmod tests {\n}\nfn late_production() {}\n// pad\n// pad\n// pad\n// pad\n// pad\n// pad\nmod late_ungated {\n}\n";
    let lines: Vec<&str> = text.lines().collect();
    let opener = (0..lines.len())
        .find(|index| crate::test_support::fn_prefix::tests_opener_at(&lines, *index))
        .expect("the planted opener");
    let violations = tail_violations(&lines, opener, "the test module");
    assert_eq!(violations.len(), 2, "both planted tails report");
}

/// Killing fixture for the restored B3 tail clauses: a production
/// `fn` past the tests declaration reports (the truncated reader
/// passed it before the restore).
#[test]
fn registry_tail_rejects_a_production_fn_after_the_tests_declaration() {
    let text = "pub(crate) mod other {}\npub(crate) mod tests;\nfn production_after_tests() {}\n";
    let lines: Vec<&str> = text.lines().collect();
    let tail = registry_tail_violations(&lines);
    assert_eq!(tail.len(), 1, "the planted fn reports: {tail:?}");
    assert!(
        tail[0].contains("production_after_tests"),
        "violation names the line: {tail:?}"
    );
}

/// Killing fixture for the restored B3 tail clauses, second
/// top-level form: a `mod` past the declaration reports too.
#[test]
fn registry_tail_rejects_a_top_level_mod_after_the_tests_declaration() {
    let text = "pub(crate) mod tests;\nmod late_ungated {\n}\n";
    let lines: Vec<&str> = text.lines().collect();
    let tail = registry_tail_violations(&lines);
    assert_eq!(tail.len(), 1, "the planted mod reports: {tail:?}");
}

/// Killing fixture for the restored declaration clause: without
/// the tests declaration the helper reports instead of passing.
#[test]
fn registry_tail_requires_the_tests_declaration() {
    let text = "fn only_production() {}\n";
    let lines: Vec<&str> = text.lines().collect();
    let tail = registry_tail_violations(&lines);
    assert_eq!(tail.len(), 1, "the missing declaration reports: {tail:?}");
    assert!(
        tail[0].contains("declaration is missing"),
        "violation names the clause: {tail:?}"
    );
}

/// Positive control for the restored clauses: indented test
/// bodies and comments past the declaration stay silent, so the
/// helper cannot pass by reporting everything.
#[test]
fn registry_tail_accepts_a_clean_test_tail() {
    let text = "pub(crate) mod tests {\n    fn clean() {}\n    // trailing comment\n}\n";
    let lines: Vec<&str> = text.lines().collect();
    let tail = registry_tail_violations(&lines);
    assert!(tail.is_empty(), "a clean tail stays silent: {tail:?}");
}

#[test]
fn failed_startup_commit_failure_stages_named_gap() {
    // The failed-startup commit failure stages its named gap while
    // the guarded final still renders the prior view (never abort).
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("baseline gap".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let prior = Presentation::capture(&coordinator, "system", 1, 2, 1);
    coordinator.pose_pending_joint_publication_for_test();
    assert!(
        coordinator.publication_pending(),
        "the posed publication pends"
    );
    let dir = private_tempdir();
    let report_path = dir.path().join("report.json");
    let events_path = dir.path().join("events.jsonl");
    let writer = EventWriter::anonymous_test_sink(std::fs::File::create(&events_path).unwrap());
    let mut stream = EventLogState::new(Some(writer));
    let mut stdout: Vec<u8> = Vec::new();
    let error = anyhow::anyhow!("scripted native failure");
    let finalized = std::cell::Cell::new(false);
    finish_failed_startup_guarded(
        coordinator.publication_pending(),
        Some(&prior),
        &mut coordinator,
        "system",
        1,
        Some(crate::output::atomic_file_test_fixture(&report_path)),
        &mut stream,
        None,
        true,
        &mut crate::inventory_output::WriterStdout(&mut stdout),
        &error,
        &|| false,
        &|| {
            finalized.set(true);
            false
        },
        None,
    );
    assert!(finalized.get(), "outputs were attempted");
    let failures: Vec<(String, String)> = coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "failed startup terminal commit failed")
        .collect();
    assert_eq!(
        failures,
        vec![(
            "failed startup terminal commit failed".to_string(),
            "an unfinished Joint publication must resume its original frame".to_string()
        )],
        "the failed startup commit stages its named gap"
    );
}

#[test]
fn abandon_unfinished_joint_publication_without_pending_work_is_a_quiet_noop() {
    // Healthy twin: with no unfinished publication the abandon is
    // a quiet no-op (no gap, nothing cleared), and the later plain
    // commit succeeds.
    let mut coordinator = coordinator();
    let mut lane = joint_lane(WindDownIo::completing(), false);
    assert!(
        lane.take_joint_frame_for_abandon().is_none(),
        "a substituted lane holds no frame to abandon"
    );
    assert!(
        !coordinator.publication_pending(),
        "the bare coordinator pends nothing"
    );
    coordinator.abandon_unfinished_joint_publication(&mut lane, None, "test noop".to_string());
    assert!(
        !coordinator.publication_pending(),
        "the no-op clears nothing"
    );
    assert!(
        coordinator
            .registry()
            .staged_scope_gaps_for_test()
            .iter()
            .all(|(subject, _)| subject != "unfinished joint publication abandoned"),
        "the no-op stages no abandon gap"
    );
    coordinator
        .commit_batch(false)
        .expect("a later plain commit succeeds");
}

#[test]
fn hold_joint_lane_for_exit_abandons_a_pending_publication_before_its_abandon_commit() {
    // The exit hold abandons the coordinator's unfinished Joint
    // publication before its abandon commit: the prepared physical
    // work publishes, the abandon stages its named gap, and the
    // later plain commit succeeds instead of refusing past the wedge.
    let mut coordinator = coordinator();
    coordinator.pose_pending_joint_publication_for_test();
    assert!(
        coordinator.publication_pending(),
        "the pose stands in for the wedge"
    );
    let lane = joint_lane(WindDownIo::completing(), false);
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "test wedge",
        "joint work abandoned for exit",
        &mut warn,
        None,
    );
    assert!(
        !coordinator.publication_pending(),
        "the hold abandons the unfinished publication"
    );
    assert!(
        coordinator
            .registry()
            .staged_scope_gaps_for_test()
            .iter()
            .any(|(subject, _)| subject == "unfinished joint publication abandoned"),
        "the abandon stages its named gap"
    );
    coordinator
        .commit_batch(false)
        .expect("a later plain commit succeeds past the abandoned publication");
}

#[test]
fn hold_joint_lane_for_exit_drains_a_pending_staged_disposal() {
    // The exit hold settles a pending staged disposal before its
    // terminal commits: the drain disposes the staged heads, the
    // void's history loss discloses exactly like a machine
    // completion, no abandon gap stages, no instance is lost, and
    // the departed fold proceeds past the hold (no permanent
    // deferral). Gap strings are pinned by literal, like the
    // fold-deferral twin.
    let mut coordinator = coordinator();
    let id = coordinator.pose_staged_disposal_for_test();
    assert!(
        coordinator.registry().staged_disposal_pending(),
        "premise: the pose leaves a disposal pending"
    );
    let lane = joint_lane(WindDownIo::completing(), false);
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "test exit",
        "joint work abandoned for exit",
        &mut warn,
        None,
    );
    assert!(
        !coordinator.registry().staged_disposal_pending(),
        "the hold drains the pending disposal"
    );
    let mut gaps = coordinator.registry().staged_scope_gaps_for_test();
    gaps.extend(
        coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| (gap.subject.clone(), gap.reason.clone())),
    );
    assert_eq!(
        gaps.iter()
            .filter(
                |(subject, reason)| subject == "Joint key operations unavailable; retained S1"
                    && reason == "joint_void_ingest_break_loss_history_loss"
            )
            .count(),
        1,
        "the drained void discloses its history loss exactly once: {gaps:?}"
    );
    assert!(
        gaps.iter()
            .all(|(subject, _)| subject != "staged disposal abandoned for exit"),
        "a drained disposal stages no abandon gap: {gaps:?}"
    );
    assert!(
        gaps.iter()
            .all(|(subject, _)| subject != "staged disposal instance retired mid-disposal"),
        "no instance is lost across the exit drain: {gaps:?}"
    );
    assert!(
        coordinator
            .registry_mut()
            .take_instance_for_fold(id)
            .is_some(),
        "the departed fold proceeds past the settled disposal"
    );
}

#[test]
fn complete_final_joint_lane_settles_a_pending_staged_disposal() {
    // Defense in depth beside the hold twin above: the wound-down
    // release settles a pending staged disposal before releasing
    // the lane shell. Unreachable through the machine, which
    // publishes only past a drained disposal; the settle is a
    // no-op then. The posed disposal proves the release drains
    // rather than orphaning it.
    let mut coordinator = coordinator();
    let id = coordinator.pose_staged_disposal_for_test();
    assert!(
        coordinator.registry().staged_disposal_pending(),
        "premise: the pose leaves a disposal pending"
    );
    let mut lane = joint_lane(WindDownIo::completing(), true);
    lane.set_test_joint_frame(false);
    assert!(
        matches!(
            lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
            Ok(true)
        ),
        "the completing detach joins"
    );
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(lane);
    driver.complete_final_joint_lane();
    assert!(
        driver.semantic.is_none(),
        "the handoff releases the lane shell"
    );
    assert!(
        !driver.coordinator.registry().staged_disposal_pending(),
        "the release drains the pending disposal"
    );
    assert!(
        driver
            .coordinator
            .registry_mut()
            .take_instance_for_fold(id)
            .is_some(),
        "the departed fold proceeds past the settled disposal"
    );
}

#[test]
fn exit_disposal_settle_abandons_past_its_poll_bound() {
    // The exit settle abandons what its poll bound cannot drain:
    // with zero polls the posed disposal abandons at once. The
    // void's history loss still discloses exactly once (the
    // machine never completed) beside the named abandon gap, and
    // the departed fold proceeds past the abandon.
    let mut coordinator = coordinator();
    let id = coordinator.pose_staged_disposal_for_test();
    coordinator.settle_staged_disposal_for_exit(0);
    assert!(
        !coordinator.registry().staged_disposal_pending(),
        "the zero-bound settle abandons the disposal"
    );
    let gaps = coordinator.registry().staged_scope_gaps_for_test();
    assert_eq!(
        gaps.iter()
            .filter(
                |(subject, reason)| subject == "Joint key operations unavailable; retained S1"
                    && reason == "joint_void_ingest_break_loss_history_loss"
            )
            .count(),
        1,
        "the abandoned void still discloses its history loss once: {gaps:?}"
    );
    assert_eq!(
            gaps.iter()
                .filter(|(subject, reason)| subject == "staged disposal abandoned for exit"
                    && reason
                        == "the exit hold stopped a void disposal before it disposed every staged call; the remaining calls' preserved completions are lost")
                .count(),
            1,
            "the abandon stages its named gap exactly once: {gaps:?}"
        );
    assert!(
        coordinator
            .registry_mut()
            .take_instance_for_fold(id)
            .is_some(),
        "the departed fold proceeds past the abandoned disposal"
    );
}

#[test]
fn exit_disposal_settle_without_disposal_is_quiet() {
    // The exit settle without a disposal stages nothing: no
    // history-loss gap for a void that never happened.
    let mut coordinator = coordinator();
    assert!(!coordinator.registry().staged_disposal_pending());
    coordinator.settle_staged_disposal_for_exit(EXIT_STAGED_DISPOSAL_SETTLE_POLLS);
    assert!(
        !coordinator.registry().staged_disposal_pending(),
        "no disposal appears from the settle"
    );
    assert!(
        coordinator
            .registry()
            .staged_scope_gaps_for_test()
            .is_empty(),
        "a quiet settle stages no gap"
    );
}

#[test]
fn scripted_decoder_total_answers_without_a_live_drain() {
    // The posed retained-decoder total stands in for a live
    // drain's terminal total, so the release snapshot and tail
    // fallback run unprivileged.
    let mut lane = joint_lane(WindDownIo::completing(), false);
    assert_eq!(
        lane.joint_decoder_malformed(),
        None,
        "an unposed substituted lane reads unknown"
    );
    lane.set_scripted_decoder_malformed_for_test(Some(0));
    assert_eq!(
        lane.joint_decoder_malformed(),
        Some(0),
        "the posed healthy zero answers"
    );
    lane.set_scripted_decoder_malformed_for_test(Some(3));
    assert_eq!(
        lane.joint_decoder_malformed(),
        Some(3),
        "the posed positive answers exactly"
    );
    lane.set_scripted_decoder_malformed_for_test(None);
    assert_eq!(
        lane.joint_decoder_malformed(),
        None,
        "posing no drain reads unknown again"
    );
}

#[test]
fn complete_final_joint_lane_retains_the_decoder_total_for_the_tail() {
    // The healthy wound-down path hands the live session away
    // before the verbose tails print: the release snapshots the
    // posed healthy zero while the drain still reads, so the
    // tails prove zero instead of unknown.
    let mut coordinator = coordinator();
    let mut lane = joint_lane(WindDownIo::completing(), true);
    lane.set_test_joint_frame(false);
    assert!(
        matches!(
            lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
            Ok(true)
        ),
        "the completing detach joins"
    );
    lane.set_scripted_decoder_malformed_for_test(Some(0));
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(lane);
    driver.complete_final_joint_lane();
    assert!(
        driver.semantic.is_none(),
        "the handoff releases the lane shell"
    );
    assert_eq!(
        driver.coordinator.joint_decoder_diagnosis(),
        Some(0),
        "the release retains the posed healthy zero"
    );
}

#[test]
fn complete_final_joint_lane_refused_take_keeps_the_old_decoder_total() {
    // A refused take stores nothing: the coordinator keeps its
    // older snapshot while the posed readable total waits on
    // the held lane, and the retry stores the new total only
    // after the transfer hands the session away (codex fix3
    // residual).
    let mut coordinator = coordinator();
    coordinator.note_joint_decoder_malformed(Some(7));
    let mut lane = joint_lane(WindDownIo::completing(), true);
    lane.set_test_joint_frame(false);
    lane.set_scripted_decoder_malformed_for_test(Some(1));
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(lane);
    driver.complete_final_joint_lane();
    let held = driver
        .semantic
        .as_ref()
        .expect("the refused lane stays seated");
    assert_eq!(
        held.joint_decoder_malformed(),
        Some(1),
        "the posed total stays readable on the held lane"
    );
    assert_eq!(
        driver.coordinator.joint_decoder_diagnosis(),
        Some(7),
        "the refused take keeps the older snapshot"
    );
    {
        let lane = driver
            .semantic
            .as_mut()
            .expect("the refused lane stays seated");
        let wound = lane.poll_wound_down(&mut *driver.coordinator, &mut std::io::sink());
        assert!(
            matches!(wound, Ok(true)),
            "the completing detach joins on retry"
        );
    }
    driver.complete_final_joint_lane();
    assert!(
        driver.semantic.is_none(),
        "the retry hands the session off and releases the lane"
    );
    assert_eq!(
        driver.coordinator.joint_decoder_diagnosis(),
        Some(1),
        "the retry stores the new total only after transfer"
    );
}

#[test]
fn complete_final_joint_lane_not_ready_take_keeps_the_old_decoder_total() {
    // A not-ready take (framed lane) stores nothing either: the
    // older snapshot stands until the frame clears and the
    // retry transfers (codex fix3 residual).
    let mut coordinator = coordinator();
    coordinator.note_joint_decoder_malformed(Some(7));
    let mut lane = joint_lane(WindDownIo::completing(), true);
    assert!(
        matches!(
            lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
            Ok(true)
        ),
        "the completing detach joins"
    );
    lane.set_scripted_decoder_malformed_for_test(Some(2));
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(lane);
    driver.complete_final_joint_lane();
    let held = driver
        .semantic
        .as_ref()
        .expect("the framed lane stays seated");
    assert!(
        held.has_joint_frame(),
        "the take leaves the framed lane finishable"
    );
    assert_eq!(
        held.joint_decoder_malformed(),
        Some(2),
        "the posed total stays readable on the held lane"
    );
    assert_eq!(
        driver.coordinator.joint_decoder_diagnosis(),
        Some(7),
        "the not-ready take keeps the older snapshot"
    );
    driver
        .semantic
        .as_mut()
        .expect("the framed lane stays seated")
        .set_test_joint_frame(false);
    driver.complete_final_joint_lane();
    assert!(
        driver.semantic.is_none(),
        "the retry hands the session off and releases the lane"
    );
    assert_eq!(
        driver.coordinator.joint_decoder_diagnosis(),
        Some(2),
        "the retry stores the new total only after transfer"
    );
}

#[test]
fn hold_joint_lane_for_exit_retains_the_decoder_total_for_the_tail() {
    // Every abandon/disposition path funnels through the exit
    // hold, which consumes the lane: the hold snapshots the
    // posed positive at entry, before the live drain is gone.
    let mut coordinator = coordinator();
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_decoder_malformed_for_test(Some(3));
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "test hold",
        "joint work abandoned for exit",
        &mut warn,
        None,
    );
    assert_eq!(
        coordinator.joint_decoder_diagnosis(),
        Some(3),
        "the hold retains the posed positive exactly"
    );
}

/// Scripted stash counters for the interrupted-Finish hold tests:
/// split insert/mismatch reads plus the terminal tuple read, with
/// failure poses. All other lane I/O uses quiet defaults (the
/// hold under test runs no ticks, drains, or terminal cleanup).
#[derive(Default)]
struct HoldStashStub {
    insert: std::collections::VecDeque<u64>,
    insert_fail: std::collections::VecDeque<bool>,
    mismatch: std::collections::VecDeque<u64>,
    mismatch_fail: std::collections::VecDeque<bool>,
    tuple: std::collections::VecDeque<(u64, u64)>,
    tuple_fail: std::collections::VecDeque<bool>,
}

impl crate::inventory_semantics::LaneTestIo for HoldStashStub {
    fn length_stash_insert_loss(&mut self) -> Option<u64> {
        self.insert.pop_front()
    }

    fn length_stash_insert_loss_fails(&mut self) -> bool {
        self.insert_fail.pop_front().unwrap_or(false)
    }

    fn length_stash_mismatch_loss(&mut self) -> Option<u64> {
        self.mismatch.pop_front()
    }

    fn length_stash_mismatch_loss_fails(&mut self) -> bool {
        self.mismatch_fail.pop_front().unwrap_or(false)
    }

    fn length_stash_loss(&mut self) -> Option<(u64, u64)> {
        self.tuple.pop_front()
    }

    fn length_stash_loss_fails(&mut self) -> bool {
        self.tuple_fail.pop_front().unwrap_or(false)
    }

    fn validate_current(
        &mut self,
        _receipt: &crate::semantic_capture::CurrentPartitionReceipt,
        _report: &mut crate::semantic_capture::TickReport,
    ) -> Result<(), crate::semantic_capture::CurrentReceiptRefusal> {
        Ok(())
    }

    fn tick(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
    ) -> Result<
        crate::inventory_semantics::SemanticBatch,
        crate::inventory_semantics::SemanticRefusal,
    > {
        Ok(crate::inventory_semantics::SemanticBatch::scripted(
            domain,
            Vec::new(),
            0,
        ))
    }

    fn refresh(
        &mut self,
        pin: std::sync::Arc<crate::process::PidPin>,
        _slot: u32,
    ) -> Result<
        (
            Vec<p11scope_ebpf_common::ImageIdentity>,
            std::sync::Arc<crate::process::PidPin>,
        ),
        crate::inventory_semantics::SemanticRefusal,
    > {
        Ok((Vec::new(), pin))
    }

    fn has_pending_evidence(&self) -> bool {
        false
    }

    fn finish(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
    ) -> crate::inventory_semantics::SemanticBatch {
        crate::inventory_semantics::SemanticBatch::scripted(domain, Vec::new(), 0)
    }

    fn quiescent(&mut self) -> bool {
        true
    }

    fn positions(&mut self) -> Option<[(usize, usize); 2]> {
        Some([(0, 0), (0, 0)])
    }

    fn drain_events_to(
        &mut self,
        _stop: usize,
        _quantum: usize,
    ) -> crate::inventory_semantics::LaneDrainOutcome {
        crate::inventory_semantics::LaneDrainOutcome::default()
    }

    fn drain_discovery_to(
        &mut self,
        _stop: usize,
        _quantum: usize,
    ) -> crate::inventory_semantics::LaneDrainOutcome {
        crate::inventory_semantics::LaneDrainOutcome::default()
    }
}
