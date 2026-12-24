
/// Healthy multi-pass convergence still resumes: same identities,
/// same layouts, advancing sweep frontiers, decoded tables and
/// completion grant pass after pass until the scan converges; the
/// converged scan settles exactly once and then ends.
#[test]
fn cgroup_snapshot_resume_converges_across_healthy_multi_pass_advance() {
    use crate::inspect_system::inventory_cgroup::{ScopedCollectionGap, ScopedCollectionOutcome};
    use scopekit_cgroup::walk::CgroupIncomplete;
    let work_limit = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::Membership(
        CgroupIncomplete::WorkLimit,
    ));
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let mut driver = ObservedDriver::new(&mut coordinator, CollectionControl::new(None));
    driver.inner.cgroup_mut().as_mut().unwrap().last_outcome = Some(work_limit);
    let k1 = resume_key(7, 9, 11);
    let k2 = resume_key(7, 9, 12);
    assert!(pass_resume(
        &mut driver.inner,
        resume_position(vec![
            (k1.clone(), resume_progress(100, (0, 100), (0, 0), 0, false)),
            (k2.clone(), resume_progress(100, (0, 100), (0, 0), 0, false)),
        ]),
    ));
    assert!(
        pass_resume(
            &mut driver.inner,
            resume_position(vec![
                (k1.clone(), resume_progress(100, (0, 200), (0, 0), 1, false)),
                (k2.clone(), resume_progress(100, (0, 100), (0, 0), 0, false)),
            ]),
        ),
        "a further table frontier with a new decoded table resumes"
    );
    assert!(
        pass_resume(
            &mut driver.inner,
            resume_position(vec![
                (
                    k1.clone(),
                    resume_progress(100, (0, 200), (0, 50), 1, false),
                ),
                (k2.clone(), resume_progress(100, (1, 0), (0, 0), 0, false)),
            ]),
        ),
        "interface and snapshot advances resume"
    );
    assert!(
        pass_resume(
            &mut driver.inner,
            resume_position(vec![
                (k1.clone(), resume_progress(100, (0, 200), (0, 50), 1, true)),
                (k2.clone(), resume_progress(100, (1, 0), (0, 0), 0, false)),
            ]),
        ),
        "completion resumes"
    );
    assert!(
        pass_resume(
            &mut driver.inner,
            resume_position(vec![(
                k2.clone(),
                resume_progress(100, (9, 999), (9, 999), 9, false)
            )]),
        ),
        "a lone remaining cursor resumes on its own advance"
    );
    assert!(
        pass_resume(&mut driver.inner, resume_position(vec![])),
        "the converged scan gets its one settle pass"
    );
    assert!(
        !pass_resume(&mut driver.inner, resume_position(vec![])),
        "the spent settle grant ends the snapshot"
    );
}

/// Recurring layouts under fixed keys stall: two cursors whose layouts
/// change and later recur (bounds, offsets or permissions remapped
/// under the same generation, pin and image) keep the covered ground of
/// every layout they visited. The first circuit grants while each
/// (identity, layout) pair still has uncovered ground; every later
/// circuit revisits covered frontiers only and stalls in both
/// directions, so one cursor's restart never pays for another's.
#[test]
fn cgroup_snapshot_resume_refuses_recurring_layout_cycles() {
    use crate::inspect_system::inventory_cgroup::{ScopedCollectionGap, ScopedCollectionOutcome};
    use scopekit_cgroup::walk::CgroupIncomplete;
    let work_limit = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::Membership(
        CgroupIncomplete::WorkLimit,
    ));
    for swapped in [false, true] {
        let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
        let mut driver = ObservedDriver::new(&mut coordinator, CollectionControl::new(None));
        driver.inner.cgroup_mut().as_mut().unwrap().last_outcome = Some(work_limit);
        let k1 = resume_key(7, 9, 11);
        let k2 = resume_key(7, 9, 12);
        let at = |a: (u64, u64), b: (u64, u64)| {
            let (a, b) = if swapped { (b, a) } else { (a, b) };
            resume_position(vec![
                (k1.clone(), resume_progress(a.0, (0, a.1), (0, 0), 4, false)),
                (k2.clone(), resume_progress(b.0, (0, b.1), (0, 0), 4, false)),
            ])
        };
        let circuit = [
            at((100, 900), (100, 950)),
            at((100, 950), (200, 900)),
            at((200, 900), (200, 950)),
            at((200, 950), (100, 900)),
        ];
        let first: Vec<bool> = circuit
            .iter()
            .map(|position| pass_resume(&mut driver.inner, position.clone()))
            .collect();
        assert_eq!(
            first,
            [true, true, true, true],
            "swapped={swapped}: the first circuit grants uncovered ground only"
        );
        for round in 0..8 {
            for (step, position) in circuit.iter().enumerate() {
                assert!(
                    !pass_resume(&mut driver.inner, position.clone()),
                    "swapped={swapped} round {round} step {step}: a recurring layout \
                     revisits covered ground and must stall"
                );
            }
        }
    }
}

/// Completed-only history never starves live work: completed objects
/// that arrive complete under fresh layouts (they never needed a
/// continuation) fill the history for 64 passes while one cursor
/// advances; a newcomer then joins with only 130 cursors carried and
/// advances under a stable layout and identity, so its rise must earn
/// the next pass. The all-complete control fills the history in one
/// converged pass (its settle), then a newcomer resumes through the
/// initial grant and its strict rise still resumes.
#[test]
fn cgroup_snapshot_resume_admits_advancing_work_past_completed_history() {
    use crate::inspect_system::inventory_cgroup::{ScopedCollectionGap, ScopedCollectionOutcome};
    use scopekit_cgroup::walk::CgroupIncomplete;
    let work_limit = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::Membership(
        CgroupIncomplete::WorkLimit,
    ));
    // Layout churn of completed-only objects over 64 passes.
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let mut driver = ObservedDriver::new(&mut coordinator, CollectionControl::new(None));
    driver.inner.cgroup_mut().as_mut().unwrap().last_outcome = Some(work_limit);
    let fixed = resume_key(7, 9, 11);
    let newcomer = resume_key(7, 9, 12);
    let completed: Vec<_> = (0..128u64)
        .map(|index| resume_key(8, 9, 1000 + index))
        .collect();
    let mut last_completed = Vec::new();
    for round in 0..64u64 {
        let mut entries = vec![(
            fixed.clone(),
            resume_progress(100, (0, 100 + round), (0, 0), 4, false),
        )];
        last_completed = completed
            .iter()
            .map(|key| {
                (
                    key.clone(),
                    resume_progress(5000 + round, (2, 0), (2, 0), 1, true),
                )
            })
            .collect();
        entries.extend(last_completed.iter().cloned());
        assert!(
            pass_resume(&mut driver.inner, resume_position(entries)),
            "round {round}: the fixed cursor's advance resumes"
        );
    }
    let with = |word: u64| {
        let mut entries = vec![
            (
                fixed.clone(),
                resume_progress(100, (0, 163), (0, 0), 4, false),
            ),
            (
                newcomer.clone(),
                resume_progress(100, (0, word), (0, 0), 4, false),
            ),
        ];
        entries.extend(last_completed.iter().cloned());
        resume_position(entries)
    };
    assert_eq!(
        driver.inner.cgroup().as_ref().unwrap().resume.posed.len(),
        crate::discovery::scan_pass::MAX_DECODE_CURSORS,
        "the completed-only churn genuinely fills the history"
    );
    assert!(
        !pass_resume(&mut driver.inner, with(900)),
        "the newcomer's arrival is not an advance"
    );
    assert!(
        pass_resume(&mut driver.inner, with(950)),
        "the newcomer's strict rise earns the next pass despite the full history"
    );
    // All-complete control: one converged pass fills the history.
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let mut driver = ObservedDriver::new(&mut coordinator, CollectionControl::new(None));
    driver.inner.cgroup_mut().as_mut().unwrap().last_outcome = Some(work_limit);
    let full: Vec<_> = (0..crate::discovery::scan_pass::MAX_DECODE_CURSORS as u64)
        .map(|index| {
            (
                resume_key(9, 9, 100_000 + index),
                resume_progress(100, (2, 0), (2, 0), 1, true),
            )
        })
        .collect();
    let _ = pass_resume(&mut driver.inner, resume_position(full));
    let fresh = |word: u64| {
        resume_position(vec![(
            newcomer.clone(),
            resume_progress(100, (0, word), (0, 0), 4, false),
        )])
    };
    assert!(
        pass_resume(&mut driver.inner, fresh(900)),
        "the first unfinished pass resumes"
    );
    assert!(
        pass_resume(&mut driver.inner, fresh(950)),
        "the newcomer's strict rise resumes after the all-complete history"
    );
    // Capacity refusal control: a history full of unfinished work can
    // evict nothing; the newcomer is refused, counted and named, and its
    // progress earns no pass.
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let mut driver = ObservedDriver::new(&mut coordinator, CollectionControl::new(None));
    driver.inner.cgroup_mut().as_mut().unwrap().last_outcome = Some(work_limit);
    let busy = |word: u64| -> Vec<_> {
        (0..crate::discovery::scan_pass::MAX_DECODE_CURSORS as u64)
            .map(|index| {
                (
                    resume_key(9, 9, 100_000 + index),
                    resume_progress(100, (0, word), (0, 0), 1, false),
                )
            })
            .collect()
    };
    assert!(pass_resume(&mut driver.inner, resume_position(busy(10))));
    let crowded = |word: u64| {
        let mut entries = busy(10);
        entries.push((
            newcomer.clone(),
            resume_progress(100, (0, word), (0, 0), 4, false),
        ));
        resume_position(entries)
    };
    assert!(!pass_resume(&mut driver.inner, crowded(900)));
    assert!(
        !pass_resume(&mut driver.inner, crowded(950)),
        "an unadmitted pair's progress earns no pass"
    );
    let resume = &driver.inner.cgroup().as_ref().unwrap().resume;
    assert_eq!(resume.posed.refused(), 2, "each refused record is counted");
    assert!(
        crate::discovery::scan_pass::scan_resume_history_full_reason(resume.posed.refused())
            .starts_with("2 resume record(s) of unfinished work were refused"),
        "the refusal is named with its count"
    );
}

/// An evicted completion still vetoes its layout: an object that arrived
/// complete loses its history slot to a newcomer at capacity, then
/// restarts on the same identity and layout; an independent cursor
/// supplies the intervening grants, and once it freezes the restarted
/// object's climb back through ground it already finished earns
/// nothing. The control restarts a never-completed object instead, and
/// its genuine rise grants.
#[test]
fn cgroup_snapshot_resume_keeps_evicted_completions_covered() {
    use crate::inspect_system::inventory_cgroup::{ScopedCollectionGap, ScopedCollectionOutcome};
    use scopekit_cgroup::walk::CgroupIncomplete;
    let work_limit = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::Membership(
        CgroupIncomplete::WorkLimit,
    ));
    let victim = resume_key(1, 9, 1);
    let fresh = resume_key(2, 9, 2);
    let fixed = resume_key(7, 9, 11);
    let newcomer = resume_key(7, 9, 12);
    let completed: Vec<_> = (0..(crate::discovery::scan_pass::MAX_DECODE_CURSORS as u64 - 2))
        .map(|index| resume_key(8, 9, 1000 + index))
        .collect();
    for (returning, expect_grant) in [(&victim, false), (&fresh, true)] {
        let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
        let mut driver = ObservedDriver::new(&mut coordinator, CollectionControl::new(None));
        driver.inner.cgroup_mut().as_mut().unwrap().last_outcome = Some(work_limit);
        let mut first = vec![
            (
                victim.clone(),
                resume_progress(100, (2, 0), (2, 0), 1, true),
            ),
            (
                fixed.clone(),
                resume_progress(100, (0, 100), (0, 0), 4, false),
            ),
        ];
        first.extend(
            completed
                .iter()
                .map(|key| (key.clone(), resume_progress(100, (2, 0), (2, 0), 1, true))),
        );
        assert!(pass_resume(&mut driver.inner, resume_position(first)));
        assert_eq!(
            driver.inner.cgroup().as_ref().unwrap().resume.posed.len(),
            crate::discovery::scan_pass::MAX_DECODE_CURSORS,
            "the history is full"
        );
        assert!(pass_resume(
            &mut driver.inner,
            resume_position(vec![
                (
                    fixed.clone(),
                    resume_progress(100, (0, 101), (0, 0), 4, false)
                ),
                (
                    newcomer.clone(),
                    resume_progress(100, (0, 900), (0, 0), 4, false)
                ),
            ])
        ));
        assert!(pass_resume(
            &mut driver.inner,
            resume_position(vec![
                (
                    fixed.clone(),
                    resume_progress(100, (0, 102), (0, 0), 4, false)
                ),
                (
                    returning.clone(),
                    resume_progress(100, (0, 10), (0, 0), 1, false)
                ),
            ])
        ));
        assert_eq!(
            pass_resume(
                &mut driver.inner,
                resume_position(vec![
                    (
                        fixed.clone(),
                        resume_progress(100, (0, 102), (0, 0), 4, false)
                    ),
                    (
                        returning.clone(),
                        resume_progress(100, (0, 20), (0, 0), 1, false)
                    ),
                ])
            ),
            expect_grant,
            "only genuine progress authorizes continuation ({returning:?})"
        );
    }
}

/// A completion that arrives directly at capacity is remembered under
/// its own layout: with the history full and completion-record slots
/// free, an object arrives complete, then restarts on the same
/// identity and layout; with every other cursor frozen its climb earns
/// nothing. The same identity on a fresh layout is new work: admitted,
/// and its rise earns a pass.
#[test]
fn cgroup_snapshot_resume_keeps_direct_completion_arrivals_covered() {
    use crate::inspect_system::inventory_cgroup::{ScopedCollectionGap, ScopedCollectionOutcome};
    use scopekit_cgroup::walk::CgroupIncomplete;
    let work_limit = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::Membership(
        CgroupIncomplete::WorkLimit,
    ));
    let cap = crate::discovery::scan_pass::MAX_DECODE_CURSORS as u64;
    let fixed = resume_key(7, 9, 11);
    let arrival = resume_key(6, 9, 6);
    for (restart_layout, expect_grant) in [(300u64, false), (301u64, true)] {
        let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
        let mut driver = ObservedDriver::new(&mut coordinator, CollectionControl::new(None));
        driver.inner.cgroup_mut().as_mut().unwrap().last_outcome = Some(work_limit);
        let mut first = vec![(
            fixed.clone(),
            resume_progress(100, (0, 100), (0, 0), 4, false),
        )];
        first.extend((0..cap - 1).map(|index| {
            (
                resume_key(8, 9, 1_000_000 + index),
                resume_progress(100, (2, 0), (2, 0), 1, true),
            )
        }));
        assert!(pass_resume(&mut driver.inner, resume_position(first)));
        assert!(pass_resume(
            &mut driver.inner,
            resume_position(vec![
                (
                    fixed.clone(),
                    resume_progress(100, (0, 101), (0, 0), 4, false)
                ),
                (
                    arrival.clone(),
                    resume_progress(300, (2, 0), (2, 0), 1, true)
                ),
            ])
        ));
        assert!(pass_resume(
            &mut driver.inner,
            resume_position(vec![
                (
                    fixed.clone(),
                    resume_progress(100, (0, 102), (0, 0), 4, false)
                ),
                (
                    arrival.clone(),
                    resume_progress(restart_layout, (0, 5), (0, 0), 1, false)
                ),
            ])
        ));
        assert_eq!(
            pass_resume(
                &mut driver.inner,
                resume_position(vec![
                    (
                        fixed.clone(),
                        resume_progress(100, (0, 102), (0, 0), 4, false)
                    ),
                    (
                        arrival.clone(),
                        resume_progress(restart_layout, (0, 20), (0, 0), 1, false)
                    ),
                ])
            ),
            expect_grant,
            "layout {restart_layout}: only new work earns a pass"
        );
    }
}

/// Once completions can no longer be remembered, admission at capacity
/// is refused, counted and named: with the history full and the bounded
/// completion record full, an unfinished newcomer cannot take an evicted
/// completion's slot (that completion could not be remembered), so its
/// climb earns no pass and each refused record counts.
#[test]
fn cgroup_snapshot_resume_refuses_admission_when_completions_cannot_be_kept() {
    use crate::inspect_system::inventory_cgroup::{ScopedCollectionGap, ScopedCollectionOutcome};
    use scopekit_cgroup::walk::CgroupIncomplete;
    let work_limit = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::Membership(
        CgroupIncomplete::WorkLimit,
    ));
    let cap = crate::discovery::scan_pass::MAX_DECODE_CURSORS as u64;
    let fixed = resume_key(7, 9, 11);
    let newcomer = resume_key(7, 9, 12);
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let mut driver = ObservedDriver::new(&mut coordinator, CollectionControl::new(None));
    driver.inner.cgroup_mut().as_mut().unwrap().last_outcome = Some(work_limit);
    let completed = |base: u64, count: u64| -> Vec<_> {
        (0..count)
            .map(|index| {
                (
                    resume_key(8, 9, base + index),
                    resume_progress(100, (2, 0), (2, 0), 1, true),
                )
            })
            .collect()
    };
    let mut first = vec![(
        fixed.clone(),
        resume_progress(100, (0, 100), (0, 0), 4, false),
    )];
    first.extend(completed(1_000_000, cap - 1));
    assert!(pass_resume(&mut driver.inner, resume_position(first)));
    let mut second = vec![(
        fixed.clone(),
        resume_progress(100, (0, 101), (0, 0), 4, false),
    )];
    second.extend(completed(2_000_000, cap));
    assert!(pass_resume(&mut driver.inner, resume_position(second)));
    let with = |fixed_word: u64, word: u64| {
        resume_position(vec![
            (
                fixed.clone(),
                resume_progress(100, (0, fixed_word), (0, 0), 4, false),
            ),
            (
                newcomer.clone(),
                resume_progress(100, (0, word), (0, 0), 4, false),
            ),
        ])
    };
    assert!(
        pass_resume(&mut driver.inner, with(102, 900)),
        "the fixed cursor rose"
    );
    assert!(
        !pass_resume(&mut driver.inner, with(102, 950)),
        "a refused newcomer's climb earns no pass"
    );
    assert_eq!(
        driver.inner.cgroup().as_ref().unwrap().resume.posed.refused(),
        2,
        "each refused record is counted"
    );
}

/// A completed sweep stays covered across the settle pass: a cursor
/// that completes (granting the one settle pass) and then restarts
/// under the same identity and layout — a re-proof invalidation —
/// re-scans ground an earlier pass already finished, so neither the
/// restart nor its later frontiers grant another pass.
#[test]
fn cgroup_snapshot_resume_keeps_completed_sweeps_covered_across_settle() {
    use crate::inspect_system::inventory_cgroup::{ScopedCollectionGap, ScopedCollectionOutcome};
    use scopekit_cgroup::walk::CgroupIncomplete;
    let work_limit = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::Membership(
        CgroupIncomplete::WorkLimit,
    ));
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let mut driver = ObservedDriver::new(&mut coordinator, CollectionControl::new(None));
    driver.inner.cgroup_mut().as_mut().unwrap().last_outcome = Some(work_limit);
    let k1 = resume_key(7, 9, 11);
    assert!(
        pass_resume(
            &mut driver.inner,
            resume_position(vec![(
                k1.clone(),
                resume_progress(100, (0, 900), (0, 0), 4, false)
            )]),
        ),
        "the first unfinished pass resumes"
    );
    assert!(
        pass_resume(
            &mut driver.inner,
            resume_position(vec![(
                k1.clone(),
                resume_progress(100, (0, 900), (0, 0), 4, true)
            )]),
        ),
        "the completed scan gets its one settle pass"
    );
    for word in [950, 960, 5000] {
        assert!(
            !pass_resume(
                &mut driver.inner,
                resume_position(vec![(
                    k1.clone(),
                    resume_progress(100, (0, word), (0, 0), 4, false)
                )]),
            ),
            "a restart over a completed sweep (word {word}) must not grant"
        );
    }
}

#[test]
fn cgroup_runtime_published_targets_extend_after_scoped_commit_then_receipt_commit() {
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let (capture, log) = crate::inventory_capture::tests::cgroup_runtime_lane();
    let lane = NativeLane::start(capture, &mut coordinator, LaneWindows::PROVISIONAL, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let mut driver = ObservedDriver::new(&mut coordinator, CollectionControl::new(None));
    driver.log = log.clone();
    let mut published = 0;
    let result = run_classic_finalizing(
        &mut driver,
        Some(lane),
        &clock(&|| false),
        None,
        &mut |driver, publication| {
            if let Publish::Pass { .. } = publication {
                log.borrow_mut().push("publish".into());
                assert!(driver.inner.coordinator().registry().edges().next().is_some());
                published += 1;
            }
            Ok(())
        },
    );
    assert!(result.error.is_none(), "{:?}", result.error);
    assert_eq!(published, 1);
    let entries = log.borrow();
    let extend = entries
        .iter()
        .position(|entry| entry.starts_with("extend[") && entry != "extend[]")
        .expect("a real nonempty scoped provider delta must reach native extend");
    let first_commit = entries.iter().position(|entry| entry == "commit").unwrap();
    let completion = entries
        .iter()
        .position(|entry| entry == "completion")
        .unwrap();
    let publication = entries.iter().position(|entry| entry == "publish").unwrap();
    assert!(
        first_commit < completion && completion < extend && extend < publication,
        "{entries:?}"
    );
    assert!(
        entries[extend + 1..publication]
            .iter()
            .any(|entry| entry == "commit"),
        "native receipt/facts publish after extend and before output: {entries:?}"
    );
    assert_eq!(
        entries[..publication]
            .iter()
            .filter(|entry| *entry == "completion")
            .count(),
        1
    );
}

#[test]
fn cgroup_runtime_same_image_reentry_reports_validated_callers_without_new_ids() {
    let (_fixture, child, mut coordinator) = cgroup_provider_scene();
    let mut driver = ObservedDriver::new(&mut coordinator, CollectionControl::new(None));
    let collect = |job| match job {
        CollectJob::Cgroup { task: Ok(job), .. } => CollectedPass::Cgroup(Ok(Box::new(job()))),
        _ => panic!("the real scoped driver must prepare its original scoped job"),
    };
    let first = collect(driver.collector());
    let mut first = driver
        .apply(
            first,
            &mut crate::discovery::native_binding::ScanOnlyIdentity,
            now_ns(),
        )
        .unwrap();
    driver.commit(false).unwrap();
    driver.finish_pass(&mut first).unwrap();
    assert_eq!(driver.inner.coordinator().registry().caller_count(), 1);
    assert!(driver.inner.coordinator().registry().edges().next().is_some());
    let original = driver
        .inner
        .coordinator()
        .adapter()
        .live_id(child.id())
        .unwrap();

    let second = collect(driver.collector());
    let mut second = driver
        .apply(
            second,
            &mut crate::discovery::native_binding::ScanOnlyIdentity,
            now_ns(),
        )
        .unwrap();
    driver.commit(false).unwrap();
    driver.finish_pass(&mut second).unwrap();
    assert_eq!(
        driver.inner.coordinator().adapter().live_id(child.id()),
        Some(original)
    );
    assert!(
        !second
            .events
            .iter()
            .any(|event| matches!(event, CallerEvent::Admitted { .. })),
        "same-image reentry has no newly minted caller ID"
    );
    assert_eq!(
        second.scan_callers, 1,
        "validated same-image caller remains useful in this pass's report"
    );
    assert!(driver.inner.coordinator_mut().take_cgroup_completion().is_none());
}

fn run_public_selection(
    selection: impl Into<InventorySelection>,
    modules: &[PathBuf],
    report: Option<&Path>,
    events: Option<&Path>,
    diagnostics: Option<&Path>,
    stdout: &mut Vec<u8>,
) -> Result<i32> {
    run_with_terminal_budget(
        selection,
        modules,
        &[],
        &[],
        &[],
        &HookRegistry::builtin(),
        true,
        Some(2),
        None,
        inventory_endpoint_budget(None).map_err(anyhow::Error::msg)?,
        None,
        report,
        false,
        events,
        None,
        None,
        None,
        if diagnostics.is_some() {
            CaptureMode::Auto
        } else {
            CaptureMode::Scan
        },
        crate::attach::BackendSelection::Auto,
        None,
        false,
        &|| false,
        &|| false,
        false,
        &mut WriterStdout(stdout),
        &DashboardIo::stdio(),
        DiagnosticRequest {
            path: diagnostics,
            pid_filter: None,
            second_signal: &|| false,
        },
        None,
        &|| Ok(crate::attach::MultiCapableHost::for_test()),
        None,
        None,
        false,
        false,
        false,
        None,
    )
}

fn retained(scope: Scope) -> InventorySelection {
    InventorySelection::Retained {
        scope,
        numbering: crate::pidns::PidNumbering::agreeing(),
    }
}

#[test]
fn native_semantic_no_manifests_means_no_lane_and_no_gap() {
    // H3 Task5: without --manifest the run starts no Detailed lane and
    // records no semantic gap at all; the summary reports disabled.
    let mut stdout = Vec::new();
    let result = run_public_selection(
        crate::cli::ScopeArg::Pid(std::process::id()),
        &[],
        None,
        None,
        None,
        &mut stdout,
    );
    assert_eq!(result.unwrap(), 0);
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(
        document["observation"]["semantic_capture"]["status"],
        "disabled"
    );
    let gaps = document["gaps"].as_array().unwrap();
    assert!(
        gaps.iter().all(|gap| {
            !gap["subject"]
                .as_str()
                .unwrap_or_default()
                .contains("semantic")
        }),
        "a manifest-less run carries no semantic gaps, got {gaps:?}"
    );
}

#[test]
fn cgroup_public_plain_directory_refusal_precedes_all_sinks() {
    let fixture = tempfile::tempdir().unwrap();
    let report = fixture.path().join("report.json");
    let events = fixture.path().join("events.jsonl");
    let diagnostics = fixture.path().join("diagnostics.jsonl");
    let mut stdout = Vec::new();
    let result = run_public_selection(
        crate::cli::ScopeArg::Cgroup(fixture.path().into()),
        &[],
        Some(&report),
        Some(&events),
        Some(&diagnostics),
        &mut stdout,
    );
    assert!(result.is_err());
    assert!(stdout.is_empty());
    assert!(!report.exists() && !events.exists() && !diagnostics.exists());
    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains("not a cgroup v2 directory"), "{error}");
}

#[test]
fn cgroup_public_namespace_refusal_is_specific_and_precedes_all_sinks() {
    use crate::pidns::{ObserverPidNs, PidNumbering, ProcView};
    for numbering in [
        PidNumbering {
            observer: ObserverPidNs::Nested,
            proc_view: ProcView::Own,
        },
        PidNumbering {
            observer: ObserverPidNs::Initial,
            proc_view: ProcView::Foreign("fixture foreign procfs".into()),
        },
        PidNumbering {
            observer: ObserverPidNs::Unknown("fixture unknown namespace".into()),
            proc_view: ProcView::Own,
        },
    ] {
        let fixture = tempfile::tempdir().unwrap();
        std::fs::write(fixture.path().join("cgroup.procs"), "").unwrap();
        let report = fixture.path().join("report.json");
        let events = fixture.path().join("events.jsonl");
        let diagnostics = fixture.path().join("diagnostics.jsonl");
        let selection = InventorySelection::Retained {
            scope: crate::scope::cgroup(fixture.path()).unwrap(),
            numbering,
        };
        let mut stdout = Vec::new();
        let result = run_public_selection(
            selection,
            &[],
            Some(&report),
            Some(&events),
            Some(&diagnostics),
            &mut stdout,
        );
        assert!(result.is_err());
        assert!(stdout.is_empty());
        assert!(!report.exists() && !events.exists() && !diagnostics.exists());
        let error = format!("{:#}", result.unwrap_err());
        assert!(
            error.contains(crate::pidns::MISMATCH_CODE) && error.contains("cgroup inventory"),
            "{error}"
        );
        assert!(
            !error.contains("or use --cgroup"),
            "the cgroup refusal must not recommend its own selector: {error}"
        );
    }
}

#[test]
fn cgroup_public_scan_produces_nonempty_json_events_and_finite_scope_label() {
    let (fixture, child, old_coordinator) = cgroup_provider_scene();
    drop(old_coordinator);
    let selected = fixture.path().join("owned-scope");
    std::fs::create_dir(&selected).unwrap();
    std::fs::write(selected.join("cgroup.procs"), format!("{}\n", child.id())).unwrap();
    let report = fixture.path().join("report.json");
    let events = fixture.path().join("events.jsonl");
    let mut stdout = Vec::new();
    let result = run_public_selection(
        retained(crate::scope::cgroup(&selected).unwrap()),
        &[fixture.path().join("scoped-provider.so")],
        Some(&report),
        Some(&events),
        None,
        &mut stdout,
    );
    assert_eq!(result.unwrap(), 0);
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    let saved: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&report).unwrap()).unwrap();
    assert_eq!(document, saved);
    assert_eq!(document["scope"], "cgroup");
    assert_eq!(document["callers"].as_array().unwrap().len(), 1);
    assert!(!document["modules"].as_array().unwrap().is_empty());
    assert!(!document["edges"].as_array().unwrap().is_empty());
    let mut diff_bytes = Vec::new();
    let diff = crate::inventory_diff::run_with_writer(
        &crate::cli::InventoryDiffArgs {
            before: report.clone(),
            after: report,
            json: true,
            out: None,
            output_owner: None,
            verbose: false,
            quiet: false,
        },
        &mut diff_bytes,
    );
    assert_eq!(diff.unwrap(), 0);
    assert!(String::from_utf8_lossy(&diff_bytes).contains("scope_completeness_unknown"));
    let stream = std::fs::read_to_string(events).unwrap();
    assert!(
        stream
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .any(|event| event["kind"] == "caller_event" && event["event"]["event"] == "admitted"),
        "{stream}"
    );
    assert!(!String::from_utf8_lossy(&stdout).contains(&selected.to_string_lossy().to_string()));
    assert!(!stream.contains(&selected.to_string_lossy().to_string()));
}
