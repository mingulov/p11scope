
#[test]
fn seal_line_absent_when_attach_subset_refused() {
    // Isolate from lines other tests on this thread noted: the
    // recorder is thread-local and every read drains.
    take_sealed_for_test();
    // The attach mint refuses: no lane seats, the refusal's own
    // gap stays, and no seal line prints.
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with(
        vec![SubsetPreparation {
            subset: None,
            refusals: vec![SemanticRefusal::Unattested],
        }],
        None,
        || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                false,
                false,
                None,
            )
        },
    );
    assert!(lane.is_none(), "a refused mint seats no lane");
    assert!(
        take_sealed_for_test().is_empty(),
        "no seal line on a refused mint"
    );
    assert_eq!(
        gaps_for_subject(&mut coordinator, "semantic subset refused").len(),
        1,
        "the refusal's own disclosure stays"
    );
}

#[test]
fn key_operations_gap_present_only_for_flag_on_subset_refusal() {
    // A refused subset mint with `--key-operations` discloses the
    // refused request beside the subset gap, so the summary never
    // reads tracking-off for a wanted-but-refused capture. Without
    // the flag the subset gap stands alone.
    for key_operations in [false, true] {
        let mut coordinator = coordinator();
        let scope = Scope::Pid(std::process::id());
        let lane = seal_startup_test::with(
            vec![SubsetPreparation {
                subset: None,
                refusals: vec![SemanticRefusal::Unattested],
            }],
            None,
            || {
                start_semantic_lane(
                    &mut coordinator,
                    &scope,
                    crate::attach::BackendSelection::Auto,
                    key_operations,
                    false,
                    None,
                )
            },
        );
        assert!(lane.is_none(), "a refused mint seats no lane");
        assert_eq!(
            gaps_for_subject(&mut coordinator, "semantic subset refused").len(),
            1,
            "key_operations={key_operations}: the subset gap stays"
        );
        assert_eq!(
            gaps_for_subject(&mut coordinator, "key operations unavailable").len(),
            usize::from(key_operations),
            "key_operations={key_operations}: the request gap follows the flag"
        );
    }
}

#[test]
fn seal_line_absent_when_conversion_subset_refused() {
    // Isolate from lines other tests on this thread noted: the
    // recorder is thread-local and every read drains.
    take_sealed_for_test();
    // The attach mint succeeds but the conversion envelope
    // refuses: no lane seats and no seal line prints.
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with(
        vec![
            some_preparation(),
            SubsetPreparation {
                subset: None,
                refusals: vec![SemanticRefusal::Unattested],
            },
        ],
        None,
        || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                false,
                false,
                None,
            )
        },
    );
    assert!(lane.is_none(), "a refused envelope seats no lane");
    assert!(
        take_sealed_for_test().is_empty(),
        "no seal line on a refused envelope"
    );
    assert_eq!(
        gaps_for_subject(&mut coordinator, "semantic subset refused").len(),
        1,
        "the refusal's own disclosure stays"
    );
}

#[test]
fn key_operations_subset_refusal_names_manifest_remedy() {
    // Flag on, subset refused with codes (the SoftHSM shape:
    // export-only scan tables refuse `incomplete_provider`):
    // no lane seats, and beside the subset gap a key-operations
    // gap names the refusal with the manifest remedy.
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with(
        vec![SubsetPreparation {
            subset: None,
            refusals: vec![SemanticRefusal::IncompleteProvider],
        }],
        None,
        || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                true,
                None,
            )
        },
    );
    assert!(lane.is_none(), "a refused mint seats no lane");
    let gaps = gaps_for_subject(&mut coordinator, "key operations unavailable");
    assert_eq!(gaps.len(), 1, "the remedy gap is noted once");
    assert!(
        gaps[0]
            .1
            .starts_with("subset refused (incomplete_provider)"),
        "the gap names the refusal: {}",
        gaps[0].1
    );
    assert!(
        gaps[0].1.contains("rerun with --manifest"),
        "the gap names the remedy: {}",
        gaps[0].1
    );
}

#[test]
fn key_operations_manifest_path_refusal_names_check_remedy() {
    // Flag on, manifest-path subset refused with codes (manifests
    // were supplied but the mint still refused): no lane seats,
    // and the key-operations gap names the refusal with the
    // check-the-manifest remedy, never the rerun clause.
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with(
        vec![SubsetPreparation {
            subset: None,
            refusals: vec![SemanticRefusal::IncompleteProvider],
        }],
        None,
        || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                false,
                None,
            )
        },
    );
    assert!(lane.is_none(), "a refused mint seats no lane");
    let gaps = gaps_for_subject(&mut coordinator, "key operations unavailable");
    assert_eq!(gaps.len(), 1, "the remedy gap is noted once");
    assert!(
        gaps[0]
            .1
            .starts_with("subset refused (incomplete_provider)"),
        "the gap names the refusal: {}",
        gaps[0].1
    );
    assert!(
        gaps[0].1.contains("check the manifest"),
        "the gap names the check remedy: {}",
        gaps[0].1
    );
    assert!(
        !gaps[0].1.contains("rerun with --manifest"),
        "the manifest path never reruns: {}",
        gaps[0].1
    );
}

#[test]
fn key_operations_silent_mint_stays_quiet() {
    // Flag on, subset refused with no codes (nothing discovered
    // yet — the scan mint retries per pass by design): no lane
    // seats and no remedy gap is noted; there is nothing to
    // verify yet, so no manifest advice either.
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with(
        vec![SubsetPreparation {
            subset: None,
            refusals: vec![],
        }],
        None,
        || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                true,
                None,
            )
        },
    );
    assert!(lane.is_none(), "a refused mint seats no lane");
    assert!(
        gaps_for_subject(&mut coordinator, "key operations unavailable").is_empty(),
        "a silent mint notes no remedy gap"
    );
}

#[test]
fn seal_line_absent_when_start_refuses() {
    // Isolate from lines other tests on this thread noted: the
    // recorder is thread-local and every read drains.
    take_sealed_for_test();
    // The live start is attempted and refused: the shell fallback
    // seats with the refusal's own disclosure, and no seal line
    // prints. (A line before the seal would fail this twin.)
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with(
        vec![some_preparation(), some_preparation(), some_preparation()],
        Some(Err(SemanticRefusal::Unavailable)),
        || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                false,
                false,
                None,
            )
        },
    );
    let lane = lane.expect("the shell fallback seats");
    assert!(!lane.is_live(), "the fallback owns no session");
    assert!(
        take_sealed_for_test().is_empty(),
        "no seal line on a refused start"
    );
    assert_eq!(
        gaps_for_subject(&mut coordinator, "semantic lane unavailable").len(),
        1,
        "the refusal's own disclosure stays"
    );
}

/// F-08: a missing journal build must not blank the whole
/// inventory at the `run` gate. The refusal belongs to
/// `start_semantic_lane`, which keeps broad S1 inventory with a
/// named key-operations gap. Proof without BPF: on every build
/// the run gets past any journal gate and refuses later on the
/// colliding destination pair (pre-lane), never with the build
/// reason.
#[test]
fn key_operations_run_gates_build_before_any_load() {
    let _signal_guard = crate::run::ActualSignalTestGuard::hold();
    use crate::cli::{CallerMetadataMode, IdentityBackendSelection, ScopeArg};
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let shared = dir.path().join("result.json");
    std::fs::write(&shared, b"existing event log\n").unwrap();
    let error = super::run(
        ScopeArg::Pid(std::process::id()),
        &[],
        &[],
        &[],
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        None,
        None,
        Some(&shared),
        false,
        Some(&shared),
        None,
        None,
        None,
        CaptureMode::Auto,
        crate::attach::BackendSelection::Auto,
        None,
        None,
        IdentityBackendSelection::Auto,
        false,
        CallerMetadataMode::None,
        true,
        false,
        false,
        false,
    )
    .expect_err("colliding destinations refuse");
    let text = format!("{error:#}");
    assert!(
        text.contains("aliases"),
        "past the gate, the later check fires: {text}"
    );
    assert!(
        !text.contains("journal-pair-unavailable-in-build"),
        "past the gate, the build reason never fires: {text}"
    );
}

/// The run refuses the flag under `--capture scan` for
/// programmatic callers too, mirroring the parse refusal.
#[test]
fn key_operations_run_refuses_scan() {
    use crate::cli::{CallerMetadataMode, IdentityBackendSelection, ScopeArg};
    let error = super::run(
        ScopeArg::Pid(std::process::id()),
        &[],
        &[],
        &[],
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        None,
        None,
        None,
        false,
        None,
        None,
        None,
        None,
        CaptureMode::Scan,
        crate::attach::BackendSelection::Auto,
        None,
        None,
        IdentityBackendSelection::Auto,
        false,
        CallerMetadataMode::None,
        true,
        false,
        false,
        false,
    )
    .expect_err("a flag-on scan run refuses");
    assert!(
        format!("{error:#}").contains("--key-operations requires --capture auto or native"),
        "the refusal names the pairing: {error:#}"
    );
}

/// A refused journal start keeps S1: the lane retries ordinary
/// with fresh mints, seats the live lane, and the output names
/// the finite journal reason. (The scripted refusal stands in for
/// a pair/load/domain failure; the classifier re-derives the
/// static reason from the real build and bytes.)
#[test]
fn key_operations_journal_refusal_keeps_s1_with_reason() {
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with_start_queue(
        vec![
            some_preparation(),
            some_preparation(),
            some_preparation(),
            some_preparation(),
        ],
        vec![
            Err(SemanticRefusal::Attachment(
                crate::inventory_semantics::AttachmentSite::SessionFactory,
            )),
            Ok(joint_lane(WindDownIo::completing(), false)),
        ],
        || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                false,
                None,
            )
        },
    );
    let lane = lane.expect("the ordinary retry seats");
    assert!(lane.is_live(), "the retry seats a live lane");
    assert_eq!(
        take_sealed_for_test().len(),
        1,
        "the reseated lane seals once"
    );
    let gaps = gaps_for_subject(&mut coordinator, "key operations unavailable");
    assert_eq!(gaps.len(), 1, "the journal reason is named");
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        assert!(
            gaps[0].1.contains("journal-pair-unavailable-in-build"),
            "the build reason is named: {}",
            gaps[0].1
        );
    } else {
        assert!(
            gaps[0].1.contains("semantic_attachment_refused"),
            "the refusal class is named: {}",
            gaps[0].1
        );
    }
}

/// A journal refusal followed by an ordinary refusal keeps
/// today's shell fallback: no live lane, no seal line, and the
/// ordinary refusal's own disclosure.
#[test]
fn key_operations_double_refusal_keeps_shell_fallback() {
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with_start_queue(
        vec![
            some_preparation(),
            some_preparation(),
            some_preparation(),
            some_preparation(),
            some_preparation(),
        ],
        vec![
            Err(SemanticRefusal::Attachment(
                crate::inventory_semantics::AttachmentSite::SessionFactory,
            )),
            Err(SemanticRefusal::Unavailable),
        ],
        || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                false,
                None,
            )
        },
    );
    let lane = lane.expect("the shell fallback seats");
    assert!(!lane.is_live(), "the fallback owns no session");
    assert!(
        take_sealed_for_test().is_empty(),
        "no seal line on a refused start"
    );
    let gaps = gaps_for_subject(&mut coordinator, "semantic lane unavailable");
    assert_eq!(gaps.len(), 1, "the ordinary refusal's own disclosure stays");
    assert!(
        gaps[0].1.contains("semantic_unavailable"),
        "the disclosure names the ordinary (second) refusal: {}",
        gaps[0].1
    );
}

/// A refused `--key-sizes` journal start retries the base journal
/// before giving up key operations: the base lane seats, one `key
/// sizes unavailable` gap names the sizes refusal, and no `key
/// operations unavailable` gap is recorded. The recorded start
/// modes prove the retry ran the base journal, not a second
/// sizes start.
#[test]
fn key_sizes_journal_refusal_retries_base_journal_with_named_gap() {
    take_sealed_for_test();
    let mut coordinator = coordinator();
    coordinator.set_key_sizes_requested(true);
    let scope = Scope::Pid(std::process::id());
    let (lane, starts) = seal_startup_test::with_start_queue(
        vec![
            some_preparation(),
            some_preparation(),
            some_preparation(),
            some_preparation(),
        ],
        vec![
            Err(SemanticRefusal::Attachment(
                crate::inventory_semantics::AttachmentSite::SessionFactory,
            )),
            Ok(joint_lane(WindDownIo::completing(), false)),
        ],
        || {
            let lane = start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                false,
                None,
            );
            (lane, seal_startup_test::take_starts())
        },
    );
    let lane = lane.expect("the base journal retry seats");
    assert!(lane.is_live(), "the retry seats a live lane");
    assert_eq!(
        take_sealed_for_test(),
        vec![SEAL_LINE_KEY_OPERATIONS.to_string()],
        "the reseated lane seals once, still recording key operations"
    );
    assert_eq!(
        starts.len(),
        2,
        "the sizes start and its base retry both ran"
    );
    assert_eq!(
        starts
            .iter()
            .map(|start| start.key_sizes)
            .collect::<Vec<_>>(),
        [Some(true), Some(false)],
        "the retry runs the base journal, not a second sizes start"
    );
    let pid = std::process::id();
    assert!(
        starts
            .iter()
            .all(|start| matches!(start.scope, Scope::Pid(candidate) if candidate == pid)),
        "both starts run over the run's scope: {starts:?}"
    );
    let gaps = gaps_for_subject(&mut coordinator, "key sizes unavailable");
    assert_eq!(gaps.len(), 1, "the sizes refusal is named once");
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        assert!(
            gaps[0].1.contains("journal-pair-unavailable-in-build"),
            "the build reason is named: {}",
            gaps[0].1
        );
    } else {
        assert!(
            gaps[0].1.contains("semantic_attachment_refused"),
            "the refusal class is named: {}",
            gaps[0].1
        );
    }
    assert!(
        gaps[0].1.contains("without operation-length sizes"),
        "the degraded mode is named: {}",
        gaps[0].1
    );
    assert_eq!(
        gaps_with_repeats_for_subject(&mut coordinator, "key sizes unavailable")
            .iter()
            .map(|(_, repeats)| *repeats)
            .collect::<Vec<_>>(),
        [1],
        "the sizes gap is one emission, not an aggregated repeat"
    );
    assert!(
        gaps_for_subject(&mut coordinator, "key operations unavailable").is_empty(),
        "key operations stay available"
    );
    assert!(
        coordinator.key_sizes_requested(),
        "the sizes request stays posed for the reducer"
    );
}

/// Sizes and base journal refusals fall through to the ordinary
/// retry: the ordinary lane seats behind both named gaps (the
/// sizes failure keeps its own gap naming the retry refusal, and
/// the key-operations gap carries the retry refusal). The
/// recorded start modes prove the sizes start, its base retry,
/// and the ordinary fallback each ran in its own journal mode.
#[test]
fn key_sizes_double_journal_refusal_falls_back_to_ordinary() {
    take_sealed_for_test();
    let mut coordinator = coordinator();
    coordinator.set_key_sizes_requested(true);
    let scope = Scope::Pid(std::process::id());
    let (lane, starts) = seal_startup_test::with_start_queue(
        vec![
            some_preparation(),
            some_preparation(),
            some_preparation(),
            some_preparation(),
            some_preparation(),
            some_preparation(),
        ],
        vec![
            Err(SemanticRefusal::Attachment(
                crate::inventory_semantics::AttachmentSite::SessionFactory,
            )),
            Err(SemanticRefusal::Attachment(
                crate::inventory_semantics::AttachmentSite::SessionFactory,
            )),
            Ok(joint_lane(WindDownIo::completing(), false)),
        ],
        || {
            let lane = start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                false,
                None,
            );
            (lane, seal_startup_test::take_starts())
        },
    );
    let lane = lane.expect("the ordinary retry seats");
    assert!(lane.is_live(), "the retry seats a live lane");
    assert_eq!(
        take_sealed_for_test(),
        vec![SEAL_LINE_KEY_OPERATIONS_REFUSED.to_string()],
        "the reseated lane seals once, naming key operations unavailable"
    );
    assert_eq!(
        starts.len(),
        3,
        "the sizes start, its base retry, and the ordinary fallback all ran"
    );
    assert_eq!(
        starts
            .iter()
            .map(|start| start.key_sizes)
            .collect::<Vec<_>>(),
        [Some(true), Some(false), None],
        "the fallback runs an ordinary start, not a third journal start"
    );
    let pid = std::process::id();
    assert!(
        starts
            .iter()
            .all(|start| matches!(start.scope, Scope::Pid(candidate) if candidate == pid)),
        "all starts run over the run's scope: {starts:?}"
    );
    let gaps = gaps_for_subject(&mut coordinator, "key operations unavailable");
    assert_eq!(gaps.len(), 1, "the journal reason is named once");
    assert_eq!(
        gaps_with_repeats_for_subject(&mut coordinator, "key operations unavailable")
            .iter()
            .map(|(_, repeats)| *repeats)
            .collect::<Vec<_>>(),
        [1],
        "the operations gap is one emission, not an aggregated repeat"
    );
    let sizes_gaps = gaps_for_subject(&mut coordinator, "key sizes unavailable");
    assert_eq!(sizes_gaps.len(), 1, "the sizes failure keeps its own gap");
    assert!(
        sizes_gaps[0].1.contains("sizes-off retry also refused"),
        "the double-refusal names the retry refusal: {}",
        sizes_gaps[0].1
    );
    assert!(
        !sizes_gaps[0].1.contains("key operations continue without"),
        "the double-refusal must not promise continued key operations: {}",
        sizes_gaps[0].1
    );
}

/// A refused provisional sizes-arm mint followed by a seated
/// ordinary lane discloses no subset refusal: the arm's mint is
/// provisional (the ordinary path re-mints authoritatively), so a
/// `semantic subset refused ... without instance semantics` gap
/// beside a seated lane would lie about the seated lane. The
/// failed sizes attempt still keeps its own `key sizes
/// unavailable` gap naming the retry refusal.
#[test]
fn key_sizes_provisional_mint_refusal_seats_without_subset_gap() {
    take_sealed_for_test();
    let mut coordinator = coordinator();
    coordinator.set_key_sizes_requested(true);
    let scope = Scope::Pid(std::process::id());
    let refused = || SubsetPreparation {
        subset: None,
        refusals: vec![SemanticRefusal::Unattested],
    };
    let (lane, starts) = seal_startup_test::with_start_queue(
        vec![
            some_preparation(),
            some_preparation(),
            refused(),
            some_preparation(),
            some_preparation(),
        ],
        vec![
            Err(SemanticRefusal::Attachment(
                crate::inventory_semantics::AttachmentSite::SessionFactory,
            )),
            Ok(joint_lane(WindDownIo::completing(), false)),
        ],
        || {
            let lane = start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                false,
                None,
            );
            (lane, seal_startup_test::take_starts())
        },
    );
    let lane = lane.expect("the ordinary retry seats");
    assert!(lane.is_live(), "the retry seats a live lane");
    assert_eq!(
        take_sealed_for_test(),
        vec![SEAL_LINE_KEY_OPERATIONS_REFUSED.to_string()],
        "the ordinary lane seals once, naming key operations unavailable"
    );
    assert_eq!(
        starts
            .iter()
            .map(|start| start.key_sizes)
            .collect::<Vec<_>>(),
        [Some(true), None],
        "the failed provisional mint skips the base attempt"
    );
    assert!(
        gaps_for_subject(&mut coordinator, "semantic subset refused").is_empty(),
        "no subset gap beside a seated lane"
    );
    assert_eq!(
        gaps_for_subject(&mut coordinator, "key operations unavailable").len(),
        1,
        "the sizes-start refusal is still named"
    );
    let sizes_gaps = gaps_for_subject(&mut coordinator, "key sizes unavailable");
    assert_eq!(
        sizes_gaps.len(),
        1,
        "the failed sizes attempt keeps its own gap"
    );
    assert!(
        sizes_gaps[0].1.contains("sizes-off retry also refused"),
        "the mint refusal names the retry refusal: {}",
        sizes_gaps[0].1
    );
    assert!(
        !sizes_gaps[0].1.contains("key operations continue without"),
        "the mint refusal must not promise continued key operations: {}",
        sizes_gaps[0].1
    );
}

/// Provisional and ordinary mint refusals disclose once: the
/// authoritative ordinary mint names its subset refusal, and the
/// superseded provisional attempt adds no second entry.
#[test]
fn key_sizes_double_mint_refusal_discloses_once() {
    take_sealed_for_test();
    let mut coordinator = coordinator();
    coordinator.set_key_sizes_requested(true);
    let scope = Scope::Pid(std::process::id());
    let refused = || SubsetPreparation {
        subset: None,
        refusals: vec![SemanticRefusal::Unattested],
    };
    let (lane, starts) = seal_startup_test::with_start_queue(
        vec![some_preparation(), some_preparation(), refused(), refused()],
        vec![Err(SemanticRefusal::Attachment(
            crate::inventory_semantics::AttachmentSite::SessionFactory,
        ))],
        || {
            let lane = start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                false,
                None,
            );
            (lane, seal_startup_test::take_starts())
        },
    );
    assert!(lane.is_none(), "refused subsets seat no lane");
    assert!(
        take_sealed_for_test().is_empty(),
        "no seal line on a refused start"
    );
    assert_eq!(
        starts
            .iter()
            .map(|start| start.key_sizes)
            .collect::<Vec<_>>(),
        [Some(true)],
        "only the sizes start ran before the mints refused"
    );
    assert_eq!(
        gaps_for_subject(&mut coordinator, "semantic subset refused").len(),
        1,
        "the authoritative mint discloses its refusal once"
    );
    assert_eq!(
        gaps_with_repeats_for_subject(&mut coordinator, "semantic subset refused")
            .iter()
            .map(|(_, repeats)| *repeats)
            .collect::<Vec<_>>(),
        [1],
        "the superseded provisional attempt adds no repeat"
    );
}

/// Semantic guards refuse identically under the flag: subset
/// refusals (multi/PID/target/safety) at either mint keep their
/// disclosures with no bypass and no journal attempt.
#[test]
fn key_operations_guard_refusals_keep_disclosures_without_bypass() {
    take_sealed_for_test();
    // Subset-level refusals never reach the start verdicts: no
    // verdict is queued, so any start attempt would run the real
    // factory (and fail the twin on BPF access). Both mints are
    // covered: the attach mint and the conversion envelope.
    for preparations in [
        vec![SubsetPreparation {
            subset: None,
            refusals: vec![
                SemanticRefusal::Unattested,
                SemanticRefusal::IncompleteProvider,
            ],
        }],
        vec![
            some_preparation(),
            SubsetPreparation {
                subset: None,
                refusals: vec![SemanticRefusal::Unattested],
            },
        ],
    ] {
        let expected = preparations
            .iter()
            .map(|preparation| preparation.refusals.len())
            .sum::<usize>();
        let mut coordinator = coordinator();
        let scope = Scope::Pid(std::process::id());
        let lane = seal_startup_test::with_start_queue(preparations, vec![], || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                false,
                None,
            )
        });
        assert!(lane.is_none(), "refused subsets seat no lane");
        assert!(
            take_sealed_for_test().is_empty(),
            "no seal line on a refused subset"
        );
        assert_eq!(
            gaps_for_subject(&mut coordinator, "semantic subset refused").len(),
            expected,
            "the guard disclosures stay"
        );
    }
}
