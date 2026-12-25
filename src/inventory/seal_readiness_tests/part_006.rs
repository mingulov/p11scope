
/// Flag off adds nothing: an ordinary sealed start seats its lane
/// with exactly one seal line and no key-operations gap.
#[test]
fn key_operations_absent_flag_off_seals_plain() {
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with(
        vec![some_preparation(), some_preparation()],
        Some(Ok(joint_lane(WindDownIo::completing(), false))),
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
    assert!(lane.is_some(), "the scripted seal seats a lane");
    assert_eq!(
        take_sealed_for_test().len(),
        1,
        "exactly one seal line with the exact wording"
    );
    assert!(
        gaps_for_subject(&mut coordinator, "key operations unavailable").is_empty(),
        "flag off names no key-operations gap"
    );
}

/// Every parsed pair shape maps to its finite reason: a present
/// pair names the live refusal's own code with its site, and each
/// corrupt shape names its static cause.
#[test]
fn key_operations_refusal_reason_names_every_pair_shape() {
    use crate::attach::JournalPairPreflight;
    for (preflight, expected) in [
        (
            JournalPairPreflight::Available,
            "semantic_attachment_refused:session_factory",
        ),
        (
            JournalPairPreflight::PairMissing("p11_entry_journal".into()),
            "journal-pair-missing: p11_entry_journal",
        ),
        (
            JournalPairPreflight::LoadError("journal object unparseable".into()),
            "journal-pair-load-error: journal object unparseable",
        ),
        (
            JournalPairPreflight::WrongDomain("ordinary roots present".into()),
            "journal-pair-wrong-domain: ordinary roots present",
        ),
    ] {
        assert_eq!(
            super::key_operations_refusal_reason_from(
                preflight,
                &SemanticRefusal::Attachment(
                    crate::inventory_semantics::AttachmentSite::SessionFactory
                )
            ),
            expected,
        );
    }
}

/// The attach-after-start Firefox class at the lane decision seam (no
/// BPF): every scope shape the owner ran (`--system`, `--pid`, each on
/// the scan path without a manifest and on the manifest path) gets the
/// typed instance-tracking refusal, and the recorded gap names the
/// plain cause and the next step exactly. The healthy twin (a seated
/// start) records no key-operations gap.
#[test]
fn key_operations_instance_tracking_refusal_names_cause_per_scope() {
    use crate::attach::InstanceHooksCause;
    let refusal = SemanticRefusal::InstanceTracking(InstanceHooksCause::KernelConfigUnreadable);
    for scope in [Scope::System, Scope::Pid(std::process::id())] {
        for scan_subset in [true, false] {
            take_sealed_for_test();
            let mut coordinator = coordinator();
            let lane = seal_startup_test::with_start_queue(
                vec![
                    some_preparation(),
                    some_preparation(),
                    some_preparation(),
                    some_preparation(),
                    some_preparation(),
                ],
                vec![Err(refusal), Err(refusal)],
                || {
                    start_semantic_lane(
                        &mut coordinator,
                        &scope,
                        crate::attach::BackendSelection::Auto,
                        true,
                        scan_subset,
                        None,
                    )
                },
            );
            assert!(
                lane.is_none_or(|lane| !lane.is_live()),
                "{scope:?}/{scan_subset}: a refused start never seats a live lane"
            );
            assert!(take_sealed_for_test().is_empty());
            let gaps = gaps_for_subject(&mut coordinator, "key operations unavailable");
            // A journal build names the instance cause; a journal-off
            // build names its own build reason first (the hooks never
            // load there, so the instance cause cannot be the reason).
            let prepare = (crate::attach::journal::JournalSpec { key_sizes: false }).prepare();
            let cause = if env!("P11SCOPE_JOURNAL_ENABLED") == "1" {
                assert!(prepare.is_ok(), "a journal build prepares");
                refusal.plain_reason()
            } else {
                let build = format!("{:#}", prepare.expect_err("a journal-off build refuses"));
                assert!(!build.is_empty());
                assert_ne!(build, refusal.plain_reason());
                build
            };
            let expected =
                format!("{cause}; broad inventory continues with S1 mechanisms and API results");
            assert_eq!(
                gaps.iter().map(|gap| gap.1.clone()).collect::<Vec<_>>(),
                vec![expected],
                "{scope:?}/{scan_subset}: one exact typed reason"
            );
        }
    }
    // Healthy twin: the observer-first shape seats on the first start
    // and records no key-operations gap.
    for scope in [Scope::System, Scope::Pid(std::process::id())] {
        take_sealed_for_test();
        let mut coordinator = coordinator();
        let lane = seal_startup_test::with_start_queue(
            vec![some_preparation(), some_preparation()],
            vec![Ok(joint_lane(WindDownIo::completing(), false))],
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
        assert!(lane.expect("seats").is_live(), "{scope:?}");
        assert!(
            gaps_for_subject(&mut coordinator, "key operations unavailable").is_empty(),
            "{scope:?}: a seated start records no key-operations gap"
        );
    }
}

/// The typed instance cause's operator text, exactly, per cause: the
/// two actionable causes name their next step; the rest name the
/// typed code. No `;` (the key-operations line shows one segment).
#[test]
fn instance_tracking_plain_reason_is_exact_per_cause() {
    use crate::attach::InstanceHooksCause as Cause;
    let table = [
        (
            Cause::KernelConfigUnreadable,
            "no readable kernel build config proves the kernel was built without LTO, \
                 so provider instances cannot be tracked \
                 (instance_tracking_unavailable:kernel_config_unreadable), next: make \
                 /boot/config-$(uname -r) readable to p11scope (in a container add \
                 -v /boot:/boot:ro)",
        ),
        (
            Cause::LtoKernel,
            "this kernel is built with LTO, so provider instances cannot be tracked \
                 (instance_tracking_unavailable:lto_kernel), next: use a kernel built \
                 without LTO for per-key rows",
        ),
        (
            Cause::DisabledByEnv,
            "provider instance tracking is unavailable \
                 (instance_tracking_unavailable:disabled_by_env)",
        ),
        (
            Cause::AggregateOnly,
            "provider instance tracking is unavailable \
                 (instance_tracking_unavailable:aggregate_only)",
        ),
        (
            Cause::ImageQueryUnavailable,
            "provider instance tracking is unavailable \
                 (instance_tracking_unavailable:image_query_unavailable)",
        ),
        (
            Cause::ReleaseUnreadable,
            "provider instance tracking is unavailable \
                 (instance_tracking_unavailable:kernel_release_unreadable)",
        ),
        (
            Cause::HookLoad,
            "provider instance tracking is unavailable \
                 (instance_tracking_unavailable:hook_load_failed)",
        ),
        (
            Cause::HookActivation,
            "provider instance tracking is unavailable \
                 (instance_tracking_unavailable:hook_activation_failed)",
        ),
        (
            Cause::SlotPublication,
            "provider instance tracking is unavailable \
                 (instance_tracking_unavailable:slot_publication_failed)",
        ),
    ];
    for (cause, expected) in table {
        let refusal = SemanticRefusal::InstanceTracking(cause);
        assert_eq!(refusal.plain_reason(), expected, "{cause:?}");
        assert!(!expected.contains(';'), "{cause:?}");
        assert_eq!(
            super::key_operations_refusal_reason_from(
                crate::attach::JournalPairPreflight::Available,
                &refusal
            ),
            expected,
            "the available pair names the plain typed reason"
        );
    }
    // Every other refusal keeps its finite code unchanged.
    let site =
        SemanticRefusal::Attachment(crate::inventory_semantics::AttachmentSite::SessionFactory);
    assert_eq!(site.plain_reason(), site.to_string());
    assert_eq!(
        SemanticRefusal::ProviderInstanceUnproven(
            crate::inventory_semantics::UnprovenSite::SealPinsChanged
        )
        .plain_reason(),
        "provider_instance_unproven:seal_pins_changed"
    );
}

#[test]
fn semantic_seal_latch_set_on_scripted_seal() {
    // The sealed arm latches the run's seal on the registry, so
    // the init roll-up knows evidence exists only past it.
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with(
        vec![some_preparation(), some_preparation()],
        Some(Ok(joint_lane(WindDownIo::completing(), false))),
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
    assert!(lane.is_some(), "the scripted seal seats a lane");
    assert!(
        coordinator.registry().semantic_sealed(),
        "the sealed arm latches the seal"
    );
}

#[test]
fn semantic_seal_latch_absent_when_attach_subset_refused() {
    // No subset, no seal: init verdicts read unknown, never the
    // absence wording.
    take_sealed_for_test();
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
    assert!(lane.is_none(), "a refused subset seats no lane");
    assert!(
        !coordinator.registry().semantic_sealed(),
        "an unsealed run latches nothing"
    );
}

/// With the `--module` file in use by nobody, a longer run finds nothing:
/// the reason says to check the file, not to wait.
#[test]
fn unseated_scan_seal_of_an_unused_module_names_the_module() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    take_sealed_for_test();
    let pid = std::process::id();
    let mut coordinator = InventoryCoordinator::new(
        Scope::Pid(pid),
        crate::discovery::hooks::HookRegistry::builtin(),
        vec!["/nonexistent/p11scope-unused.so".into()],
        vec![],
        OsProcessSource,
        crate::discovery::caller_registry::RegistryLimits::default_limits(),
    )
    .expect("test coordinator builds");
    coordinator
        .scan_pass(
            &InventoryScope::Pid(pid),
            None,
            &mut UnavailableImageGuard,
            &mut crate::discovery::native_binding::ScanOnlyIdentity,
            u64::MAX,
            crate::discovery::caller_registry::now_ns(),
        )
        .expect("one pass");
    coordinator.commit_batch(false).expect("commit");
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_mut().set_pending(true);
    assert!(driver.disclose_unseated_scan_seal());
    let gaps = gaps_for_subject(driver.coordinator_mut(), "key operations unavailable");
    assert_eq!(gaps.len(), 1, "exactly one terminal gap: {gaps:?}");
    assert!(
        gaps[0]
            .1
            .ends_with("used the --module file, next: check the path (`p11scope inspect --system` lists the files in use)"),
        "{}",
        gaps[0].1
    );
}
