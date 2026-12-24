
#[test]
fn native_service_schedules_baseline_for_viewed_pair() {
    let (mut coordinator, frame, caller) = demanded_frame();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    assert!(driver.enable_run_promotion(CaptureId::new(7)));
    offer_and_tick(driver.display.as_mut().expect("display"), frame);
    let (inner, _) = crate::inventory_capture::tests::cgroup_runtime_lane();
    let (mut stub, calls, seen) = baseline_stub(inner, false);
    driver.on_native_service(Some(&mut stub));
    assert_eq!(calls.get(), 1, "one demand schedules one acquisition");
    assert_eq!(*seen.borrow(), vec![(CaptureId::new(7), caller)]);
    assert!(
        driver
            .display
            .as_ref()
            .expect("display")
            .baseline_demand()
            .is_none(),
        "the staged batch suppresses its own demand"
    );
    // A staged frame schedules nothing more, and only the repaint
    // commits the staged batch with the draw's revision.
    driver.on_native_service(Some(&mut stub));
    assert_eq!(calls.get(), 1);
    driver.display.as_mut().expect("display").repaint_for_test();
    assert!(
        driver
            .display
            .as_ref()
            .expect("display")
            .baseline_demand()
            .is_none(),
        "the committed batch satisfies demand"
    );
    driver.on_native_service(Some(&mut stub));
    assert_eq!(calls.get(), 1);
}

#[test]
fn baseline_schedule_skips_while_disabled() {
    let (mut coordinator, frame, _) = demanded_frame();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.display.as_mut().expect("display").offer(frame);
    driver.display.as_mut().expect("display").tick();
    let (inner, _) = crate::inventory_capture::tests::cgroup_runtime_lane();
    let (mut stub, calls, _) = baseline_stub(inner, false);
    driver.on_native_service(Some(&mut stub));
    assert_eq!(calls.get(), 0, "disabled schedules nothing");
}

#[test]
fn baseline_schedule_skips_without_capture() {
    let (mut coordinator, frame, _) = demanded_frame();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    assert!(driver.enable_run_promotion(CaptureId::new(7)));
    offer_and_tick(driver.display.as_mut().expect("display"), frame);
    driver.on_native_service(None);
    assert!(
        driver
            .display
            .as_ref()
            .expect("display")
            .baseline_demand()
            .is_some(),
        "a skipped demand persists for the next tick"
    );
}

#[test]
fn baseline_schedule_skips_cgroup_scope() {
    let (mut coordinator, frame, _) = demanded_frame();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scope = InventoryRunScope::Cgroup;
    assert!(driver.enable_run_promotion(CaptureId::new(7)));
    offer_and_tick(driver.display.as_mut().expect("display"), frame);
    let (inner, _) = crate::inventory_capture::tests::cgroup_runtime_lane();
    let (mut stub, calls, _) = baseline_stub(inner, false);
    driver.on_native_service(Some(&mut stub));
    assert_eq!(calls.get(), 0, "cgroup schedules nothing");
}

#[test]
fn baseline_schedule_skips_headless() {
    let (mut coordinator, _, _) = demanded_frame();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.display = None;
    let (inner, _) = crate::inventory_capture::tests::cgroup_runtime_lane();
    let (mut stub, calls, _) = baseline_stub(inner, false);
    driver.on_native_service(Some(&mut stub));
    assert_eq!(calls.get(), 0, "headless schedules nothing");
}

#[test]
fn baseline_schedule_skips_unknown_custody() {
    let (other, frame, _) = demanded_frame();
    drop(other);
    let mut fresh = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut fresh, headless.display);
    assert!(driver.enable_run_promotion(CaptureId::new(7)));
    offer_and_tick(driver.display.as_mut().expect("display"), frame);
    let (inner, _) = crate::inventory_capture::tests::cgroup_runtime_lane();
    let (mut stub, calls, _) = baseline_stub(inner, false);
    driver.on_native_service(Some(&mut stub));
    assert_eq!(calls.get(), 0, "missing custody acquires nothing");
    assert!(
        driver
            .display
            .as_ref()
            .expect("display")
            .baseline_demand()
            .is_some(),
        "a skipped demand persists for the next tick"
    );
}

#[test]
fn baseline_schedule_failure_retries_on_new_frame_only() {
    let (mut coordinator, frame, _) = demanded_frame();
    let second = Presentation::capture(
        &coordinator,
        "pid",
        crate::attach::monotonic_ns().expect("monotonic clock"),
        crate::attach::monotonic_ns().expect("monotonic clock"),
        2,
    );
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    assert!(driver.enable_run_promotion(CaptureId::new(7)));
    offer_and_tick(driver.display.as_mut().expect("display"), frame);
    let (inner, _) = crate::inventory_capture::tests::cgroup_runtime_lane();
    let (mut stub, calls, _) = baseline_stub(inner, true);
    driver.on_native_service(Some(&mut stub));
    assert_eq!(calls.get(), 1, "the first attempt runs");
    assert!(
        driver
            .display
            .as_ref()
            .expect("display")
            .baseline_demand()
            .is_none(),
        "a failed attempt stays quiet for its frame"
    );
    driver.on_native_service(Some(&mut stub));
    assert_eq!(calls.get(), 1, "no retry for the same frame");
    offer_and_tick(driver.display.as_mut().expect("display"), second);
    driver.on_native_service(Some(&mut stub));
    assert_eq!(calls.get(), 2, "a new frame retries");
}

#[test]
fn take_refuses_unloaded_provider_and_records_gap() {
    // The scripted pair names module 5, which a fresh coordinator
    // never saw: the resolver reports the provider axis, not a
    // blanket manifest refusal.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    queue_request(driver.display.as_mut().expect("display"));
    driver.on_tick();
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Refused(PromotionRefusal::ProviderUnloaded),
        "takes refuse honestly behind the resolver seam"
    );
    assert!(
        gaps(&mut driver)
            .iter()
            .any(|(subject, reason)| subject == "selected promotion refused"
                && reason == PromotionRefusal::ProviderUnloaded.label()),
        "terminal refusal records a gap: {:?}",
        gaps(&mut driver)
    );
    assert!(driver.lifecycle.is_idle());
    assert!(driver.pending_install.is_none());
}

#[test]
fn take_refuses_without_manifest_permission_and_records_gap() {
    // Module 5 is live with a physical key, but no manifest was
    // ever retained: no permission covers the pair, and no worker
    // starts.
    use crate::discovery::caller_registry::ModuleKey;
    let mut coordinator = coordinator();
    for ino in 100..106 {
        coordinator.registry_mut().scripted_module_edge(
            ModuleKey::physical(8, 1, ino, Some(format!("sha-{ino}")), "/lib/x.so"),
            CallerId(3),
        );
    }
    assert!(
        coordinator.registry().module(ModuleId(5)).is_some(),
        "the scripted provider exists for the permission lookup"
    );
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    queue_request(driver.display.as_mut().expect("display"));
    driver.on_tick();
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Refused(PromotionRefusal::ManifestUnavailable),
        "an uncovered pair refuses on the permission axis"
    );
    assert!(
        gaps(&mut driver)
            .iter()
            .any(|(subject, reason)| subject == "selected promotion refused"
                && reason == PromotionRefusal::ManifestUnavailable.label()),
        "terminal refusal records a gap: {:?}",
        gaps(&mut driver)
    );
    assert!(driver.lifecycle.is_idle());
    assert!(driver.pending_install.is_none());
}

#[test]
fn take_refuses_when_parent_scope_is_cgroup() {
    // Selected cgroup preparation is unqualified: the resolver
    // fails closed before loading any BPF, and names the live
    // scope unsupported instead of misreporting it ended.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scope = InventoryRunScope::Cgroup;
    queue_request(driver.display.as_mut().expect("display"));
    driver.on_tick();
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Refused(PromotionRefusal::ScopeUnsupported),
        "an unqualified parent scope refuses"
    );
    assert!(driver.lifecycle.is_idle());
    assert!(driver.pending_install.is_none());
}

#[test]
fn take_refuses_when_run_deadline_passed() {
    // Starting BPF preparation for a dead run can never install:
    // the resolver refuses instead of wasting the load.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.deadline = Some(Instant::now() - Duration::from_secs(1));
    queue_request(driver.display.as_mut().expect("display"));
    driver.on_tick();
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Refused(PromotionRefusal::ScopeEnded),
        "an expired run refuses new preparation"
    );
    assert!(driver.lifecycle.is_idle());
    assert!(driver.pending_install.is_none());
}

#[test]
fn service_status_applies_to_display_and_gaps() {
    use crate::attach::selected_detailed::SelectedPreparationFailure;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    queue_request(driver.display.as_mut().expect("display"));
    let request = driver
        .display
        .as_mut()
        .expect("display")
        .take_promotion_request()
        .expect("mailbox holds it");
    let capacity = driver
        .coordinator
        .reserve_promotion_install()
        .expect("capacity reserves");
    driver
        .lifecycle
        .start(request, capacity, Box::new(StubActivationSource), || {
            PreparationOutcome::Failed(SelectedPreparationFailure::scripted_settled())
        })
        .expect("service starts");
    tick_until_idle(&mut driver);
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Refused(PromotionRefusal::PreparationFailed)
    );
    assert!(
        gaps(&mut driver)
            .iter()
            .any(|(subject, _)| subject == "selected promotion refused"),
        "terminal status records a gap: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn stopping_cancels_service_work_and_confirms_cancelled() {
    use crate::attach::selected_detailed::SelectedPreparationFailure;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    queue_request(driver.display.as_mut().expect("display"));
    let request = driver
        .display
        .as_mut()
        .expect("display")
        .take_promotion_request()
        .expect("mailbox holds it");
    let capacity = driver
        .coordinator
        .reserve_promotion_install()
        .expect("capacity reserves");
    let (release, gate) = std::sync::mpsc::channel::<()>();
    driver
        .lifecycle
        .start(
            request,
            capacity,
            Box::new(StubActivationSource),
            move || {
                gate.recv().expect("test releases the worker");
                PreparationOutcome::Failed(SelectedPreparationFailure::scripted_settled())
            },
        )
        .expect("service starts");
    driver
        .display
        .as_mut()
        .expect("display")
        .cancel_promotion_for_test();
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Stopping
    );
    release.send(()).expect("test releases the worker");
    tick_until_idle(&mut driver);
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Ended(PromotionEnd::Cancelled)
    );
    assert!(
        gaps(&mut driver)
            .iter()
            .any(|(subject, reason)| subject == "selected promotion ended"
                && reason == PromotionEnd::Cancelled.label()),
        "confirmed end records a gap: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn eager_retire_polls_completion_source() {
    use crate::attach::capture::NativeDomainId;
    use crate::inventory_semantics::SemanticBatch;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let domain = NativeDomainId::try_mint().expect("domain mints");
    // A live namespace, quiesced through the real drain path.
    driver
        .coordinator
        .stage_semantic_batch(SemanticBatch::scripted(domain, Vec::new(), 1));
    driver.coordinator.finalize_semantic_batches(None);
    driver.retiring = Some(RetiringDomain::wound_down(domain));
    // Without a minter the namespace holds, never forced.
    driver.on_tick();
    assert_eq!(driver.retiring_domain(), Some(domain));
    driver.completion_source = Some(Box::new(StubCompletionSource(Some(
        SessionNativeCompletion::scripted(domain),
    ))));
    driver.on_tick();
    assert_eq!(driver.retiring_domain(), None, "proven completion retires");
    // The domain stays refused: staging it again is audited.
    driver
        .coordinator
        .stage_semantic_batch(SemanticBatch::scripted(domain, Vec::new(), 2));
    assert!(
        gaps(&mut driver)
            .iter()
            .any(|(subject, _)| subject == "semantic batch refused for an ended domain"),
        "retired domain refuses through the audited path: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn refused_retire_preserves_completion_across_attempts() {
    use crate::attach::capture::NativeDomainId;
    use crate::inventory_semantics::SemanticBatch;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let domain = NativeDomainId::try_mint().expect("domain mints");
    // Pending work holds the first retire attempt; the minter
    // delivers its proof once, so the retry must reuse the
    // retained completion, never a second delivery.
    driver
        .coordinator
        .stage_semantic_batch(SemanticBatch::scripted(domain, Vec::new(), 1));
    driver.retiring = Some(RetiringDomain::wound_down(domain));
    driver.completion_source = Some(Box::new(StubCompletionSource(Some(
        SessionNativeCompletion::scripted(domain),
    ))));
    driver.on_tick();
    assert_eq!(
        driver.retiring_domain(),
        Some(domain),
        "pending work holds retirement"
    );
    // Drain the pending work through the audited path; the empty
    // batch leaves no drop shadow, so the namespace quiesces.
    driver.coordinator.finalize_semantic_batches(None);
    driver.on_tick();
    assert_eq!(
        driver.retiring_domain(),
        None,
        "the retained proof retires once the work drains"
    );
}

#[test]
fn failed_completion_mint_reports_once_and_holds_retirement() {
    use crate::attach::capture::NativeDomainId;
    use crate::inventory_semantics::SemanticBatch;
    // A failed mint must surface its cause without retiring the
    // namespace: one gap, take-once, and the domain still held.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let domain = NativeDomainId::try_mint().expect("domain mints");
    driver
        .coordinator
        .stage_semantic_batch(SemanticBatch::scripted(domain, Vec::new(), 1));
    driver.coordinator.finalize_semantic_batches(None);
    driver.retiring = Some(RetiringDomain::wound_down(domain));
    driver.completion_source = Some(Box::new(FailingCompletionSource {
        failure: Some("detach never joined".to_owned()),
    }));
    driver.on_tick();
    assert_eq!(
        driver.retiring_domain(),
        Some(domain),
        "a failed mint holds the namespace"
    );
    let failures: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "selected promotion completion failed")
        .collect();
    assert_eq!(
        failures.len(),
        1,
        "the first failure reports exactly once: {:?}",
        gaps(&mut driver)
    );
    assert!(
        failures[0].1.contains("detach never joined"),
        "the gap carries the mint cause: {:?}",
        failures[0].1
    );
    // A second tick reports nothing further: take-once, never
    // gap-spam, and the namespace still held.
    driver.on_tick();
    assert_eq!(
        driver.retiring_domain(),
        Some(domain),
        "the namespace still holds after the report"
    );
    assert_eq!(
        gaps(&mut driver)
            .iter()
            .filter(|(subject, _)| subject == "selected promotion completion failed")
            .count(),
        1,
        "no duplicate gap on later ticks"
    );
}

/// A Joint promotion finish waits for the same completion proof as the
/// legacy wind-down, so a failed mint names its cause there too.
#[test]
fn failed_completion_mint_of_a_joint_wind_down_reports_once() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver
        .seat
        .install(joint_lane(WindDownIo::completing(), true));
    let domain = install_promotion_for_wind_down(&mut driver);
    driver.completion_source = Some(Box::new(FailingCompletionSource {
        failure: Some("detach never joined".to_owned()),
    }));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    driver
        .retiring
        .as_mut()
        .expect("retiring")
        .winding
        .as_mut()
        .expect("winding")
        .seat
        .lane_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    for _ in 0..3 {
        driver.on_tick();
    }
    assert_eq!(
        driver.retiring_domain(),
        Some(domain),
        "a failed mint holds the namespace"
    );
    let failures: Vec<String> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "selected promotion completion failed")
        .map(|(_, reason)| reason)
        .collect();
    assert_eq!(
        failures,
        ["detach never joined"],
        "the mint cause is reported exactly once: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn failed_finish_publication_keeps_lane_until_published() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.seat.install(wind_down_lane(WindDownIo::completing()));
    let domain = install_promotion_for_wind_down(&mut driver);
    FAIL_TERMINAL_PUBLICATION.with(|fail| fail.set(true));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        !FAIL_TERMINAL_PUBLICATION.with(|fail| fail.get()),
        "the refusal hit the real terminal commit boundary"
    );
    assert!(
        driver.seat.is_taken(),
        "the validating lane stays until terminal publication completes"
    );
    assert!(
        driver.installed_promotion.is_some(),
        "no end is confirmed before publication"
    );
    assert!(
        driver.seat.staged(),
        "the unpublished Finish stays staged"
    );
    assert_eq!(
        driver.retiring_domain(),
        None,
        "nothing retires before publication"
    );
    // The retry publishes through the kept lane and the wind-down
    // completes: lane released, domain retiring, end confirmed,
    // and no evidence orphaned without its validator.
    driver
        .seat
        .lane_mut()
        .expect("lane")
        .age_staged_for_test(Instant::now() - Duration::from_secs(5));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(driver.seat.is_empty(), "publication releases the lane");
    assert!(driver.installed_promotion.is_none());
    assert_eq!(driver.retiring_domain(), Some(domain));
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Ended(PromotionEnd::Cancelled)
    );
    assert!(
        gaps(&mut driver)
            .iter()
            .all(|(subject, _)| subject != "semantic batch dropped without lane authority"),
        "no evidence orphaned: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn failed_nonempty_finish_with_uncertainty_still_winds_down() {
    // The nonempty-uncertainty twin: after a failed Finish (H0
    // finished), physical uncertainty refuses its cut, ends the
    // domain, and turns the nonempty Finish into a drop shadow.
    // Terminal loss must stay disposable without restoring
    // positives: the wind-down completes and the retire disposes.
    // Fails pre-fix stranded in Stopping with the lane kept.
    use crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.seat.install(wind_down_lane(WindDownIo::nonempty_completing()));
    let domain = install_promotion_for_wind_down(&mut driver);
    FAIL_TERMINAL_PUBLICATION.with(|fail| fail.set(true));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        driver.seat.is_taken() && driver.seat.staged(),
        "the failed Finish stays staged behind its lane"
    );
    assert!(
        driver.seat.lane().expect("lane").is_finished(),
        "H0 finished before the retry"
    );
    // Physical uncertainty arrives before the retry: a bound,
    // proven caller turns tail-uncertain, and the finished H0
    // refuses its cut.
    let caller = CallerId(9);
    let image = ImageIdentity {
        task_cookie: 41,
        exec_id: 42,
    };
    let pin = std::sync::Arc::new(PidPin::test_proc_only(std::process::id()));
    let module = crate::discovery::caller_registry::ModuleKey::physical(
        8,
        1,
        100,
        Some("sha-100".into()),
        "/lib/x.so",
    );
    driver
        .coordinator
        .semantic_bindings_mut()
        .insert_for_test(SemanticCallerBinding::scripted(
            caller, module, domain, image, pin,
        ))
        .expect("uncertain caller binds");
    driver.coordinator.reference_prove_image(domain, image);
    driver.coordinator.reference_mark_tail(caller);
    driver.seat.lane_mut().expect("lane").fail_cut_once();
    driver
        .seat
        .lane_mut()
        .expect("lane")
        .age_staged_for_test(Instant::now() - Duration::from_secs(5));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        driver.seat.is_empty(),
        "terminal loss disposes: the lane releases despite the refused cut"
    );
    assert!(driver.installed_promotion.is_none());
    assert_eq!(driver.retiring_domain(), Some(domain));
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Ended(PromotionEnd::Cancelled)
    );
    let subjects: Vec<String> = gaps(&mut driver)
        .iter()
        .map(|(subject, _)| subject.clone())
        .collect();
    assert!(
        subjects
            .iter()
            .any(|subject| subject == "semantic authority ended for domain"),
        "the failed cut ends the domain loudly: {subjects:?}"
    );
    assert!(
        subjects
            .iter()
            .any(|subject| subject == "semantic batch refused for an ended domain"),
        "the nonempty Finish refuses through the audited path: {subjects:?}"
    );
    // The retire disposes the refused shadow without restoring
    // positives: the proof retires, and the domain still refuses.
    driver.completion_source = Some(Box::new(StubCompletionSource(Some(
        SessionNativeCompletion::scripted(domain),
    ))));
    driver.on_tick();
    assert_eq!(
        driver.retiring_domain(),
        None,
        "the refused shadow retires instead of stranding"
    );
    driver
        .coordinator
        .stage_semantic_batch(crate::inventory_semantics::SemanticBatch::scripted(
            domain,
            Vec::new(),
            3,
        ));
    assert!(
        gaps(&mut driver)
            .iter()
            .any(|(subject, _)| subject == "semantic batch refused for an ended domain"),
        "no positive authority returns: {subjects:?}"
    );
}

#[test]
fn refused_finish_terminates_open_operations_before_shadow_disposal() {
    // The open-operation twin of the nonempty-uncertainty flow: an
    // admitted instance holds an open operation when its Finish
    // fails and the cut refuses the domain. Refusing future
    // positives must not strand existing claims: the refused
    // Finish still publishes its Stopped negative, ending the
    // open operation unknown before the shadow/namespace dispose.
    // Fails pre-fix with the namespace disposed while claims stay
    // clean.
    use crate::discovery::caller_registry::instance_input::{
        InstanceLifecycle, InstanceReason, call as instance_call, key as instance_key,
        position as instance_position, registration as instance_registration,
    };
    use crate::discovery::caller_registry::{AdmissionState, ModuleInfo, ModuleKey};
    use crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding;
    use crate::discovery::instances::InstanceId;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.seat.install(wind_down_lane(WindDownIo::nonempty_completing()));
    let domain = install_promotion_for_wind_down(&mut driver);
    // Admit one instance with an open operation before the
    // terminal sequence: mapping, binding, registration, then a
    // current Init call.
    let caller = CallerId(9);
    let image = ImageIdentity {
        task_cookie: 41,
        exec_id: 42,
    };
    let pid = std::process::id();
    let module = ModuleKey::physical(8, 1, 100, Some("sha-100".into()), "/lib/x.so");
    driver.coordinator.registry_mut().note_mapping(
        caller,
        pid,
        ModuleInfo {
            path: "/lib/x.so".into(),
            key: module.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("twin".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(1),
            admission_reasons: Vec::new(),
        },
        60,
    );
    driver.coordinator.registry_mut().publish();
    let pin = std::sync::Arc::new(PidPin::test_proc_only(pid));
    driver
        .coordinator
        .semantic_bindings_mut()
        .insert_for_test(SemanticCallerBinding::scripted(
            caller,
            module.clone(),
            domain,
            image,
            pin,
        ))
        .expect("open-operation caller binds");
    let key = instance_key(domain, image, InstanceId::from_raw(1), module);
    driver
        .coordinator
        .registry_mut()
        .note_instance(instance_registration(key.clone(), caller, 100, None));
    driver.coordinator.registry_mut().publish();
    let facts = crate::semantics_edge::SemanticCall {
        function: "C_SignInit".into(),
        session: 7,
        mechanism: 0x000d,
        capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
            | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
        ts_ns: 110,
        ..Default::default()
    };
    driver
        .coordinator
        .registry_mut()
        .observe_instance_semantic(instance_call(
            key,
            caller,
            instance_position(domain, 1),
            facts,
            None,
        ));
    driver.coordinator.registry_mut().publish();
    let (lossy, started, completed, unknown, state) = {
        let registry = driver.coordinator.registry();
        let edge = registry
            .instance_semantic_edges()
            .next()
            .expect("one admitted edge");
        let semantics = edge.semantics.as_ref().expect("open operation reduces");
        (
            edge.lossy,
            semantics.started(),
            semantics.completed(),
            semantics.unknown(),
            registry.instances().next().expect("one instance").state,
        )
    };
    assert!(
        !lossy && started == 1 && completed == 0 && unknown == 0,
        "the operation opens clean: lossy={lossy} started={started} completed={completed} unknown={unknown}"
    );
    assert_eq!(state, InstanceLifecycle::Observed);
    // The terminal sequence: the Finish fails, then physical
    // uncertainty refuses its cut and ends the domain.
    FAIL_TERMINAL_PUBLICATION.with(|fail| fail.set(true));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        driver.seat.is_taken() && driver.seat.staged(),
        "the failed Finish stays staged behind its lane"
    );
    driver.coordinator.reference_prove_image(domain, image);
    driver.coordinator.reference_mark_tail(caller);
    driver.seat.lane_mut().expect("lane").fail_cut_once();
    driver
        .seat
        .lane_mut()
        .expect("lane")
        .age_staged_for_test(Instant::now() - Duration::from_secs(5));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        driver.seat.is_empty(),
        "terminal loss disposes: the lane releases despite the refused cut"
    );
    // The refused Stopped still terminates existing claims: the
    // open operation ends unknown while the namespace still stands.
    // This state check runs BEFORE gaps(): that helper publishes
    // staged mutations, so the twin must observe the production
    // publication order — never perform the publication whose
    // ordering it verifies.
    let (lossy, stopped, started, completed, unknown, state) = {
        let registry = driver.coordinator.registry();
        let edge = registry
            .instance_semantic_edges()
            .next()
            .expect("one admitted edge");
        let semantics = edge.semantics.as_ref().expect("reduced operation stands");
        (
            edge.lossy,
            edge.reasons.contains(&InstanceReason::CaptureStopped),
            semantics.started(),
            semantics.completed(),
            semantics.unknown(),
            registry.instances().next().expect("one instance").state,
        )
    };
    assert!(
        lossy && stopped,
        "the refused Finish publishes its Stopped negative: lossy={lossy} stopped={stopped}"
    );
    assert!(
        started == 1 && completed == 0 && unknown == 1,
        "the open operation ends unknown, never silently completed: started={started} completed={completed} unknown={unknown}"
    );
    assert_eq!(
        state,
        InstanceLifecycle::Uncertain,
        "the claim is unknown before its namespace disposes"
    );
    let subjects: Vec<String> = gaps(&mut driver)
        .iter()
        .map(|(subject, _)| subject.clone())
        .collect();
    assert!(
        subjects
            .iter()
            .any(|subject| subject == "semantic batch refused for an ended domain"),
        "the nonempty Finish refuses through the audited path: {subjects:?}"
    );
    // The retire then disposes the refused shadow without
    // restoring positives — over claims already unknown.
    driver.completion_source = Some(Box::new(StubCompletionSource(Some(
        SessionNativeCompletion::scripted(domain),
    ))));
    driver.on_tick();
    assert_eq!(
        driver.retiring_domain(),
        None,
        "the refused shadow retires instead of stranding"
    );
    let (lossy, unknown, state) = {
        let registry = driver.coordinator.registry();
        let edge = registry
            .instance_semantic_edges()
            .next()
            .expect("one admitted edge");
        (
            edge.lossy,
            edge.semantics
                .as_ref()
                .expect("reduced operation stands")
                .unknown(),
            registry.instances().next().expect("one instance").state,
        )
    };
    assert!(
        lossy && unknown == 1 && state == InstanceLifecycle::Uncertain,
        "disposal never revives terminated claims: lossy={lossy} unknown={unknown} state={}",
        state.label()
    );
}

#[test]
fn reclaim_without_handoff_records_no_take() {
    // The reclaim spy sits after the take: a stop with no held
    // handoff records nothing (mutant B — reclaim does nothing —
    // must be indistinguishable from this only when no handoff
    // exists; with one, the take must record).
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    assert!(driver.pending_install.is_none(), "no handoff held");
    driver.on_stop_requested();
    assert_eq!(
        driver.reclaim_calls,
        Vec::<PromotionEnd>::new(),
        "no handoff means no take recorded"
    );
}

#[test]
fn wind_down_io_threads_spy_records_the_polling_thread() {
    // The OQ-2 "same worker thread" check is only as good as
    // its spy: poll a gated cleanup twice on a worker thread
    // (the I/O is built inside, so nothing !Send crosses) and
    // prove the recorded ids are the worker's, not the test
    // thread's.
    use crate::inventory_semantics::LaneTestIo;
    let test_thread = std::thread::current().id();
    let (recorded, worker) = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let (mut io, _gate) = WindDownIo::gated();
                let mut sink = std::io::sink();
                for _ in 0..2 {
                    let _ = io.poll_terminal_detach(&mut sink);
                }
                (io.threads.borrow().clone(), std::thread::current().id())
            })
            .join()
            .expect("the worker polls twice")
    });
    assert_ne!(worker, test_thread, "the worker is not the test thread");
    assert_eq!(
        recorded,
        vec![worker, worker],
        "the spy records the polling thread"
    );
}
