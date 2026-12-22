
/// Joint publish pin, birth case: on a fresh registry (published 0,
/// facts 1) the first single completion lands at receipt 2, not
/// base + 1. The per-transaction pin must accept exactly that shape.
/// Killing test for the birth arm (fails without it). Root BPF lane,
/// serial.
#[test]
#[ignore = "privileged: joint publish pin tolerates the birth jump"]
fn privileged_joint_publish_pin_tolerates_birth() -> Result<()> {
    let workload = JointWorkload::build()?;
    let mut coordinator =
        system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "birth-pin-soft.dr37.json",
    )?;
    let manifest_held = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "birth-pin-held.dr37.json",
    )?;
    let mut lane = start_joint_lane(&mut coordinator, vec![manifest_soft, manifest_held])?;
    service_to_published(&mut lane, &mut coordinator, false, "birth-pin")?;
    Ok(())
}

/// Joint init latches the lane's journal linkage from its drain
/// producers before any traffic or birth: a linked lane reads
/// `bootstrap_unavailable` at first publication and stages no gap;
/// an unlinked lane reads `journal_unavailable` plus the one O0
/// `joint_journal_unavailable` lane disclosure (O6-2 §6). Root BPF
/// lane, serial.
#[test]
#[ignore = "privileged: joint init latches producer linkage before traffic"]
fn privileged_joint_init_latches_producer_linkage() -> Result<()> {
    use anyhow::Context as _;
    let workload = JointWorkload::build()?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "keyops-latch-soft.dr37.json",
    )?;
    let manifest_held = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "keyops-latch-held.dr37.json",
    )?;
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        let mut coordinator =
            system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
        refuse_linked_without_journal(
            &mut coordinator,
            vec![manifest_soft.clone(), manifest_held.clone()],
            "KEY_OPS_LATCH",
        )?;
    } else {
        let mut coordinator =
            system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
        // Linked attach without init (mirrors
        // `start_joint_lane_with_journal` up to the init call), so the
        // twin can model the production unlatched default first: test
        // registries default latched, which would prove nothing.
        coordinator.set_semantic_manifests(vec![manifest_soft.clone(), manifest_held.clone()]);
        let attach_subset = coordinator
            .prepare_semantic_subset()
            .subset
            .context("the attach subset prepares")?;
        let convert_subset = coordinator
            .prepare_semantic_subset()
            .subset
            .context("the conversion subset prepares")?;
        let scope = Scope::System;
        let spec = crate::attach::journal::JournalSpec { key_sizes: false };
        let mut lane = crate::inventory_semantics::AttestedSemanticLane::start_live(
            attach_subset,
            convert_subset,
            &scope,
            crate::attach::BackendSelection::Auto,
            Some(&spec),
        )
        .map_err(|refusal| anyhow::anyhow!("linked live lane attaches: {refusal}"))?;
        ensure!(lane.is_live(), "the lane owns its live session");
        coordinator.registry_mut().note_journal_linked(false);
        lane.initialize_joint(&mut coordinator)
            .map_err(|refusal| anyhow::anyhow!("the joint machine initializes: {refusal}"))?;
        ensure!(lane.has_joint_machine(), "the machine initializes live");
        let registry = coordinator.registry();
        ensure!(
            registry.journal_linked(),
            "init latches the linked lane before any traffic"
        );
        let observations = registry.joint_observations(registry.published_revision());
        ensure!(
            observations.reason == "bootstrap_unavailable",
            "a linked lane reads bootstrap at first publication: {}",
            observations.reason
        );
        assert_init_stages_no_birth_gap(registry, "linked");
        eprintln!("KEY_OPS_LATCH linked latch=true reason=bootstrap_unavailable");
        drop(lane);
    }
    let mut coordinator =
        system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
    let lane = start_joint_lane(&mut coordinator, vec![manifest_soft, manifest_held])?;
    let registry = coordinator.registry();
    ensure!(
        !registry.journal_linked(),
        "init leaves the unlinked lane unlatched"
    );
    let observations = registry.joint_observations(registry.published_revision());
    ensure!(
        observations.reason == "journal_unavailable",
        "an unlinked lane reads journal_unavailable: {}",
        observations.reason
    );
    assert_init_stages_unlinked_disclosure(registry);
    eprintln!("KEY_OPS_LATCH unlinked latch=false reason=journal_unavailable");
    drop(lane);
    Ok(())
}

/// The unlinked init stages exactly the one lane disclosure: the
/// O0 `joint_journal_unavailable` row, and no per-birth gap.
fn assert_init_stages_unlinked_disclosure(
    registry: &crate::discovery::caller_registry::CallerRegistry,
) {
    let staged = registry.staged_scope_gaps_for_test();
    assert!(
        !staged
            .iter()
            .any(|(subject, _)| subject == "Joint birth unavailable; retained S1"),
        "unlinked: init stages no retained-S1 gap"
    );
    assert_eq!(
        staged
            .iter()
            .filter(|(_, reason)| reason == "joint_journal_unavailable")
            .count(),
        1,
        "unlinked: init stages exactly one lane disclosure: {staged:?}"
    );
}

/// The linked init latch stages no gap: it only arms the label the
/// first birth disclosure will carry.
fn assert_init_stages_no_birth_gap(
    registry: &crate::discovery::caller_registry::CallerRegistry,
    which: &str,
) {
    let staged = registry.staged_scope_gaps_for_test();
    assert!(
        !staged
            .iter()
            .any(|(subject, _)| subject == "Joint birth unavailable; retained S1"),
        "{which}: init stages no retained-S1 gap"
    );
    assert!(
        !staged
            .iter()
            .any(|(_, reason)| reason == "joint_journal_unavailable"),
        "{which}: init stages no unlinked gap"
    );
}

/// The run's `--provider-info` flag threads through the real open
/// path into program loads: with the flag off the opened lane
/// verified exactly the 12 usage programs; with it on, all 15.
/// Any hardcoding or dropped forwarding between the coordinator
/// read and the verifier fails one arm. (P0 carries no INFO
/// programs, so both arms pin 12 there.)
#[cfg(not(feature = "stub-object-attributes"))]
#[test]
#[ignore = "root-owned live BPF lane; provider-info flag threads through the real open path"]
fn privileged_open_native_lane_threads_provider_info_to_program_loads() -> Result<()> {
    for (requested, expected) in [(false, 12), (true, 15)] {
        let mut coordinator = InventoryCoordinator::new(
            Scope::System,
            HookRegistry::builtin(),
            Vec::new(),
            vec![],
            OsProcessSource,
            RegistryLimits::default_limits(),
        )?;
        coordinator.set_provider_info_requested(requested);
        let lane = open_native_lane(
            CaptureMode::Native,
            crate::attach::BackendSelection::Auto,
            Scope::System,
            &mut coordinator,
        )?
        .context("the native lane opens")?;
        let count = lane
            .capture_for_test()
            .loaded_program_count_for_test()
            .context("the lane holds a prepared capture")?;
        ensure!(
            count == expected,
            "requested={requested}: verified {count} programs, want {expected}"
        );
        drop(lane);
    }
    Ok(())
}
