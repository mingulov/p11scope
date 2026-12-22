/// The shed-edge verdict over one edge's published state (pure, so the
/// unprivileged twins pin it).
fn check_shed_edge(
    shed: &ShedEdge,
    lossy: bool,
    reasons: &BTreeSet<crate::discovery::caller_registry::instance_input::InstanceReason>,
    api_returns: Option<u64>,
    historical_only: u64,
    saturated: bool,
) -> Result<()> {
    use crate::discovery::caller_registry::instance_input::InstanceReason;
    let mut disclosed = BTreeSet::from([InstanceReason::SemanticLoss]);
    if shed.api_returns.is_none() {
        disclosed.insert(InstanceReason::NoCalls);
    }
    ensure!(
        lossy && *reasons == disclosed,
        "shed edge {:?}/{:?} must carry exactly the shed disclosure {disclosed:?}: \
         lossy={lossy} reasons={reasons:?}",
        shed.caller,
        shed.module
    );
    ensure!(
        api_returns == shed.api_returns && historical_only == 0 && !saturated,
        "shed edge {:?}/{:?} keeps its checkpoint count {:?}: api={api_returns:?} \
         historical_only={historical_only} saturated={saturated}",
        shed.caller,
        shed.module,
        shed.api_returns
    );
    Ok(())
}

/// The quiet-path loss twins with disclosed exemptions. Anything else
/// loss-ish still fails.
fn assert_quiet_twins_except(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    tag: &str,
    exempt: &[QuietExemption<'_>],
) -> Result<()> {
    assert_quiet_twins_except_stopped(coordinator, tag, exempt, &[], &[])
}

/// Calls `pid` made before its exec belong to the caller that exec ended: a
/// row that names them names that caller, never the later program.
fn ensure_moved_calls_name_the_first_caller(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    pid: u32,
) -> Result<()> {
    let first = coordinator
        .adapter()
        .records()
        .find(|record| record.pid == pid && record.incarnation == 0)
        .map(|record| record.id);
    let gaps = coordinator.registry().gaps();
    let rows: Vec<_> = gaps
        .iter()
        .filter(|gap| {
            gap.pid == Some(pid) && gap.subject == "caller image moved before demand admission"
        })
        .collect();
    eprintln!("JOINT_R16 moved rows={} first={first:?}", rows.len());
    for gap in rows {
        ensure!(
            first.is_some() && gap.caller == first,
            "calls before the exec carry their caller {first:?}: {:?} {}",
            gap.caller,
            gap.reason
        );
    }
    Ok(())
}

/// [`assert_quiet_twins_except`] plus edges whose lane the cell stopped on
/// purpose ([`StoppedEdge`]) and edges whose calls shed through a
/// disclosed fault-era shed the cell proved exact ([`ShedEdge`]): each
/// must exist and pass its strict verdict instead of the loss twins;
/// every other edge keeps the loss twins unchanged.
fn assert_quiet_twins_except_stopped(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    tag: &str,
    exempt: &[QuietExemption<'_>],
    stopped: &[StoppedEdge],
    shed: &[ShedEdge],
) -> Result<()> {
    for exemption in exempt {
        let count = count_disclosed_gaps(
            coordinator,
            exemption.subject,
            exemption.reason,
            exemption.caller,
        );
        let within_max = exemption.max.is_none_or(|max| count <= max);
        ensure!(
            count >= exemption.min && within_max,
            "{tag}: disclosed {:?}/{:?} gaps for {:?}: {count} (expected >={} {})",
            exemption.subject,
            exemption.reason,
            exemption.caller,
            exemption.min,
            exemption
                .max
                .map_or("".to_string(), |max| format!("and <={max}")),
        );
    }
    for (index, gap) in coordinator.registry().gaps().iter().enumerate() {
        let excused = exempt.iter().any(|exemption| {
            gap.subject == exemption.subject
                && gap.reason == exemption.reason
                && gap.caller == exemption.caller
        });
        if excused {
            continue;
        }
        ensure!(
            gap.caller.is_some()
                || !crate::discovery::engine::inventory_coordinator::LOST_CALL_SUBJECTS
                    .contains(&gap.subject.as_str()),
            "{tag}: calls without a process: {}: {} (pid={:?} module={:?})",
            gap.subject,
            gap.reason,
            gap.pid,
            gap.module,
        );
        let subject = gap.subject.to_lowercase();
        let reason = gap.reason.to_lowercase();
        // Gap labels judge loss; a bare file-path subject (an absolute
        // path, such as a hint gap's `.so` under TMPDIR) is not a
        // label, so a temp dir containing "loss" must not fail a
        // quiet cell. Labels with an embedded path still count, and
        // the reason check applies to every gap.
        let subject_is_path = gap.subject.starts_with('/');
        let subject_quiet = subject_is_path
            || (!subject.contains("loss")
                && !subject.contains("lost")
                && !subject.contains("refused")
                && !subject.contains("shed")
                && !subject.contains("unsettled"));
        ensure!(
            subject_quiet && !reason.contains("loss"),
            "{tag}: unexpected gap {}: {} (caller={:?} pid={:?} module={:?} repeats={:?})",
            gap.subject,
            gap.reason,
            gap.caller,
            gap.pid,
            gap.module,
            coordinator.registry().gap_repeats().get(index),
        );
    }
    for edge in stopped {
        ensure!(
            coordinator
                .registry()
                .instance_semantic_edges()
                .any(|record| record.caller == edge.caller && record.module == edge.module),
            "{tag}: the stopped edge {:?}/{:?} is missing",
            edge.caller,
            edge.module
        );
    }
    for edge in shed {
        ensure!(
            coordinator
                .registry()
                .instance_semantic_edges()
                .any(|record| record.caller == edge.caller && record.module == edge.module),
            "{tag}: the shed edge {:?}/{:?} is missing",
            edge.caller,
            edge.module
        );
    }
    for record in coordinator.registry().instance_semantic_edges() {
        if let Some(edge) = stopped
            .iter()
            .find(|edge| edge.caller == record.caller && edge.module == record.module)
        {
            check_stopped_edge(
                edge,
                record.lossy,
                &record.reasons,
                record.api_returns,
                record.historical_only_returns,
                record.saturated,
            )
            .with_context(|| format!("{tag}: stopped edge"))?;
            continue;
        }
        if let Some(edge) = shed
            .iter()
            .find(|edge| edge.caller == record.caller && edge.module == record.module)
        {
            check_shed_edge(
                edge,
                record.lossy,
                &record.reasons,
                record.api_returns,
                record.historical_only_returns,
                record.saturated,
            )
            .with_context(|| format!("{tag}: shed edge"))?;
            continue;
        }
        ensure!(
            !record.lossy,
            "{tag}: edge {:?}/{:?} is lossy: reasons={:?} api={:?} historical_only={} saturated={}",
            record.caller,
            record.module,
            record.reasons,
            record.api_returns,
            record.historical_only_returns,
            record.saturated
        );
        for reason in &record.reasons {
            let text = format!("{reason:?}");
            ensure!(
                ![
                    "SemanticLoss",
                    "OutOfOrderReturn",
                    "AuthorityExhausted",
                    "InstanceCapacity",
                    "SemanticStateCapacity",
                    "NegativeStateCapacity",
                    "SemanticResourceCapacity",
                    "BeforeSemanticBoundary",
                    "CountOnly",
                    "Unauthorized",
                    "AmbiguousDescriptor",
                    "CallerUnbound",
                    "InstanceUnproven",
                    "ProviderInstanceUnproven",
                ]
                .contains(&text.as_str()),
                "{tag}: edge {:?}/{:?} carries {text}",
                record.caller,
                record.module
            );
        }
    }
    let (takes, pending) = coordinator.reference_h3_audit_state();
    ensure!(!pending, "{tag}: H3 pending after publication");
    eprintln!("JOINT_R16 {tag} h3_takes={takes}");
    Ok(())
}

/// Failure-path diagnosis for an exactness mismatch: the caller's full
/// edge record (or its absence), the binding/mapping state, every
/// registry gap, the per-function ledger with each function's
/// semantic/count-only verdict, and the lane counters. The cell prints
/// these lines before bailing so the root log shows where missing
/// calls went.
fn exactness_diagnosis(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    pid: u32,
    module_substr: &str,
    per_function: &BTreeMap<String, u64>,
) -> Vec<String> {
    let mut lines = Vec::new();
    let caller = coordinator.adapter().live_id(pid);
    lines.push(format!(
        "pid={pid} caller={caller:?} module~{module_substr:?}"
    ));
    match caller {
        Some(id) => {
            lines.push(format!(
                "bound={} mapped={}",
                coordinator.semantic_bindings().get(id).is_some(),
                u8::from(has_mapped_edge(coordinator, pid)),
            ));
            let mut found = false;
            for record in coordinator.registry().instance_semantic_edges() {
                if record.caller != id {
                    continue;
                }
                let path = coordinator
                    .registry()
                    .module(record.module)
                    .map(|module| module.paths.iter().next().cloned().unwrap_or_default())
                    .unwrap_or_default();
                if !path.contains(module_substr) {
                    continue;
                }
                found = true;
                let reasons: Vec<&str> =
                    record.reasons.iter().map(|reason| reason.label()).collect();
                lines.push(format!(
                    "edge api_returns={:?} historical_only={} saturated={} lossy={} \
                     reasons={reasons:?} started={:?} completed={:?} orphans={:?} \
                     joint={} reduced={}",
                    record.api_returns,
                    record.historical_only_returns,
                    record.saturated,
                    record.lossy,
                    record.semantics.as_ref().map(|edge| edge.started()),
                    record.semantics.as_ref().map(|edge| edge.completed()),
                    record.semantics.as_ref().map(|edge| edge.orphans()),
                    record.feed.mode() == crate::semantics_key_use::FeedMode::Joint,
                    record.feed.reduced(),
                ));
            }
            if !found {
                lines.push("no semantic edge for this caller/module".to_string());
            }
        }
        None => lines.push("caller never admitted".to_string()),
    }
    let registry = coordinator.registry();
    for (gap, repeats) in registry.gaps().iter().zip(registry.gap_repeats().iter()) {
        lines.push(format!(
            "gap subject={:?} reason={:?} caller={:?} module={:?} repeats={repeats}",
            gap.subject, gap.reason, gap.caller, gap.module
        ));
    }
    let mut ledger: Vec<(&String, &u64)> = per_function.iter().collect();
    ledger.sort();
    for (function, entered) in ledger {
        let verdict = match crate::kinds::descriptor(function) {
            Some(descriptor) if descriptor != p11scope_ebpf_common::SlotSemantics::COUNT_ONLY => {
                "semantic"
            }
            Some(_) => "count-only",
            None => "unknown",
        };
        lines.push(format!("ledger fn={function} entered={entered} {verdict}"));
    }
    let (takes, pending) = coordinator.reference_h3_audit_state();
    lines.push(format!(
        "h3 takes={takes} pending={pending} feeds={} receipts={}",
        coordinator.registry().joint_feeds(),
        coordinator
            .registry()
            .pending_joint_receipts_for_test()
            .len(),
    ));
    lines
}

/// A ClassicDriver seating the Joint lane, for the production finish
/// path (mirrors the live joint-finish cell's driver over System scope).
fn joint_finish_driver<'a>(
    coordinator: &'a mut InventoryCoordinator<OsProcessSource>,
    lane: crate::inventory_semantics::AttestedSemanticLane,
) -> ClassicDriver<'a> {
    ClassicDriver {
        coordinator,
        inventory_scope: Some(InventoryScope::System),
        scope: InspectScope::System.into(),
        seal_scope: Scope::System,
        cgroup: None,
        max_scan_pids: None,
        guard: UnavailableImageGuard,
        deadline: None,
        attach_backend: crate::attach::BackendSelection::Auto,
        display: None,
        semantic: Some(lane),
        scan_seal_pending: false,
        scan_seal_settle: super::ScanSealSettle::default(),
        semantic_staged: false,
        seated_summary: None,
        second_signal: None,
        lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
        completion_source: None,
        pending_install: None,
        installed_promotion: None,
        retiring: None,
        identity: None,
        joint_finish: JointFinishDriver::NotBegun,
        stop_requested: false,
        prearm_stop_probe: None,
        prearm_probe_stop: None,
        joint_first_error: None,
        suspended: false,
        joint_commit_pending: false,
        joint_tick_refusal: None,
        joint_commit_retries: 0,
        #[cfg(test)]
        terminal_seq_calls: 0,
        #[cfg(test)]
        reclaim_calls: Vec::new(),
        #[cfg(test)]
        joint_begin_calls: 0,
        #[cfg(test)]
        joint_step_calls: 0,
        #[cfg(test)]
        joint_commit_polls: 0,
        #[cfg(test)]
        take_promotion_work_calls: 0,
        #[cfg(test)]
        drive_pending_install_calls: 0,
        #[cfg(test)]
        service_caller_metadata_calls: 0,
        #[cfg(test)]
        commit_calls: 0,
    }
}
