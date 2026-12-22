//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
//!
//! `--module-only` discovery: pin exactly the operator-listed provider
//! files through the pre-arm worker and build the initial plan with no
//! process enumeration, sweep, selection or deep scan. File uprobes on
//! the pinned inodes fire for any later mapper (kernel-enforced scope),
//! so processes born after startup that load a listed file are covered
//! without scanning. Also holds the shared `discover_plan` tail and the
//! trusted-reservation count the pin-only path reuses.

use super::*;

/// Count the trusted reservation rows: the full trusted-object total
/// across every manifest plus pin-list paths, with no 512 clamp (several
/// manifests are allowed, so the total can exceed it). Parse-only — no
/// opens, no retained state. Unparseable manifests contribute nothing
/// here; the pin path reports them through its own errors and gaps.
pub(crate) fn count_trusted_reservation_rows(
    manifests: &[PathBuf],
    pin_modules: &[PathBuf],
) -> usize {
    let mut total = pin_modules.len();
    for path in manifests {
        if let Ok(manifest) = read_manifest_file(path) {
            total = total.saturating_add(manifest.objects.len());
        }
    }
    total
}

impl Engine {
    /// Module-only mode is active exactly when the operator listed
    /// provider files: the stored list is the mode, never a stale flag.
    pub(crate) fn module_only_active(&self) -> bool {
        !self.inputs.module_only.is_empty()
    }
}

/// The named cause filed for a listed provider whose pre-attach
/// coverage module-only capture cannot prove. Carried in
/// `discovery.modules_skipped`, it forces `PARTIAL` until an
/// R2-D1-6 ordering proof or pause-gate proof covers the module.
pub(crate) const MODULE_ONLY_UNPROVEN_REASON: &str = "module-only capture: pre-attach coverage of this listed provider is unproven (no witness-ordering or pause-gate proof); calls before its probes attached may be missed";

/// `uncorroborated_count` with the module-only carve: pure-prearm
/// modules (`source == "prearm"` exactly) never count, because no scan
/// ran to corroborate them by design. Every other uncorroborated
/// source, plus identity mismatches and manifest fallbacks, still
/// counts exactly as the ordinary counter does.
pub(super) fn uncorroborated_count_module_only(
    plan: &plan::AttachPlan,
    identity_mismatches: usize,
    manifest_fallbacks: usize,
) -> u64 {
    let counted = plan
        .modules
        .iter()
        .filter(|module| {
            (module.source.contains("manifest") || module.source.contains("prearm"))
                && !module.corroborated
                && module.source != "prearm"
        })
        .count();
    (counted + identity_mismatches + manifest_fallbacks) as u64
}

/// Terminal proof-aware gap filing for module-only captures, run after
/// evidence assembly in `finish_prearm_capture`. A pure-prearm module
/// is proven only by a real attach proof: an R2-D1-6 witness ordering
/// proof or a pause-gate proof, both of which assembly publishes as
/// the explicitly empty `unobserved_windows` list. A missing window
/// is never a proof in this mode: no scan ran to establish
/// never-mapped, and a witness that found the file mapped suppresses
/// the base window exactly like a clean one. Anything unproven files
/// one named `modules_skipped` gap and restores the modules' share of
/// the uncorroborated count the rebuild carved wholesale, so unproven
/// pre-attach coverage reads `PARTIAL` under both named causes.
pub(super) fn file_unproven_module_only_gaps(engine: &mut Engine) {
    if !engine.module_only_active() {
        return;
    }
    // Collect first: the filing mutates `discovery`/`plan` below.
    let mut subjects: Vec<(String, bool)> = Vec::new();
    for module in &engine.publish.plan.modules {
        if module.source != "prearm" {
            continue;
        }
        let proven = engine
            .publish
            .discovery
            .modules
            .iter()
            .find(|record| record.id == module.id)
            .is_some_and(|record| {
                record
                    .unobserved_windows
                    .as_ref()
                    .is_some_and(Vec::is_empty)
            });
        if !proven {
            subjects.push((module.path.clone(), !module.corroborated));
        }
    }
    for (subject, restore_uncorroborated) in subjects {
        let gap = Skipped {
            subject: subject.clone(),
            reason: MODULE_ONLY_UNPROVEN_REASON.into(),
        };
        if !engine.publish.plan.modules_skipped.contains(&gap) {
            engine.publish.plan.modules_skipped.push(gap.clone());
            if restore_uncorroborated {
                engine.publish.counters.uncorroborated =
                    engine.publish.counters.uncorroborated.saturating_add(1);
                engine.publish.discovery.uncorroborated =
                    engine.publish.discovery.uncorroborated.saturating_add(1);
            }
        }
        let rendered = crate::render::SkippedOut {
            name: gap.subject.clone(),
            reason: gap.reason.clone(),
        };
        if !engine.publish.discovery.modules_skipped.contains(&rendered) {
            engine.publish.discovery.modules_skipped.push(rendered);
        }
    }
}

/// The module-only initial plan: retain the pin-only named view for
/// `--pid` path resolution, reserve trusted rows for the listed files,
/// pin them through the shared pre-arm worker, and leave every scan
/// counter at zero. Per-path failures become named gaps exactly like
/// `--prearm-module`; an unusable listed file fails startup naming
/// `--module-only`, never `--prearm-module`.
pub(super) fn pin_module_only(
    a: &CaptureArgs,
    scope: &Scope,
    discovered: &mut Engine,
    named_view: Option<ProcessView>,
) -> Result<()> {
    eprintln!(
        "p11scope: discovery: module-only, {} file(s); no process scan for discovery",
        a.module_only.len()
    );
    match named_view {
        Some(view) => {
            if let Scope::Pid(pid) = scope
                && view.pid() != *pid
            {
                return Err(anyhow!(
                    "named process view was not retained from scope resolution"
                ));
            }
            // Retained for path resolution (and, on the owned-run
            // cgroup scope, as the started command's own view): pin
            // resolution reads it, nothing scans it.
            discovered.view_table.views.push(view);
        }
        None => {
            if let Scope::Pid(pid) = scope {
                if crate::process::generation_gone(*pid) {
                    let skipped = Skipped {
                        subject: "process view".into(),
                        reason: "the named process exited before discovery; module-only capture retained no view of it"
                            .into(),
                    };
                    attribution::note(&skipped);
                    discovered.cgroup.note_base_skip(skipped);
                } else {
                    return Err(anyhow!(
                        "named process view was not retained from scope resolution"
                    ));
                }
            }
        }
    }
    let trusted_reserved = count_trusted_reservation_rows(&a.manifests, &a.module_only)
        .min(discovered.handles.table().cap());
    discovered
        .handles
        .table_mut()
        .reserve_rows(trusted_reserved);
    let named_pid = match scope {
        Scope::Pid(pid) => Some(*pid),
        Scope::Cgroup { .. } | Scope::System => None,
    };
    let pinning = pin_prearm_objects_in_views_with_budget_and_filing(
        &a.module_only,
        &discovered.view_table.views,
        named_pid,
        0,
        0,
        &mut discovered.budget,
        Filing::Acquire(discovered.handles.table_mut(), DeferredReason::Trusted),
    )
    .map_err(|error| {
        for problem in error.problems() {
            eprintln!("p11scope: {problem}");
        }
        anyhow!("--module-only inputs are not usable trusted inputs; refusing to attach")
    })?;
    // The shared worker names `--prearm-module` in one reason; in
    // module-only mode the operator's own flag name replaces it.
    let skipped: Vec<Skipped> = pinning
        .skipped
        .iter()
        .map(|skip| Skipped {
            subject: skip.subject.clone(),
            reason: skip.reason.replace(
                "--prearm-module paths must be absolute",
                "--module-only paths must be absolute",
            ),
        })
        .collect();
    for skip in &skipped {
        eprintln!(
            "p11scope: discovery skipped {} - {}",
            crate::render::escape_controls(&skip.subject),
            crate::render::escape_controls(&skip.reason)
        );
        attribution::note(skip);
    }
    discovered.cgroup.note_base_skips(skipped);
    discovered.inputs.prearm_input = Some(PrearmInput {
        pins: pinning.pins,
        inputs: pinning.inputs,
    });
    discovered
        .handles
        .table_mut()
        .release_rows(trusted_reserved);
    Ok(())
}

/// The shared `discover_plan` tail: rebuild, record the initial module
/// set, and report. Both the scanning plan and the pin-only module-only
/// plan end here, so the two paths cannot drift in what they publish.
pub(super) fn finish_discovered_plan(discovered: &mut Engine) -> Result<()> {
    rebuild_discovered(discovered)?;
    // The initial build's module set: assembly reads late discovery off it.
    // Recorded once here (not in the rebuild: stale-view re-runs must not
    // re-mark the set).
    discovered
        .prearm_watch
        .watches_mut()
        .record_initial_modules(
            discovered
                .publish
                .plan
                .modules
                .iter()
                .map(|module| module.object),
        );
    discovered.publish.counters.report_notes();
    // Task 3.2 (S1): one categorical summary per noise class instead of one
    // line per skipped view. Cleared here so live accumulation starts fresh
    // and a later rebuild cannot re-merge initial noise. The rebuild above
    // already folded base and scan-input noise into the aggregate, so one
    // merge retains the whole initial breakdown for the report.
    if crate::run::capture_diagnostics_on() {
        discovered.publish.counters.noise.report();
    }
    flush_rebuilt_noise_to_totals(discovered);
    // The concise report already names refused providers with the
    // `--module` remedy; the per-module repeats are diagnostics.
    if crate::run::capture_diagnostics_on() {
        for refused in &discovered.publish.plan.modules_skipped {
            eprintln!(
                "{}",
                format_module_refusal(&refused.subject, &refused.reason)
            );
        }
    }
    // Default verbosity still names whole capacity refusals once,
    // aggregated by merge-time kind (never by wording).
    {
        let refused: Vec<&str> = discovered
            .publish
            .plan
            .refused_modules_typed()
            .filter(|(_, _, kind)| matches!(kind, plan::RefusalKind::CapacityWhole))
            .map(|(_, skipped, _)| skipped.subject.as_str())
            .collect();
        if let Some(line) = format_capacity_refusal_summary(&refused) {
            eprintln!("{line}");
        }
    }
    // A host-sized ceiling says so once, in one plain line; an unchanged
    // ceiling stays silent.
    if let Some(sizing) = discovered.publish.slot_sizing.as_ref()
        && let Some(line) = format_slot_sizing_summary(sizing)
    {
        eprintln!("{line}");
    }
    discovered.publish.counters.report(&discovered.publish.plan);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::engine::session_fixture::ScriptedSession;
    use std::cell::Cell;
    use std::collections::BTreeSet;
    use std::time::Duration;

    fn zeroed_record(kind: u8, pid: u32) -> DiscoveryRecord {
        let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = kind;
        record.pid_tgid = u64::from(pid) << 32;
        record
    }

    fn queued(record: DiscoveryRecord) -> QueuedDiscoveryRecord {
        QueuedDiscoveryRecord {
            record,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        }
    }

    fn module_only_engine() -> Engine {
        let mut engine = Engine::empty();
        engine.inputs.module_only = vec![PathBuf::from("/opt/p.so")];
        engine.inputs.scope = Scope::System;
        engine
    }

    fn no_live_loss(engine: &Engine) -> bool {
        engine
            .publish
            .counters
            .object_skips
            .iter()
            .all(|skip| skip.subject != "live discovery record")
    }

    /// The terminal dispatch entry drops records in module-only mode:
    /// no handler runs, no live-loss gap files, required-complete holds.
    #[test]
    fn module_only_dispatch_drops_record_without_live_loss() {
        let mut engine = module_only_engine();
        let mut session = ScriptedSession::default();
        let mut additions = true;
        let mut pending = PendingViewRetirements::new();
        let mut exec_refresh = BTreeSet::new();
        let mut mismatches = Vec::new();
        let outcome = engine
            .dispatch_discovery_record(
                queued(zeroed_record(99, 424_242)),
                &mut session,
                &mut additions,
                &mut pending,
                &mut exec_refresh,
                &mut mismatches,
            )
            .unwrap();
        assert!(!outcome.changed());
        assert!(outcome.required_complete());
        assert!(no_live_loss(&engine), "no handler ran");
        assert_eq!(engine.publish.counters.scan_ms, 0);
    }

    /// The central record-pass entry drops its records in module-only
    /// mode: nothing dispatches, no nested pull is collected, and the
    /// pause closure is never failed.
    #[test]
    fn module_only_process_records_drops_without_dispatch_or_collect() {
        let mut engine = module_only_engine();
        let mut session = ScriptedSession::default();
        let mut records = vec![queued(zeroed_record(99, 424_242))];
        let mut pending = PendingViewRetirements::new();
        let mut additions = true;
        let pulls = Cell::new(0u32);
        let mut collect =
            |_session: &mut dyn EngineSession| -> Result<(Vec<DiscoveryRecord>, u64)> {
                pulls.set(pulls.get() + 1);
                Ok((Vec::new(), 0))
            };
        let mut closure = PauseClosure::new(true);
        let changed = engine
            .process_discovery_records(
                &mut session,
                &mut records,
                &mut pending,
                &mut additions,
                &mut collect,
                &mut closure,
            )
            .unwrap();
        assert!(!changed);
        assert!(records.is_empty(), "records dropped, never re-parked");
        assert!(closure.required_complete());
        assert_eq!(pulls.get(), 0, "no nested pull ran");
        assert!(no_live_loss(&engine), "no handler ran");
        assert_eq!(
            engine.frame.discovery_held_high_water, 0,
            "the record pass never entered dispatch accounting"
        );
    }

    /// The owned-tree watch never walks the scope in module-only mode:
    /// no enumeration time is even stamped.
    #[test]
    fn module_only_owned_tree_watch_never_walks_scope() {
        let mut engine = module_only_engine();
        let dir = tempfile::tempdir().unwrap();
        engine.inputs.scope = crate::scope::cgroup(dir.path()).unwrap();
        engine.owned_run.owned_run_pid = Some(424_242);
        engine.owned_tree_watch(Some(1_000_000_000));
        assert_eq!(
            engine.owned_watch.owned_watch_last_ns, None,
            "watch never ran"
        );
        assert!(engine.owned_watch.owned_watch_unproven.is_empty());
        assert!(engine.owned_watch.owned_watch_seen.is_empty());
    }

    /// The between-frames backlog quantum never pulls or consumes
    /// records in module-only mode; the frame batch owns the drop.
    #[test]
    fn module_only_backlog_quantum_never_consumes_records() {
        let mut engine = module_only_engine();
        engine
            .intake
            .pending_discovery_records
            .push(queued(zeroed_record(99, 424_242)));
        let mut session = ScriptedSession::with_records([zeroed_record(99, 424_242)], 0);
        let outcome = engine.service_backlog_quantum(&mut session).unwrap();
        assert!(!outcome.changed && !outcome.progressed && !outcome.pending);
        assert_eq!(
            engine.intake.pending_discovery_records.len(),
            1,
            "pending record untouched"
        );
        assert_eq!(session.dequeues.len(), 1, "ring never pulled");
        assert!(no_live_loss(&engine), "no dispatch ran");
    }

    /// Loader arming attempts never start in module-only mode: the arm
    /// counter does not move and no context binds.
    #[test]
    fn module_only_arm_loader_never_attempts() {
        let mut child = std::process::Command::new("sleep")
            .arg("600")
            .spawn()
            .unwrap();
        let pid = child.id();
        let view = ProcessView::open(ProcessViewId(0), pid).unwrap();
        let mut engine = module_only_engine();
        engine.inputs.scope = Scope::Pid(pid);
        engine.view_table.views.push(view);
        let mut session = ScriptedSession::default();
        let armed = engine
            .arm_loader_or_partial(
                0,
                &mut session,
                &mut true,
                &mut PendingViewRetirements::new(),
            )
            .unwrap();
        let _ = child.kill();
        let _ = child.wait();
        assert!(!armed);
        assert_eq!(engine.loader.loader_arms, 0, "arm never attempted");
        assert!(
            engine
                .loader_registry
                .ids_for_view(ProcessViewId(0))
                .is_empty()
        );
    }

    /// The newcomer-mark scope walk never runs in module-only mode.
    #[test]
    fn module_only_freshen_newcomer_marks_never_walks() {
        let mut engine = module_only_engine();
        let dir = tempfile::tempdir().unwrap();
        engine.inputs.scope = crate::scope::cgroup(dir.path()).unwrap();
        engine.carried.last_scope_walk_complete = false;
        engine.freshen_newcomer_marks();
        assert!(
            !engine.carried.last_scope_walk_complete,
            "no scope walk ran"
        );
        assert!(engine.publish.counters.object_skips.is_empty());
    }

    /// Module-only `--pid` exit detection polls the retained named
    /// view: false while it lives, true once it exits — the capture
    /// ends on target exit with no discovery record processed.
    #[test]
    fn module_only_named_target_exited_polls_the_view_pin() {
        let mut child = std::process::Command::new("sleep")
            .arg("600")
            .spawn()
            .unwrap();
        let pid = child.id();
        let view = ProcessView::open(ProcessViewId(0), pid).unwrap();
        let mut engine = module_only_engine();
        engine.inputs.scope = Scope::Pid(pid);
        engine.view_table.views.push(view);
        assert!(!engine.named_target_exited(), "alive target: no exit");
        child.kill().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !engine.named_target_exited() {
            assert!(std::time::Instant::now() < deadline, "exit never proven");
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = child.wait();
        // Ordinary modes never poll: retirement arming owns exit there.
        let mut plain = Engine::empty();
        plain.inputs.scope = Scope::Pid(pid);
        assert!(!plain.named_target_exited());
    }

    fn tap_record(kind: u8, pid: u32, hook_ts_ns: u64) -> DiscoveryRecord {
        let mut record = zeroed_record(kind, pid);
        record.hook_ts_ns = hook_ts_ns;
        record
    }

    fn taps(engine: &mut Engine) -> Vec<(u32, u64)> {
        engine
            .take_exit_taps(usize::MAX)
            .into_iter()
            .map(|tap| (tap.pid, tap.hook_ts_ns))
            .collect()
    }

    /// Direct dispatch in module-only mode still taps leader exits for
    /// the semantic retire path (exactly once per exit record, both
    /// leader-exit kinds), while EXEC and unknown records tap nothing
    /// and no discovery loss is filed.
    #[test]
    fn module_only_dispatch_taps_leader_exits_without_scanning() {
        for kind in [
            DISCOVERY_KIND_LEADER_EXIT,
            DISCOVERY_KIND_LEADER_EXIT_MAPPINGS,
        ] {
            let mut engine = module_only_engine();
            let mut session = ScriptedSession::default();
            let mut additions = true;
            let mut pending = PendingViewRetirements::new();
            let mut exec_refresh = BTreeSet::new();
            let mut mismatches = Vec::new();
            let outcome = engine
                .dispatch_discovery_record(
                    queued(tap_record(kind, 424_242, 777)),
                    &mut session,
                    &mut additions,
                    &mut pending,
                    &mut exec_refresh,
                    &mut mismatches,
                )
                .unwrap();
            assert!(outcome.required_complete());
            assert_eq!(taps(&mut engine), vec![(424_242, 777)], "kind {kind}");
            assert!(
                engine.leader_exit.order.exits.is_empty(),
                "kind {kind}: scan-only order ledger stays empty in module-only"
            );
            assert_eq!(
                engine.cgroup.pid_descendant_gaps, 0,
                "kind {kind}: no gap filing"
            );
            assert!(no_live_loss(&engine), "kind {kind}");
            assert_eq!(engine.publish.counters.scan_ms, 0);
        }
        for kind in [DISCOVERY_KIND_EXEC, 99] {
            let mut engine = module_only_engine();
            let mut session = ScriptedSession::default();
            let mut additions = true;
            let mut pending = PendingViewRetirements::new();
            let mut exec_refresh = BTreeSet::new();
            let mut mismatches = Vec::new();
            engine
                .dispatch_discovery_record(
                    queued(tap_record(kind, 424_242, 777)),
                    &mut session,
                    &mut additions,
                    &mut pending,
                    &mut exec_refresh,
                    &mut mismatches,
                )
                .unwrap();
            assert!(taps(&mut engine).is_empty(), "kind {kind} taps nothing");
            assert!(no_live_loss(&engine), "kind {kind}");
        }
    }

    /// The scan-only exit-order ledger is never fed in module-only
    /// mode: past its 1024 bound the taps still survive, the ledger
    /// stays empty, no overflow flag or skip row files, and the
    /// preseed/retain helpers (which funnel through the same owner)
    /// file nothing either.
    #[test]
    fn module_only_ledger_never_fed_past_scan_bound() {
        let mut engine = module_only_engine();
        let mut session = ScriptedSession::default();
        let mut additions = true;
        let mut pending = PendingViewRetirements::new();
        let mut exec_refresh = BTreeSet::new();
        let mut mismatches = Vec::new();
        let fed = MAX_SCAN_PIDS as u32 + 64;
        for offset in 0..fed {
            let kind = if offset % 2 == 0 {
                DISCOVERY_KIND_LEADER_EXIT
            } else {
                DISCOVERY_KIND_LEADER_EXIT_MAPPINGS
            };
            engine
                .dispatch_discovery_record(
                    queued(tap_record(
                        kind,
                        500_000 + offset,
                        1_000 + u64::from(offset),
                    )),
                    &mut session,
                    &mut additions,
                    &mut pending,
                    &mut exec_refresh,
                    &mut mismatches,
                )
                .unwrap();
        }
        let extra = tap_record(DISCOVERY_KIND_LEADER_EXIT, 600_000, 9_999);
        engine.preseed_exit_order_ledger(&[queued(extra)]);
        engine.note_exit_order_record(&extra);
        engine.record_all_leader_exit(600_001, 10_000);
        assert_eq!(taps(&mut engine).len(), fed as usize, "every tap survives");
        assert!(
            engine.leader_exit.order.exits.is_empty(),
            "no module-only feed reaches the scan-only ledger"
        );
        assert!(!engine.leader_exit.order.overflow, "no overflow filing");
        assert!(
            engine
                .publish
                .counters
                .object_skips
                .iter()
                .all(|skip| !skip.reason.contains("exit-order")),
            "no exit-order skip row: {:?}",
            engine.publish.counters.object_skips
        );
        assert!(no_live_loss(&engine));
    }

    /// The record pass drops scannable records but taps every leader
    /// exit in ring order, exactly once each.
    #[test]
    fn module_only_process_records_taps_leader_exits_in_order() {
        let mut engine = module_only_engine();
        let mut session = ScriptedSession::default();
        let mut records = vec![
            queued(tap_record(DISCOVERY_KIND_EXEC, 111, 10)),
            queued(tap_record(DISCOVERY_KIND_LEADER_EXIT, 222, 20)),
            queued(tap_record(99, 333, 30)),
            queued(tap_record(DISCOVERY_KIND_LEADER_EXIT_MAPPINGS, 444, 40)),
        ];
        let mut pending = PendingViewRetirements::new();
        let mut additions = true;
        let mut collect =
            |_session: &mut dyn EngineSession| -> Result<(Vec<DiscoveryRecord>, u64)> {
                Ok((Vec::new(), 0))
            };
        let mut closure = PauseClosure::new(true);
        let changed = engine
            .process_discovery_records(
                &mut session,
                &mut records,
                &mut pending,
                &mut additions,
                &mut collect,
                &mut closure,
            )
            .unwrap();
        assert!(!changed);
        assert!(records.is_empty());
        assert!(closure.required_complete());
        assert_eq!(taps(&mut engine), vec![(222, 20), (444, 40)]);
        assert_eq!(engine.cgroup.pid_descendant_gaps, 0);
        assert!(no_live_loss(&engine));
        assert_eq!(engine.publish.counters.scan_ms, 0);
    }

    /// The frame batch gate taps leader exits from both the retained
    /// pending queue and the fresh batch, in queue order, before the
    /// drop; loader work still clears and nothing scans.
    #[test]
    fn module_only_batch_taps_leader_exits_from_pending_and_fresh() {
        let mut engine = module_only_engine();
        engine
            .intake
            .pending_discovery_records
            .push(queued(tap_record(DISCOVERY_KIND_LEADER_EXIT, 555, 50)));
        let mut session = ScriptedSession::with_records([], 0);
        let changed = engine
            .apply_discovery_batch(
                &mut session,
                vec![tap_record(DISCOVERY_KIND_LEADER_EXIT_MAPPINGS, 666, 60)],
                0,
            )
            .unwrap();
        assert!(!changed);
        assert_eq!(taps(&mut engine), vec![(555, 50), (666, 60)]);
        assert_eq!(engine.cgroup.pid_descendant_gaps, 0);
        assert!(no_live_loss(&engine));
        assert_eq!(engine.publish.counters.scan_ms, 0);
        assert_eq!(engine.newcomer.inventory_passes, 0);
    }

    /// The backlog quantum stays a no-op in module-only mode: a pending
    /// leader exit is neither pulled nor tapped there; the next frame
    /// batch owns the tap.
    #[test]
    fn module_only_backlog_defers_leader_exit_tap_to_frame_batch() {
        let mut engine = module_only_engine();
        engine
            .intake
            .pending_discovery_records
            .push(queued(tap_record(DISCOVERY_KIND_LEADER_EXIT, 777, 70)));
        let mut session = ScriptedSession::with_records([tap_record(99, 1, 1)], 0);
        let outcome = engine.service_backlog_quantum(&mut session).unwrap();
        assert!(!outcome.changed && !outcome.progressed && !outcome.pending);
        assert_eq!(
            engine.intake.pending_discovery_records.len(),
            1,
            "still pending"
        );
        assert!(taps(&mut engine).is_empty(), "backlog taps nothing");
        let changed = engine
            .apply_discovery_batch(&mut session, Vec::new(), 0)
            .unwrap();
        assert!(!changed);
        assert_eq!(taps(&mut engine), vec![(777, 70)], "frame batch taps it");
    }

    /// Membership stub for the chain twin below: CALL admission keys
    /// generations by the event image directly, so no candidate or
    /// sample is ever consulted on this path.
    struct NoMembership;
    impl crate::history::TaskMembership for NoMembership {
        fn candidate(&mut self, _pid: u32) -> Option<std::sync::Arc<std::os::fd::OwnedFd>> {
            None
        }
        fn sample(&mut self, _original: &std::os::fd::OwnedFd) -> crate::history::Membership {
            crate::history::Membership::Unavailable
        }
    }

    fn semantic_plan() -> crate::plan::AttachPlan {
        crate::plan::AttachPlan::from_slots(
            ["C_OpenSession", "C_SignInit"]
                .into_iter()
                .enumerate()
                .map(|(index, name)| crate::plan::Slot {
                    index: index as u32,
                    descriptor_index: crate::kinds::function_id(name).unwrap() + 1,
                    object: crate::plan::TEST_PINNED_OBJECT,
                    object_path: "/opt/p11.so".into(),
                    file_offset: index as u64 * 16,
                    names: vec![name.into()],
                    aliased: false,
                    semantics: crate::kinds::descriptor(name).unwrap(),
                    semantic_authorized: true,
                    semantic_ambiguous: false,
                    fork_safe: true,
                    module_ids: vec![crate::plan::ModuleId(0)],
                })
                .collect(),
        )
    }

    fn call_ev(pid: u32, cookie: u64, slot: u32, ts_ns: u64) -> p11scope_ebpf_common::Event {
        p11scope_ebpf_common::Event {
            image: p11scope_ebpf_common::ImageIdentity {
                task_cookie: cookie,
                exec_id: 0,
            },
            event_type: p11scope_ebpf_common::event_type::CALL,
            pid_tgid: u64::from(pid) << 32,
            session: 7,
            slot_id: 3,
            slot,
            capture: p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
            ts_ns,
            ..p11scope_ebpf_common::Event::default()
        }
    }

    /// The full retire chain under module-only: an open session is
    /// admitted, the leader exit arrives only through the module-only
    /// dispatch gate, pid reuse admits a successor generation, and the
    /// transferred tap retires exactly the dead generation (its
    /// session counts closed), sparing the successor. Fails while the
    /// gate drops the tap: nothing is due and the old rows stay.
    #[test]
    fn module_only_exit_tap_retires_generation_and_spares_pid_reuse() {
        use crate::semantics::{ProcessKey, State};
        let plan = semantic_plan();
        let mut state = State::new(&plan);
        let mut tracker =
            crate::process::Tracker::with_membership(1, 64, 64, Box::new(NoMembership));
        let feed = |state: &mut State,
                    tracker: &mut crate::process::Tracker,
                    ev: &p11scope_ebpf_common::Event| {
            let pid = (ev.pid_tgid >> 32) as u32;
            let (key, _, _) = tracker.admit_history(1, pid, ev.image, ev.ts_ns);
            let key = key.expect("generation admitted");
            // The returned opened-a-session flag only drives the
            // pseudonym stash on reopen; session rows are the check.
            let _opened = state.observe_process(key, ev);
        };
        feed(&mut state, &mut tracker, &call_ev(100, 90, 0, 100));
        let mut sign_init = call_ev(100, 90, 1, 101);
        sign_init.capture = p11scope_ebpf_common::capture::MECHANISM_VALUE;
        sign_init.mechanism = 1;
        feed(&mut state, &mut tracker, &sign_init);
        let old = ProcessKey::history(1, 90, 0, 100);
        assert!(state.has_process_state(old));
        assert_eq!(state.sessions().opened, 1);
        assert_eq!(state.sessions().closed, 0);
        // The exit reaches the tracker only through the module-only gate.
        let mut engine = module_only_engine();
        let mut session = ScriptedSession::default();
        let mut additions = true;
        let mut pending = PendingViewRetirements::new();
        let mut exec_refresh = BTreeSet::new();
        let mut mismatches = Vec::new();
        engine
            .dispatch_discovery_record(
                queued(tap_record(DISCOVERY_KIND_LEADER_EXIT, 100, 200)),
                &mut session,
                &mut additions,
                &mut pending,
                &mut exec_refresh,
                &mut mismatches,
            )
            .unwrap();
        let engine_taps = engine.take_exit_taps(usize::MAX);
        assert_eq!(engine_taps.len(), 1, "exactly one tap");
        assert!(engine.take_exit_taps(usize::MAX).is_empty());
        tracker.note_exit_taps(engine_taps, 1000);
        // The pid is reused before the exit retires: the successor's
        // calls admit a new generation under the same pid.
        feed(&mut state, &mut tracker, &call_ev(100, 91, 0, 300));
        let mut successor_init = call_ev(100, 91, 1, 301);
        successor_init.capture = p11scope_ebpf_common::capture::MECHANISM_VALUE;
        successor_init.mechanism = 1;
        feed(&mut state, &mut tracker, &successor_init);
        let successor = ProcessKey::history(1, 91, 0, 100);
        assert!(state.has_process_state(successor));
        assert_eq!(state.sessions().opened, 2);
        // Drain past the tap: exactly the dead generation retires.
        let due = tracker.retire_exits_due(1000, 1000, 1024, false);
        assert_eq!(due, BTreeSet::from([old]));
        state.retire_processes(&due);
        assert!(!state.has_process_state(old), "dead generation swept");
        assert!(state.has_process_state(successor), "successor spared");
        assert_eq!(state.sessions().closed, 1, "open session counts closed");
        assert_eq!(tracker.exit_counters_for_test(), (0, 0, 0, 0));
    }

    /// The count-only twin of the chain above, modelling the actual
    /// module-only plan (`semantic_authorized == false` merges to
    /// descriptor 0 / `COUNT_ONLY`): no session state is ever created,
    /// so retirement is observable only as the R10 `reduced_histories`
    /// entry leaving the memory lens (and its key refunding) while the
    /// reused-pid successor's entry remains. Fails while the gate drops
    /// the tap (nothing retires) or while the R10 removal is unwired.
    #[test]
    fn module_only_exit_tap_retires_count_only_reduced_history() {
        use crate::semantics::{ProcessKey, State};
        let mut plan = semantic_plan();
        for slot in &mut plan.slots {
            slot.semantic_authorized = false;
            slot.descriptor_index = 0;
            slot.semantics = p11scope_ebpf_common::SlotSemantics::COUNT_ONLY;
        }
        let mut state = State::new(&plan);
        let mut tracker =
            crate::process::Tracker::with_membership(1, 64, 64, Box::new(NoMembership));
        let feed = |state: &mut State,
                    tracker: &mut crate::process::Tracker,
                    ev: &p11scope_ebpf_common::Event| {
            let pid = (ev.pid_tgid >> 32) as u32;
            let (key, _, _) = tracker.admit_history(1, pid, ev.image, ev.ts_ns);
            let key = key.expect("generation admitted");
            let _opened = state.observe_process(key, ev);
        };
        feed(&mut state, &mut tracker, &call_ev(100, 90, 0, 100));
        let old = ProcessKey::history(1, 90, 0, 100);
        assert_eq!(state.memory_lens().reduced.len, 1, "R10 entry admitted");
        assert_eq!(state.sessions().opened, 0, "count-only opens no session");
        let mut engine = module_only_engine();
        let mut session = ScriptedSession::default();
        let mut additions = true;
        let mut pending = PendingViewRetirements::new();
        let mut exec_refresh = BTreeSet::new();
        let mut mismatches = Vec::new();
        engine
            .dispatch_discovery_record(
                queued(tap_record(DISCOVERY_KIND_LEADER_EXIT, 100, 200)),
                &mut session,
                &mut additions,
                &mut pending,
                &mut exec_refresh,
                &mut mismatches,
            )
            .unwrap();
        assert!(engine.leader_exit.order.exits.is_empty());
        let engine_taps = engine.take_exit_taps(usize::MAX);
        assert_eq!(engine_taps.len(), 1, "exactly one tap");
        tracker.note_exit_taps(engine_taps, 1000);
        feed(&mut state, &mut tracker, &call_ev(100, 91, 0, 300));
        let successor = ProcessKey::history(1, 91, 0, 100);
        assert_ne!(successor, old);
        assert_eq!(state.memory_lens().reduced.len, 2, "both R10 entries held");
        let due = tracker.retire_exits_due(1000, 1000, 1024, false);
        assert_eq!(due, BTreeSet::from([old]));
        assert_eq!(state.retire_processes(&due), 1, "R10 removal touches old");
        assert_eq!(
            state.memory_lens().reduced.len,
            1,
            "old R10 entry freed, successor remains"
        );
        assert_eq!(state.sessions().closed, 0);
        assert_eq!(tracker.exit_counters_for_test(), (0, 0, 0, 0));
    }

    /// Every guard arm of the module-only exit poll: ordinary mode
    /// never polls even with an exited matching view retained, a
    /// non-`Pid` scope never polls, and a `Pid` scope naming another
    /// pid never matches the exited view.
    #[test]
    fn module_only_named_target_exited_guards_mode_scope_and_pid() {
        let mut child = std::process::Command::new("sleep")
            .arg("600")
            .spawn()
            .unwrap();
        let pid = child.id();
        let mut engines: Vec<Engine> = (0..3)
            .map(|_| {
                let mut engine = module_only_engine();
                engine
                    .view_table
                    .views
                    .push(ProcessView::open(ProcessViewId(0), pid).unwrap());
                engine
            })
            .collect();
        engines[0].inputs.scope = Scope::Pid(pid);
        let mut plain = Engine::empty();
        plain.inputs.scope = Scope::Pid(pid);
        plain
            .view_table
            .views
            .push(ProcessView::open(ProcessViewId(0), pid).unwrap());
        assert!(!engines[0].named_target_exited(), "alive: no exit");
        child.kill().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !engines[0].named_target_exited() {
            assert!(std::time::Instant::now() < deadline, "exit never proven");
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = child.wait();
        assert!(
            engines[0].named_target_exited(),
            "module-only Pid scope polls the exited view"
        );
        assert!(
            !plain.named_target_exited(),
            "ordinary mode never polls, exited matching view retained"
        );
        engines[1].inputs.scope = Scope::System;
        assert!(
            !engines[1].named_target_exited(),
            "non-Pid scope never polls"
        );
        engines[2].inputs.scope = Scope::Pid(pid + 1);
        assert!(
            !engines[2].named_target_exited(),
            "another pid's scope never matches this view"
        );
    }

    /// Learned-file service never consumes the pending queue in
    /// module-only mode: no candidate is staged, pinned or attached.
    #[test]
    fn module_only_service_learned_files_never_stages() {
        let mut engine = module_only_engine();
        let file = std::fs::File::open("/dev/null").unwrap();
        let (dev, ino) = crate::fanotify::file_identity(&file).unwrap();
        engine
            .learn
            .pending_learned
            .push(crate::fanotify::LearnedCandidate {
                file,
                dev,
                ino,
                display_path: "/dev/null".to_string(),
                loader_exe: None,
                loader_unknown_reason: None,
                loader_pid: None,
                run_learned: false,
                proving_retained: false,
            });
        engine.service_learned_files_inner(8);
        assert_eq!(engine.learn.pending_learned.len(), 1, "candidate untouched");
        assert_eq!(engine.learn.learned_staged_files, 0, "nothing staged");
    }
}
