
/// A kind-7 summary naming one watched slot counts its exit gap and
/// classifies `mapped`. Both split halves are asserted: an exit is
/// never a completed-observation receipt (R57), so the ledger moves
/// only in the exit-mapping split, never toward a call.
#[test]
fn exit_mappings_single_slot_counts_gap_and_mapped() {
    let mut engine = armed_cgroup_engine();
    let mut session = ScriptedSession::default();
    session.instance_hooks_live.set(true);
    let mut pending = PendingViewRetirements::new();
    let exec = observed_exec_record(7101, 5);
    engine.dispatch_lifecycle_record(&mut session, &exec, &mut pending);
    let mut exit = exit_mappings_record(7101, 11);
    exit.pointers[0] = 3;
    engine.dispatch_lifecycle_record(&mut session, &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert!(engine.unmatched_finish_exit_for_test(7101, 11));
    assert_eq!(
        engine
            .gap_exit_mappings()
            .map(|split| (split.mapped, split.unknown)),
        Some((1, 0))
    );
    assert_eq!(
        engine.exit_mapping_reasons_for_test(),
        &[ExitMappingReason::Mapped]
    );
}

/// OVERFLOW keeps the positive: named slots still count as `mapped`
/// even when the leader record overflowed (the set may be partial).
#[test]
fn exit_mappings_overflow_with_slots_still_counts_mapped() {
    let mut engine = armed_cgroup_engine();
    let mut session = ScriptedSession::default();
    session.instance_hooks_live.set(true);
    let mut pending = PendingViewRetirements::new();
    let exec = observed_exec_record(7104, 5);
    engine.dispatch_lifecycle_record(&mut session, &exec, &mut pending);
    let mut exit = exit_mappings_record(7104, 14);
    exit.pointers[0] = 3;
    exit.status_flags = DISCOVERY_STATUS_EXIT_MAP_OVERFLOW;
    engine.dispatch_lifecycle_record(&mut session, &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert_eq!(
        engine
            .gap_exit_mappings()
            .map(|split| (split.mapped, split.unknown)),
        Some((1, 0))
    );
    assert_eq!(
        engine.exit_mapping_reasons_for_test(),
        &[ExitMappingReason::Mapped]
    );
}

/// SHARED_MM voids the positive: slots that cannot be localized to
/// the exiting process read `unknown`, never `mapped`, even when
/// cells are named.
#[test]
fn exit_mappings_shared_mm_voids_named_slots_to_unknown() {
    let mut engine = armed_cgroup_engine();
    let mut session = ScriptedSession::default();
    session.instance_hooks_live.set(true);
    let mut pending = PendingViewRetirements::new();
    let exec = observed_exec_record(7103, 5);
    engine.dispatch_lifecycle_record(&mut session, &exec, &mut pending);
    let mut exit = exit_mappings_record(7103, 13);
    exit.pointers[0] = 3;
    exit.status_flags = DISCOVERY_STATUS_EXIT_MAP_SHARED_MM;
    engine.dispatch_lifecycle_record(&mut session, &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert_eq!(
        engine
            .gap_exit_mappings()
            .map(|split| (split.mapped, split.unknown)),
        Some((0, 1))
    );
    assert_eq!(
        engine.exit_mapping_reasons_for_test(),
        &[ExitMappingReason::UnknownSharedMm]
    );
}

/// Refused hooks void the positive: with the session reporting
/// refused instance hooks, even named slots read `unknown`.
#[test]
fn exit_mappings_refused_session_reads_unknown_despite_slots() {
    let mut engine = armed_cgroup_engine();
    let mut session = ScriptedSession::default();
    session.instance_hooks_live.set(false);
    let mut pending = PendingViewRetirements::new();
    let exec = observed_exec_record(7102, 5);
    engine.dispatch_lifecycle_record(&mut session, &exec, &mut pending);
    let mut exit = exit_mappings_record(7102, 12);
    exit.pointers[0] = 3;
    engine.dispatch_lifecycle_record(&mut session, &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert_eq!(
        engine
            .gap_exit_mappings()
            .map(|split| (split.mapped, split.unknown)),
        Some((0, 1))
    );
    assert_eq!(
        engine.exit_mapping_reasons_for_test(),
        &[ExitMappingReason::UnknownHooksRefused]
    );
}

/// A hooks-refused status word on the wire (no kernel producer sets
/// it today; userspace applies the refusal) also reads `unknown`.
#[test]
fn exit_mappings_refused_wire_bit_reads_unknown() {
    let mut engine = armed_cgroup_engine();
    let mut session = ScriptedSession::default();
    session.instance_hooks_live.set(true);
    let mut pending = PendingViewRetirements::new();
    let exec = observed_exec_record(7112, 5);
    engine.dispatch_lifecycle_record(&mut session, &exec, &mut pending);
    let mut exit = exit_mappings_record(7112, 22);
    exit.pointers[0] = 3;
    exit.status_flags = DISCOVERY_STATUS_EXIT_MAP_HOOKS_REFUSED;
    engine.dispatch_lifecycle_record(&mut session, &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert_eq!(
        engine
            .gap_exit_mappings()
            .map(|split| (split.mapped, split.unknown)),
        Some((0, 1))
    );
    assert_eq!(
        engine.exit_mapping_reasons_for_test(),
        &[ExitMappingReason::UnknownHooksRefused]
    );
}

/// Late watch: no EXEC was observed for this PID during the capture,
/// so the capture's watches were inserted between its exec and its
/// exit. Empty slots then read `unknown` for the late-watch reason,
/// explicitly modeled by the missing exec-vs-watch timing.
#[test]
fn exit_mappings_late_watch_without_exec_reads_unknown() {
    let mut engine = armed_cgroup_engine();
    let mut session = ScriptedSession::default();
    session.instance_hooks_live.set(true);
    let mut pending = PendingViewRetirements::new();
    let exit = exit_mappings_record(7105, 15);
    engine.dispatch_lifecycle_record(&mut session, &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert_eq!(
        engine
            .gap_exit_mappings()
            .map(|split| (split.mapped, split.unknown)),
        Some((0, 1))
    );
    assert_eq!(
        engine.exit_mapping_reasons_for_test(),
        &[ExitMappingReason::UnknownLateWatch]
    );
}

/// Twin: the same empty summary with a timely observed EXEC is not a
/// late watch; it reads `unknown` for the empty-slots reason. The
/// reason differs while the published count is identical.
#[test]
fn exit_mappings_timely_exec_empty_slots_read_unknown_empty() {
    let mut engine = armed_cgroup_engine();
    let mut session = ScriptedSession::default();
    session.instance_hooks_live.set(true);
    let mut pending = PendingViewRetirements::new();
    let exec = observed_exec_record(7106, 5);
    engine.dispatch_lifecycle_record(&mut session, &exec, &mut pending);
    let exit = exit_mappings_record(7106, 16);
    engine.dispatch_lifecycle_record(&mut session, &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert_eq!(
        engine
            .gap_exit_mappings()
            .map(|split| (split.mapped, split.unknown)),
        Some((0, 1))
    );
    assert_eq!(
        engine.exit_mapping_reasons_for_test(),
        &[ExitMappingReason::UnknownEmpty]
    );
}

/// LOCAL_FAULT fails closed to `unknown`, even with named slots. No
/// hook sets the record bit today, so this arm is a tested guard.
#[test]
fn exit_mappings_local_fault_reads_unknown_despite_slots() {
    let mut engine = armed_cgroup_engine();
    let mut session = ScriptedSession::default();
    session.instance_hooks_live.set(true);
    let mut pending = PendingViewRetirements::new();
    let exec = observed_exec_record(7107, 5);
    engine.dispatch_lifecycle_record(&mut session, &exec, &mut pending);
    let mut exit = exit_mappings_record(7107, 17);
    exit.pointers[0] = 3;
    exit.status_flags = DISCOVERY_STATUS_EXIT_MAP_LOCAL_FAULT;
    engine.dispatch_lifecycle_record(&mut session, &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert_eq!(
        engine
            .gap_exit_mappings()
            .map(|split| (split.mapped, split.unknown)),
        Some((0, 1))
    );
    assert_eq!(
        engine.exit_mapping_reasons_for_test(),
        &[ExitMappingReason::UnknownLocalFault]
    );
}

/// A kind-7 exit counts exactly once: one gap, one split entry, and a
/// replay of the same key counts nothing again. No duplicate kind-6
/// count exists: the kernel emits one record per exit.
#[test]
fn exit_mappings_counts_gap_and_split_exactly_once() {
    let mut engine = armed_cgroup_engine();
    let mut session = ScriptedSession::default();
    session.instance_hooks_live.set(true);
    let mut pending = PendingViewRetirements::new();
    let exec = observed_exec_record(7108, 5);
    engine.dispatch_lifecycle_record(&mut session, &exec, &mut pending);
    let mut exit = exit_mappings_record(7108, 18);
    exit.pointers[0] = 3;
    engine.dispatch_lifecycle_record(&mut session, &exit, &mut pending);
    engine.dispatch_lifecycle_record(&mut session, &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert_eq!(
        engine
            .gap_exit_mappings()
            .map(|split| (split.mapped, split.unknown)),
        Some((1, 0))
    );
    assert_eq!(
        engine.exit_mapping_reasons_for_test(),
        &[ExitMappingReason::Mapped]
    );
    let mut other = exit_mappings_record(7109, 19);
    other.pointers[0] = 3;
    let other_exec = observed_exec_record(7109, 6);
    engine.dispatch_lifecycle_record(&mut session, &other_exec, &mut pending);
    engine.dispatch_lifecycle_record(&mut session, &other, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 2);
    assert_eq!(
        engine
            .gap_exit_mappings()
            .map(|split| (split.mapped, split.unknown)),
        Some((2, 0))
    );
}

/// A kind-7 record through the batch router is a leader exit, not
/// live loss: it counts its gap and classifies, without an
/// unknown-kind skip.
#[test]
fn exit_mappings_routed_record_is_gap_not_live_loss() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    let pid = child.pid();
    child.close();

    let (mut engine, _dir) = engine_over_cgroup_naming(&[pid]);
    engine.arm_extensive(true, CapturePolicy::Allowlisted, None);
    let mut exit = exit_mappings_record(pid, 1);
    exit.pointers[0] = 3;
    let mut session = ScriptedSession::with_records([], 0);
    session.instance_hooks_live.set(true);

    apply_ordinary_batch(&mut engine, &mut session, vec![exit])
        .expect("a vanished candidate leaves its deferred exit processable");

    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert!(engine.unmatched_finish_exit_for_test(pid, 1));
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| !skip.reason.contains("unknown discovery kind")),
        "kind 7 must not be unknown-kind live loss: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(
        engine
            .gap_exit_mappings()
            .map(|split| (split.mapped, split.unknown)),
        Some((0, 1))
    );
    assert_eq!(
        engine.exit_mapping_reasons_for_test(),
        &[ExitMappingReason::UnknownLateWatch]
    );
}

/// Guard: the kind-6 inventory build keeps counting its gap
/// unchanged, before and after the kind-7 work.
#[test]
fn exit_mappings_kind6_inventory_build_still_counts_gap() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    let pid = child.pid();
    child.close();

    let (mut engine, _dir) = engine_over_cgroup_naming(&[pid]);
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = 1;
    let mut session = ScriptedSession::with_records([], 0);

    apply_ordinary_batch(&mut engine, &mut session, vec![exit])
        .expect("a vanished candidate leaves its deferred exit processable");

    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert!(engine.unmatched_finish_exit_for_test(pid, 1));
}

/// The ledger-full path keeps its one lower-bound gap plus PARTIAL
/// and records no split entry: overflow sentinels carry no mapping
/// verdict, like admissions and coalesced exits carry no hint.
#[test]
fn exit_mappings_overflow_sentinel_carries_no_split() {
    let mut engine = armed_cgroup_engine();
    engine.leader_exit.unmatched_leader_exit_events = (0..MAX_SCAN_PIDS)
        .map(|index| (index as u32 + 1, index as u64 + 1))
        .collect();
    let mut session = ScriptedSession::default();
    session.instance_hooks_live.set(true);
    let mut pending = PendingViewRetirements::new();
    let exec = observed_exec_record(7201, 5);
    engine.dispatch_lifecycle_record(&mut session, &exec, &mut pending);
    let mut exit = exit_mappings_record(7201, MAX_SCAN_PIDS as u64 + 100);
    exit.pointers[0] = 3;
    engine.dispatch_lifecycle_record(&mut session, &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert!(engine.leader_exit.cgroup_ingress_overflow);
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "cgroup ingress tracking")
            .count(),
        1
    );
    assert_eq!(
        engine
            .gap_exit_mappings()
            .map(|split| (split.mapped, split.unknown)),
        Some((0, 0))
    );
    assert!(engine.exit_mapping_reasons_for_test().is_empty());
}

/// A pre-admission kind-7 exit coalesces into the admission gap like
/// kind 6: no second gap, and no split entry for the coalesced exit.
#[test]
fn exit_mappings_coalesced_exit_carries_no_split() {
    let pid = std::process::id();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[pid]);
    engine.arm_extensive(true, CapturePolicy::Allowlisted, None);
    let mut exit = exit_mappings_record(pid, 0);
    exit.pointers[0] = 3;
    let mut session = ScriptedSession::with_records([], 0);
    session.instance_hooks_live.set(true);

    apply_ordinary_batch(&mut engine, &mut session, vec![exit])
        .expect("accepted admission and deferred exit remain processable");

    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert!(engine.leader_exit.unmatched_leader_exit_events.contains(&(pid, 0)));
    assert_eq!(
        engine
            .gap_exit_mappings()
            .map(|split| (split.mapped, split.unknown)),
        Some((0, 0))
    );
    assert!(engine.exit_mapping_reasons_for_test().is_empty());
}

/// A kind-7 exit matching an admitted generation retires exactly
/// like kind 6: the admission closes, the exit assessment queues,
/// and no gap (and no split entry) is recorded.
#[test]
fn exit_mappings_matched_exit_retires_like_kind6() {
    let first = ProcessView::open(ProcessViewId(51), std::process::id()).unwrap();
    let pid = first.pid();
    let admitted = first.admitted_ns();
    let mut engine = armed_cgroup_engine();
    engine.view_table.views.push(first);
    engine.record_cgroup_view_admissions([ProcessViewId(51)]);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    let mut session = ScriptedSession::default();
    session.instance_hooks_live.set(true);
    let mut pending = PendingViewRetirements::new();
    let exec = observed_exec_record(pid, admitted.saturating_sub(1));
    engine.dispatch_lifecycle_record(&mut session, &exec, &mut pending);
    let mut exit = exit_mappings_record(pid, admitted);
    exit.pointers[0] = 3;
    engine.dispatch_lifecycle_record(&mut session, &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert!(
        engine
            .leader_exit.pending_leader_exit_views
            .contains(&ProcessViewId(51))
    );
    assert_eq!(
        engine
            .gap_exit_mappings()
            .map(|split| (split.mapped, split.unknown)),
        Some((0, 0))
    );
    assert!(engine.exit_mapping_reasons_for_test().is_empty());
}

/// Unit equivalence: kind 7 retires a retained generation with the
/// same cause as kind 6.
#[test]
fn exit_mappings_retirement_matches_kind6_cause() {
    let view = ProcessView::open(ProcessViewId(52), std::process::id()).unwrap();
    let pid = view.pid();
    assert_eq!(
        lifecycle_retirement(&[view], pid, u64::MAX, DISCOVERY_KIND_LEADER_EXIT_MAPPINGS),
        Some((ProcessViewId(52), RetirementCause::ExpectedRemoval))
    );
}

/// Without extensive arming, a kind-7 record is still a leader exit
/// (one gap, never live loss), but records no split: the published
/// key stays absent.
#[test]
fn exit_mappings_unarmed_counts_gap_without_split() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: PathBuf::from("/sys/fs/cgroup/test"),
        dir: Arc::new(File::open("/dev/null").unwrap()),
    };
    let mut session = ScriptedSession::default();
    session.instance_hooks_live.set(true);
    let mut pending = PendingViewRetirements::new();
    let exec = observed_exec_record(7301, 5);
    engine.dispatch_lifecycle_record(&mut session, &exec, &mut pending);
    let mut exit = exit_mappings_record(7301, 21);
    exit.pointers[0] = 3;
    engine.dispatch_lifecycle_record(&mut session, &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert_eq!(engine.gap_exit_mappings(), None);
    assert!(engine.exit_mapping_reasons_for_test().is_empty());
}

/// Classifier priority: a shared-mm summary with overflow and
/// named slots voids to shared-mm unknown, not `mapped`.
#[test]
fn exit_mappings_shared_mm_beats_overflow_and_slots() {
    let mut state = ExitMappingState::default();
    state.set_enabled(true);
    state.note_exec(100, 5);
    let mut exit = exit_mappings_record(100, 11);
    exit.pointers[0] = 3;
    exit.status_flags = DISCOVERY_STATUS_EXIT_MAP_SHARED_MM | DISCOVERY_STATUS_EXIT_MAP_OVERFLOW;
    state.classify(&exit, false);
    assert_eq!((state.mapped, state.unknown), (0, 1));
    assert_eq!(state.reasons, vec![ExitMappingReason::UnknownSharedMm]);
}

/// Classifier priority: shared-mm is checked before local fault.
#[test]
fn exit_mappings_shared_mm_beats_local_fault() {
    let mut state = ExitMappingState::default();
    state.set_enabled(true);
    state.note_exec(101, 5);
    let mut exit = exit_mappings_record(101, 11);
    exit.pointers[0] = 3;
    exit.status_flags = DISCOVERY_STATUS_EXIT_MAP_SHARED_MM | DISCOVERY_STATUS_EXIT_MAP_LOCAL_FAULT;
    state.classify(&exit, false);
    assert_eq!((state.mapped, state.unknown), (0, 1));
    assert_eq!(state.reasons, vec![ExitMappingReason::UnknownSharedMm]);
}

/// A reordered EXEC (stashed at or past the exit timestamp) fails
/// closed into the late-watch arm, like a missing EXEC.
#[test]
fn exit_mappings_reordered_exec_reads_late_watch() {
    let mut state = ExitMappingState::default();
    state.set_enabled(true);
    state.note_exec(102, 11);
    let exit = exit_mappings_record(102, 11);
    state.classify(&exit, false);
    assert_eq!((state.mapped, state.unknown), (0, 1));
    assert_eq!(state.reasons, vec![ExitMappingReason::UnknownLateWatch]);
}

/// An out-of-range slot cell names nothing: with a timely EXEC it
/// reads empty unknown, never `mapped`.
#[test]
fn exit_mappings_out_of_range_slot_names_nothing() {
    let mut state = ExitMappingState::default();
    state.set_enabled(true);
    state.note_exec(103, 5);
    let mut exit = exit_mappings_record(103, 11);
    exit.pointers[0] = u64::from(p11scope_ebpf_common::instance::FILE_SLOTS) + 1;
    state.classify(&exit, false);
    assert_eq!((state.mapped, state.unknown), (0, 1));
    assert_eq!(state.reasons, vec![ExitMappingReason::UnknownEmpty]);
}

/// Unarmed classification is a no-op: no counts, no reasons.
#[test]
fn exit_mappings_unarmed_classify_records_nothing() {
    let mut state = ExitMappingState::default();
    state.note_exec(104, 5);
    let mut exit = exit_mappings_record(104, 11);
    exit.pointers[0] = 3;
    state.classify(&exit, false);
    assert_eq!((state.mapped, state.unknown), (0, 0));
    assert!(state.reasons.is_empty());
    assert!(state.execs.is_empty());
}

/// The published carrier is stamped from live engine state on
/// every capture-facts read: classified counts reach the report
/// projection without a run-flow change.
#[test]
fn exit_mappings_capture_facts_stamp_carries_live_split() {
    let mut engine = armed_cgroup_engine();
    let mut session = ScriptedSession::default();
    session.instance_hooks_live.set(true);
    let mut pending = PendingViewRetirements::new();
    let exec = observed_exec_record(7401, 5);
    engine.dispatch_lifecycle_record(&mut session, &exec, &mut pending);
    let mut exit = exit_mappings_record(7401, 31);
    exit.pointers[0] = 3;
    engine.dispatch_lifecycle_record(&mut session, &exit, &mut pending);
    let carried = engine.capture_facts().discovery().gap_exit_mappings;
    assert_eq!(
        carried.map(|split| (split.mapped, split.unknown)),
        Some((1, 0))
    );
}

/// Spawn guards for the live exit-mapping cell below: `Child::drop`
/// neither kills nor reaps, so every owned fixture child is wrapped
/// and drops kill and reap. Module-level (unlike the file's usual
/// fn-local guards) so the drop contract below tests them directly.
struct ExitMappingChildGuard(std::process::Child);

impl Drop for ExitMappingChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct ExitMappingChildrenGuard(Vec<std::process::Child>);

impl Drop for ExitMappingChildrenGuard {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// The live cell below spawns a root holder plus three short-lived
/// children; `Child::drop` neither kills nor reaps, so every owned
/// child is wrapped in a guard whose drop kills and reaps. A panic
/// between spawn and reap (settle, the spawn window, drain, the
/// deadline) must still converge: no leaked holder, no lost cgroup.
#[test]
fn exit_mapping_spawn_guards_reap_dropped_children() {
    fn live(pid: u32) -> bool {
        std::path::Path::new(&format!("/proc/{pid}")).exists()
    }
    // Holder shape: dropping the single guard kills and reaps.
    let holder_pid = {
        let guard = ExitMappingChildGuard(
            std::process::Command::new("sleep")
                .arg("600")
                .spawn()
                .expect("spawn sleep"),
        );
        let pid = guard.0.id();
        assert!(live(pid), "the fixture child must be alive before the drop");
        drop(guard);
        pid
    };
    assert!(
        !live(holder_pid),
        "dropping the guard must reap the child, pid {holder_pid} is still live"
    );
    // Spawn-window shape: drained children are reaped explicitly,
    // whatever a panic leaves behind dies with the guard.
    let batch_pids = {
        let mut batch = ExitMappingChildrenGuard(
            (0..2)
                .map(|_| {
                    std::process::Command::new("sleep")
                        .arg("600")
                        .die_with_parent()
                        .spawn()
                        .expect("spawn sleep")
                })
                .collect(),
        );
        let pids: Vec<u32> = batch.0.iter().map(|child| child.id()).collect();
        assert!(
            pids.iter().all(|pid| live(*pid)),
            "both batch children must be alive before the drop"
        );
        for mut child in batch.0.drain(..1) {
            child.kill().expect("reap the drained child");
            child.wait().expect("wait for the drained child");
        }
        drop(batch);
        pids
    };
    assert!(
        batch_pids.iter().all(|pid| !live(*pid)),
        "dropping the guard must reap the batch, still live: {batch_pids:?}"
    );
}

/// Reap helper for the live exit-mapping cell's spawn window: reaps
/// each owned child in role order through `reap`. Each child leaves
/// the guard only when its own reap starts, so a panic mid-reap
/// leaves the remainder guarded: the guard's drop still kills and
/// reaps them. (A `Vec::drain` would detach the whole batch up
/// front, and its drop would discard the unreaped remainder with no
/// kill or wait.)
fn reap_owned_children(
    owned: &mut ExitMappingChildrenGuard,
    roles: &[&str],
    mut reap: impl FnMut(std::process::Child, &str),
) {
    assert_eq!(
        owned.0.len(),
        roles.len(),
        "one role per owned child: {} children, {} roles",
        owned.0.len(),
        roles.len()
    );
    for role in roles {
        reap(owned.0.remove(0), role);
    }
}

/// A panic mid-reap must not leak the children the loop never
/// reached: whatever the reap loop has not consumed stays in the
/// guard and dies with it.
#[test]
fn exit_mapping_children_guard_reaps_remainder_after_mid_reap_panic() {
    fn live(pid: u32) -> bool {
        std::path::Path::new(&format!("/proc/{pid}")).exists()
    }
    let pids = {
        let mut batch = ExitMappingChildrenGuard(
            (0..3)
                .map(|_| {
                    std::process::Command::new("sleep")
                        .arg("600")
                        .die_with_parent()
                        .spawn()
                        .expect("spawn sleep")
                })
                .collect(),
        );
        let pids: Vec<u32> = batch.0.iter().map(|child| child.id()).collect();
        assert!(
            pids.iter().all(|pid| live(*pid)),
            "all batch children must be alive before the reap"
        );
        // Mirror the spawn window: each child is reaped, then a
        // mid-loop panic unwinds through the reap helper.
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            reap_owned_children(
                &mut batch,
                &["first", "second", "third"],
                |mut child, role| {
                    child.kill().expect("reap the reached child");
                    child.wait().expect("wait for the reached child");
                    if role == "second" {
                        panic!("simulated mid-reap panic");
                    }
                },
            );
        }));
        assert!(outcome.is_err(), "the simulated panic must unwind");
        drop(batch);
        pids
    };
    let leaked: Vec<u32> = pids.iter().copied().filter(|pid| live(*pid)).collect();
    assert!(
        leaked.is_empty(),
        "the guard must reap the unreaped remainder, still live: {leaked:?}"
    );
}

/// Parse this process's starting cgroup from `/proc/self/cgroup`
/// (cgroup v2 `0::/relative/path`) into the absolute cgroupfs
/// directory, so test guards move back to where the test started
/// instead of escaping to the root. Unparsable input falls back to
/// the root rather than refusing teardown.
fn self_origin_cgroup(cgroup_file: &str) -> std::path::PathBuf {
    const ROOT: &str = "/sys/fs/cgroup";
    let relative = cgroup_file
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(|path| path.trim().trim_start_matches('/'))
        .unwrap_or("");
    if relative.is_empty() {
        std::path::PathBuf::from(ROOT)
    } else {
        std::path::PathBuf::from(ROOT).join(relative)
    }
}

/// True when `members` (a `cgroup.procs` listing) still contains
/// `pid`: the teardown kill-skip decision.
fn cgroup_still_holds(members: &str, pid: u32) -> bool {
    members
        .lines()
        .filter_map(|line| line.trim().parse::<u32>().ok())
        .any(|member| member == pid)
}

/// True when `cmdline` (a `/proc/cmdline` snapshot) carries a virtme
/// argument: virtme-ng boots every guest with `virtme_*`/`virtme.*`
/// parameters (`virtme_hostname=`, `virtme_console=`, ...), so any
/// such argument proves a virtme-ng guest.
fn cmdline_is_virtme_guest(cmdline: &str) -> bool {
    cmdline
        .split_whitespace()
        .any(|arg| arg.starts_with("virtme"))
}

/// Whether this test itself runs inside a virtme-ng guest (an
/// unreadable command line reads as host: fail onto the TMPDIR path).
fn running_in_virtme_guest() -> bool {
    std::fs::read_to_string("/proc/cmdline").is_ok_and(|cmdline| cmdline_is_virtme_guest(&cmdline))
}

/// The cgroup guards move the test back to the cgroup it started in
/// (parsed from `/proc/self/cgroup`), never to the root: a test
/// running under a CI or lane cgroup must not escape it for the rest
/// of the run.
#[test]
fn exit_mapping_cgroup_origin_restores_the_nested_starting_cgroup() {
    // Shaped like a real systemd user slice (cgroup v2): the origin
    // is nested, never the root.
    let nested = self_origin_cgroup("0::/user.slice/user-1000.slice/session-c2.scope\n");
    assert_eq!(
        nested,
        std::path::PathBuf::from("/sys/fs/cgroup/user.slice/user-1000.slice/session-c2.scope")
    );
    // Already at the root: the origin is the root.
    let root = self_origin_cgroup("0::/\n");
    assert_eq!(root, std::path::PathBuf::from("/sys/fs/cgroup"));
    // Unparsable input (v1 controller lines, garbage) falls back to
    // the root rather than refusing teardown.
    let v1_only = self_origin_cgroup("2:cpu,cpuacct:/foo\n");
    assert_eq!(v1_only, std::path::PathBuf::from("/sys/fs/cgroup"));
    let garbage = self_origin_cgroup("not a cgroup file\n");
    assert_eq!(garbage, std::path::PathBuf::from("/sys/fs/cgroup"));
}

/// Teardown never kills while this process is still inside the owned
/// cgroup: a failed move-out must not SIGKILL the test binary.
#[test]
fn exit_mapping_cgroup_kill_is_skipped_while_self_is_still_inside() {
    assert!(cgroup_still_holds("123\n456\n", 123));
    assert!(cgroup_still_holds("  456  \n123\n", 123));
    assert!(!cgroup_still_holds("456\n789\n", 123));
    assert!(!cgroup_still_holds("", 123));
    assert!(!cgroup_still_holds("garbage\n456\n", 123));
}

/// Whether `(uid, gid)` can search every ancestor directory of
/// `path` (itself included): the owner needs `u+x`, a group member
/// `g+x`, anyone else `o+x`. Mirrors the check the live exit-mapping
/// cell needs before invoking the discover helper, which drops to an
/// unprivileged identity before opening `--module`.
fn helper_can_traverse_as(path: &std::path::Path, uid: u32, gid: u32) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let mut current: Option<&std::path::Path> = Some(path);
    while let Some(dir) = current {
        let Ok(meta) = std::fs::symlink_metadata(dir) else {
            return false;
        };
        if !meta.is_dir() && dir != path {
            return false;
        }
        let mode = meta.mode();
        let searchable = if meta.uid() == uid {
            mode & 0o100 != 0
        } else if meta.gid() == gid {
            mode & 0o010 != 0
        } else {
            mode & 0o001 != 0
        };
        if !searchable {
            return false;
        }
        current = dir.parent();
    }
    true
}

/// The identity the discover helper runs provider code as: root drops
/// to `SUDO_UID`/`SUDO_GID` (nobody when unset), anyone else stays.
fn helper_drop_target() -> (u32, u32) {
    // SAFETY: geteuid/getegid only read this process's identities.
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if euid != 0 {
        return (euid, egid);
    }
    let id = |name: &str| {
        std::env::var(name)
            .ok()
            .and_then(|text| text.parse().ok())
            .filter(|value| *value != 0 && *value != u32::MAX)
            .unwrap_or(65_534)
    };
    (id("SUDO_UID"), id("SUDO_GID"))
}

/// The traversal pin fires on a private chain: a 0700 ancestor owned
/// by someone else stops the dropped helper, like the campaign TMPDIR.
#[test]
fn exit_mapping_helper_traversal_rejects_private_ancestor() {
    let dir = tempfile::Builder::new()
        .prefix("exit-mapping-traverse-")
        .tempdir_in("/var/tmp")
        .expect("FHS /var/tmp must accept the probe dir");
    let inner = dir.path().join("inner");
    std::fs::create_dir(&inner).expect("inner");
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .expect("private ancestor");
    std::fs::set_permissions(&inner, std::os::unix::fs::PermissionsExt::from_mode(0o777))
        .expect("open leaf");
    assert!(!helper_can_traverse_as(&inner, u32::MAX - 1, u32::MAX - 1));
    // The owner itself still traverses its own private chain.
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::metadata(dir.path()).expect("ancestor metadata");
    assert!(helper_can_traverse_as(&inner, meta.uid(), meta.gid()));
}

/// The traversal pin passes a world-searchable chain with an open
/// leaf, the shape the live cell builds its fixtures on.
#[test]
fn exit_mapping_helper_traversal_accepts_world_chain() {
    let dir = tempfile::Builder::new()
        .prefix("exit-mapping-traverse-")
        .tempdir_in("/var/tmp")
        .expect("FHS /var/tmp must accept the probe dir");
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .expect("0755");
    let inner = dir.path().join("inner");
    std::fs::create_dir(&inner).expect("inner");
    std::fs::set_permissions(&inner, std::os::unix::fs::PermissionsExt::from_mode(0o1777))
        .expect("1777 leaf");
    assert!(helper_can_traverse_as(&inner, u32::MAX - 1, u32::MAX - 1));
}

/// W8B-66: the virtme-guest predicate fires on the parameters
/// virtme-ng unconditionally sets (`virtme_hostname=`,
/// `virtme_console=`, bare `virtme.*` flags), never on host command
/// lines or on a mere `virtme` mention inside an argument value.
#[test]
fn exit_mapping_virtme_guest_predicate_matches_only_virtme_args() {
    assert!(cmdline_is_virtme_guest(
        "virtme_hostname=virtme-ng TERM=xterm console=hvc0 virtme_console=hvc0 \
         virtme_user=root earlyprintk=serial nokaslr audit=off"
    ));
    assert!(cmdline_is_virtme_guest(
        "BOOT_IMAGE=/boot/vmlinuz root=/dev/vda1 ro virtme.sound"
    ));
    assert!(!cmdline_is_virtme_guest(
        "BOOT_IMAGE=/vmlinuz-6.12.0 root=/dev/sda3 ro quiet splash"
    ));
    assert!(!cmdline_is_virtme_guest(""));
    assert!(!cmdline_is_virtme_guest("init=/sbin/init foo=virtme"));
}
