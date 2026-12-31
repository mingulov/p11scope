
/// A REUSED pid (new running generation, different start_time) while the old
/// view pends removal still marks: only the same lingering generation skips.
#[test]
fn tick_still_marks_reused_pid_with_pending_view() {
    let mut child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(child.pid());
    let pid = child.pid();
    let (mut engine, _scope_dir) = engine_over_cgroup_naming(&[pid]);
    let view = ProcessView::open(ProcessViewId::for_test(7005), pid).expect("track the sleeper");
    let old_start = view.start_time();
    engine.view_table.views.push(view);
    engine.view_table.ids.set_next(7006);
    engine.seed_initial_cgroup_views();
    child.inner_mut().kill().expect("exit the sleeper");
    wait_until_zombie(pid);
    // From the filter's viewpoint this is now a REUSED pid: the old view
    // pends removal, but a running generation with a new start_time answers.
    let procdir = tempfile::tempdir().expect("fixture proc root");
    write_proc_stat_fixture(
        procdir.path(),
        pid,
        "R",
        4194304,
        1,
        old_start.unwrap_or(0).wrapping_add(100),
    );
    engine.inputs.proc_root = procdir.path().to_path_buf();
    refresh_inventory_once(&mut engine);
    assert!(
        engine.unseen.first_seen(pid).is_some(),
        "reused running pid with a pending view must still mark"
    );
    child.inner_mut().wait().ok();
}

/// A `Z`-state pid whose stat line still counts live threads (field 20 >= 2)
/// is a running zombie leader, not an ended generation: it must still mark
/// (or admit) as a newcomer, or its calls are missed silently.
#[test]
fn tick_still_marks_zombie_leader_with_live_threads() {
    let pid = FAKE_PID_FLOOR;
    assert!(
        std::fs::read_to_string(format!("/proc/{pid}/stat")).is_err(),
        "test pid must stay absent"
    );
    let (mut engine, _scope_dir) = engine_over_cgroup_naming(&[pid]);
    let procdir = tempfile::tempdir().expect("fixture proc root");
    write_proc_stat_fixture(procdir.path(), pid, "Z", 4194304, 2, 100);
    engine.inputs.proc_root = procdir.path().to_path_buf();
    refresh_inventory_once(&mut engine);
    // Marked, then possibly admitted in the same tick (admission consumes
    // the mark): either way the zombie leader is processed, never skipped.
    let marked = engine.unseen.first_seen(pid).is_some();
    let admitted = engine.view_table.views.iter().any(|view| view.pid() == pid);
    assert!(
        marked || admitted,
        "zombie leader with live threads must still be processed (mark/admit)"
    );
}

/// A real process whose main thread called `pthread_exit` while a worker
/// keeps running reads `Z` with field 20 == 2 on live `/proc`: the tick
/// must mark (or admit) it as a newcomer, never skip it as dead.
#[test]
fn tick_still_marks_real_zombie_leader_with_live_worker() {
    let dir = tempfile::tempdir().expect("fixture build dir");
    let source = dir.path().join("workers.c");
    let executable = dir.path().join("workers");
    std::fs::write(
        &source,
        r#"
#include <pthread.h>
#include <unistd.h>
static void *worker(void *unused) {
    (void)unused;
    for (;;) pause();
    return 0;
}
int main(void) {
    pthread_t thread;
    if (pthread_create(&thread, 0, worker, 0) != 0) return 2;
    pthread_exit(0);
}
"#,
    )
    .expect("fixture source");
    let status = std::process::Command::new("gcc")
        .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread", "-O1"])
        .arg(&source)
        .arg("-o")
        .arg(&executable)
        .status()
        .expect("gcc must be installed");
    assert!(status.success(), "fixture must compile");
    // Custody before readiness: the guard owns the zombie-leader
    // across the stat/shape asserts below (a panic used to strand the
    // unreaped zombie until the manual tail).
    let child =
        ParkedSleep::spawn_unparked(std::process::Command::new(&executable).die_with_parent());
    let pid = child.pid();
    wait_until_zombie(pid);
    // Guard the shape: Z with live threads, or this test proves nothing.
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("live stat");
    let tail = stat.rsplit_once(')').expect("comm close").1;
    let mut fields = tail.split_whitespace();
    assert_eq!(
        fields.next(),
        Some("Z"),
        "fixture must read zombie state, got: {stat}"
    );
    let threads: i64 = fields
        .nth(16)
        .expect("field 20 present")
        .parse()
        .expect("field 20 numeric");
    assert!(
        threads >= 2,
        "fixture must keep live workers, got threads={threads}: {stat}"
    );
    // Live proc root: the tick parses the real field 20, not a fixture.
    let (mut engine, _scope_dir) = engine_over_cgroup_naming(&[pid]);
    refresh_inventory_once(&mut engine);
    let marked = engine.unseen.first_seen(pid).is_some();
    let admitted = engine.view_table.views.iter().any(|view| view.pid() == pid);
    assert!(
        marked || admitted,
        "real zombie leader with a live worker must still be processed (mark/admit)"
    );
}

/// The admitted-pid count map mirrors `admitted_cgroup_views` exactly
/// through admit/close churn: keys match the recorded pids (open or
/// closed), counts match admissions per pid, and a pid whose last
/// admission goes leaves the map (no growth past live admissions).
#[test]
fn admitted_pid_counts_match_views_after_admit_close_churn() {
    fn counts_of(engine: &Engine) -> BTreeMap<u32, usize> {
        let mut counts = BTreeMap::new();
        for admission in engine.cgroup.admitted_cgroup_views.values() {
            *counts.entry(admission.pid).or_insert(0) += 1;
        }
        counts
    }
    fn assert_mirrored(engine: &Engine, step: &str) {
        assert_eq!(
            engine.cgroup.admitted_cgroup_pid_counts,
            counts_of(engine),
            "count map drifts from the recorded admissions ({step})"
        );
    }
    let first = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(first.pid());
    let second = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(second.pid());
    let pid_a = first.pid();
    let pid_b = second.pid();
    let (mut engine, _scope_dir) = engine_over_cgroup_naming(&[pid_a, pid_b]);
    for (id, pid) in [(7101u32, pid_a), (7102, pid_a), (7103, pid_b)] {
        engine
            .view_table.views
            .push(ProcessView::open(ProcessViewId::for_test(id), pid).expect("track the sleeper"));
    }
    engine.view_table.ids.set_next(7104);
    engine.seed_initial_cgroup_views();
    assert_eq!(
        engine.cgroup.admitted_cgroup_pid_counts,
        BTreeMap::from([(pid_a, 2usize), (pid_b, 1usize)]),
        "seed must count two admissions for the shared pid"
    );
    assert_mirrored(&engine, "seed");
    // Re-seeding the same views overwrites the same ids: counts stay put.
    engine.seed_initial_cgroup_views();
    assert_eq!(
        engine.cgroup.admitted_cgroup_pid_counts,
        BTreeMap::from([(pid_a, 2usize), (pid_b, 1usize)]),
        "re-seed must not double-count"
    );
    assert_mirrored(&engine, "re-seed");
    // One more admission through the record path.
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(7104), pid_b).expect("track the sleeper"));
    engine.view_table.ids.set_next(7105);
    engine.record_cgroup_view_admissions([ProcessViewId::for_test(7104)]);
    assert_eq!(
        engine.cgroup.admitted_cgroup_pid_counts,
        BTreeMap::from([(pid_a, 2usize), (pid_b, 2usize)]),
        "record must count the fresh admission"
    );
    assert_mirrored(&engine, "record");
    // Closing is not removal: the closed admission stays on record.
    engine.close_cgroup_admission(ProcessViewId::for_test(7101), 100);
    assert_eq!(
        engine.cgroup.admitted_cgroup_pid_counts,
        BTreeMap::from([(pid_a, 2usize), (pid_b, 2usize)]),
        "close must keep the retained admission counted"
    );
    assert_mirrored(&engine, "close");
    // Removing a closed admission keeps it; removing open ones drops
    // their counts, and the last admission takes its pid out of the map.
    engine.update_cgroup_admissions_at_removal(&BTreeSet::from([ProcessViewId::for_test(7101)]), None);
    assert_mirrored(&engine, "remove-closed");
    engine.update_cgroup_admissions_at_removal(&BTreeSet::from([ProcessViewId::for_test(7102)]), None);
    assert_eq!(
        engine.cgroup.admitted_cgroup_pid_counts,
        BTreeMap::from([(pid_a, 1usize), (pid_b, 2usize)]),
        "removal must drop one count for the shared pid"
    );
    assert_mirrored(&engine, "remove-open");
    engine.update_cgroup_admissions_at_removal(
        &BTreeSet::from([ProcessViewId::for_test(7103), ProcessViewId::for_test(7104)]),
        None,
    );
    assert_eq!(
        engine.cgroup.admitted_cgroup_pid_counts,
        BTreeMap::from([(pid_a, 1usize)]),
        "the last admission takes its pid out of the map"
    );
    assert_mirrored(&engine, "remove-last");
    // Overwrite a recycled view ID with a different pid (profile/trace
    // reuse path): the old pid's count drops and the new pid's rises.
    engine.view_table.views.retain(|view| view.id() != ProcessViewId::for_test(7101));
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(7101), pid_b).expect("track the sleeper"));
    engine.record_cgroup_view_admissions([ProcessViewId::for_test(7101)]);
    assert_eq!(
        engine.cgroup.admitted_cgroup_pid_counts,
        BTreeMap::from([(pid_b, 1usize)]),
        "recycled view id overwrite must drop the old pid count and raise the new one"
    );
    assert_mirrored(&engine, "recycle-id");
}

/// One drained leader exit for `pid` at `hook_ts` (unadmitted, so it
/// reaches the generation ledger).
pub(super) fn drain_newcomer_exit(engine: &mut Engine, pid: u32, hook_ts: u64) {
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = hook_ts;
    let mut pending = PendingViewRetirements::new();
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &exit, &mut pending);
}

/// One complete scope walk listing exactly `live`, from `start` to
/// `start + 5`. Hermetic: synthetic pids never consult host /proc
/// (a colliding host kernel thread would poison the ledger), so the
/// walk classifies nothing. Tests that need classification fixtures
/// call `note_scope_walk` directly with their own `proc_root`.
fn walk_scope(engine: &mut Engine, live: &[u32], start: u64) {
    engine.inputs.proc_root = test_empty_proc_root();
    let live: BTreeSet<u32> = live.iter().copied().collect();
    engine.note_scope_walk(&live, Some(start), Some(start + 5), true);
}

/// Shared empty proc root for hermetic walks: never written, so
/// parallel tests share it safely and every pid stays unproven.
fn test_empty_proc_root() -> PathBuf {
    let dir = std::env::temp_dir().join("p11scope-test-empty-procroot");
    let _ = std::fs::create_dir_all(&dir);
    dir
}
fn system_generation_engine() -> Engine {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine
}

#[test]
fn history_memory_lens_moves_with_recorded_sets() {
    let mut engine = system_generation_engine();
    let zero = engine.memory_history_lens();
    for row in [
        zero.rows.modules,
        zero.rows.decoded,
        zero.rows.surfaces,
        zero.rows.tables,
        zero.rows.skips,
        zero.rows.losses,
        zero.rows.refusals,
        zero.rows.lowerings,
        zero.rows.fallbacks,
        zero.rows.recorroborated,
        zero.rows.conflicted,
        zero.rows.corroboration_tombstones,
        zero.rows.fallback_tombstones,
        zero.rows.selection_inventory,
        zero.rows.selection_surfaces,
        zero.rows.manifest_selection_ordinals,
        zero.rows.selections,
        zero.rows.standard_exports,
    ] {
        assert_eq!(row.len, 0);
    }
    // Real mutators: a publication decodes two occurrences, and a
    // selection loss records one loss row.
    let (mut published, mut raw) = retained_publication_engine(210, 1);
    raw.tables[0].entries = overlay_entries(&raw, first_offsets(2));
    let outcome = apply_publication_candidate(&mut published, &raw);
    assert!(outcome.changed);
    assert_eq!(published.memory_history_lens().rows.decoded.len, 2);
    insert_selection_loss(&mut published.publish.capture_facts.history, "test loss");
    assert_eq!(published.memory_history_lens().rows.losses.len, 1);
    // Direct mapping pins for the remaining sets.
    let history = &mut engine.publish.capture_facts.history;
    history.modules.insert(
        crate::plan::ModuleId(0),
        crate::render::DiscoveredModule {
 identity: None,
            early_use: Default::default(),
            replaced: false,
            id: crate::plan::ModuleId(0),
            admission_class: None,
            dev: (8, 1),
            ino: 11,
            sha256: None,
            path: "/lib/a.so".to_string(),
            build_id: None,
            layer: None,
            objects: Vec::new(),
            sources: Vec::new(),
            corroborated: false,
            corroboration: Vec::new(),
            tables: Vec::new(),
            interfaces: 0,
            skipped: Vec::new(),
            watch: None,
            attached_at_ns: None,
            unobserved_windows: None,
            coverage_retired_folded: None,
            first_attached_at_ns: None,
            first_attach_points: None,
            first_loaded_by: None,
        },
    );
    history.surfaces.insert(
        SurfaceOccurrence::Manifest {
            module: crate::plan::ModuleId(0),
            manifest: 0,
            surface: 0,
        },
        crate::plan::SurfaceSummary {
            source: "s".to_string(),
            walk: "w".to_string(),
            acquisition: "a".to_string(),
            functions: 1,
        },
    );
    history.tables.insert(
        TableOccurrence::Manifest {
            module: crate::plan::ModuleId(0),
            manifest: 0,
            surface: 0,
        },
        crate::plan::TableSummary {
            version: (3, 0),
            entries: 1,
            source: "scan",
            file_offset: None,
            linkage: "heuristic",
            exports_agreeing: None,
        },
    );
    let occurrence = DecodedOccurrence::ManifestFunction {
        module: crate::plan::ModuleId(0),
        manifest: 0,
        surface: 0,
        function: 0,
    };
    history.decoded.insert(occurrence.clone());
    history.skips.insert(
        occurrence,
        Skipped {
            subject: "s".to_string(),
            reason: "r".to_string(),
        },
    );
    history.refusals.insert(
        crate::plan::ModuleId(1),
        (
            Skipped {
                subject: "s".to_string(),
                reason: "r".to_string(),
            },
            crate::plan::RefusalKind::AwaitingPublication,
        ),
    );
    history.lowerings.insert(
        crate::plan::ModuleId(1),
        Skipped {
            subject: "s".to_string(),
            reason: "r".to_string(),
        },
    );
    history.fallbacks.insert(
        (1, 2),
        crate::render::ManifestObjectFallback {
            manifest: 0,
            object: 0,
            reason: "test",
            replacement: crate::render::ManifestReplacement {
                dev: (8, 1),
                ino: 11,
                sha256: "sha".to_string(),
            },
        },
    );
    history
        .recorroborated
        .insert(crate::plan::ModuleId(2), Corroboration::Agreed);
    history.conflicted.insert(crate::plan::ModuleId(3));
    history
        .corroboration_tombstones
        .insert(crate::plan::ModuleId(4));
    history.fallback_tombstones.insert((3, 4));
    history.manifest_selection_ordinals.insert(3);
    history.standard_exports.insert(
        crate::plan::ModuleId(0),
        BTreeSet::from([StandardExportFact::Present]),
    );
    history.selections.push(LiveSelectionTuple {
        module: crate::plan::ModuleId(0),
        request: SelectionRequest {
            name: SelectionNameClass::ExactStandard,
            version: SelectionVersionClass::V3_0,
            flags: 0,
        },
        rv: 0,
        result: None,
        inventory_matches: Vec::new(),
        authority: SelectionAuthority::Inventory,
        count: 1,
    });
    let surface = InventorySurfaceKey {
        base: InventorySurfaceBase {
            provider: timing_key(0),
            table_file_offset: 0x2000,
            kind: InventorySurfaceKind::Interface,
            name: PrivateSelectionName::Legacy,
            version: SelectionVersionClass::V3_0,
            flags: 0,
            manifest_identity: None,
        },
        duplicate: 0,
    };
    history.selection_surfaces.insert(surface.clone());
    history.selection_inventory.insert(
        ExactSelectionTable {
            view: ProcessViewId::for_test(0),
            provider: timing_key(1),
            address: 0x1000,
            file_offset: 0x2000,
        },
        vec![surface],
    );
    let lens = engine.memory_history_lens();
    assert_eq!(lens.rows.modules.len, 1);
    assert_eq!(lens.rows.decoded.len, 1);
    assert_eq!(lens.rows.surfaces.len, 1);
    assert_eq!(lens.rows.tables.len, 1);
    assert_eq!(lens.rows.skips.len, 1);
    assert_eq!(lens.rows.losses.len, 0);
    assert_eq!(lens.rows.refusals.len, 1);
    assert_eq!(lens.rows.lowerings.len, 1);
    assert_eq!(lens.rows.fallbacks.len, 1);
    assert_eq!(lens.rows.recorroborated.len, 1);
    assert_eq!(lens.rows.conflicted.len, 1);
    assert_eq!(lens.rows.corroboration_tombstones.len, 1);
    assert_eq!(lens.rows.fallback_tombstones.len, 1);
    assert_eq!(lens.rows.selection_inventory.len, 1);
    assert_eq!(lens.rows.selection_surfaces.len, 1);
    assert_eq!(lens.rows.manifest_selection_ordinals.len, 1);
    assert_eq!(lens.rows.selections.len, 1);
    assert_eq!(lens.rows.standard_exports.len, 1);
    assert!(lens.rows.selection_inventory.bytes > 0);
}

#[test]
fn cgroup_exit_between_walk_and_mark_counts_one_gap() {
    // The walk lists the newcomer before its admission stamp is taken;
    // an exit in between is the same generation, never a second one.
    let mut engine = cgroup_generation_engine();
    walk_scope(&mut engine, &[], 100);
    walk_scope(&mut engine, &[FAKE_PID], 200);
    engine.mark_newcomer_arrival(FAKE_PID, Some(210));
    drain_newcomer_exit(&mut engine, FAKE_PID, 207);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    walk_scope(&mut engine, &[], 300);
    assert_eq!(
        engine.pid_descendant_gaps(),
        1,
        "an exit between the walk and the stamp is the marked generation"
    );
    // Same race, with the exit drained before the mark is taken.
    let mut engine = cgroup_generation_engine();
    walk_scope(&mut engine, &[], 100);
    walk_scope(&mut engine, &[FAKE_PID], 200);
    drain_newcomer_exit(&mut engine, FAKE_PID, 207);
    engine.mark_newcomer_arrival(FAKE_PID, Some(210));
    walk_scope(&mut engine, &[], 300);
    assert_eq!(
        engine.pid_descendant_gaps(),
        1,
        "an exit drained before the mark matches the marked generation"
    );
}

#[test]
fn system_zombie_listed_after_its_drained_exit_counts_one_gap() {
    // /proc keeps listing a zombie after its exit drained: the walk that
    // still lists it is the same generation, so it never re-marks and
    // never gaps a second time when it is finally reaped.
    let mut engine = system_generation_engine();
    walk_scope(&mut engine, &[], 100);
    walk_scope(&mut engine, &[FAKE_PID], 200);
    engine.mark_newcomer_arrival(FAKE_PID, Some(210));
    drain_newcomer_exit(&mut engine, FAKE_PID, 220);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    walk_scope(&mut engine, &[FAKE_PID], 300);
    engine.mark_newcomer_arrival(FAKE_PID, Some(310));
    walk_scope(&mut engine, &[FAKE_PID], 400);
    engine.mark_newcomer_arrival(FAKE_PID, Some(410));
    walk_scope(&mut engine, &[], 500);
    assert_eq!(
        engine.pid_descendant_gaps(),
        1,
        "a still-listed zombie is the generation its drained exit counted"
    );
}

#[test]
fn cgroup_exit_before_the_walk_bound_counts_its_own_gap() {
    // An exit from before the last walk that did not list the pid is an
    // older generation: the newly listed birth gaps on its own.
    let mut engine = cgroup_generation_engine();
    walk_scope(&mut engine, &[], 100);
    drain_newcomer_exit(&mut engine, FAKE_PID, 150);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    walk_scope(&mut engine, &[], 200);
    walk_scope(&mut engine, &[FAKE_PID], 300);
    engine.mark_newcomer_arrival(FAKE_PID, Some(310));
    walk_scope(&mut engine, &[], 400);
    assert_eq!(
        engine.pid_descendant_gaps(),
        2,
        "an exit before the walk bound must not match a newer birth"
    );
}

#[test]
fn cgroup_reused_pid_after_a_pruned_birth_counts_two_gaps() {
    // PID reuse: the first birth gaps when its pid leaves the walk; the
    // reused pid is a new generation, and its own exit gaps it. The first
    // generation's late exit stays single-counted.
    let mut engine = cgroup_generation_engine();
    walk_scope(&mut engine, &[FAKE_PID], 100);
    engine.mark_newcomer_arrival(FAKE_PID, Some(110));
    walk_scope(&mut engine, &[], 200);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    walk_scope(&mut engine, &[FAKE_PID], 300);
    engine.mark_newcomer_arrival(FAKE_PID, Some(310));
    drain_newcomer_exit(&mut engine, FAKE_PID, 350);
    assert_eq!(
        engine.pid_descendant_gaps(),
        2,
        "the reused pid's exit is its own generation"
    );
    drain_newcomer_exit(&mut engine, FAKE_PID, 150);
    walk_scope(&mut engine, &[], 400);
    assert_eq!(
        engine.pid_descendant_gaps(),
        2,
        "the first generation's late exit stays single-counted"
    );
}

#[test]
fn cgroup_overlap_exit_counts_only_its_own_generation_in_both_drain_orders() {
    // The old generation exits during the walk that prunes it, so its exit
    // lies inside the reused pid's bound too. One ledger exit belongs to
    // one generation: the reused birth still gaps on its own.
    for exit_before_mark in [true, false] {
        let mut engine = cgroup_generation_engine();
        walk_scope(&mut engine, &[FAKE_PID], 100);
        engine.mark_newcomer_arrival(FAKE_PID, Some(110));
        walk_scope(&mut engine, &[], 200);
        assert_eq!(engine.pid_descendant_gaps(), 1);
        walk_scope(&mut engine, &[FAKE_PID], 300);
        if exit_before_mark {
            drain_newcomer_exit(&mut engine, FAKE_PID, 203);
            engine.mark_newcomer_arrival(FAKE_PID, Some(310));
        } else {
            engine.mark_newcomer_arrival(FAKE_PID, Some(310));
            drain_newcomer_exit(&mut engine, FAKE_PID, 203);
        }
        walk_scope(&mut engine, &[], 400);
        assert_eq!(
            engine.pid_descendant_gaps(),
            2,
            "exit drained before the mark: {exit_before_mark}; the reused birth must gap once"
        );
    }
}

#[test]
fn cgroup_finish_sweep_adds_nothing_for_admitted_or_exit_matched_newcomers() {
    // Healthy twin of the finish sweep: an admitted newcomer and one
    // whose exit already counted its gap add nothing at finish.
    let mut engine = cgroup_generation_engine();
    walk_scope(&mut engine, &[FAKE_PID, FAKE_PID_2], 100);
    engine.mark_newcomer_arrival(FAKE_PID, Some(110));
    engine.mark_newcomer_arrival(FAKE_PID_2, Some(110));
    engine.sample_newcomer_admission(FAKE_PID, Some(120));
    engine.unseen.read(FAKE_PID, 120, None);
    drain_newcomer_exit(&mut engine, FAKE_PID_2, 130);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(
        engine.pid_descendant_gaps(),
        1,
        "an admitted or exit-matched newcomer adds no finish gap"
    );
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(engine.pid_descendant_gaps(), 1, "the sweep is idempotent");
}

#[test]
fn system_finish_sweep_counts_each_pending_generation_once() {
    // --system twin: a never-admitted newcomer gaps once at finish; a
    // zombie still listed after its drained exit adds nothing; an
    // admitted newcomer adds nothing.
    let mut engine = system_generation_engine();
    walk_scope(&mut engine, &[], 100);
    walk_scope(&mut engine, &[FAKE_PID, FAKE_PID_2, FAKE_PID_3], 200);
    for pid in [FAKE_PID, FAKE_PID_2, FAKE_PID_3] {
        engine.mark_newcomer_arrival(pid, Some(210));
    }
    engine.sample_newcomer_admission(FAKE_PID_3, Some(215));
    engine.unseen.read(FAKE_PID_3, 215, None);
    drain_newcomer_exit(&mut engine, FAKE_PID_2, 220);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    walk_scope(&mut engine, &[FAKE_PID, FAKE_PID_2], 300);
    engine.mark_newcomer_arrival(FAKE_PID, Some(310));
    engine.mark_newcomer_arrival(FAKE_PID_2, Some(310));
    engine.unseen.finish(&[FAKE_PID, FAKE_PID_2], |_| Some(None));
    assert_eq!(
        engine.pid_descendant_gaps(),
        2,
        "one finish gap for the pending birth, none for the drained zombie"
    );
    engine.unseen.finish(&[FAKE_PID, FAKE_PID_2], |_| Some(None));
    assert_eq!(engine.pid_descendant_gaps(), 2, "the sweep is idempotent");
}

#[test]
fn cgroup_same_pid_unseen_generation_after_closed_interval_counts_once() {
    let first = ProcessView::open(ProcessViewId::for_test(33), std::process::id()).unwrap();
    let pid = first.pid();
    let admitted = first.admitted_ns();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: PathBuf::from("/sys/fs/cgroup/test"),
        dir: Arc::new(File::open("/dev/null").unwrap()),
    };
    engine.view_table.views.push(first);
    engine.seed_initial_cgroup_views();
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = admitted;
    let mut pending = PendingViewRetirements::new();
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 0);
    exit.hook_ts_ns = admitted.saturating_add(1);
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
}

/// Mutation caught: applying the leader-exit interval predicate to EXEC
/// suppresses the required refresh of the still-current selected view.
#[test]
fn cgroup_live_sibling_exec_refreshes_after_leader_interval_closed() {
    let view = ProcessView::open(ProcessViewId::for_test(34), std::process::id()).unwrap();
    let pid = view.pid();
    let admitted = view.admitted_ns();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: PathBuf::from("/sys/fs/cgroup/test"),
        dir: Arc::new(File::open("/dev/null").unwrap()),
    };
    engine.view_table.views.push(view);
    engine.seed_initial_cgroup_views();
    engine.close_cgroup_admission(ProcessViewId::for_test(34), admitted);
    let mut exec: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exec.kind = DISCOVERY_KIND_EXEC;
    exec.pid_tgid = u64::from(pid) << 32;
    exec.hook_ts_ns = admitted.saturating_add(1);
    let mut pending = PendingViewRetirements::new();
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &exec, &mut pending);
    assert_eq!(
        pending.get(&ProcessViewId::for_test(34)),
        Some(&RetirementCause::ExecRefresh)
    );
}

/// Mutation caught: reopening only after inventory lets the next record in
/// one outer batch misclassify the exact live generation as unseen.
#[test]
fn cgroup_exec_reopens_before_same_batch_leader_exit() {
    let pid = std::process::id();
    let view = ProcessView::open(ProcessViewId::for_test(38), pid).unwrap();
    let admitted = view.admitted_ns();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[pid]);
    engine.view_table.views.push(view);
    engine.seed_initial_cgroup_views();
    engine.close_cgroup_admission(ProcessViewId::for_test(38), admitted);
    let mut exec: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exec.kind = DISCOVERY_KIND_EXEC;
    exec.pid_tgid = u64::from(pid) << 32;
    exec.hook_ts_ns = admitted.saturating_add(1);
    let mut session = ScriptedSession::default();
    let mut exit = exec;
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.hook_ts_ns = admitted.saturating_add(2);
    apply_ordinary_batch(&mut engine, &mut session, vec![exec, exit])
        .expect("same-batch exec and exit remain processable");
    assert_eq!(
        engine.cgroup.admitted_cgroup_views[&ProcessViewId::for_test(38)].closed_ns,
        Some(admitted.saturating_add(2))
    );
    assert_eq!(engine.pid_descendant_gaps(), 0);
    assert!(
        engine
            .leader_exit.pending_leader_exit_views
            .contains(&ProcessViewId::for_test(38))
    );
}

/// Mutation caught: accepting an EXEC from a retained but stale process pin
/// binds a later same-PID generation to historical admission evidence.
#[test]
fn a_view_retired_after_its_group_exited_is_not_a_link_loss() {
    // A leader-exit assessment is answered from the view's own pidfd.
    // Retiring the view without settling leaves it pending forever, and
    // capture end counts every still-pending assessment as a lost uprobe
    // link -- so an ordinary target exit was published as a capture gap
    // that never happened.
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(child.pid());
    let view = ProcessView::open(ProcessViewId::for_test(40), child.pid()).unwrap();
    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    engine.queue_leader_exit_assessment(ProcessViewId::for_test(40), None);
    child.close();
    let _ = engine.settle_leader_exits_at_removal([ProcessViewId::for_test(40)]);
    assert!(
        engine.leader_exit.pending_leader_exit_views.is_empty(),
        "retirement must settle the assessment while the pidfd can still answer it"
    );
    assert_eq!(
        engine.leader_exit.task_uprobe_link_losses, 0,
        "a whole-group exit is the ordinary end of a capture, not a lost link"
    );
    // The fail-closed path is untouched: an assessment that never became
    // answerable is still counted at capture end.
    engine.queue_leader_exit_assessment(ProcessViewId::for_test(41), None);
    finalize_pending_leader_exit_views(
        &mut engine.leader_exit.pending_leader_exit_views,
        &mut engine.leader_exit.counted_leader_exit_views,
        &mut engine.leader_exit.task_uprobe_link_losses,
    );
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
}

#[test]
fn a_view_retired_while_its_group_lives_is_still_a_link_loss() {
    // The other direction, so the fix cannot be "stop counting". The
    // leader exited and the thread group did not: the link that probe
    // held is genuinely gone and the gap is real.
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(child.pid());
    let view = ProcessView::open(ProcessViewId::for_test(42), child.pid()).unwrap();
    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    engine.queue_leader_exit_assessment(ProcessViewId::for_test(42), None);
    let _ = engine.settle_leader_exits_at_removal([ProcessViewId::for_test(42)]);
    assert!(engine.leader_exit.pending_leader_exit_views.is_empty());
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
    child.close();
}

/// The leader-exit record is made inside `do_exit`, so it is often read
/// while the pidfd of an ending program is still quiet. A group proven to
/// be past its last instruction lost no link, at either point that judges it.
#[test]
fn a_group_in_its_final_exit_is_no_link_loss_although_its_pidfd_is_quiet() {
    for at_removal in [false, true] {
        let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
        wait_sleep_child_settled(child.pid());
        let view = ProcessView::open(ProcessViewId::for_test(43), child.pid()).unwrap();
        let mut engine = Engine::empty();
        engine.view_table.views.push(view);
        engine.set_final_exit_for_test(ProcessViewId::for_test(43));
        engine.queue_leader_exit_assessment(ProcessViewId::for_test(43), None);
        assert_eq!(engine.view_table.views[0].original_exited(), Ok(false));
        if at_removal {
            let _ = engine.settle_leader_exits_at_removal([ProcessViewId::for_test(43)]);
        } else {
            let mut pending = PendingViewRetirements::new();
            let mut additions_allowed = true;
            let mut closure = PauseClosure::new(true);
            engine.settle_leader_exit_assessment(
                ProcessViewId::for_test(43),
                &mut pending,
                &mut additions_allowed,
                &mut closure,
            );
            assert!(additions_allowed, "no loss, so the batch stays open");
        }
        assert!(engine.leader_exit.pending_leader_exit_views.is_empty());
        assert_eq!(engine.leader_exit.task_uprobe_link_losses, 0, "at_removal={at_removal}");
        child.close();
    }
}

#[test]
fn terminal_drain_withdraws_a_counted_loss_whose_group_exited() {
    // A leader-exit assessment sampled while the group was still tearing
    // down counts eagerly at the batch; when the group provably fully
    // exited by capture end, no member survived to escape observation, so
    // the terminal re-poll withdraws the transient instead of publishing
    // a gap that never happened.
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(child.pid());
    let view = ProcessView::open(ProcessViewId::for_test(60), child.pid()).unwrap();
    let view_exit_ns = view.admitted_ns();
    let mut engine = wide_system_engine();
    engine.view_table.views.push(view);
    engine.queue_leader_exit_assessment(ProcessViewId::for_test(60), Some(view_exit_ns));
    // `Ok(false)` from a live group stands in for a sample landing
    // mid-teardown: the timeout-0 pidfd poll cannot tell them apart.
    let polled = engine.view_table.views[0].original_exited();
    assert_eq!(polled, Ok(false));
    let assessment = settle_leader_exit_view(
        &mut engine.leader_exit.pending_leader_exit_views,
        &mut engine.leader_exit.counted_leader_exit_views,
        &mut engine.leader_exit.task_uprobe_link_losses,
        ProcessViewId::for_test(60),
        polled,
    );
    assert_eq!(assessment, LeaderExitAssessment::LinkLoss);
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
    child.close();
    assert_eq!(engine.view_table.views[0].original_exited(), Ok(true));
    engine.settle_terminal_drain();
    assert_eq!(
        engine.leader_exit.task_uprobe_link_losses, 0,
        "a group that provably exited by capture end left no surviving member"
    );
    assert!(
        engine.leader_exit.counted_leader_exit_views.is_empty(),
        "withdrawal releases the counted view"
    );
}

#[test]
fn terminal_drain_prunes_a_pending_assessment_whose_group_exited() {
    // The sibling path: an assessment that never became answerable
    // mid-capture must not be terminalized as a loss when the terminal
    // re-poll proves the whole group exited.
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(child.pid());
    let view = ProcessView::open(ProcessViewId::for_test(61), child.pid()).unwrap();
    let view_exit_ns = view.admitted_ns();
    let mut engine = wide_system_engine();
    engine.view_table.views.push(view);
    engine.queue_leader_exit_assessment(ProcessViewId::for_test(61), Some(view_exit_ns));
    child.close();
    assert_eq!(engine.view_table.views[0].original_exited(), Ok(true));
    engine.settle_terminal_drain();
    assert!(engine.leader_exit.pending_leader_exit_views.is_empty());
    assert_eq!(
        engine.leader_exit.task_uprobe_link_losses, 0,
        "a proven whole-group exit at capture end is ordinary retirement"
    );
}
