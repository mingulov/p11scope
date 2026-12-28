
// 6.14 Option B (extensive-mode executable dependency hints) REDs.
// Each novel unmatched exit in extensive mode yields exactly one
// static hint; the gap count never depends on the hint outcome.

fn gap_exe_exec_record(pid: u32, ts: u64, dev: u64, ino: u64, ticket: u64) -> DiscoveryRecord {
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_EXEC;
    record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
    record.hook_ts_ns = ts;
    record.binding_id = ticket;
    record.pointers[0] = dev;
    record.pointers[1] = ino;
    record
}

fn gap_exe_exit_record(pid: u32, ts: u64) -> DiscoveryRecord {
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_LEADER_EXIT;
    record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
    record.hook_ts_ns = ts;
    record
}

fn dispatch_gap_exe(engine: &mut Engine, exec: &DiscoveryRecord, exit: &DiscoveryRecord) {
    let mut pending = PendingViewRetirements::new();
    let mut session = ScriptedSession::default();
    engine.dispatch_lifecycle_record(&mut session, exec, &mut pending);
    engine.dispatch_lifecycle_record(&mut session, exit, &mut pending);
}

fn gap_exe_hint_fixture(
    engine: &mut Engine,
    dir: &tempfile::TempDir,
    soname: &[u8],
    needed: &[&[u8]],
) -> (u64, u64) {
    use crate::discovery::elf_needed::WatchedProvider;
    use crate::discovery::elf_needed::fixture as exf;
    let provider = exf::write_elf(
        dir.path(),
        "libgap.so.1",
        &exf::build_elf(&exf::ElfSpec::lib(soname, &[])),
    );
    let exe = exf::write_elf(
        dir.path(),
        "gexe",
        &exf::build_elf(&exf::ElfSpec::exe(needed)),
    );
    let provider_id = exf::record_identity_of(&provider);
    engine.extensive.set_watched_for_test(vec![WatchedProvider {
        path: provider.clone(),
        soname: soname.to_vec(),
        id: Some(provider_id),
    }]);
    engine
        .extensive
        .learn_scan_path(exf::record_identity_of(&exe), &exe);
    engine
        .extensive
        .learn_scan_path(exf::record_identity_of(&provider), &provider);
    exf::record_identity_of(&exe).words()
}

#[test]
fn gap_exe_identity_links_provider_hint() {
    let pid = std::process::id();
    let (mut engine, _scope) = engine_over_cgroup_naming(&[pid]);
    engine.extensive.set_enabled(true);
    let dir = tempfile::tempdir().unwrap();
    let (dev, ino) = gap_exe_hint_fixture(&mut engine, &dir, b"libgap.so.1", &[b"libgap.so.1"]);
    dispatch_gap_exe(
        &mut engine,
        &gap_exe_exec_record(pid, 100, dev, ino, 7),
        &gap_exe_exit_record(pid, 200),
    );
    assert_eq!(engine.pid_descendant_gaps(), 1);
    let hints = engine.gap_exe_hints().expect("armed split");
    assert_eq!(hints.links_provider, 1);
    assert_eq!(hints.total(), 1);
}

#[test]
fn gap_exe_identity_unknown_path_stays_unknown() {
    let pid = std::process::id();
    let (mut engine, _scope) = engine_over_cgroup_naming(&[pid]);
    engine.extensive.set_enabled(true);
    // A (dev, ino) pair no live scan ever learned: no guess.
    dispatch_gap_exe(
        &mut engine,
        &gap_exe_exec_record(pid, 100, 0x801, 424242, 7),
        &gap_exe_exit_record(pid, 200),
    );
    assert_eq!(engine.pid_descendant_gaps(), 1);
    let hints = engine.gap_exe_hints().expect("armed split");
    assert_eq!(hints.unknown, 1);
    assert_eq!(hints.total(), 1);
}

#[test]
fn gap_exe_identity_changed_inode_refuses_stale_path() {
    use crate::discovery::elf_needed::fixture as exf;
    let pid = std::process::id();
    let (mut engine, _scope) = engine_over_cgroup_naming(&[pid]);
    engine.extensive.set_enabled(true);
    let dir = tempfile::tempdir().unwrap();
    let (dev, ino) = gap_exe_hint_fixture(&mut engine, &dir, b"libgap.so.1", &[b"libgap.so.1"]);
    // Replace the executable at its learned path: the recorded
    // identity no longer matches, so the stale path is refused.
    // Atomic rename-over: the path resolves to a provably different
    // inode on every filesystem (remove+create reuses the freed inode
    // on ext4, voiding the premise below).
    let exe = dir.path().join("gexe");
    let fresh = exf::write_elf(
        dir.path(),
        "gexe.new",
        &exf::build_elf(&exf::ElfSpec::exe(&[])),
    );
    std::fs::rename(&fresh, &exe).unwrap();
    let new_id = exf::record_identity_of(&exe);
    assert_ne!((dev, ino), new_id.words(), "replacement kept identity");
    dispatch_gap_exe(
        &mut engine,
        &gap_exe_exec_record(pid, 100, dev, ino, 7),
        &gap_exe_exit_record(pid, 200),
    );
    assert_eq!(engine.pid_descendant_gaps(), 1);
    let hints = engine.gap_exe_hints().expect("armed split");
    assert_eq!(hints.unknown, 1);
    assert_eq!(hints.total(), 1);
}

#[test]
fn gap_exe_identity_dlopen_only_provider_stays_no_static_link() {
    let pid = std::process::id();
    let (mut engine, _scope) = engine_over_cgroup_naming(&[pid]);
    engine.extensive.set_enabled(true);
    let dir = tempfile::tempdir().unwrap();
    // No DT_NEEDED at all: dlopen-only use is invisible by design.
    let (dev, ino) = gap_exe_hint_fixture(&mut engine, &dir, b"libgap.so.1", &[]);
    dispatch_gap_exe(
        &mut engine,
        &gap_exe_exec_record(pid, 100, dev, ino, 7),
        &gap_exe_exit_record(pid, 200),
    );
    assert_eq!(engine.pid_descendant_gaps(), 1);
    let hints = engine.gap_exe_hints().expect("armed split");
    assert_eq!(hints.no_static_link_within_scope, 1);
    assert_eq!(hints.total(), 1);
}

#[test]
fn gap_exe_identity_kthread_shape_skipped() {
    let pid = std::process::id();
    let (mut engine, _scope) = engine_over_cgroup_naming(&[pid]);
    engine.extensive.set_enabled(true);
    // Absent exe words (kernel could not read them): silent skip to
    // unknown; the gap itself still counts.
    dispatch_gap_exe(
        &mut engine,
        &gap_exe_exec_record(pid, 100, 0, 0, 7),
        &gap_exe_exit_record(pid, 200),
    );
    assert_eq!(engine.pid_descendant_gaps(), 1);
    let hints = engine.gap_exe_hints().expect("armed split");
    assert_eq!(hints.unknown, 1);
    assert_eq!(hints.total(), 1);
}

#[test]
fn gap_exe_identity_zero_ticket_never_seeds_stash() {
    let pid = std::process::id();
    let (mut engine, _scope) = engine_over_cgroup_naming(&[pid]);
    engine.extensive.set_enabled(true);
    let dir = tempfile::tempdir().unwrap();
    let (dev, ino) = gap_exe_hint_fixture(&mut engine, &dir, b"libgap.so.1", &[b"libgap.so.1"]);
    dispatch_gap_exe(
        &mut engine,
        &gap_exe_exec_record(pid, 100, dev, ino, 0),
        &gap_exe_exit_record(pid, 200),
    );
    assert_eq!(engine.pid_descendant_gaps(), 1);
    let hints = engine.gap_exe_hints().expect("armed split");
    assert_eq!(hints.unknown, 1);
    assert_eq!(hints.total(), 1);
}

#[test]
fn gap_exe_identity_loader_hint() {
    let pid = std::process::id();
    let (mut engine, _scope) = engine_over_cgroup_naming(&[pid]);
    engine.extensive.set_enabled(true);
    let dir = tempfile::tempdir().unwrap();
    let (dev, ino) = gap_exe_hint_fixture(&mut engine, &dir, b"libgap.so.1", &[b"libp11-kit.so.0"]);
    dispatch_gap_exe(
        &mut engine,
        &gap_exe_exec_record(pid, 100, dev, ino, 7),
        &gap_exe_exit_record(pid, 200),
    );
    assert_eq!(engine.pid_descendant_gaps(), 1);
    let hints = engine.gap_exe_hints().expect("armed split");
    assert_eq!(hints.links_pkcs11_loader, 1);
    assert_eq!(hints.total(), 1);
}

#[test]
fn gap_exe_identity_over_budget_stays_unknown_with_earlier_hints_intact() {
    use crate::discovery::elf_needed::fixture as exf;
    let pid = std::process::id();
    let (mut engine, _scope) = engine_over_cgroup_naming(&[pid]);
    engine.extensive.set_enabled(true);
    let dir = tempfile::tempdir().unwrap();
    let (dev, ino) = gap_exe_hint_fixture(&mut engine, &dir, b"libgap.so.1", &[b"libgap.so.1"]);
    dispatch_gap_exe(
        &mut engine,
        &gap_exe_exec_record(pid, 100, dev, ino, 7),
        &gap_exe_exit_record(pid, 200),
    );
    // A second gap whose exe names 129 unresolvable entries: the
    // edge budget voids it without touching the earlier hint. A
    // distinct PID keeps the stash entries independent.
    let pid2 = pid.wrapping_add(1 << 20);
    let names: Vec<Vec<u8>> = (0..129)
        .map(|index| format!("libq{index:03}.so").into_bytes())
        .collect();
    let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    let big = exf::write_elf(
        dir.path(),
        "big",
        &exf::build_elf(&exf::ElfSpec::exe(&refs)),
    );
    engine
        .extensive
        .learn_scan_path(exf::record_identity_of(&big), &big);
    let (dev2, ino2) = exf::record_identity_of(&big).words();
    dispatch_gap_exe(
        &mut engine,
        &gap_exe_exec_record(pid2, 300, dev2, ino2, 9),
        &gap_exe_exit_record(pid2, 400),
    );
    assert_eq!(engine.pid_descendant_gaps(), 2);
    let hints = engine.gap_exe_hints().expect("armed split");
    assert_eq!(hints.links_provider, 1);
    assert_eq!(hints.unknown, 1);
    assert_eq!(hints.total(), 2);
}

#[test]
fn gap_exe_identity_disabled_captures_keep_no_hints() {
    let pid = std::process::id();
    let (mut engine, _scope) = engine_over_cgroup_naming(&[pid]);
    let dir = tempfile::tempdir().unwrap();
    let (dev, ino) = gap_exe_hint_fixture(&mut engine, &dir, b"libgap.so.1", &[b"libgap.so.1"]);
    dispatch_gap_exe(
        &mut engine,
        &gap_exe_exec_record(pid, 100, dev, ino, 7),
        &gap_exe_exit_record(pid, 200),
    );
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert!(engine.gap_exe_hints().is_none());
}

#[test]
fn gap_exe_identity_shares_unchanged_twin() {
    let pid = std::process::id();
    let (mut armed, _scope) = engine_over_cgroup_naming(&[pid]);
    armed.extensive.set_enabled(true);
    let (mut plain, _scope) = engine_over_cgroup_naming(&[pid]);
    let dir = tempfile::tempdir().unwrap();
    let (dev, ino) = gap_exe_hint_fixture(&mut armed, &dir, b"libgap.so.1", &[b"libgap.so.1"]);
    let exec = gap_exe_exec_record(pid, 100, dev, ino, 7);
    let exit = gap_exe_exit_record(pid, 200);
    dispatch_gap_exe(&mut armed, &exec, &exit);
    dispatch_gap_exe(&mut plain, &exec, &exit);
    // Populating hints never moves the gap count, the unmatched
    // ledger, or any call/attribution surface: only the new split
    // differs between the twins.
    assert_eq!(armed.pid_descendant_gaps(), plain.pid_descendant_gaps());
    assert_eq!(armed.pid_descendant_gaps(), 1);
    assert_eq!(
        armed.unseen,
        plain.unseen
    );
    assert_eq!(armed.gap_exe_hints().unwrap().total(), 1);
    assert!(plain.gap_exe_hints().is_none());
}

// 7.10b widening, engine layer: `arm_extensive` arms exactly one
// consumer per scope — the gap consumer on generation-admitting
// scopes, the PID target-exec consumer on exact-PID scope — and the
// kernel bit follows either. The two splits never publish together.
#[test]
fn extensive_arm_splits_gap_and_pid_consumers_by_scope() {
    let mut pid_engine = Engine::empty();
    pid_engine.arm_extensive(true, CapturePolicy::Allowlisted, None);
    assert!(
        pid_engine.target_exec_hints().is_some(),
        "exact-PID scope arms the target-exec consumer"
    );
    assert!(
        pid_engine.gap_exe_hints().is_none(),
        "exact-PID scope classifies no descendant gaps"
    );
    assert!(
        pid_engine.gap_exit_mappings().is_none(),
        "exact-PID scope publishes no exit-mapping split"
    );
    assert_eq!(pid_engine.target_exec_hints().unwrap().total(), 0);
    let pid = std::process::id();
    let (mut cgroup_engine, _scope) = engine_over_cgroup_naming(&[pid]);
    cgroup_engine.arm_extensive(true, CapturePolicy::Allowlisted, None);
    assert!(
        cgroup_engine.gap_exe_hints().is_some(),
        "cgroup scope arms the gap consumer"
    );
    assert!(
        cgroup_engine.target_exec_hints().is_none(),
        "cgroup scope has no single target"
    );
    assert!(
        cgroup_engine.gap_exit_mappings().is_some(),
        "cgroup scope arms the exit-mapping split"
    );
    cgroup_engine.arm_extensive(false, CapturePolicy::Allowlisted, None);
    assert!(cgroup_engine.gap_exe_hints().is_none());
    assert!(cgroup_engine.gap_exit_mappings().is_none());
    pid_engine.arm_extensive(false, CapturePolicy::Allowlisted, None);
    assert!(pid_engine.target_exec_hints().is_none());
    assert!(pid_engine.gap_exit_mappings().is_none());
}

// 7.10b run-tree: an owned run under the run-cgroup scope still arms
// the PID target-exec consumer for its direct child via the explicit
// owned target — never the gap consumer. The target exec publishes
// `target_exec_hints`; a novel descendant exit still counts its gap
// but classifies no hint.
#[test]
fn owned_run_under_cgroup_scope_arms_pid_consumer_for_direct_child() {
    let pid = std::process::id();
    let (mut engine, _scope) = engine_over_cgroup_naming(&[pid]);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), pid).unwrap());
    engine.seed_initial_cgroup_views();
    engine.arm_extensive(true, CapturePolicy::Allowlisted, Some(pid));
    assert!(
        engine.target_exec_hints().is_some(),
        "owned run arms the PID consumer under cgroup scope"
    );
    assert!(
        engine.gap_exe_hints().is_none(),
        "owned run never arms the gap consumer"
    );
    assert!(
        engine.gap_exit_mappings().is_none(),
        "owned run publishes no exit-mapping split"
    );
    let dir = tempfile::tempdir().unwrap();
    let (dev, ino) = gap_exe_hint_fixture(&mut engine, &dir, b"libgap.so.1", &[b"libgap.so.1"]);
    let ts = u64::MAX;
    let mut pending = PendingViewRetirements::new();
    let mut session = ScriptedSession::default();
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exec_record(pid, ts, dev, ino, 0),
        &mut pending,
    );
    assert_eq!(engine.pid_descendant_gaps(), 0);
    let hints = engine.target_exec_hints().expect("armed target split");
    assert_eq!(hints.links_provider, 1);
    assert_eq!(hints.total(), 1);
    // A novel descendant exit counts its gap but classifies nothing:
    // the gap consumer stays disarmed for the owned run.
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exit_record(424242, 100),
        &mut pending,
    );
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert!(engine.gap_exe_hints().is_none());
    assert_eq!(engine.target_exec_hints().unwrap().total(), 1);
}

// 7.10b run-tree: an owned run under cgroup scope classifies only
// its direct child's EXECs. A second admitted live view's EXEC is a
// descendant's: the owned-pid guard drops it before validation, so
// the target total is unchanged and the disarmed gap consumer seeds
// nothing. Deleting the guard classifies the descendant's image.
#[test]
fn owned_run_under_cgroup_scope_ignores_descendant_exec() {
    let owned = std::process::id();
    let sleeper = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(sleeper.pid());
    let descendant = sleeper.pid();
    let (mut engine, _scope) = engine_over_cgroup_naming(&[owned, descendant]);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), owned).unwrap());
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), descendant).unwrap());
    engine.seed_initial_cgroup_views();
    engine.arm_extensive(true, CapturePolicy::Allowlisted, Some(owned));
    let dir = tempfile::tempdir().unwrap();
    let (dev, ino) = gap_exe_hint_fixture(&mut engine, &dir, b"libgap.so.1", &[b"libgap.so.1"]);
    let ts = u64::MAX;
    let mut pending = PendingViewRetirements::new();
    let mut session = ScriptedSession::default();
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exec_record(owned, ts, dev, ino, 0),
        &mut pending,
    );
    let hints = engine.target_exec_hints().expect("armed target split");
    assert_eq!(hints.links_provider, 1);
    assert_eq!(hints.total(), 1);
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exec_record(descendant, ts, dev, ino, 0),
        &mut pending,
    );
    assert_eq!(
        engine
            .target_exec_hints()
            .expect("armed target split")
            .total(),
        1
    );
    assert_eq!(engine.extensive.stash_len_for_test(), 0);
    assert_eq!(engine.pid_descendant_gaps(), 0);
    sleeper.close();
}

// 7.10b: a validated target EXEC under exact-PID scope classifies
// exactly one target-exec hint; the gap subpopulation stays empty.
// PID-scope EXEC records carry no kernel ticket, so validation comes
// from the retained live view, never from a ticket.
#[test]
fn pid_target_exec_validates_a_live_matched_exec_and_counts_one_hint() {
    let pid = std::process::id();
    let mut engine = Engine::empty();
    engine.arm_extensive(true, CapturePolicy::Allowlisted, None);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), pid).unwrap());
    let dir = tempfile::tempdir().unwrap();
    let (dev, ino) = gap_exe_hint_fixture(&mut engine, &dir, b"libgap.so.1", &[b"libgap.so.1"]);
    // Past every admission bracket, deterministically.
    let ts = u64::MAX;
    let mut pending = PendingViewRetirements::new();
    let mut session = ScriptedSession::default();
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exec_record(pid, ts, dev, ino, 0),
        &mut pending,
    );
    assert_eq!(engine.pid_descendant_gaps(), 0);
    assert!(engine.gap_exe_hints().is_none());
    let hints = engine.target_exec_hints().expect("armed target split");
    assert_eq!(hints.links_provider, 1);
    assert_eq!(hints.total(), 1);
}

// 7.10b: a validated target EXEC whose pair no scan learned (and no
// exec-time learn resolves) counts `unknown`, never a guess.
#[test]
fn pid_target_exec_without_a_learned_path_counts_unknown() {
    let pid = std::process::id();
    let mut engine = Engine::empty();
    engine.arm_extensive(true, CapturePolicy::Allowlisted, None);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), pid).unwrap());
    // Past every admission bracket, deterministically.
    let ts = u64::MAX;
    let mut pending = PendingViewRetirements::new();
    let mut session = ScriptedSession::default();
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exec_record(pid, ts, 0x801, 424242, 0),
        &mut pending,
    );
    let hints = engine.target_exec_hints().expect("armed target split");
    assert_eq!(hints.unknown, 1);
    assert_eq!(hints.total(), 1);
}

// 7.10b: an EXEC that matches no retained view validates nothing —
// the armed split stays present with zero counts, and no gap appears.
#[test]
fn pid_target_exec_ignores_execs_that_match_no_retained_view() {
    let mut engine = Engine::empty();
    engine.arm_extensive(true, CapturePolicy::Allowlisted, None);
    // Past every admission bracket, deterministically.
    let ts = u64::MAX;
    let mut pending = PendingViewRetirements::new();
    let mut session = ScriptedSession::default();
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exec_record(424242, ts, 0x801, 424243, 0),
        &mut pending,
    );
    let hints = engine
        .target_exec_hints()
        .expect("armed target split stays present");
    assert_eq!(hints.total(), 0);
    assert_eq!(engine.pid_descendant_gaps(), 0);
}

// 7.10b: an EXEC against a dead retained view validates nothing —
// the pidfd generation gate fails closed instead of classifying a
// possibly reused PID.
#[test]
fn pid_target_exec_ignores_execs_against_a_dead_view() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(child.pid());
    let pid = child.pid();
    let view = ProcessView::open(ProcessViewId::for_test(0), pid).unwrap();
    child.close();

    assert!(!view.still_the_same());
    let mut engine = Engine::empty();
    engine.arm_extensive(true, CapturePolicy::Allowlisted, None);
    engine.view_table.views.push(view);
    // Past every admission bracket, deterministically.
    let ts = u64::MAX;
    let mut pending = PendingViewRetirements::new();
    let mut session = ScriptedSession::default();
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exec_record(pid, ts, 0x801, 424244, 0),
        &mut pending,
    );
    let hints = engine
        .target_exec_hints()
        .expect("armed target split stays present");
    assert_eq!(hints.total(), 0);
}

// 7.10b: an absent exe pair on a validated target EXEC counts
// `unknown` without running the shared analysis: the early return
// fires before `analyze_executable`, so no budget is charged and no
// verdict is cached.
#[test]
fn pid_target_exec_with_absent_pair_counts_unknown_without_analysis() {
    let pid = std::process::id();
    let mut engine = Engine::empty();
    engine.arm_extensive(true, CapturePolicy::Allowlisted, None);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), pid).unwrap());
    // Past every admission bracket, deterministically.
    let ts = u64::MAX;
    let mut pending = PendingViewRetirements::new();
    let mut session = ScriptedSession::default();
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exec_record(pid, ts, 0, 0, 0),
        &mut pending,
    );
    let hints = engine.target_exec_hints().expect("armed target split");
    assert_eq!(hints.unknown, 1);
    assert_eq!(hints.total(), 1);
    assert_eq!(engine.extensive.analyses_run_for_test(), 0);
}

// 7.10b: when the exec-time learn resolves a different image than the
// recorded pair (a re-exec between the record and the learn), the
// reopen `fstat` re-verify voids the analysis to `unknown` instead
// of attributing the wrong image's hint.
#[test]
fn pid_target_exec_reexec_between_record_and_learn_counts_unknown() {
    use crate::discovery::elf_needed::WatchedProvider;
    use crate::discovery::elf_needed::fixture as exf;
    let pid = std::process::id();
    let mut engine = Engine::empty();
    engine.arm_extensive(true, CapturePolicy::Allowlisted, None);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), pid).unwrap());
    let dir = tempfile::tempdir().unwrap();
    let provider = exf::write_elf(
        dir.path(),
        "libgap.so.1",
        &exf::build_elf(&exf::ElfSpec::lib(b"libgap.so.1", &[])),
    );
    let recorded = exf::write_elf(
        dir.path(),
        "gexe",
        &exf::build_elf(&exf::ElfSpec::exe(&[b"libgap.so.1"])),
    );
    let relearned = exf::write_elf(
        dir.path(),
        "rexec",
        &exf::build_elf(&exf::ElfSpec::exe(&[])),
    );
    let provider_id = exf::record_identity_of(&provider);
    engine.extensive.set_watched_for_test(vec![WatchedProvider {
        path: provider.clone(),
        soname: b"libgap.so.1".to_vec(),
        id: Some(provider_id),
    }]);
    // The learn resolves the re-exec'd image under the recorded
    // pair's key; the reopen re-verify must refuse the mismatch.
    engine
        .extensive
        .learn_scan_path(exf::record_identity_of(&recorded), &relearned);
    engine
        .extensive
        .learn_scan_path(exf::record_identity_of(&provider), &provider);
    let (dev, ino) = exf::record_identity_of(&recorded).words();
    // Past every admission bracket, deterministically.
    let ts = u64::MAX;
    let mut pending = PendingViewRetirements::new();
    let mut session = ScriptedSession::default();
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exec_record(pid, ts, dev, ino, 0),
        &mut pending,
    );
    let hints = engine.target_exec_hints().expect("armed target split");
    assert_eq!(hints.unknown, 1);
    assert_eq!(hints.total(), 1);
    assert_eq!(engine.extensive.analyses_run_for_test(), 1);
}

// 7.10b: under `--mode metrics` (aggregate policy) instance hooks
// never attach, so the exit-mapping split never arms there — the key
// stays absent instead of reading an all-`unknown` split. Profile
// and trace keep the split (see the `mapped` twins), and the gap-hint
// consumer still arms under metrics.
#[test]
fn aggregate_arm_exit_mapping_split_absent_under_metrics() {
    assert!(
        !CapturePolicy::AggregateOnly.wants_instance_hooks(),
        "aggregate-only sessions never attach instance hooks"
    );
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: PathBuf::from("/sys/fs/cgroup/test"),
        dir: Arc::new(File::open("/dev/null").unwrap()),
    };
    engine.arm_extensive(true, CapturePolicy::AggregateOnly, None);
    let mut session = ScriptedSession::default();
    assert!(
        session.instance_hooks_refused(),
        "the scripted metrics session refuses instance hooks"
    );
    let mut pending = PendingViewRetirements::new();
    let exec = observed_exec_record(7201, 5);
    engine.dispatch_lifecycle_record(&mut session, &exec, &mut pending);
    let mut exit = exit_mappings_record(7201, 11);
    exit.pointers[0] = 3;
    engine.dispatch_lifecycle_record(&mut session, &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert!(
        engine.gap_exit_mappings().is_none(),
        "no exit-mapping split without instance hooks"
    );
    assert!(engine.exit_mapping_reasons_for_test().is_empty());
    assert!(
        engine.gap_exe_hints().is_some(),
        "the gap-hint consumer still arms under metrics"
    );
}

// 7.10b: arming under aggregate policy (`--mode metrics`) seeds the
// gap stash ticketless, so a ticketless EXEC plus a novel unmatched
// exit classifies a real gap hint end to end.
#[test]
fn aggregate_arm_classifies_ticketless_gap_hints_end_to_end() {
    let pid = std::process::id();
    let (mut engine, _scope) = engine_over_cgroup_naming(&[pid]);
    engine.arm_extensive(true, CapturePolicy::AggregateOnly, None);
    let dir = tempfile::tempdir().unwrap();
    let (dev, ino) = gap_exe_hint_fixture(&mut engine, &dir, b"libgap.so.1", &[b"libgap.so.1"]);
    dispatch_gap_exe(
        &mut engine,
        &gap_exe_exec_record(pid, 100, dev, ino, 0),
        &gap_exe_exit_record(pid, 200),
    );
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert!(engine.target_exec_hints().is_none());
    let hints = engine.gap_exe_hints().expect("armed split");
    assert_eq!(hints.links_provider, 1);
    assert_eq!(hints.total(), 1);
}

// A matched leader exit drops its PID's exe-identity stash entry, so a
// later reused-PID gap exit cannot consume the dead generation's
// identity: the gap counts `unknown`, never the stale image's hint.
#[test]
fn opusrv_gap_stash_orphaned_by_matched_exit_never_binds_a_reused_pid() {
    let first = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let pid = first.pid();
    let admitted = first.admitted_ns();
    let (mut engine, _scope) = engine_over_cgroup_naming(&[pid]);
    engine.view_table.views.push(first);
    engine.seed_initial_cgroup_views();
    engine.arm_extensive(true, CapturePolicy::AggregateOnly, None);
    let dir = tempfile::tempdir().unwrap();
    let (dev, ino) = gap_exe_hint_fixture(&mut engine, &dir, b"libgap.so.1", &[b"libgap.so.1"]);
    let mut pending = PendingViewRetirements::new();
    let mut session = ScriptedSession::default();
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exec_record(pid, admitted + 10, dev, ino, 0),
        &mut pending,
    );
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exit_record(pid, admitted + 20),
        &mut pending,
    );
    // Nobody read what the process started in its place, before its end.
    assert_eq!(engine.pid_descendant_gaps(), 1);
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exit_record(pid, admitted + 30),
        &mut pending,
    );
    assert_eq!(engine.pid_descendant_gaps(), 2);
    let hints = engine.gap_exe_hints().expect("armed split");
    assert_eq!(hints.links_provider, 0);
    assert_eq!(hints.unknown, 1);
    assert_eq!(hints.total(), 1);
}

// A matched leader exit drops its PID's exec timing behind the
// late-watch rule, so a later reused-PID kind-7 exit reads
// `UnknownLateWatch`, never timely on the dead generation's EXEC.
#[test]
fn matched_exit_drops_exec_timing_so_reused_pid_reads_late_watch() {
    let first = ProcessView::open(ProcessViewId::for_test(1), std::process::id()).unwrap();
    let pid = first.pid();
    let admitted = first.admitted_ns();
    let (mut engine, _scope) = engine_over_cgroup_naming(&[pid]);
    engine.view_table.views.push(first);
    engine.seed_initial_cgroup_views();
    engine.arm_extensive(true, CapturePolicy::Allowlisted, None);
    let mut session = ScriptedSession::default();
    session.instance_hooks_live.set(true);
    let mut pending = PendingViewRetirements::new();
    let exec = observed_exec_record(pid, admitted + 10);
    engine.dispatch_lifecycle_record(&mut session, &exec, &mut pending);
    let exit = exit_mappings_record(pid, admitted + 20);
    engine.dispatch_lifecycle_record(&mut session, &exit, &mut pending);
    // Nobody read what the process started in its place, before its end.
    assert_eq!(engine.pid_descendant_gaps(), 1);
    let reused = exit_mappings_record(pid, admitted + 30);
    engine.dispatch_lifecycle_record(&mut session, &reused, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 2);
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

// B1 residual: an admission-covered unmatched exit drops its PID's
// exe-identity stash entry and exec timing, exactly like a matched
// exit. The view was removed by a scan/apply before the ring EXIT
// arrived, so the exit takes the no-view branch and is covered by
// the still-open admission: without the drop, a later reused-PID
// gap consumes the dead image (a wrong-process hint with no loss
// and no PARTIAL), and a reused-PID kind-7 exit reads timely on the
// dead EXEC. The first reused-PID exit is kind 7 so it pins both
// drops at once — the hint pins the stash drop and the reason pins
// the exec-timing drop — before any novel-path drop could mask a
// missing covered-path drop. Removing either drop re-arms its own
// stale read.
#[test]
fn covered_unmatched_exit_drops_stash_and_exec_timing_for_reused_pid() {
    let first = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let pid = first.pid();
    let admitted = first.admitted_ns();
    let (mut engine, _scope) = engine_over_cgroup_naming(&[pid]);
    engine.view_table.views.push(first);
    engine.seed_initial_cgroup_views();
    engine.arm_extensive(true, CapturePolicy::Allowlisted, None);
    let dir = tempfile::tempdir().unwrap();
    let (dev, ino) = gap_exe_hint_fixture(&mut engine, &dir, b"libgap.so.1", &[b"libgap.so.1"]);
    let mut pending = PendingViewRetirements::new();
    let mut session = ScriptedSession::default();
    session.instance_hooks_live.set(true);
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exec_record(pid, admitted + 10, dev, ino, 7),
        &mut pending,
    );
    assert_eq!(engine.extensive.stash_len_for_test(), 1);
    // A scan/apply retires the view before the ring EXIT arrives;
    // the admission stays open past the exit timestamp.
    engine.close_cgroup_admission(ProcessViewId::for_test(0), admitted + 25);
    engine.view_table.views.retain(|view| view.id() != ProcessViewId::for_test(0));
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exit_record(pid, admitted + 20),
        &mut pending,
    );
    // Nobody read what the process started in its place, before its end.
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert_eq!(engine.extensive.stash_len_for_test(), 0);
    // The first reused-PID exit is kind 7: it reads the stash entry
    // and exec timing the covered exit should have dropped, so a
    // missing covered-path drop surfaces here instead of being
    // masked by an earlier novel-path drop.
    let reused = exit_mappings_record(pid, admitted + 30);
    engine.dispatch_lifecycle_record(&mut session, &reused, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 2);
    let hints = engine.gap_exe_hints().expect("armed split");
    // The hint of the program that the member started.
    assert_eq!(hints.links_provider, 1);
    assert_eq!(hints.unknown, 1);
    assert_eq!(hints.total(), 2);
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

// A novel unmatched exit consumes its PID's stash entry and exec
// timing: a reused-PID kind-7 exit with no EXEC of its own reads
// unknown, never the dead generation's image or timing. The first
// leg is the positive control (a timely EXEC plus named slots reads
// Mapped); the second leg pins the novel-path drops.
#[test]
fn novel_exit_drops_stash_and_exec_timing_for_reused_pid() {
    let pid = 7451;
    let mut engine = armed_cgroup_engine();
    let dir = tempfile::tempdir().unwrap();
    let (dev, ino) = gap_exe_hint_fixture(&mut engine, &dir, b"libgap.so.1", &[b"libgap.so.1"]);
    let mut pending = PendingViewRetirements::new();
    let mut session = ScriptedSession::default();
    session.instance_hooks_live.set(true);
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exec_record(pid, 5, dev, ino, 7),
        &mut pending,
    );
    let mut first = exit_mappings_record(pid, 11);
    first.pointers[0] = 3;
    engine.dispatch_lifecycle_record(&mut session, &first, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert_eq!(
        engine.exit_mapping_reasons_for_test(),
        &[ExitMappingReason::Mapped]
    );
    // A reused PID with no EXEC of its own: the stash went with the
    // first exit (consume-once) and so did the exec timing, so even
    // named slots read late-watch unknown.
    let mut reused = exit_mappings_record(pid, 21);
    reused.pointers[0] = 3;
    engine.dispatch_lifecycle_record(&mut session, &reused, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 2);
    let hints = engine.gap_exe_hints().expect("armed split");
    assert_eq!(hints.links_provider, 1);
    assert_eq!(hints.unknown, 1);
    assert_eq!(hints.total(), 2);
    assert_eq!(
        engine
            .gap_exit_mappings()
            .map(|split| (split.mapped, split.unknown)),
        Some((1, 1))
    );
    assert_eq!(
        engine.exit_mapping_reasons_for_test(),
        &[
            ExitMappingReason::Mapped,
            ExitMappingReason::UnknownLateWatch
        ]
    );
}
