
/// A batch that leaves a stamped row pending never extends the
/// proven-clean instant; once the row decides, clean batches extend
/// it again.
#[test]
fn a_pending_row_withholds_the_proven_clean_instant_until_it_decides() {
    let (mut native, _) = watched_native();
    native.answer(7, 500, 41);
    native.read(Vec::new());
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(last_clean(&native.scene), Some(1_010));
    let row = native.row(41, 1, 7, 200, 0);
    native.read(vec![row]);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        native.scene.coordinator.registry.witness_census().pending,
        1
    );
    assert_eq!(
        last_clean(&native.scene),
        Some(1_010),
        "a stamped pending row withholds the clean instant"
    );
    native.drain();
    native.read(Vec::new());
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        native.scene.coordinator.registry.witness_census().pending,
        0
    );
    assert!(
        last_clean(&native.scene).is_some_and(|clean| clean > 1_010),
        "a decided row releases the clean instant: {:?}",
        last_clean(&native.scene)
    );
}

/// An unstamped pending row never decides before the finish flush, so
/// it never stalls the proven-clean instant — but the edge still
/// presents unknown while the row waits.
#[test]
fn an_unstamped_pending_row_does_not_stall_the_proven_clean_instant() {
    let (mut native, caller) = watched_native();
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 200, 0);
    let mut batch = native.stamps.read(native.domain, vec![row]);
    let NativeBatch::Witness(read) = &mut batch else {
        panic!("a witness read stages a witness batch");
    };
    read.rows_read_ns = u64::MAX;
    read.counts_read_ns = u64::MAX;
    native.stage(batch);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        native.scene.coordinator.registry.witness_census().pending,
        1
    );
    assert_eq!(
        last_clean(&native.scene),
        Some(1_010),
        "the clean instant extends through an undecidable row"
    );
    let presentation = presented(&native);
    let edge = presentation
        .edges
        .iter()
        .find(|edge| edge.caller == caller)
        .expect("the caller has a presented edge");
    assert_eq!(
        edge.coverage,
        UseCoverage::Unknown(UnknownReason::PendingFirstUse)
    );
}

// ---- R-C51-1: an unbound row of a watched caller's pid ----

/// A system-scope native lane with pid 7 (start 500) admitted at 50,
/// every endpoint attached at 100, and its edge watched since 120.
fn watched_native() -> (NativeScene, CallerId) {
    let mut scene = CaptureScene::new(2);
    scene.source.spawn(7, 500);
    let caller = scene
        .coordinator
        .adapter
        .admit(7, ImageAuthority::ScanPinned, 50)
        .unwrap();
    scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::System);
    let mut native = NativeScene::over(scene, 0);
    native.scene.attach_all(100, ScopeCustody::System);
    native.scene.project(7, 120);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(watched(&native.scene.coverage(caller)));
    (native, caller)
}

/// Absorbs an export-agreement-named module into the scene beside
/// its current endpoints: a `C_GetFunctionList` setup endpoint and
/// an ordinary `C_Initialize` endpoint. Returns the scene delta
/// member indexes of the setup and ordinary endpoints for row
/// building.
fn extend_with_setup(native: &mut NativeScene) -> (usize, usize) {
    use crate::discovery::inventory_attach_set::tests as fx;
    let path = native.scene.path.clone();
    let module = fx::module_with_named_targets(
        &native.scene.pins,
        &path,
        &[
            (&path, 0x2000, "C_GetFunctionList"),
            (&path, 0x2010, "C_Initialize"),
        ],
    );
    let policy =
        crate::plan::AdmissionPolicy::Inventory(native.scene.coordinator.attach_set.budget());
    let plan = fx::lower_named(std::slice::from_ref(&module), &native.scene.pins, policy);
    let absorbed = native
        .scene
        .coordinator
        .attach_set
        .absorb(&plan, &native.scene.pins);
    native
        .scene
        .coordinator
        .note_setup_endpoints(&plan, &absorbed);
    native
        .scene
        .delta
        .endpoints
        .extend(absorbed.delta.endpoints);
    native.scene.delta.objects.extend(absorbed.delta.objects);
    let setup = native
        .scene
        .delta
        .endpoints
        .iter()
        .position(|endpoint| endpoint.file_offset == 0x2000)
        .expect("the setup endpoint joined the delta");
    let ordinary = native
        .scene
        .delta
        .endpoints
        .iter()
        .position(|endpoint| endpoint.file_offset == 0x2010)
        .expect("the ordinary endpoint joined the delta");
    (setup, ordinary)
}

/// A watched native scene extended with an export-agreement-named
/// module beside the scene's two unnamed endpoints: a
/// `C_GetFunctionList` setup endpoint and an ordinary
/// `C_Initialize` endpoint. Returns the scene delta member indexes
/// of the setup and ordinary endpoints for row building.
pub(super) fn watched_native_with_setup() -> (NativeScene, CallerId, usize, usize) {
    let (mut native, caller) = watched_native();
    let (setup, ordinary) = extend_with_setup(&mut native);
    (native, caller, setup, ordinary)
}

/// [`extend_with_setup`] through the prepared absorb: the same
/// named module, but preparation retains every provider read and
/// the commit consumes the plan under the no-read invariant (any
/// retention or identity read at consumption fails the test),
/// then classifies from the absorb's own matches — the cgroup
/// commit shape.
fn extend_with_setup_prepared(native: &mut NativeScene) -> (usize, usize) {
    use crate::discovery::inventory_attach_set::tests as fx;
    let path = native.scene.path.clone();
    let module = fx::module_with_named_targets(
        &native.scene.pins,
        &path,
        &[
            (&path, 0x2000, "C_GetFunctionList"),
            (&path, 0x2010, "C_Initialize"),
        ],
    );
    let policy =
        crate::plan::AdmissionPolicy::Inventory(native.scene.coordinator.attach_set.budget());
    let plan = fx::lower_named(std::slice::from_ref(&module), &native.scene.pins, policy);
    let prepared = native
        .scene
        .coordinator
        .attach_set
        .prepare_absorption(&native.scene.pins, |_| true)
        .unwrap();
    let absorbed = crate::discovery::inventory_attach_set::provider_read_test::observe_all(
        || panic!("prepared consumption must not retain or stat again"),
        || {
            prepared
                .absorb(&plan, &native.scene.pins, |_| true)
                .unwrap()
        },
    );
    native
        .scene
        .coordinator
        .note_setup_endpoints(&plan, &absorbed);
    native
        .scene
        .delta
        .endpoints
        .extend(absorbed.delta.endpoints);
    native.scene.delta.objects.extend(absorbed.delta.objects);
    let setup = native
        .scene
        .delta
        .endpoints
        .iter()
        .position(|endpoint| endpoint.file_offset == 0x2000)
        .expect("the setup endpoint joined the delta");
    let ordinary = native
        .scene
        .delta
        .endpoints
        .iter()
        .position(|endpoint| endpoint.file_offset == 0x2010)
        .expect("the ordinary endpoint joined the delta");
    (setup, ordinary)
}

/// [`watched_native_with_setup`] through the prepared absorb (see
/// [`extend_with_setup_prepared`]).
pub(super) fn watched_native_with_setup_prepared() -> (NativeScene, CallerId, usize, usize) {
    let (mut native, caller) = watched_native();
    let (setup, ordinary) = extend_with_setup_prepared(&mut native);
    (native, caller, setup, ordinary)
}

/// A watched native scene whose caller was admitted while its
/// `/proc` was unreadable, so the record never learned a start
/// time — extended with the setup module like
/// [`watched_native_with_setup`].
pub(super) fn watched_native_blind_with_setup() -> (NativeScene, CallerId, usize, usize) {
    let mut scene = CaptureScene::new(2);
    scene.source.spawn(7, 500);
    scene.source.blind(7);
    let caller = scene
        .coordinator
        .adapter
        .admit(7, ImageAuthority::ScanPinned, 50)
        .unwrap();
    // Transient race: readable again right after admission, but the
    // record never learned the start time.
    scene.source.unblind(7);
    scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::System);
    let mut native = NativeScene::over(scene, 0);
    native.scene.attach_all(100, ScopeCustody::System);
    native.scene.project(7, 120);
    native.scene.coordinator.commit_batch(false).unwrap();
    let (setup, ordinary) = extend_with_setup(&mut native);
    (native, caller, setup, ordinary)
}

/// The pair target base for `row`'s pair after publication, across
/// all target states: the absolute count accounted so far.
pub(super) fn pair_base(native: &NativeScene, row: &WitnessRow) -> u64 {
    let key = PairKey::of(row);
    match native.scene.coordinator.pairs.pair_targets.get(&key) {
        Some(
            PairTarget::Pending { base, .. }
            | PairTarget::Bound { base, .. }
            | PairTarget::Dropped { base, .. }
            | PairTarget::Suspended { base, .. },
        ) => *base,
        None => panic!("the row's pair has a target"),
    }
}

/// The pair target staged count for `row`'s pair, when its state
/// carries one: the absolute count staged so far.
pub(super) fn pair_staged(native: &NativeScene, row: &WitnessRow) -> Option<u64> {
    let key = PairKey::of(row);
    match native.scene.coordinator.pairs.pair_targets.get(&key) {
        Some(PairTarget::Pending { staged, .. } | PairTarget::Bound { staged, .. }) => {
            Some(*staged)
        }
        Some(_) => None,
        None => panic!("the row's pair has a target"),
    }
}

/// Rebase-disclosure gaps on the scene: the seed base discloses
/// its window through exactly one, and a base-0 bind discloses
/// none.
pub(super) fn rebase_gaps(native: &NativeScene) -> usize {
    native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == crate::discovery::caller_registry::DEMOTED_COUNT_PLACED)
        .count()
}

fn use_before_admission(coverage: &UseCoverage) -> bool {
    matches!(
        coverage,
        UseCoverage::Unknown(UnknownReason::UseBeforeAdmission)
    )
}

#[test]
fn a_row_from_before_admission_with_an_exec_in_its_window_downgrades_the_watch_for_good() {
    // Read after the admission: the row predates it (t0 40 < 50) and
    // an exec at 45 sits strictly inside the late window, so the row
    // keeps BeforeAdmission. The hook predates the admission, so the
    // scan lane mints no successor for it.
    let (mut native, caller) = watched_native();
    native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
    let at = native.stamps.tick();
    let drain = exec_hook_drain(native.domain, at, 45);
    let receipt = native.stage(NativeBatch::Lifecycle(drain));
    assert!(receipt.events.is_empty(), "{:?}", receipt.events);
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 40, 0);
    native.witness(vec![row]);
    let census = native.scene.coordinator.registry.witness_census();
    assert_eq!(
        census.unbound.get(&UnboundReason::BeforeAdmission),
        Some(&1)
    );
    assert!(
        use_before_admission(&native.scene.coverage(caller)),
        "{:?}",
        native.scene.coverage(caller)
    );
    // Sticky: later passes and the stop never restore a watch.
    native.scene.project(7, 2_000);
    native.scene.coordinator.commit_batch(false).unwrap();
    native.scene.coordinator.end_capture_coverage(3_000);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(use_before_admission(&native.scene.coverage(caller)));
}

#[test]
fn a_post_exit_row_past_the_observed_exit_keeps_the_before_admission_label() {
    // The caller was admitted (at 50), then exited (observed at 500);
    // its row at 1_500 falls past the observed exit, so the retired
    // lifetime does not contain it. The exit-miss wording is limited
    // to holders whose lifetime contains the row; this row keeps the
    // general fail-safe label.
    let (mut native, caller) = watched_native();
    native.scene.source.kill(7);
    let observed: BTreeSet<u32> = BTreeSet::new();
    let events = native.scene.coordinator.adapter.reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        500,
    );
    assert_eq!(events.len(), 1);
    assert!(native.scene.coordinator.adapter.live_id(7).is_none());
    let row = native.row(41, 1, 7, 1_500, 0);
    native.witness(vec![row]);
    let census = native.scene.coordinator.registry.witness_census();
    assert_eq!(census.unbound.get(&UnboundReason::NoLiveCaller), Some(&1));
    let coverage = native.scene.coverage(caller);
    assert_eq!(
        coverage,
        UseCoverage::Unknown(UnknownReason::UseBeforeAdmission),
        "{coverage:?}"
    );
}

#[test]
fn a_post_admission_exit_row_inside_the_lifetime_says_the_caller_exited_before_it_could_be_matched()
{
    // The caller was admitted (at 50), then exited (observed at 500);
    // a second holder of the pid keeps the row at 400 ambiguous (two
    // holders), but the row falls inside the first lifetime, so the
    // sticky downgrade says the caller exited before it could be
    // matched, not "before admission".
    let (mut native, caller) = watched_native();
    native.scene.source.kill(7);
    let observed: BTreeSet<u32> = BTreeSet::new();
    let events = native.scene.coordinator.adapter.reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        500,
    );
    assert_eq!(events.len(), 1);
    native.scene.source.spawn(7, 600);
    let second = native
        .scene
        .coordinator
        .adapter
        .admit(7, ImageAuthority::ScanPinned, 600)
        .unwrap();
    native.scene.project(7, 650);
    native.scene.coordinator.commit_batch(false).unwrap();
    native.scene.source.kill(7);
    let events = native.scene.coordinator.adapter.reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        700,
    );
    assert_eq!(events.len(), 1);
    assert!(native.scene.coordinator.adapter.live_id(7).is_none());
    let row = native.row(41, 1, 7, 400, 0);
    native.witness(vec![row]);
    let census = native.scene.coordinator.registry.witness_census();
    assert_eq!(census.unbound.get(&UnboundReason::NoLiveCaller), Some(&1));
    let coverage = native.scene.coverage(caller);
    assert_eq!(
        coverage,
        UseCoverage::Unknown(UnknownReason::CallerExitedBeforeMatch),
        "{coverage:?}"
    );
    assert!(
        use_before_admission(&native.scene.coverage(second)),
        "the later holder predates the row: {:?}",
        native.scene.coverage(second)
    );
    assert_eq!(
        UnknownReason::CallerExitedBeforeMatch.text(),
        "the caller exited before it could be matched"
    );
    assert_eq!(
        UnknownReason::CallerExitedBeforeMatch.code(),
        "caller_exited_before_match"
    );
}

#[test]
fn a_post_admission_retained_exec_void_keeps_the_before_admission_label() {
    // `use_before_admission` is the general fail-safe label: a retained
    // row voided by an exec record reads it even when its admission
    // provably predates the row. Only exit-miss rows carry the
    // post-admission wording; no post-admission exec-void label exists.
    let (mut native, caller) = watched_native();
    native.scene.source.kill(7);
    let observed: BTreeSet<u32> = BTreeSet::new();
    let events = native.scene.coordinator.adapter.reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        500,
    );
    assert_eq!(events.len(), 1);
    assert!(native.scene.coordinator.adapter.live_id(7).is_none());
    // An exec of the tgid after the admission voids the retained
    // identity (no live caller, so the hook mints nothing).
    let at = native.stamps.tick();
    native.stage(NativeBatch::Lifecycle(exec_hook_drain(
        native.domain,
        at,
        600,
    )));
    // The row falls inside the retired lifetime (admitted at 50, the
    // exit observed at 500), so the void is the exec, not the exit.
    let row = native.row(41, 1, 7, 400, 0);
    native.witness(vec![row]);
    let census = native.scene.coordinator.registry.witness_census();
    assert_eq!(
        census.unbound.get(&UnboundReason::ExecAfterAdmission),
        Some(&1)
    );
    assert_eq!(
        native.scene.coverage(caller),
        UseCoverage::Unknown(UnknownReason::UseBeforeAdmission),
        "the exec void keeps the pre-admission label"
    );
}

#[test]
fn a_short_lived_pid_caller_binds_its_in_lifetime_row_and_counts() {
    // F4 e2e through CallerAdapter::retained_callers: the caller was
    // admitted at 50 and exited (observed at 500); its row at 400
    // falls inside the retired lifetime with unambiguous retained
    // identity, so it binds and counts on the edge.
    let (mut native, caller) = watched_native();
    native.scene.source.kill(7);
    let observed: BTreeSet<u32> = BTreeSet::new();
    let events = native.scene.coordinator.adapter.reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        500,
    );
    assert_eq!(events.len(), 1);
    assert!(native.scene.coordinator.adapter.live_id(7).is_none());
    let row = native.row(41, 1, 7, 400, 0);
    native.witness(vec![row]);
    let census = native.scene.coordinator.registry.witness_census();
    assert_eq!((census.rows, census.bound, census.pending), (1, 1, 0));
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert!(edge.entry_count > 0, "the bound row counts");
    assert!(
        matches!(native.scene.coverage(caller), UseCoverage::Counted { .. }),
        "{:?}",
        native.scene.coverage(caller)
    );
}

#[test]
fn a_system_scope_retained_row_stays_unbound() {
    // PID-scope-only fallback: the same retired caller with an
    // in-lifetime row stays NoLiveCaller under system scope, where
    // entry probes attach to all processes and a reused pid may have
    // fired them. Only the engine scope differs from the bound twin.
    let (mut native, caller) = watched_native();
    native.scene.coordinator.engine.inputs.scope = Scope::System;
    native.scene.source.kill(7);
    let observed: BTreeSet<u32> = BTreeSet::new();
    let events = native.scene.coordinator.adapter.reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        500,
    );
    assert_eq!(events.len(), 1);
    assert!(native.scene.coordinator.adapter.live_id(7).is_none());
    let row = native.row(41, 1, 7, 400, 0);
    native.witness(vec![row]);
    let census = native.scene.coordinator.registry.witness_census();
    assert_eq!(census.bound, 0);
    assert_eq!(census.unbound.get(&UnboundReason::NoLiveCaller), Some(&1));
    assert!(
        !matches!(native.scene.coverage(caller), UseCoverage::Counted { .. }),
        "{:?}",
        native.scene.coverage(caller)
    );
}

/// One `LEADER_EXIT` lifecycle record for pid 7 stamped `hook_ts_ns`,
/// drained at `at`.
fn leader_exit_drain(domain: NativeDomainId, at: u64, hook_ts_ns: u64) -> DiscoveryBatch {
    let mut drain = DiscoveryBatch::scripted(domain, Vec::new(), at);
    // SAFETY: DiscoveryRecord contains only integer fields; this is the
    // same fixed, zero-reserved lifecycle wire shape the real producer emits.
    let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.hook_ts_ns = hook_ts_ns;
    record.pid_tgid = (7u64 << 32) | 7u64;
    record.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
    drain.records.push(record);
    drain
}

/// Runs `body` under the agreeing PID numbering, independent of the
/// host (a nested test sandbox discards every leader-exit hook).
fn agreeing<R>(body: impl FnOnce() -> R) -> R {
    crate::pidns::test_seam::with_numbering(crate::pidns::test_seam::initial(), body)
}

/// A system-scope scene whose pid 7 holder (start time 500) is
/// admitted through the production detection path with pass start
/// 50 and the sampled detection `stamp` (`None`: the detection
/// clock failed, so the admission is unstamped). `disturb` runs
/// inside the detection sample: exit- and reuse-during-admission
/// shapes. Clocks are comparable.
fn proven_system_native_shaped(
    stamp: Option<u64>,
    mut disturb: impl FnMut(&crate::discovery::caller_registry::tests::ScriptedSource),
) -> (NativeScene, CallerId) {
    let mut scene = CaptureScene::new(2);
    scene.source.spawn(7, 500);
    let source = scene.source.clone();
    scene.coordinator.adapter.reconcile_detected(
        &[7].into_iter().collect(),
        &mut |_| ImageAuthority::ScanPinned,
        50,
        &mut || {
            disturb(&source);
            stamp
        },
    );
    let caller = scene.coordinator.adapter.live_id(7).expect("admitted");
    let record = scene.coordinator.adapter.record(caller).unwrap();
    assert_eq!(
        (record.first_seen_ns, record.admitted_ns),
        (50, stamp.map(|s| s.max(50)).unwrap_or(0))
    );
    scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::System);
    let mut native = NativeScene::over(scene, 0);
    native.scene.attach_all(100, ScopeCustody::System);
    native.scene.project(7, 120);
    native.scene.coordinator.commit_batch(false).unwrap();
    native.scene.coordinator.engine.inputs.scope = Scope::System;
    native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
    (native, caller)
}

/// A system-scope scene whose pid 7 holder (start time 500) is
/// admitted through the production detection path with a distinct
/// pass start (50) and detection stamp (200). `race` kills the
/// process inside the detection sample: the exit-during-admission
/// shape. Clocks are comparable.
fn proven_system_native(race: bool) -> (NativeScene, CallerId) {
    proven_system_native_shaped(Some(200), |source| {
        if race {
            source.kill(7);
        }
    })
}

/// Retires pid 7's caller as exited (reconcile at 500), then stages
/// each leader-exit hook in order, the order a pass drains them in.
fn retire_then_exits(native: &mut NativeScene, hooks: &[u64]) {
    native.scene.source.kill(7);
    let observed: BTreeSet<u32> = BTreeSet::new();
    native
        .scene
        .coordinator
        .adapter
        .reconcile(&observed, &mut |_| ImageAuthority::ScanPinned, 500);
    assert!(native.scene.coordinator.adapter.live_id(7).is_none());
    for &hook in hooks {
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain(
            native.domain,
            at,
            hook,
        )));
    }
}

/// Admits and retires `generations` proven holders of `pid` in
/// order through the production detection path, with distinct
/// start times and increasing detection stamps (holder `i` is
/// proven alive at `1_000 + i * 100`). Each generation is
/// projected while live, so its bound rows edge it after it
/// retires. Returns the holders oldest-first. The scene must
/// already carry coverage and the attach set; the caller commits
/// after populating every hot pid.
fn admit_hot_pid(scene: &mut CaptureScene, pid: u32, generations: usize) -> Vec<CallerId> {
    assert!((2..=4000).contains(&generations));
    let mut holders = Vec::with_capacity(generations);
    for i in 0..generations {
        let stamp = 1_000 + i as u64 * 100;
        scene.source.spawn(pid, 500 + i as u64);
        scene.coordinator.adapter.reconcile_detected(
            &[pid].into_iter().collect(),
            &mut |_| ImageAuthority::ScanPinned,
            50,
            &mut || Some(stamp),
        );
        let caller = scene
            .coordinator
            .adapter
            .live_id(pid)
            .expect("hot generation admitted");
        holders.push(caller);
        scene.project(pid, stamp + 10);
        scene.source.kill(pid);
        scene.coordinator.adapter.reconcile(
            &BTreeSet::new(),
            &mut |_| ImageAuthority::ScanPinned,
            300_000 + i as u64,
        );
        assert!(scene.coordinator.adapter.live_id(pid).is_none());
    }
    let proven: Vec<(CallerId, u64)> = scene.coordinator.adapter.leader_proven(pid).collect();
    assert_eq!(proven.len(), generations, "every generation proven");
    assert_eq!(
        proven.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        holders,
        "proven holders stay oldest-first"
    );
    assert_eq!(proven.first().map(|(_, alive)| *alive), Some(1_000));
    assert_eq!(
        proven.last().map(|(_, alive)| *alive),
        Some(1_000 + (generations as u64 - 1) * 100)
    );
    holders
}

/// A system-scope scene with `generations` proven pid 7 holders
/// (see [`admit_hot_pid`]) finished for staging: coverage,
/// attach, system scope and comparable exit clocks.
fn hot_pid_system_native(generations: usize) -> (NativeScene, Vec<CallerId>) {
    let mut scene = CaptureScene::new(2);
    scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::System);
    let mut native = NativeScene::over(scene, 0);
    native.scene.attach_all(100, ScopeCustody::System);
    let holders = admit_hot_pid(&mut native.scene, 7, generations);
    native.scene.coordinator.commit_batch(false).unwrap();
    native.scene.coordinator.engine.inputs.scope = Scope::System;
    native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
    (native, holders)
}

/// One `LEADER_EXIT` lifecycle batch carrying every hook for `pid`
/// in record order.
fn leader_exit_drain_many(
    domain: NativeDomainId,
    at: u64,
    pid: u32,
    hooks: &[u64],
) -> DiscoveryBatch {
    let mut drain = DiscoveryBatch::scripted(domain, Vec::new(), at);
    for &hook_ts_ns in hooks {
        // SAFETY: DiscoveryRecord contains only integer fields;
        // this is the same fixed, zero-reserved lifecycle wire
        // shape the real producer emits.
        let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.hook_ts_ns = hook_ts_ns;
        record.pid_tgid = ((pid as u64) << 32) | pid as u64;
        record.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
        drain.records.push(record);
    }
    drain
}

/// `count` rows for pid 7, one per holder starting at `start`:
/// row `i` sits at holder `start + i`'s exclusive window
/// (`alive + 25`, inside `[alive, alive + 50)` once that holder's
/// exit stamps) with a distinct ticket and exec, so every row
/// binds its own holder with no shared cached image.
fn hot_rows(native: &NativeScene, start: usize, count: usize) -> Vec<WitnessRow> {
    (0..count)
        .map(|i| {
            let holder = start + i;
            native.row(
                5_000 + holder as u64,
                9_000 + holder as u64,
                7,
                1_025 + holder as u64 * 100,
                0,
            )
        })
        .collect()
}

/// Stamps the first `count` holders of `pid` with their own exits
/// (`alive + 50`) in batches of at most 59 hooks, so every setup
/// batch fits its holder pool and never defers: row `i` then
/// resolves exactly to holder `i`.
fn stamp_hot_exits(native: &mut NativeScene, pid: u32, count: usize) {
    for batch in (0..count).collect::<Vec<_>>().chunks(59) {
        let hooks: Vec<u64> = batch.iter().map(|&i| 1_050 + i as u64 * 100).collect();
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain_many(
            native.domain,
            at,
            pid,
            &hooks,
        )));
    }
}

/// Every staged use edge belongs to `holder`: exact attribution
/// with no caller edge anywhere else. Only edges with a positive
/// count count: projection leaves a zero-count edge per holder.
fn assert_only_holder_edged(native: &NativeScene, holder: CallerId) {
    let edges: Vec<(CallerId, u64)> = native
        .scene
        .coordinator
        .registry
        .edges()
        .map(|edge| (edge.caller, edge.entry_count))
        .filter(|&(_, count)| count > 0)
        .collect();
    assert!(!edges.is_empty(), "the bound rows edged their holder");
    for &(held, _) in &edges {
        assert_eq!(held, holder, "no row edged another holder: {edges:?}");
    }
}

/// The staged use edges belong exactly to `holders`, one edge per
/// holder: every row bound its own holder, nothing else edged.
/// Only edges with a positive count count (see above).
fn assert_holders_edged(native: &NativeScene, holders: &[CallerId]) {
    let mut edged: Vec<CallerId> = native
        .scene
        .coordinator
        .registry
        .edges()
        .filter(|edge| edge.entry_count > 0)
        .map(|edge| edge.caller)
        .collect();
    edged.sort();
    let mut expected = holders.to_vec();
    expected.sort();
    assert_eq!(edged, expected, "every row edged exactly its own holder");
}

fn bound_census(native: &NativeScene) -> (u64, u64, u64) {
    let census = native.scene.coordinator.registry.witness_census();
    (census.rows, census.bound, census.pending)
}

fn no_live_caller(native: &NativeScene) -> Option<u64> {
    native
        .scene
        .coordinator
        .registry
        .witness_census()
        .unbound
        .get(&UnboundReason::NoLiveCaller)
        .copied()
}

#[test]
fn a_system_scope_row_before_the_witnessed_leader_exit_binds() {
    // Healthy twin: the leader was proven alive at its detection
    // (200) and the kernel stamped its exit at 450, so the tgid was
    // the caller's throughout [200, 450): the row at 300 binds and
    // counts.
    agreeing(|| {
        let (mut native, caller) = proven_system_native(false);
        retire_then_exits(&mut native, &[450]);
        let row = native.row(41, 1, 7, 300, 0);
        native.witness(vec![row]);
        assert_eq!(bound_census(&native), (1, 1, 0));
        assert!(
            matches!(native.scene.coverage(caller), UseCoverage::Counted { .. }),
            "{:?}",
            native.scene.coverage(caller)
        );
    });
}

#[test]
fn a_system_scope_row_read_before_the_leader_exit_arrives_binds_on_resight() {
    // The row is read before its leader exit drains: it joins the
    // owed queue, and the next batch's re-sight finds the now
    // witnessed lifetime instead of deciding it sightingless.
    agreeing(|| {
        let (mut native, caller) = proven_system_native(false);
        retire_then_exits(&mut native, &[]);
        let row = native.row(41, 1, 7, 300, 0);
        let read = native.stamps.read(native.domain, vec![row]);
        native.stage(read);
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain(
            native.domain,
            at,
            450,
        )));
        native.witness(Vec::new());
        assert_eq!(bound_census(&native), (1, 1, 0));
        assert!(
            matches!(native.scene.coverage(caller), UseCoverage::Counted { .. }),
            "{:?}",
            native.scene.coverage(caller)
        );
    });
}

#[test]
fn a_system_scope_row_before_the_proven_alive_instant_stays_unbound() {
    // Review finding 1: the pass started at 50 but the leader was
    // proven alive only at its detection (200). A predecessor holder
    // of the pid called at 100 and exited at 150; its row must not
    // fall inside the successor's lifetime through the pass-start
    // stamp.
    agreeing(|| {
        let (mut native, caller) = proven_system_native(false);
        retire_then_exits(&mut native, &[150, 450]);
        let row = native.row(41, 1, 7, 100, 0);
        native.witness(vec![row]);
        assert_eq!(bound_census(&native), (1, 0, 0));
        assert_eq!(no_live_caller(&native), Some(1));
        assert!(
            !matches!(native.scene.coverage(caller), UseCoverage::Counted { .. }),
            "{:?}",
            native.scene.coverage(caller)
        );
    });
}

#[test]
fn a_system_scope_pre_proof_row_read_before_the_exit_arrives_stays_unbound_on_resight() {
    // Re-sight twin of the proven-alive lower bound: the
    // predecessor row (100) is read before any exit drains, so it
    // joins the owed queue. When the exits (150, then 450) arrive,
    // the re-sight must still refuse it: 100 predates the
    // proven-alive instant (200).
    agreeing(|| {
        let (mut native, caller) = proven_system_native(false);
        retire_then_exits(&mut native, &[]);
        let row = native.row(41, 1, 7, 100, 0);
        let read = native.stamps.read(native.domain, vec![row]);
        native.stage(read);
        for hook in [150, 450] {
            let at = native.stamps.tick();
            native.stage(NativeBatch::Lifecycle(leader_exit_drain(
                native.domain,
                at,
                hook,
            )));
        }
        native.witness(Vec::new());
        assert_eq!(bound_census(&native), (1, 0, 0));
        assert_eq!(no_live_caller(&native), Some(1));
        assert!(
            !matches!(native.scene.coverage(caller), UseCoverage::Counted { .. }),
            "{:?}",
            native.scene.coverage(caller)
        );
    });
}
