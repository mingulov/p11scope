
/// A scripted pin: (pid, generation). Two generations of one pid are two
/// processes.
type Pin = (u32, u64);

#[derive(Default)]
struct World {
    live: HashMap<u32, (CallerId, u64, Pin)>,
    /// Retained incarnations per pid (live plus retired-with-evidence),
    /// in admission order. Scripted scan-time identity, never a host read.
    retained: HashMap<u32, Vec<RetainedCaller>>,
    /// What a cookie query through a pin answers, per domain.
    answers: HashMap<(Pin, NativeDomainId), CookieQuery>,
    queries: usize,
    /// Live-caller lookups served (read-time and re-sight): the
    /// visit charge of each pass. Resettable between batches.
    lookups: std::cell::Cell<usize>,
}

impl World {
    fn admit(&mut self, pid: u32, generation: u64, caller: u32, first_seen_ns: u64) -> CallerId {
        let id = CallerId(caller);
        self.live
            .insert(pid, (id, first_seen_ns, (pid, generation)));
        id
    }

    fn retire(&mut self, pid: u32) {
        self.live.remove(&pid);
    }

    /// Script one retained incarnation for `pid`: the scan-time identity
    /// (start time, exe presence, and the exec detector) with its
    /// monotonic lifetime (`first_seen_ns`, and `last_seen_ns` when
    /// `retired`). Exe presence and the exec detector are independent
    /// script inputs: an exe readable now may still have no observed
    /// detector (admitted while unreadable).
    #[allow(clippy::too_many_arguments)]
    fn retain(
        &mut self,
        pid: u32,
        caller: u32,
        first_seen_ns: u64,
        last_seen_ns: u64,
        retired: bool,
        start_time: Option<u64>,
        exe_present: bool,
        exec_observed: bool,
        lifecycle: super::super::caller_registry::CallerLifecycle,
    ) -> CallerId {
        let id = CallerId(caller);
        self.retained.entry(pid).or_default().push(RetainedCaller {
            id,
            first_seen_ns,
            last_seen_ns,
            retired,
            start_time,
            exe_present,
            exec_observed,
            lifecycle,
        });
        id
    }

    fn answer(&mut self, pid: u32, generation: u64, domain: NativeDomainId, query: CookieQuery) {
        self.answers.insert(((pid, generation), domain), query);
    }
}

fn cookie(domain: NativeDomainId, value: u64) -> CookieQuery {
    CookieQuery::Cookie(DomainCookie::scripted(domain, value))
}

fn row(domain: NativeDomainId, ticket: u64, exec: u64, tgid: u32, t0: u64) -> WitnessRow {
    row_on(domain, ticket, exec, tgid, t0, 0)
}

fn row_on(
    domain: NativeDomainId,
    ticket: u64,
    exec: u64,
    tgid: u32,
    t0: u64,
    object: u32,
) -> WitnessRow {
    WitnessRow::scripted(
        domain,
        ticket,
        exec,
        AttachObjectId::scripted(object),
        EndpointId(object),
        tgid,
        t0,
    )
}

/// One witness read whose health (read first, at `at_ns`) shows `ring_loss`
/// lost lifecycle records so far; `None` makes the health unreadable.
fn read_at(
    domain: NativeDomainId,
    rows: Vec<WitnessRow>,
    at_ns: u64,
    ring_loss: Option<u64>,
) -> WitnessBatch {
    WitnessBatch {
        domain,
        phase: CapturePhase::Active,
        rows,
        integrity: Vec::new(),
        integrity_total: 0,
        visited: 0,
        sweep_completed: true,
        sweeps_completed: 1,
        row_bound_reached: false,
        deadline_reached: false,
        read_failures: Vec::new(),
        unrecorded_rows: 0,
        sweep_gaps: false,
        counts: Vec::new(),
        refresh_sweep_completed: true,
        refresh_sweep_gaps: false,
        refresh_deadline_reached: false,
        refresh_sweeps_completed: 1,
        seen_rows: 0,
        pair_limit: 65_536,
        health: CaptureHealth {
            discovery_counters: ring_loss.map(|loss| [loss, 0, 0, 0, 0]),
            ..CaptureHealth::default()
        },
        health_regression: None,
        health_unproven: None,
        health_baseline_ns: 0,
        health_read_ns: at_ns,
        rows_anchor_ns: at_ns + 1,
        rows_read_ns: at_ns + 1,
        counts_read_ns: at_ns + 1,
        changed_objects: Vec::new(),
        files: Default::default(),
        custody: ScopeCustody::System,
        custody_proven_ns: None,
        lifecycle_proven_ns: u64::MAX,
        lifecycle_loss: None,
        unsettled: false,
    }
}

fn exec_record(tgid: u32, ts: u64) -> DiscoveryRecord {
    // SAFETY: `DiscoveryRecord` is a plain `repr(C)` integer record; all
    // zeroes is a valid value (the same construction engine tests use).
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_EXEC;
    record.pid_tgid = (u64::from(tgid) << 32) | u64::from(tgid);
    record.hook_ts_ns = ts;
    record
}

/// A complete drain of `domain` that started at `at_ns`.
fn drained(domain: NativeDomainId, execs: &[(u32, u64)], at_ns: u64) -> DiscoveryBatch {
    DiscoveryBatch::scripted(
        domain,
        execs
            .iter()
            .map(|(tgid, ts)| exec_record(*tgid, *ts))
            .collect(),
        at_ns,
    )
}

struct Run {
    binder: NativeBinder,
    world: World,
    domain: NativeDomainId,
    clock: u64,
}

impl Run {
    /// A domain whose exec coverage began at 0, before every admission
    /// these tests script (the coverage tests set their own).
    fn new() -> Self {
        Self::with_limits(BinderLimits::default())
    }

    fn with_limits(limits: BinderLimits) -> Self {
        let domain = NativeDomainId::mint();
        let mut binder = NativeBinder::new(limits);
        // Scripted scenes define their own clocks: comparable here,
        // whatever time namespace the test host runs under.
        binder.set_exit_clocks_comparable(true);
        binder.note_exec_coverage(ExecCoverage::scripted(domain, 0));
        Self {
            binder,
            world: World::default(),
            domain,
            clock: 1_000,
        }
    }

    /// A domain whose exec coverage began at `start_ns`.
    fn covered_from(start_ns: u64) -> Self {
        let domain = NativeDomainId::mint();
        let mut binder = NativeBinder::new(BinderLimits::default());
        binder.set_exit_clocks_comparable(true);
        binder.note_exec_coverage(ExecCoverage::scripted(domain, start_ns));
        Self {
            binder,
            world: World::default(),
            domain,
            clock: 1_000,
        }
    }

    fn tick(&mut self) -> u64 {
        self.clock += 10;
        self.clock
    }

    fn read(&mut self, rows: Vec<WitnessRow>) {
        self.read_with_loss(rows, 0);
    }

    fn read_with_loss(&mut self, rows: Vec<WitnessRow>, ring_loss: u64) {
        let domain = self.domain;
        self.read_domain(domain, rows, Some(ring_loss));
    }

    fn read_domain(
        &mut self,
        domain: NativeDomainId,
        rows: Vec<WitnessRow>,
        loss: Option<u64>,
    ) -> ResightOutcome {
        let at = self.tick();
        let batch = read_at(domain, rows, at, loss);
        let World {
            live,
            retained,
            answers,
            queries,
            lookups,
        } = &mut self.world;
        let lookup = Lookup(live, retained, lookups);
        let mut identity = AnswerTable { answers, queries };
        self.binder.absorb_witnesses(&batch, &lookup, &mut identity)
    }

    fn drain(&mut self, execs: &[(u32, u64)]) {
        let domain = self.domain;
        let at = self.tick();
        self.binder.absorb_lifecycle(&drained(domain, execs, at));
    }

    /// Both horizons after everything read so far: a complete drain, then
    /// a readable health read with no rows.
    fn settle(&mut self) {
        self.drain(&[]);
        self.read(Vec::new());
    }

    fn verdicts(&mut self) -> Vec<Binding> {
        self.binder
            .take_decisions()
            .into_iter()
            .map(|decision| decision.binding)
            .collect()
    }
}

struct Lookup<'a>(
    &'a HashMap<u32, (CallerId, u64, Pin)>,
    &'a HashMap<u32, Vec<RetainedCaller>>,
    &'a std::cell::Cell<usize>,
);

impl CallerLookup<Pin> for Lookup<'_> {
    fn live_caller(&self, pid: u32) -> Option<LiveCaller<'_, Pin>> {
        self.2.set(self.2.get() + 1);
        self.0.get(&pid).map(|(id, first_seen_ns, pin)| LiveCaller {
            id: *id,
            first_seen_ns: *first_seen_ns,
            unchanged_ns: Some(*first_seen_ns),
            pin,
        })
    }

    fn retained_callers(&self, pid: u32) -> Vec<RetainedCaller> {
        self.1.get(&pid).cloned().unwrap_or_default()
    }
}

struct AnswerTable<'a> {
    answers: &'a HashMap<(Pin, NativeDomainId), CookieQuery>,
    queries: &'a mut usize,
}

impl NativeIdentity<Pin> for AnswerTable<'_> {
    fn owner_image(&mut self, _: u32) -> Option<BoundImage> {
        None
    }

    fn query_cookie(&mut self, domain: NativeDomainId, pin: &Pin) -> CookieQuery {
        *self.queries += 1;
        self.answers
            .get(&(*pin, domain))
            .cloned()
            .unwrap_or(CookieQuery::NoCookie)
    }
}

const T: u32 = 4242;

fn metadata_record(
    id: CallerId,
    pid: u32,
    admitted: u64,
) -> super::super::caller_registry::CallerRecord {
    use super::super::caller_registry::{CallerLifecycle, CallerRecord, ImageAuthority};
    CallerRecord {
        id,
        pid,
        start_time: Some(1),
        incarnation: 0,
        exe: None,
        app_hint: None,
        launched_by: Vec::new(),
        launcher_gap: None,
        launched_by_origin: LauncherOrigin::Chain,
        launched_by_unit: None,
        exec_observed: false,
        authority: ImageAuthority::ScanPinned,
        lifecycle: CallerLifecycle::Mapped,
        lifecycle_reason: None,
        first_seen_ns: admitted,
        admitted_ns: admitted,
        last_seen_ns: admitted,
        retired: false,
    }
}

#[test]
fn departed_exec_instants_prune_within_the_grace_but_keep_live_tasks() {
    let mut run = Run::new();
    for pid in 100..132u32 {
        let at = run.clock;
        run.clock += 10;
        run.binder
            .absorb_lifecycle(&drained(run.domain, &[(pid, at)], at));
    }
    assert_eq!(run.binder.exec_instants_for_test(), 32);
    let live = 100u32;
    // M6: the grace starts at the first exit sighting, not at the old
    // EXEC instant: every EXEC here is older than the grace when its
    // exit is first observed, so the first prune keeps all of them and
    // the prune one grace later clears the departed ones.
    let first_sight = run.clock + 180_000_000_000 + 1_000;
    run.binder
        .prune_departed(|pid| pid != live, |_| false, first_sight, 180_000_000_000);
    assert_eq!(
        run.binder.exec_instants_for_test(),
        32,
        "the first exit sighting starts the grace, however old the EXEC"
    );
    run.binder.prune_departed(
        |pid| pid != live,
        |_| false,
        first_sight + 180_000_000_000,
        180_000_000_000,
    );
    assert_eq!(
        run.binder.exec_instants_for_test(),
        1,
        "only the live task's instant survives the grace"
    );
}

/// The grace is a safety clause, not a performance hint: a gone
/// process's entries younger than it stay, and a live process's entries
/// never prune.
#[test]
fn prune_keeps_live_tasks_and_gone_processes_within_the_grace() {
    const GRACE: u64 = 180_000_000_000;
    let mut run = Run::new();
    let domain = run.domain;
    let at = run.tick();
    let execs: Vec<(u32, u64)> = (100..132).map(|pid| (pid, at)).collect();
    run.binder.absorb_lifecycle(&drained(domain, &execs, at));
    assert_eq!(run.binder.exec_instants_for_test(), 32);
    run.binder
        .prune_departed(|pid| pid != 100, |_| false, at + GRACE - 1, GRACE);
    assert_eq!(
        run.binder.exec_instants_for_test(),
        32,
        "a live task and gone entries younger than the grace survive"
    );
    // The grace is anchored at the first exit sighting (the prune
    // above), not at the EXEC instant: the gone entries prune one
    // grace after that sighting.
    run.binder
        .prune_departed(|pid| pid != 100, |_| false, at + GRACE - 1 + GRACE, GRACE);
    assert_eq!(
        run.binder.exec_instants_for_test(),
        1,
        "at the grace the gone entries prune and the live task stays"
    );
}

/// A pending row's tgid is still its decision input: its exec instant
/// and its image sequence must survive the grace until it decides.
#[test]
fn prune_keeps_a_pending_rows_tgid_and_cookie_past_the_grace() {
    const GRACE: u64 = 180_000_000_000;
    let mut run = Run::new();
    let domain = run.domain;
    let at = run.tick();
    run.binder
        .absorb_lifecycle(&drained(domain, &[(T, at)], at));
    run.read(vec![row(domain, 7, 1, T, 900)]);
    assert_eq!(run.binder.exec_instants_for_test(), 1);
    assert_eq!(run.binder.cookie_sequences_for_test(), 1);
    run.binder
        .prune_departed(|_| true, |_| false, at + GRACE, GRACE);
    assert_eq!(
        run.binder.exec_instants_for_test(),
        1,
        "a pending row's tgid keeps its exec instant"
    );
    assert_eq!(
        run.binder.cookie_sequences_for_test(),
        1,
        "a pending row keeps its image sequence"
    );
}

/// A bound caller's cookie is retained evidence, not only a rebind
/// cache: it keeps attributing late rows after the process is gone.
#[test]
fn prune_keeps_a_bound_callers_cookie_after_exit_past_the_grace() {
    const GRACE: u64 = 180_000_000_000;
    let mut run = Run::new();
    let domain = run.domain;
    let caller = run.world.admit(T, 1, 0, 1_000);
    run.world.answer(T, 1, domain, cookie(domain, 7));
    run.read(vec![row(domain, 7, 1, T, 1_500)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![bound(caller)]);
    run.world.retire(T);
    run.binder
        .prune_departed(|_| true, |_| false, 2_000 + GRACE, GRACE);
    assert_eq!(
        run.binder.cookie_sequences_for_test(),
        1,
        "a bound caller's image sequence survives its exit"
    );
}

/// Non-vacuity: without a pending row or a bound caller, the same
/// departed entries do prune past the grace.
#[test]
fn prune_clears_unbound_departed_state_past_the_grace() {
    const GRACE: u64 = 180_000_000_000;
    let mut run = Run::new();
    let domain = run.domain;
    run.binder
        .absorb_lifecycle(&drained(domain, &[(T, 1_000)], 1_000));
    run.read(vec![row(domain, 7, 1, T, 900)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::NoLiveCaller)]);
    assert_eq!(run.binder.cookie_sequences_for_test(), 1);
    // M6: the EXEC is older than the grace when the exit is first
    // observed, so the first prune keeps the instant and the sequence;
    // both prune one grace later.
    let first_sight = 1_000 + GRACE + 1_000;
    run.binder
        .prune_departed(|_| true, |_| false, first_sight, GRACE);
    assert_eq!(
        run.binder.exec_instants_for_test(),
        1,
        "the first exit sighting starts the grace, however old the EXEC"
    );
    assert_eq!(
        run.binder.cookie_sequences_for_test(),
        1,
        "the first exit sighting starts the sequence grace too"
    );
    run.binder
        .prune_departed(|_| true, |_| false, first_sight + GRACE, GRACE);
    assert_eq!(
        run.binder.exec_instants_for_test(),
        0,
        "an unbound departed exec instant prunes"
    );
    assert_eq!(
        run.binder.cookie_sequences_for_test(),
        0,
        "an unbound departed image sequence prunes"
    );
}

/// M6 for the cookie closure on its own: with no EXEC record the tgid
/// has no exec instant, so the shared gone map cannot mask the
/// sequence's own grace anchor. The last row is older than the grace
/// when the exit is first observed: kept that prune, gone one grace
/// later.
#[test]
fn prune_exec_less_sequence_grace_starts_at_first_exit_sight() {
    const GRACE: u64 = 180_000_000_000;
    let mut run = Run::new();
    let domain = run.domain;
    run.read(vec![row(domain, 7, 1, T, 900)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::NoLiveCaller)]);
    assert_eq!(run.binder.exec_instants_for_test(), 0);
    assert_eq!(run.binder.cookie_sequences_for_test(), 1);
    let first_sight = 900 + GRACE + 1_000;
    run.binder
        .prune_departed(|_| true, |_| false, first_sight, GRACE);
    assert_eq!(
        run.binder.cookie_sequences_for_test(),
        1,
        "the first exit sighting starts the sequence grace, however old the row"
    );
    run.binder
        .prune_departed(|_| true, |_| false, first_sight + GRACE, GRACE);
    assert_eq!(
        run.binder.cookie_sequences_for_test(),
        0,
        "an exec-less departed image sequence prunes past the grace"
    );
}

/// A finished domain no longer decides rows; its retained evidence is
/// not the prune's to spend.
#[test]
fn prune_skips_a_finished_domain() {
    const GRACE: u64 = 180_000_000_000;
    let mut run = Run::new();
    let domain = run.domain;
    run.binder
        .absorb_lifecycle(&drained(domain, &[(T, 1_000)], 1_000));
    run.binder.finish(domain);
    run.binder
        .prune_departed(|_| true, |_| false, 1_000 + GRACE, GRACE);
    assert_eq!(
        run.binder.exec_instants_for_test(),
        1,
        "a finished domain keeps its retained state"
    );
}

/// Rule 4's exec veto is decision evidence for a retained caller too: a
/// late row must stay `ExecAfterAdmission`, never re-bind through the
/// post-exit fallback because the prune removed the veto.
#[test]
fn prune_keeps_a_retained_callers_exec_veto() {
    const GRACE: u64 = 180_000_000_000;
    let mut run = Run::new();
    let domain = run.domain;
    run.world.admit(T, 1, 0, 1_000);
    run.drain(&[(T, 1_600)]);
    run.world.retire(T);
    run.world.retain(
        T,
        0,
        1_000,
        2_000,
        true,
        Some(1),
        true,
        true,
        CallerLifecycle::Exited,
    );
    assert_eq!(run.binder.exec_instants_for_test(), 1);
    run.binder
        .prune_departed(|_| true, |pid| pid == T, 1_600 + GRACE, GRACE);
    assert_eq!(
        run.binder.exec_instants_for_test(),
        1,
        "a retained caller's exec veto survives the prune"
    );
    run.read(vec![row(domain, 7, 1, T, 1_500)]);
    run.settle();
    assert_eq!(
        run.verdicts(),
        vec![unbound(UnboundReason::ExecAfterAdmission)],
        "the late row keeps the exec veto instead of binding the old image"
    );
}

#[test]
fn metadata_binding_requires_genuine_settled_postcoverage_image_not_record_authority() {
    use super::super::caller_registry::ImageAuthority;
    for exec in [0, 0x8000_0000_0000_0001] {
        let mut run = Run::covered_from(200);
        run.binder.metadata_clock_qualified = true; // Scripted common clock.
        let domain = run.domain;
        let caller = run.world.admit(T, 1, 0, 200);
        let record = metadata_record(caller, T, 200);
        run.world.answer(T, 1, domain, cookie(domain, 7));
        assert!(run.binder.metadata_key(&record).is_none());
        run.read(vec![row(domain, 7, exec, T, 210)]);
        assert!(run.binder.metadata_key(&record).is_none());
        run.settle();
        assert_eq!(run.verdicts(), vec![bound(caller)]);
        let key = run.binder.metadata_key(&record).unwrap();
        assert_eq!(run.binder.metadata_key(&record), Some(key));
        assert_eq!(format!("{key:?}"), "BinderMetadataKey(<retained>)");
        assert_eq!(record.authority, ImageAuthority::ScanPinned);
        run.binder.invalidate_metadata_clock();
        assert!(run.binder.metadata_key(&record).is_none());
    }
}

#[test]
fn metadata_binding_refuses_precoverage_even_when_c1_native_binding_accepts_it() {
    let mut run = Run::covered_from(200);
    run.binder.metadata_clock_qualified = true;
    let domain = run.domain;
    let caller = run.world.admit(T, 1, 0, 100);
    let record = metadata_record(caller, T, 100);
    run.world.answer(T, 1, domain, cookie(domain, 7));
    run.read(vec![row(domain, 7, 2, T, 210)]);
    run.settle();
    run.revalidate(250, &[caller]);
    assert_eq!(run.verdicts(), vec![bound(caller)]);
    assert!(run.binder.metadata_key(&record).is_none());
}

#[test]
fn metadata_binding_refuses_retired_ended_exec_loss_and_finished_domains() {
    for refusal in ["retired", "ended", "exec", "loss", "finished"] {
        let mut run = Run::new();
        run.binder.metadata_clock_qualified = true;
        let domain = run.domain;
        let caller = run.world.admit(T, 1, 0, 1_000);
        let mut record = metadata_record(caller, T, 1_000);
        run.world.answer(T, 1, domain, cookie(domain, 7));
        run.read(vec![row(domain, 7, 1, T, 1_500)]);
        run.settle();
        assert!(run.binder.metadata_key(&record).is_some());
        match refusal {
            "retired" => record.retired = true,
            "ended" => {
                run.read(vec![row(domain, 7, 2, T, 1_600)]);
                run.settle();
                assert_eq!(run.binder.take_transitions().len(), 1);
            }
            "exec" => run.drain(&[(T, 1_600)]),
            "loss" => run.read_with_loss(Vec::new(), 1),
            "finished" => run.binder.finish(domain),
            _ => unreachable!(),
        }
        assert!(run.binder.metadata_key(&record).is_none(), "{refusal}");
    }
}

#[test]
fn metadata_binding_refuses_unreadable_health_and_ignores_older_healthy_read() {
    let mut run = Run::new();
    run.binder.metadata_clock_qualified = true;
    let domain = run.domain;
    let caller = run.world.admit(T, 1, 0, 1_000);
    let record = metadata_record(caller, T, 1_000);
    run.world.answer(T, 1, domain, cookie(domain, 7));
    run.read(vec![row(domain, 7, 1, T, 1_500)]);
    run.settle();
    assert!(run.binder.metadata_key(&record).is_some());
    run.read_domain(domain, Vec::new(), None);
    assert!(run.binder.metadata_key(&record).is_none());
    let older = read_at(domain, Vec::new(), run.clock - 1, Some(0));
    run.binder.absorb_witnesses(
        &older,
        &Lookup(&run.world.live, &run.world.retained, &run.world.lookups),
        &mut AnswerTable {
            answers: &run.world.answers,
            queries: &mut run.world.queries,
        },
    );
    assert!(run.binder.metadata_key(&record).is_none());
    run.read(Vec::new());
    assert!(run.binder.metadata_key(&record).is_some());
}

#[test]
fn metadata_binding_refuses_two_active_domains_with_coincident_cookies() {
    let mut run = Run::new();
    run.binder.metadata_clock_qualified = true;
    let first = run.domain;
    let second = NativeDomainId::mint();
    let caller = run.world.admit(T, 1, 0, 1_000);
    let record = metadata_record(caller, T, 1_000);
    run.world.answer(T, 1, first, cookie(first, 7));
    run.read(vec![row(first, 7, 1, T, 1_500)]);
    run.settle();
    let first_key = run.binder.metadata_key(&record).unwrap();
    run.binder
        .note_exec_coverage(ExecCoverage::scripted(second, 0));
    run.world.answer(T, 1, second, cookie(second, 7));
    run.read_domain(second, vec![row(second, 7, 1, T, 1_500)], Some(0));
    run.binder
        .absorb_lifecycle(&drained(second, &[], run.clock + 2));
    run.read_domain(second, Vec::new(), Some(0));
    assert!(run.binder.metadata_key(&record).is_none());
    run.binder.finish(first);
    let second_key = run.binder.metadata_key(&record).unwrap();
    assert_ne!(first_key, second_key);
}

#[test]
fn metadata_proof_binds_actual_adapter_original_and_keeps_paired_custody_charge() {
    use super::super::caller_registry::{ImageAuthority, OsProcessSource};
    use crate::semantics_edge::resources::SemanticResourcePool;
    use std::sync::Arc;

    struct Identity(NativeDomainId);
    impl NativeIdentity<PidPin> for Identity {
        fn owner_image(&mut self, _: u32) -> Option<BoundImage> {
            None
        }
        fn query_cookie(&mut self, domain: NativeDomainId, _: &PidPin) -> CookieQuery {
            assert_eq!(domain, self.0);
            CookieQuery::Cookie(DomainCookie::new(domain, 7))
        }
    }

    let pool = SemanticResourcePool::default();
    let initial = pool.snapshot().charged_bytes;
    let mut adapter = CallerAdapter::new(OsProcessSource, pool.reserver());
    let caller = adapter
        .admit(std::process::id(), ImageAuthority::ScanPinned, 1_000)
        .unwrap();
    let original = adapter.shared_semantic_custody(caller).unwrap();
    let replacement = Arc::new(PidPin::open(original.pid()).unwrap());
    let domain = NativeDomainId::mint();
    let mut binder = NativeBinder::new(BinderLimits::default());
    binder.set_exit_clocks_comparable(true); // Scripted common clock.
    binder.metadata_clock_qualified = true; // Scripted native clock envelope.
    binder.note_exec_coverage(ExecCoverage::scripted(domain, 0));
    let mut identity = Identity(domain);
    binder.absorb_witnesses(
        &read_at(
            domain,
            vec![row(domain, 7, 0, original.pid(), 1_500)],
            2_000,
            Some(0),
        ),
        &adapter,
        &mut identity,
    );
    binder.absorb_lifecycle(&drained(domain, &[], 3_000));
    binder.absorb_witnesses(
        &read_at(domain, Vec::new(), 4_000, Some(0)),
        &adapter,
        &mut identity,
    );
    assert_eq!(binder.census().bound, 1);
    assert!(
        binder
            .metadata_image(&adapter, caller, &replacement)
            .is_none()
    );
    let before = pool.snapshot().charged_bytes;
    let proof = binder.metadata_image(&adapter, caller, &original).unwrap();
    assert_eq!(
        proof.key(),
        binder
            .metadata_key(adapter.record(caller).unwrap())
            .unwrap()
    );
    assert_eq!(format!("{proof:?}"), "BinderMetadataImage(<retained>)");
    assert_eq!(
        adapter.record(caller).unwrap().authority,
        ImageAuthority::ScanPinned
    );
    assert_eq!(pool.snapshot().charged_bytes, before);
    let weak = Arc::downgrade(&original);
    drop(adapter);
    drop(original);
    assert!(weak.upgrade().is_none());
    assert_eq!(pool.snapshot().charged_bytes, before);
    drop(proof);
    drop(weak);
    assert_eq!(pool.snapshot().charged_bytes, initial);
}

fn bound(caller: CallerId) -> Binding {
    Binding::Bound(caller)
}

fn unbound(reason: UnboundReason) -> Binding {
    Binding::Unbound(reason)
}

#[test]
fn a_row_binds_exactly_once_both_horizons_cover_its_read() {
    let mut run = Run::new();
    let d = run.domain;
    let x = run.world.admit(T, 1, 0, 1_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![row(d, 7, 1, T, 1_500)]);
    assert!(run.verdicts().is_empty(), "no lifecycle horizon yet");
    run.drain(&[]);
    assert!(
        run.verdicts().is_empty(),
        "no health read after the row yet"
    );
    run.read(Vec::new());
    assert_eq!(run.verdicts(), vec![bound(x)]);
    assert_eq!(run.binder.census().bound, 1);
    assert_eq!(run.binder.census().pending, 0);
}

#[test]
fn comparable_clocks_bind_the_live_row() {
    // Positive twin of the incomparable-clock refusal below: the same
    // row, sighting and horizons bind when the cross-clock ordering is
    // meaningful.
    let mut run = Run::new();
    let d = run.domain;
    let x = run.world.admit(T, 1, 0, 1_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![row(d, 7, 1, T, 1_500)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![bound(x)]);
    let census = run.binder.census();
    assert_eq!(census.rows, 1);
    assert_eq!(census.bound, 1);
    assert_eq!(census.unbound_total(), 0);
}

#[test]
fn incomparable_clocks_refuse_the_live_bind_and_count_the_reason() {
    // Killing test for the live fail-closed gate: the cookie answer is
    // exact and every horizon arrives, but Rules 3-5 would have to order
    // BPF hook stamps against the admission stamp across incomparable
    // clocks. The refusal is a typed census row under its own code.
    let mut run = Run::new();
    let d = run.domain;
    run.world.admit(T, 1, 0, 1_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.binder.set_exit_clocks_comparable(false);
    run.read(vec![row(d, 7, 1, T, 1_500)]);
    run.settle();
    assert_eq!(
        run.verdicts(),
        vec![unbound(UnboundReason::ClocksIncomparable)]
    );
    let census = run.binder.census();
    assert_eq!(census.rows, 1);
    assert_eq!(census.bound, 0);
    assert_eq!(census.unbound_total(), 1);
    assert_eq!(census.pending, 0);
    assert_eq!(census.unbound.len(), 1);
    assert_eq!(
        census.unbound.get(&UnboundReason::ClocksIncomparable),
        Some(&1)
    );
}

#[test]
fn incomparable_clocks_refuse_a_resighted_live_bind() {
    // The same live seam through the owed-row re-sight pass: the first
    // read has no live caller and spends no query; the later pass sights
    // and queries the live incarnation, then refuses the cross-clock bind.
    let mut run = Run::new();
    let d = run.domain;
    run.binder.set_exit_clocks_comparable(false);
    run.read(vec![row(d, 7, 1, T, 1_500)]);
    assert_eq!(run.world.queries, 0);
    run.world.admit(T, 1, 0, 1_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(Vec::new());
    assert_eq!(run.world.queries, 1);
    run.drain(&[]);
    assert_eq!(
        run.verdicts(),
        vec![unbound(UnboundReason::ClocksIncomparable)]
    );
    assert_eq!(
        run.binder
            .census()
            .unbound
            .get(&UnboundReason::ClocksIncomparable),
        Some(&1)
    );
}

/// A lookup whose live incarnation numerically postdates the row and whose
/// exit scan is instrumented. The scan answer is scripted per test.
struct ExitFirstLive {
    pin: Pin,
    caller: CallerId,
    live: std::cell::Cell<bool>,
    scan_calls: std::cell::Cell<usize>,
    containing: bool,
}
