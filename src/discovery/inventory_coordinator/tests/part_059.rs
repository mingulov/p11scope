/// Programs of a watched cgroup that replace themselves while a pass works.
struct AnswersNothing;

impl NativeIdentity<crate::process::PidPin> for AnswersNothing {
    fn owner_image(&mut self, _: u32) -> Option<BoundImage> {
        None
    }
    fn query_cookie(&mut self, _: NativeDomainId, _: &crate::process::PidPin) -> CookieQuery {
        CookieQuery::NoCookie
    }
}

impl OwnCopies {
    /// The kernel tells now that this program has replaced itself.
    fn replaces_itself(&mut self, program: usize, domain: NativeDomainId) {
        let at = crate::attach::monotonic_ns().unwrap();
        self.coordinator.leader_exit.exit_clocks_comparable = true;
        let drain = exec_hook_drain_for_pid(domain, self.children[program].id(), at, at);
        self.coordinator.stage_native(
            NativeBatch::Lifecycle(drain),
            &mut AnswersNothing,
            at + 1,
        );
    }

    fn caller(&self, program: usize) -> Option<CallerId> {
        self.coordinator.adapter.live_id(self.children[program].id())
    }

    fn publish(&mut self) -> ScopedCollectionOutcome {
        self.coordinator.commit_batch(false).unwrap();
        let completion = self.coordinator.take_cgroup_completion().unwrap();
        self.walk = completion.state;
        completion.outcome
    }
}

#[test]
fn an_exec_while_a_pass_works_costs_only_that_program() {
    use crate::inspect_system::inventory_cgroup::ScopedCollectionGap;
    let domain = NativeDomainId::mint();
    for waits_to_publish in [false, true] {
        let mut scene = OwnCopies::new(2);
        scene.scan_limit = 8;
        scene.pass();
        let [stays, old] = [0, 1].map(|program| scene.caller(program).unwrap());
        let collection = scene.collect();
        if !waits_to_publish {
            scene.replaces_itself(1, domain);
        }
        let now = crate::discovery::caller_registry::now_ns();
        scene.coordinator.apply_cgroup_collection(collection, now).unwrap();
        if waits_to_publish {
            scene.replaces_itself(1, domain);
        }
        assert_eq!(
            scene.publish(),
            ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::MembersLeft)
        );
        assert_eq!(scene.caller(0), Some(stays));
        // What the pass read is of the program before, so it admits nobody.
        assert_eq!(scene.caller(1), None);
        let told: Vec<_> = scene.coordinator.live_members_left_gaps();
        assert_eq!(told.len(), 1);
        assert!(told[0].reason.starts_with("1 program(s) replaced themselves"));
        scene.pass();
        let new = scene.caller(1).unwrap();
        assert_ne!(new, old);
        assert_eq!(scene.caller(0), Some(stays));
    }
}

/// It did it once more, with another file, before a pass came to it.
#[test]
fn a_program_that_replaces_itself_twice_fails_no_pass() {
    let mut scene = OwnCopies::new(2);
    scene.scan_limit = 8;
    scene.pass();
    let old = scene.caller(1).unwrap();
    scene.replaces_itself(1, NativeDomainId::mint());
    let mut handoff = scene.coordinator.successor.take(old).unwrap();
    handoff.mint_exe = crate::discovery::caller_registry::read_exe_identity(std::process::id());
    scene.coordinator.successor.hold(old, handoff);
    let collection = scene.collect();
    let now = crate::discovery::caller_registry::now_ns();
    scene.coordinator.apply_cgroup_collection(collection, now).unwrap();
    assert_eq!(scene.publish(), ScopedCollectionOutcome::Complete);
    let new = scene.caller(1).unwrap();
    assert_ne!(new, old);
    assert!(scene.coordinator.successor.held().is_empty());
}

impl OwnCopies {
    /// A pass that finds `gaps` in what it reads of this program.
    fn pass_with_gaps(&mut self, program: usize, gaps: &[&str]) -> ScopedCollectionOutcome {
        let coordinator = &mut self.coordinator;
        let Scope::Cgroup { dir, .. } = &coordinator.engine.inputs.scope else {
            panic!("a cgroup is watched");
        };
        let root = Arc::clone(dir);
        let crate::discovery::scan::DiscoveryPolicy::Inventory(work) =
            coordinator.engine.budget.policy()
        else {
            panic!("an inventory has its own work policy");
        };
        let request = CgroupCollectRequest {
            round: crate::inspect_system::inventory_cgroup::CgroupRound {
                looked: coordinator.looked_rows.looked().clone(),
                ..Default::default()
            },
            root,
            execs: coordinator.cgroup_pass.execs.issue(),
            state: std::mem::take(&mut self.walk),
            limits: CgroupWalkLimits::default(),
            control: CollectionControl::new(None),
            max_scan_pids: Some(self.scan_limit),
            scan_budget: coordinator.collector_budget(
                crate::discovery::scan::CaptureWorkBudget::for_inventory(work),
                false,
            ),
            observer: None,
            count_manifests: Vec::new(),
            prearm_prior: (0, 0),
            progress: scopekit_cgroup::walk::CollectionProgress::new(),
            scripted_member_gaps: gaps.iter().map(|gap| (*gap).into()).collect(),
            scripted_member_gaps_only: Some(self.children[program].id()),
        };
        let hints = coordinator.engine.inputs.module_hints.clone();
        let hooks = coordinator.engine.inputs.hooks.clone();
        let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
        let collection =
            crate::inspect_system::inventory_cgroup::collect(request, &hints, &hooks, policy);
        let now = crate::discovery::caller_registry::now_ns();
        coordinator.apply_cgroup_collection(collection, now).unwrap();
        self.publish()
    }
}

/// It was looked at before, but nobody knows what it loads now. The row names
/// it and the library, and goes when a pass reads it whole.
#[test]
fn a_program_that_every_pass_meets_while_it_loads_is_named() {
    use crate::discovery::scan::{MAPPING_CHANGED_REASON, MAPPINGS_KEPT_CHANGING_REASON};
    use crate::inspect_system::inventory_cgroup::ScopedCollectionGap;
    for looked_before in [true, false] {
        let mut scene = OwnCopies::new(2);
        scene.scan_limit = 32;
        for _ in 0..if looked_before { 3 } else { 0 } {
            scene.pass();
        }
        let loads = scene.children[1].id();
        let told = |scene: &OwnCopies| {
            let registry = &scene.coordinator.registry;
            let rows: Vec<_> = (registry.gaps().iter().zip(registry.gap_classes()))
                .filter(|(gap, _)| gap.reason == MAPPINGS_KEPT_CHANGING_REASON)
                .filter(|(_, class)| **class == crate::discovery::caller_registry::GapClass::Loss)
                .map(|(gap, _)| (gap.pid, gap.subject.clone()))
                .collect();
            rows
        };
        let named = vec![(Some(loads), "scripted member gap".to_owned())];
        for round in 0..2 {
            for pass in 0..4 {
                let outcome = scene.pass_with_gaps(1, &[MAPPING_CHANGED_REASON]);
                assert_eq!(
                    outcome,
                    ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::NotAllLookedAt)
                );
                // Once is what every program does when it starts.
                let expected = if pass == 0 { Vec::new() } else { named.clone() };
                assert_eq!(told(&scene), expected, "{looked_before}, {round}, {pass}");
            }
            scene.pass();
            assert_eq!(told(&scene), Vec::new(), "{looked_before}, {round}");
        }
    }
}
