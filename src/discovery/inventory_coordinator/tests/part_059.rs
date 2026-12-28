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
