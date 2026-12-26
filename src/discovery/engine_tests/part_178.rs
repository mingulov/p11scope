/// A view without a pidfd whose record cannot be checked is not known to have
/// ended. The two-provider engine, with the claims of one view.
fn untellable_view_scene() -> (SystemScopeChildGuard, Engine, PinnedObjectId) {
    let (guard, mut engine, _) = facts_two_provider_engine();
    let survivor = engine.publish.plan.slots[0].object;
    let rejected = engine.publish.plan.slots[1].object;
    facts_inject_pair1_rows(&mut engine, survivor, rejected);
    facts_admit_selection_rows(&mut engine);
    (guard, engine, survivor)
}

#[test]
fn a_process_that_cannot_be_checked_keeps_its_selection_claims() {
    let claimed = |engine: &mut Engine, survivor| {
        let raw = engine
            .publish
            .modules
            .iter()
            .map(|module| module.scanned.clone())
            .collect();
        let pins = engine.publish.pinned.clone();
        let candidate = engine.live_candidate(pins, raw, Vec::new()).unwrap();
        candidate
            .selection_claims
            .keys()
            .any(|key| key.binding_id == 7 && key.hook_owner == survivor)
    };
    let (_guard, mut engine, survivor) = untellable_view_scene();
    assert!(claimed(&mut engine, survivor), "a running process claims");
    engine.view_table.views[0].lose_proof_for_test();
    assert!(
        claimed(&mut engine, survivor),
        "and keeps its claim unchecked"
    );
}

#[test]
fn a_process_that_cannot_be_checked_still_waits_for_its_refresh() {
    use crate::discovery::refresh_queue::WaiterProof;
    let (_guard, mut engine, _) = untellable_view_scene();
    let (id, pid) = (
        engine.view_table.views[0].id(),
        engine.view_table.views[0].pid(),
    );
    engine.view_table.views[0].lose_proof_for_test();
    for owner in [Some(id), None] {
        assert_eq!(
            engine.waiter_proof(pid, owner, None),
            WaiterProof::LiveView,
            "{owner:?}"
        );
    }
}
