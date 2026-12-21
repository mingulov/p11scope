
/// Healthy twin of the post-re-sync publication positive: the same
/// unlinked follow-up without the malformed break publishes, stages
/// its call, breaks no stream and trips no bound.
#[test]
fn joint_machine_unlinked_followup_publishes_without_break() {
    let mut fixture = MachineScene::unlinked(1);
    assert!(
        !fixture.scene.producers.journal_linked(),
        "the twin runs on the same unlinked lane as the re-sync positive"
    );
    fixture.prime_unlinked();
    // S1Only feeds never replay, so `reduced` stays 0 here; the
    // staged S1 facts (`api_returns`, as in the H8-absent batch
    // test) count the joined calls on this lane.
    let api_returns = |fixture: &MachineScene| -> u64 {
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .filter_map(|record| record.api_returns)
            .sum()
    };
    let before = api_returns(&fixture);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 3);
    fixture.published_labeled("healthy-followup", None);
    {
        let adapter = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter();
        assert!(
            !(adapter.stream_broken_for_test() || adapter.invalidated_for_test()),
            "no break, hence no re-sync, on the healthy path"
        );
    }
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .count(),
        1
    );
    assert_eq!(
        api_returns(&fixture),
        before + 1,
        "the healthy follow-up joins its one call"
    );
    assert_eq!(fixture.machine.audit_no_progress_trip_for_test(), None);
    assert_eq!(fixture.machine.finish_no_progress_trip_for_test(), None);
    assert_eq!(fixture.machine.disposition_reason(), None);
    assert!(audit_no_progress_gaps(&fixture).is_empty());
    assert!(no_progress_gaps(&fixture).is_empty());
}

/// A Joint fault never stops S1: after a granted linked lane breaks
/// its stream while ingesting a malformed quantum, the break quantum
/// publishes its counted negative and ends the Joint feed with its
/// named gap; the next collect ends Joint for every existing key and
/// re-syncs above a fence on the consumed history, so the follow-up
/// call still publishes its S1 edge. A fresh instance may then
/// re-enter Joint past the fence (owner ruling: a loss never stops
/// handling — disclose and continue); only the pre-break feed itself
/// is pinned S1Only.
#[test]
fn joint_machine_linked_break_ends_joint_and_keeps_s1() {
    let mut fixture = MachineScene::new(1);
    assert!(
        fixture.scene.producers.journal_linked(),
        "the break is taken on a linked lane"
    );
    fixture.prime(1);
    let pre_break_ids: Vec<_> = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .map(|record| record.id)
        .collect();
    let revision = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    fixture.scene.drain.source_mut().push_record(vec![0; 17]);
    fixture.published_labeled("linked-break", None);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .published_revision(),
        revision + 1,
        "the break quantum publishes its counted negative"
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_feeds(),
        0,
        "the break's void drops the Joint feed back to S1Only"
    );
    let edges: Vec<_> = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .collect();
    assert_eq!(edges.len(), 1, "the edge is retained through the fallback");
    assert_eq!(
        edges[0].feed.mode(),
        crate::semantics_key_use::FeedMode::S1Only
    );
    {
        let adapter = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter();
        assert!(
            adapter.stream_broken_for_test() || adapter.invalidated_for_test(),
            "the malformed quantum breaks the stream"
        );
    }
    let lost_through = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .consumed_through_for_test();
    let api_returns = |fixture: &MachineScene| -> u64 {
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .filter_map(|record| record.api_returns)
            .sum()
    };
    let before = api_returns(&fixture);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 3);
    // Step to the re-sync: the fence lands exactly on the history
    // consumed before the follow-up (later voids may only raise it).
    let mut resynced = false;
    for _ in 0..64 {
        fixture
            .service(1)
            .expect("the follow-up collect never refuses");
        let adapter = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter();
        if !(adapter.stream_broken_for_test() || adapter.invalidated_for_test()) {
            assert_eq!(
                adapter.voided_through_for_test(),
                lost_through,
                "the fence is exactly the consumed history"
            );
            resynced = true;
            break;
        }
    }
    assert!(resynced, "the follow-up collect re-syncs the linked stream");
    fixture.published_labeled("linked-break-followup", None);
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .published_revision()
            > revision + 1,
        "the follow-up publishes past the break"
    );
    assert_eq!(
        api_returns(&fixture),
        before + 1,
        "S1 joins the follow-up call"
    );
    {
        let adapter = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter();
        assert!(
            !(adapter.stream_broken_for_test() || adapter.invalidated_for_test()),
            "the stream stays re-synced after the follow-up"
        );
        assert!(adapter.voided_through_for_test() >= lost_through);
    }
    assert_eq!(fixture.machine.disposition_reason(), None);
    let gaps: Vec<(String, String)> = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect();
    assert!(
        gaps.contains(&(
            "Joint key operations unavailable; retained S1".to_string(),
            "joint_seal_malformed_history_loss".to_string()
        )),
        "Joint ends with its named gap: {gaps:?}"
    );
    assert!(
        gaps.contains(&(
            "semantic receipt refused".to_string(),
            "partition".to_string()
        )),
        "the malformed negative stays disclosed: {gaps:?}"
    );
    let feeds: Vec<_> = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .map(|record| (record.id, record.feed.mode()))
        .collect();
    for (id, mode) in &feeds {
        if pre_break_ids.contains(id) {
            assert_eq!(
                *mode,
                crate::semantics_key_use::FeedMode::S1Only,
                "the pre-break feed never resumes Joint: {feeds:?}"
            );
        }
    }
    let joint: Vec<_> = feeds
        .iter()
        .filter(|(_, mode)| *mode == crate::semantics_key_use::FeedMode::Joint)
        .collect();
    assert_eq!(
        joint.len(),
        1,
        "exactly the fresh instance re-enters Joint: {feeds:?}"
    );
    for (id, _) in &joint {
        assert!(
            !pre_break_ids.contains(id),
            "only a fresh instance re-enters Joint, never the pre-break feed: {feeds:?}"
        );
    }
    // The void itself is named too, not only the break quantum's seal:
    // its own fenced loss (consumed history fenced, staged custody
    // voided, no key refused) is disclosed even when no seal fails
    // with it.
    assert!(
        gaps.contains(&(
            "Joint key operations unavailable; retained S1".to_string(),
            "joint_void_ingest_break_loss_history_loss".to_string()
        )),
        "the ingest-break void names its own gap: {gaps:?}"
    );
}

/// Keyrows B1 machine twin: after a re-arm's void closes the feed as
/// fallback, a clean-point probe does NOT resume Joint onto the
/// below-fence receipt — it reduces direct under the fallback
/// window, staging nothing. Without the gate the feed would resume
/// onto its stale receipt.
#[test]
fn joint_machine_voided_feed_refuses_below_fence_resume() {
    use crate::inventory_semantics::JointServiceProgress;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    // Applied quantum (the fence needs staged history): drive to
    // applied, then refuse.
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 2);
    fixture.reach_phase("Audited");
    let mut applied = false;
    for _ in 0..64 {
        match fixture.service(1) {
            Ok(JointServiceProgress::Published) => break,
            Ok(JointServiceProgress::Pending) => {}
            Err(reason) => panic!("the healthy commit must not refuse: {reason:?}"),
        }
        if fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_publication_applied()
        {
            applied = true;
            break;
        }
    }
    assert!(applied, "the fenced quantum applies before the refusal");
    fixture.native.fail_native_once = Some(SemanticRefusal::Unavailable);
    assert_eq!(
        fixture.service(1024),
        Err(SemanticRefusal::Unavailable),
        "the posed native refusal latches the running machine"
    );
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        Some(false),
        "a running Audited refusal with its frame re-arms"
    );
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "Idle");
    assert!(
        fixture.machine.begin_commit(false).is_ok(),
        "the re-armed lane accepts the next commit"
    );
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 3);
    fixture.published_labeled("after running re-arm", None);
    // Precondition: the void failure closed the feed as fallback.
    let feed_state = |fixture: &MachineScene| {
        let registry = fixture.scene.real.scene.coordinator.registry();
        let module = registry
            .modules()
            .find(|module| module.key == fixture.scene.real.modules[0].0)
            .unwrap()
            .id;
        let edges: Vec<_> = registry
            .instance_semantic_edges()
            .filter(|record| record.module == module)
            .collect();
        assert_eq!(edges.len(), 1, "one incarnation per provider");
        let feed = &edges[0].feed;
        (
            feed.mode(),
            feed.fell_back(),
            feed.degraded_loss(),
            feed.reduced(),
            feed.history_disposed(),
            feed.degraded_fallback_direct(),
        )
    };
    let (mode_before, fell_back_before, degraded_before, _, _, _) = feed_state(&fixture);
    assert_eq!(
        mode_before,
        crate::semantics_key_use::FeedMode::S1Only,
        "the void failure closed the feed"
    );
    assert!(
        fell_back_before,
        "the void failure closed the feed as fallback"
    );
    assert!(!degraded_before, "replay is not loss");
    let (_, _, _, reduced_before, disposed_before, direct_before) = feed_state(&fixture);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 4);
    fixture.published_labeled("below-fence-resume-probe", None);
    let (mode_after, fell_back_after, _, reduced_after, disposed_after, direct_after) =
        feed_state(&fixture);
    assert_eq!(
        mode_after,
        crate::semantics_key_use::FeedMode::S1Only,
        "no resume onto the below-fence receipt"
    );
    assert!(
        fell_back_after,
        "the fallback latch stands; the probe adds no replay"
    );
    assert_eq!(reduced_after, reduced_before, "no replay without a resume");
    assert_eq!(
        disposed_after, disposed_before,
        "the probe stages nothing to dispose"
    );
    assert_eq!(
        direct_after,
        direct_before + 1,
        "the probe reduces direct under the fallback window"
    );
}

/// Owner rule "calls happened => show data": after the re-arm's void
/// delivers, a call staged above the fence replays through fallback
/// — reduced +1 with its plain `proof_refused_fallback` row —
/// instead of disposing; a later call below the fence still reduces
/// direct (S1-only) without certifying or attesting anything.
#[test]
fn joint_machine_post_void_call_replays_with_plain_row_and_probe_stays_direct() {
    use crate::key_operation_projection::UnattributedRow;
    use crate::semantics_objects::journal::{BirthRefusal, BootstrapReceipt, SessionBirthGrant};
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    // Applied quantum (the fenced void replays staged history): drive
    // to applied, then refuse.
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 2);
    fixture.reach_phase("Audited");
    let mut applied = false;
    for _ in 0..64 {
        match fixture.service(1) {
            Ok(crate::inventory_semantics::JointServiceProgress::Published) => break,
            Ok(crate::inventory_semantics::JointServiceProgress::Pending) => {}
            Err(reason) => panic!("the healthy commit must not refuse: {reason:?}"),
        }
        if fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_publication_applied()
        {
            applied = true;
            break;
        }
    }
    assert!(applied, "the replayed quantum applies before the refusal");
    fixture.native.fail_native_once = Some(SemanticRefusal::Unavailable);
    assert_eq!(
        fixture.service(1024),
        Err(SemanticRefusal::Unavailable),
        "the posed native refusal latches the running machine"
    );
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        Some(false),
        "a running Audited refusal with its frame re-arms"
    );
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "Idle");
    assert!(
        fixture.machine.begin_commit(false).is_ok(),
        "the re-armed lane accepts the next commit"
    );
    let feed_state = |fixture: &MachineScene| {
        let registry = fixture.scene.real.scene.coordinator.registry();
        let module = registry
            .modules()
            .find(|module| module.key == fixture.scene.real.modules[0].0)
            .unwrap()
            .id;
        let edges: Vec<_> = registry
            .instance_semantic_edges()
            .filter(|record| record.module == module)
            .collect();
        assert_eq!(edges.len(), 1, "one incarnation per provider");
        let feed = &edges[0].feed;
        (
            feed.mode(),
            feed.fell_back(),
            feed.degraded_loss(),
            feed.reduced(),
            feed.fallback_replayed(),
            feed.history_disposed(),
            feed.degraded_fallback_direct(),
            feed.segment_fence_for_test(),
        )
    };
    let reduced = fixture.reduced_for(0);
    let disposed = fixture.disposed_total();
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 3);
    fixture.published_labeled("after running re-arm", None);
    // The recovery call replays: reduced +1, nothing disposed, and
    // the production projection reads one plain fallback row for it
    // (the refused quantum's head was discarded under its counted
    // gap, so no loss row stands beside it).
    assert_eq!(
        fixture.reduced_for(0),
        reduced + 1,
        "the post-void call replays instead of disposing"
    );
    assert_eq!(
        fixture.disposed_total(),
        disposed,
        "replay disposes nothing"
    );
    let registry = fixture.scene.real.scene.coordinator.registry();
    let module = registry
        .modules()
        .find(|module| module.key == fixture.scene.real.modules[0].0)
        .unwrap()
        .id;
    let feed = &registry
        .instance_semantic_edges()
        .find(|record| record.module == module)
        .expect("the provider keeps its feed")
        .feed;
    assert_eq!(
        crate::key_operation_projection::producer::unattributed(&[feed]),
        vec![
            UnattributedRow {
                reason: "record_lost",
                count: 1,
            },
            UnattributedRow {
                reason: "proof_refused_fallback",
                count: 1,
            },
        ],
        "the discarded call rows its loss and the replayed call keeps its plain fallback row"
    );
    let (mode, fell_back, degraded_loss, _, replayed, _, _, fence) = feed_state(&fixture);
    assert_eq!(
        mode,
        crate::semantics_key_use::FeedMode::S1Only,
        "the void ended the Joint segment"
    );
    assert!(fell_back, "the fenced void ends as fallback");
    assert!(!degraded_loss, "replay is not loss");
    assert_eq!(replayed, 1, "the recovery call replayed once");
    assert!(
        fence.is_some(),
        "the fallback ending still records the void fence: {fence:?}"
    );
    // Nothing below the fence certifies or attests: no Joint feed
    // remains, and the feed's own receipt refuses BelowVoidFence.
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_feeds(),
        0,
        "no Joint feed certifies past the void"
    );
    let receipt = *fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .next()
        .unwrap()
        .feed
        .selected_receipt()
        .expect("the voided feed retains its receipt");
    let generation = fixture.scene.attached.as_ref().unwrap().generation();
    assert_eq!(
        BootstrapReceipt::attest(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .adapter(),
            &SessionBirthGrant::scripted(
                receipt.proof(),
                receipt.birth(),
                receipt.birth_cut(),
                generation
            )
        ),
        Err(BirthRefusal::BelowVoidFence),
        "the below-fence receipt attests nothing"
    );
    // A call after the delivered void reduces direct under the
    // fallback window: counted, S1-only, never replayed.
    let (_, _, _, reduced_before, _, _, direct_before, _) = feed_state(&fixture);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 4);
    fixture.published_labeled("post-void-probe", None);
    let (mode_after, _, _, reduced_after, _, _, direct_after, _) = feed_state(&fixture);
    assert_eq!(
        mode_after,
        crate::semantics_key_use::FeedMode::S1Only,
        "the probe never resumes onto the below-fence receipt"
    );
    assert_eq!(reduced_after, reduced_before, "no replay without a resume");
    assert_eq!(
        direct_after,
        direct_before + 1,
        "the probe reduces direct under the fallback window"
    );
}

/// Joint re-entry starts at the machine: a break void (posed native
/// refusal plus re-arm) ends the Joint segment, and the voided collect
/// queues the voided image for reseed, so the same quantum's Births
/// phase drains the queue and re-arms the image for one more birth
/// at/above the fence. Without the queueing the voided feed can never
/// rebirth (its receipt stays below the fence forever).
#[test]
fn joint_machine_break_void_queues_reseed_for_rearm() {
    use crate::inventory_semantics::JointServiceProgress;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_CreateObject", 2);
    fixture.published_labeled("healthy", None);
    let reduced_healthy = fixture.reduced_for(0);
    assert!(
        reduced_healthy > 0,
        "healthy calls reduce Joint before the void"
    );
    // Applied quantum (the fence needs staged history): drive to
    // applied, then refuse.
    fixture.scene.push(pid, 0, "C_CreateObject", 3);
    fixture.reach_phase("Audited");
    let mut applied = false;
    for _ in 0..64 {
        match fixture.service(1) {
            Ok(JointServiceProgress::Published) => break,
            Ok(JointServiceProgress::Pending) => {}
            Err(reason) => panic!("the healthy commit must not refuse: {reason:?}"),
        }
        if fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_publication_applied()
        {
            applied = true;
            break;
        }
    }
    assert!(applied, "the fenced quantum applies before the refusal");
    fixture.native.fail_native_once = Some(SemanticRefusal::Unavailable);
    assert_eq!(
        fixture.service(1024),
        Err(SemanticRefusal::Unavailable),
        "the posed native refusal latches the running machine"
    );
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        Some(false),
        "a running Audited refusal with its frame re-arms"
    );
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "Idle");
    assert!(
        fixture.machine.begin_commit(false).is_ok(),
        "the re-armed lane accepts the next commit"
    );
    let feed_mode = |fixture: &MachineScene| {
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .next()
            .expect("the provider keeps its feed")
            .feed
            .mode()
    };
    fixture.scene.push(pid, 0, "C_CreateObject", 4);
    fixture.published_labeled("voided", None);
    assert_eq!(
        feed_mode(&fixture),
        crate::semantics_key_use::FeedMode::S1Only,
        "the void ends the Joint segment"
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_feeds(),
        0,
        "no Joint feed certifies past the void"
    );
    // The voided collect queued the voided image, and the same
    // quantum's Births phase drained the queue into a lane re-arm.
    assert_eq!(
        fixture.scene.real.lane.reseed_rearm_calls_for_test(),
        &[p11scope_ebpf_common::ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        }],
        "the break void re-arms its image for one more birth"
    );
    // Continued calls keep reducing S1 under the counted fallback
    // window; the re-armed birth itself needs a live lane (shell
    // fixtures re-arm nothing further), so the full reseed is pinned
    // at the frame instead. But the still-waiting feed is re-queued
    // without a new void: a birth refused on transient pressure
    // retries instead of stranding the feed until the next void.
    let direct_before = fixture.direct_fallback_total();
    fixture.scene.push(pid, 0, "C_CreateObject", 5);
    fixture.published_labeled("rebirth", None);
    assert_eq!(
        feed_mode(&fixture),
        crate::semantics_key_use::FeedMode::S1Only,
        "no live lane means no rebirth in this fixture"
    );
    // A further clean quantum (no void anywhere) still re-arms the
    // waiting feed: a birth refused on transient pressure retries
    // instead of stranding the feed until the next void.
    let rearmed_before = fixture.scene.real.lane.reseed_rearm_calls_for_test().len();
    fixture.scene.push(pid, 0, "C_SignInit", 6);
    fixture.published_labeled("retry", None);
    assert_eq!(
        fixture.scene.real.lane.reseed_rearm_calls_for_test().len(),
        rearmed_before + 1,
        "the waiting feed re-arms again without a new void"
    );
    assert_eq!(
        feed_mode(&fixture),
        crate::semantics_key_use::FeedMode::S1Only,
        "no live lane means no rebirth in this fixture"
    );
    assert!(
        fixture.reduced_for(0) >= reduced_healthy,
        "nothing un-reduces across the void"
    );
    assert!(
        fixture.direct_fallback_total() >= direct_before,
        "continued calls stay counted"
    );
}

/// Scope-round I2 twin: the below-fence resume refusal discloses one
/// counted per-feed reason — the first clean-point call after the void
/// stages `joint_resume_deferred_below_fence`, and a second probe does
/// not repeat it while the same fence stands.
#[test]
fn joint_machine_below_fence_deferral_discloses_once_per_feed() {
    use crate::inventory_semantics::JointServiceProgress;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    // Applied quantum (the fence needs staged history): drive to
    // applied, then refuse.
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 2);
    fixture.reach_phase("Audited");
    let mut applied = false;
    for _ in 0..64 {
        match fixture.service(1) {
            Ok(JointServiceProgress::Published) => break,
            Ok(JointServiceProgress::Pending) => {}
            Err(reason) => panic!("the healthy commit must not refuse: {reason:?}"),
        }
        if fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_publication_applied()
        {
            applied = true;
            break;
        }
    }
    assert!(applied, "the fenced quantum applies before the refusal");
    fixture.native.fail_native_once = Some(SemanticRefusal::Unavailable);
    assert_eq!(
        fixture.service(1024),
        Err(SemanticRefusal::Unavailable),
        "the posed native refusal latches the running machine"
    );
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        Some(false),
        "a running Audited refusal with its frame re-arms"
    );
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "Idle");
    assert!(
        fixture.machine.begin_commit(false).is_ok(),
        "the re-armed lane accepts the next commit"
    );
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 3);
    fixture.published_labeled("after running re-arm", None);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 4);
    fixture.published_labeled("below-fence-resume-probe", None);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 5);
    fixture.published_labeled("below-fence-resume-probe-again", None);
    let registry = fixture.scene.real.scene.coordinator.registry();
    let at = registry
        .gaps()
        .iter()
        .position(|gap| gap.reason == "joint_resume_deferred_below_fence")
        .expect("the below-fence deferral is disclosed");
    assert_eq!(
        registry.gap_repeats()[at],
        1,
        "one counted reason per feed per fence, however many probes refuse"
    );
    assert!(
        registry.gaps()[at].caller.is_some(),
        "the deferral names its feed"
    );
    assert_eq!(
        registry.gaps()[at].subject,
        "Joint key operations unavailable; retained S1",
        "the deferral shares the Joint-unavailable subject"
    );
}
