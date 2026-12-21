
/// The stranded staged disposal with a long surviving bucket is
/// resumable under the void work budget: at most 64 leaf units per
/// credit, holding the fenced void and deferring collection and gap
/// disclosure until disposal completes. One held head plus 65
/// colliding survivors force multi-credit disposal at 64 units.
#[test]
fn joint_machine_void_staged_disposal_with_long_bucket_is_resumable() {
    use crate::inventory_semantics::JointServiceProgress;
    use crate::semantics_key_use::FeedMode;
    use crate::semantics_objects::journal::StagingLedger;
    let mut fixture = MachineScene::new(2);
    fixture.prime(2);
    let prime_staged = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .staged_keys_for_test();
    let prime_roles = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .roles_for_test();
    let pid = std::process::id();
    let (begin_a, _end_a) = fixture.scene.encoded(pid, 0, "C_SignInit", 3);
    let (begin_b, end_b) = fixture.scene.encoded(pid, 1, "C_SignInit", 4);
    for bytes in [begin_a.to_vec(), begin_b.to_vec(), end_b.to_vec()] {
        fixture.scene.drain.source_mut().push_record(bytes);
    }
    fixture.reach_phase("Audited");
    let progress = fixture.service(1);
    assert_eq!(
        fixture.machine.retained_consumer_progress_for_test(),
        Some((1, 1, 1)),
        "the seal waits behind the running call"
    );
    assert_eq!(progress, Ok(JointServiceProgress::Pending));
    fixture.published_labeled("held-behind-running-call", None);
    let feed_state = |fixture: &MachineScene, file: usize| {
        let registry = fixture.scene.real.scene.coordinator.registry();
        let module = registry
            .modules()
            .find(|module| module.key == fixture.scene.real.modules[file].0)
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
            feed.staged_len(),
            feed.reduced(),
            feed.fallback_replayed(),
            feed.fell_back(),
            feed.degraded_loss(),
            feed.history_disposed(),
            feed.segment_fence_for_test(),
        )
    };
    let premise = feed_state(&fixture, 1);
    assert_eq!(premise.0, FeedMode::Joint, "held feed stays joint");
    assert_eq!(premise.1, 1, "one held head staged");
    let held_staged = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .staged_keys_for_test();
    let mut new_keys = Vec::new();
    for key in &held_staged {
        if !prime_staged.contains(key) {
            new_keys.push(*key);
        }
    }
    assert_eq!(
        new_keys.len(),
        1,
        "one held head staged: prime={prime_staged:?} held={held_staged:?}"
    );
    let (held_ns, held_val) = new_keys[0];
    let held_bucket = StagingLedger::staged_bucket_for_test(held_ns, held_val);
    const SURVIVORS: usize = 65;
    const MODEL_BASE: u64 = 800_000;
    const MODEL_BYTES: u64 = 20;
    let mut colliding = Vec::new();
    for token in MODEL_BASE..(MODEL_BASE + 200_000) {
        if StagingLedger::model_bucket_for_test(token) == held_bucket {
            colliding.push(token);
            if colliding.len() >= SURVIVORS {
                break;
            }
        }
    }
    assert_eq!(
        colliding.len(),
        SURVIVORS,
        "65 colliding survivors exist around bucket {held_bucket}"
    );
    {
        let coordinator = &mut fixture.scene.real.scene.coordinator;
        let ledger = coordinator.joint_capture_mut().ledger_mut();
        for token in &colliding {
            ledger.charge_model(*token, MODEL_BYTES).unwrap();
        }
    }
    let with_survivors = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .roles_for_test();
    assert_eq!(
        with_survivors[2],
        prime_roles[2] + SURVIVORS,
        "the 65 survivors are retained models"
    );
    assert_eq!(
        with_survivors[3],
        prime_roles[3] + 1,
        "the held head is the one new staged member"
    );
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .break_stream_for_test();
    fixture.scene.push(pid, 1, "C_SignInit", 5);
    let initial_h8 = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .roles_for_test()[1];
    assert!(initial_h8 > 0, "the void has sweep work: {initial_h8}");
    let mut void_started = false;
    for _ in 0..16 {
        fixture.service(1).expect("starting the void never refuses");
        let capture = fixture.scene.real.scene.coordinator.joint_capture();
        if capture.void_cleanup_pending() || capture.pending_void_for_test().is_some() {
            void_started = true;
            break;
        }
    }
    assert!(void_started, "the broken stream starts its void");
    assert_eq!(
        feed_state(&fixture, 1).1,
        1,
        "starting the sweep stages nothing and disposes nothing"
    );
    let mut sweep_credits = 0;
    let mut saw_partial = false;
    for _ in 0..256 {
        let h8 = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .ledger()
            .roles_for_test()[1];
        let published = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .pending_void_for_test()
            .is_some();
        if h8 == 0 && published {
            break;
        }
        if h8 < initial_h8 {
            saw_partial = true;
        }
        fixture.service(1).expect("the sweep credit never refuses");
        sweep_credits += 1;
        let after = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .ledger()
            .roles_for_test()[1];
        if after < initial_h8 && after > 0 {
            saw_partial = true;
        }
    }
    let swept_h8 = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .roles_for_test()[1];
    assert_eq!(swept_h8, 0, "the sweep empties its members");
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .pending_void_for_test()
            .is_some(),
        "the completed sweep publishes its fenced failure"
    );
    assert!(
        saw_partial || sweep_credits > 1,
        "the occupied sweep progresses over multiple credits"
    );
    assert_eq!(
        feed_state(&fixture, 1).1,
        1,
        "the sweep completion must not dispose the held head synchronously"
    );
    let swept_staged = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .staged_keys_for_test();
    assert!(
        swept_staged.contains(&(held_ns, held_val)),
        "the held staged member survives the sweep: {swept_staged:?}"
    );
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
        !gaps.contains(&(
            "Joint key operations unavailable; retained S1".to_string(),
            "joint_void_ingest_break_loss_history_loss".to_string()
        )),
        "the gap discloses after disposal, not with the sweep: {gaps:?}"
    );
    let disposed_before = fixture.disposed_total();
    let unknown_before = fixture.unknown_terminals();
    let held_reduced_before = feed_state(&fixture, 1).2;
    let mut max_spent = 0usize;
    let mut max_reads = 0usize;
    let mut sum_spent = 0usize;
    let mut sum_reads = 0usize;
    let mut disposal_polls = 0usize;
    let mut first_spent = None;
    let mut first_reads = None;
    for _ in 0..512 {
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .ledger()
            .reset_test_leaf_reads_for_test();
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .ledger()
            .reset_test_slot_visits_for_test();
        let (done, spent) = fixture
            .scene
            .real
            .scene
            .coordinator
            .poll_staged_disposal(64);
        let leaf = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .ledger()
            .test_leaf_reads_for_test();
        let slots = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .ledger()
            .test_slot_visits_for_test();
        let reads = leaf + slots;
        assert!(
            spent <= 64,
            "disposal poll {disposal_polls} spent {spent} above its 64 credit"
        );
        assert!(
            reads <= spent,
            "disposal poll {disposal_polls} performed {reads} chain reads \
             (leaf {leaf} + slot {slots}) for {spent} debited"
        );
        max_spent = max_spent.max(spent);
        max_reads = max_reads.max(reads);
        sum_spent += spent;
        sum_reads += reads;
        if disposal_polls == 0 {
            first_spent = Some(spent);
            first_reads = Some(reads);
            assert_eq!(
                feed_state(&fixture, 1).1,
                1,
                "a full disposal credit preserves the held head"
            );
            let partial_staged = fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .ledger()
                .staged_keys_for_test();
            assert!(
                partial_staged.contains(&(held_ns, held_val)),
                "the held member survives a partial disposal credit"
            );
        }
        disposal_polls += 1;
        if done {
            break;
        }
    }
    assert_eq!(
        (first_spent, first_reads),
        (Some(64), Some(60)),
        "two ordered feed visits plus one charged current-record resume \
         plus one charged peek plus 60 unlink leaves fill the first \
         64-unit credit (the resume lookup charges before it reads, \
         displacing one unlink leaf; ruling requested)"
    );
    assert!(
        disposal_polls > 1,
        "the long-bucket disposal needs several credits"
    );
    assert_eq!(max_spent, 64, "at least one full credit is exercised");
    assert!(max_reads <= 64, "no poll reads past its credit");
    assert!(
        sum_reads <= sum_spent,
        "total reads {sum_reads} never exceed total debited {sum_spent}"
    );
    let mut published = false;
    for _ in 0..512 {
        match fixture.service(1) {
            Ok(JointServiceProgress::Published) => {
                published = true;
                break;
            }
            Ok(_) => {}
            Err(reason) => panic!("the resumable disposal must not refuse: {reason:?}"),
        }
    }
    assert!(published, "the post-disposal frame publishes");
    assert_eq!(
        fixture.disposed_total(),
        disposed_before + 1,
        "the disposal counts the held call once"
    );
    assert_eq!(
        fixture.unknown_terminals(),
        [
            unknown_before[0],
            unknown_before[1],
            unknown_before[2],
            unknown_before[3] + 1
        ],
        "the held call's truncated open stands as an unknown-key row"
    );
    let held = feed_state(&fixture, 1);
    assert_eq!(held.0, FeedMode::S1Only, "the void ends the held segment");
    assert_eq!(held.1, 0, "nothing staged after disposal");
    assert_eq!(
        held.2,
        held_reduced_before + 1,
        "the post-void call replays instead of disposing"
    );
    let done_roles = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .roles_for_test();
    assert_eq!(
        done_roles[2],
        prime_roles[2] + SURVIVORS,
        "the 65 survivors stay live through disposal"
    );
    {
        let coordinator = &mut fixture.scene.real.scene.coordinator;
        let ledger = coordinator.joint_capture_mut().ledger_mut();
        assert!(
            ledger.charge_model(colliding[0], MODEL_BYTES).is_err(),
            "a surviving model is still present"
        );
        assert!(
            ledger.charge_model(900_000, MODEL_BYTES).is_ok(),
            "the table has room: the refusal above is presence, not Full"
        );
        ledger.release_model(900_000);
    }
    let done_gaps: Vec<(String, String)> = fixture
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
        done_gaps.contains(&(
            "Joint key operations unavailable; retained S1".to_string(),
            "joint_void_ingest_break_loss_history_loss".to_string()
        )),
        "the disposal still discloses its fenced loss: {done_gaps:?}"
    );
    assert_eq!(fixture.machine.disposition_reason(), None);
}

/// Drive a clean lane (two complete calls, no running call, H8
/// drained by its publish) to its first `VoidingStaged` observation:
/// with no sweep work the idle break takes the direct disposal entry.
/// Returns the fixture at the entry plus whether the path passed
/// through `Voiding`, so the caller pins its entry.
fn drive_clean_break_to_first_voiding_staged() -> (MachineScene, bool) {
    let mut fixture = MachineScene::new(2);
    fixture.prime(2);
    let pid = std::process::id();
    let (begin_a, end_a) = fixture.scene.encoded(pid, 0, "C_SignInit", 3);
    let (begin_b, end_b) = fixture.scene.encoded(pid, 1, "C_SignInit", 4);
    for bytes in [
        begin_a.to_vec(),
        end_a.to_vec(),
        begin_b.to_vec(),
        end_b.to_vec(),
    ] {
        fixture.scene.drain.source_mut().push_record(bytes);
    }
    fixture.published_labeled("clean-complete-calls", None);
    let roles = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .roles_for_test();
    assert_eq!(
        roles[1], 0,
        "a clean publish drains H8, so the break takes the direct entry: {roles:?}"
    );
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .break_stream_for_test();
    fixture.scene.push(pid, 1, "C_SignInit", 5);
    let mut saw_voiding = false;
    for _ in 0..512 {
        fixture.service(1).expect("reaching the void never refuses");
        let phase = fixture.machine.diagnostic_snapshot_for_test().0;
        if phase == "Voiding" {
            saw_voiding = true;
        }
        if phase == "VoidingStaged" {
            return (fixture, saw_voiding);
        }
    }
    panic!("the broken stream must reach VoidingStaged");
}

/// Drive a held-call lane with 65 colliding survivors to its first
/// `VoidingStaged` observation, following the long-bucket twin: the
/// retained H8 forces the sweep entry. Returns the fixture at the
/// entry plus whether the path passed through `Voiding`, so the
/// caller pins its entry.
fn drive_held_break_to_first_voiding_staged() -> (MachineScene, bool) {
    use crate::inventory_semantics::JointServiceProgress;
    use crate::semantics_objects::journal::StagingLedger;
    let mut fixture = MachineScene::new(2);
    fixture.prime(2);
    let prime_staged = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .staged_keys_for_test();
    let pid = std::process::id();
    let (begin_a, _end_a) = fixture.scene.encoded(pid, 0, "C_SignInit", 3);
    let (begin_b, end_b) = fixture.scene.encoded(pid, 1, "C_SignInit", 4);
    for bytes in [begin_a.to_vec(), begin_b.to_vec(), end_b.to_vec()] {
        fixture.scene.drain.source_mut().push_record(bytes);
    }
    fixture.reach_phase("Audited");
    let progress = fixture.service(1);
    assert_eq!(
        progress,
        Ok(JointServiceProgress::Pending),
        "the seal waits behind the running call"
    );
    fixture.published_labeled("held-behind-running-call", None);
    let held_staged = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .staged_keys_for_test();
    let mut new_keys = Vec::new();
    for key in &held_staged {
        if !prime_staged.contains(key) {
            new_keys.push(*key);
        }
    }
    assert_eq!(new_keys.len(), 1, "one held head staged");
    let (held_ns, held_val) = new_keys[0];
    let held_bucket = StagingLedger::staged_bucket_for_test(held_ns, held_val);
    const SURVIVORS: usize = 65;
    const MODEL_BASE: u64 = 800_000;
    const MODEL_BYTES: u64 = 20;
    let mut colliding = Vec::new();
    for token in MODEL_BASE..(MODEL_BASE + 200_000) {
        if StagingLedger::model_bucket_for_test(token) == held_bucket {
            colliding.push(token);
            if colliding.len() >= SURVIVORS {
                break;
            }
        }
    }
    assert_eq!(colliding.len(), SURVIVORS, "65 colliding survivors exist");
    let coordinator = &mut fixture.scene.real.scene.coordinator;
    let ledger = coordinator.joint_capture_mut().ledger_mut();
    for token in &colliding {
        ledger.charge_model(*token, MODEL_BYTES).unwrap();
    }
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .break_stream_for_test();
    fixture.scene.push(pid, 1, "C_SignInit", 5);
    let mut saw_voiding = false;
    for _ in 0..512 {
        fixture.service(1).expect("reaching the void never refuses");
        let phase = fixture.machine.diagnostic_snapshot_for_test().0;
        if phase == "Voiding" {
            saw_voiding = true;
        }
        if phase == "VoidingStaged" {
            return (fixture, saw_voiding);
        }
    }
    panic!("the broken stream must reach VoidingStaged");
}

/// The direct void entry — an idle break with no sweep work —
/// starts its staged disposal with no instance-invalidating mutation
/// staged: the machine holds `VoidingStaged` until the disposal
/// drains, so no commit can apply prestaged invalidations under the
/// disposal's budgeted cursors.
#[test]
fn joint_machine_idle_void_entry_stages_no_instance_invalidations() {
    let (mut fixture, saw_voiding) = drive_clean_break_to_first_voiding_staged();
    assert!(
        !saw_voiding,
        "the idle break takes the direct disposal entry"
    );
    let registry = fixture.scene.real.scene.coordinator.registry();
    assert!(
        registry.staged_disposal_pending(),
        "the disposal pends at the direct entry"
    );
    assert_eq!(
        registry.staged_instance_invalidations_for_test(),
        0,
        "no prestaged invalidation can commit under the disposal (staged len {})",
        registry.staged_len_for_test()
    );
    for _ in 0..512 {
        fixture.service(1).expect("the disposal drains");
        if fixture.machine.diagnostic_snapshot_for_test().0 != "VoidingStaged" {
            return;
        }
    }
    panic!("the direct-entry disposal must drain");
}

/// The post-sweep void entry starts its staged disposal with no
/// instance-invalidating mutation staged, like the direct entry: the
/// sweep completion stages nothing, so the disposal still runs
/// before any collection.
#[test]
fn joint_machine_sweep_void_entry_stages_no_instance_invalidations() {
    let (mut fixture, saw_voiding) = drive_held_break_to_first_voiding_staged();
    assert!(saw_voiding, "the survivor break takes the sweep entry");
    let registry = fixture.scene.real.scene.coordinator.registry();
    assert!(
        registry.staged_disposal_pending(),
        "the disposal pends at the sweep entry"
    );
    assert_eq!(
        registry.staged_instance_invalidations_for_test(),
        0,
        "no prestaged invalidation can commit under the disposal (staged len {})",
        registry.staged_len_for_test()
    );
    for _ in 0..512 {
        fixture.service(1).expect("the disposal drains");
        if fixture.machine.diagnostic_snapshot_for_test().0 != "VoidingStaged" {
            return;
        }
    }
    panic!("the sweep-entry disposal must drain");
}
