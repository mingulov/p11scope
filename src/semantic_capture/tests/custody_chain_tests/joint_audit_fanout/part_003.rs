
#[test]
fn joint_service_stages_ring_while_h0_awaits() {
    let mut fixture = MachineScene::with_initial_files(1, &[0], true);
    let pushed = stage_probe_push(&mut fixture.scene, 5000);
    let mut io = StageProbeIo {
        drain: crate::events::EventDrain::over_domain(
            crate::events::StagedEvents::with_caps(
                crate::events::ScriptedRecords::records(pushed, 5000),
                8192,
                8 * 1024 * 1024,
            ),
            fixture
                .scene
                .drain
                .consumption_cut()
                .expect("scene drain takes a cut")
                .events()
                .clone(),
        ),
        producers: fixture.scene.producers.clone(),
    };
    let mut outcome = Ok(crate::inventory_semantics::JointServiceProgress::Pending);
    for _ in 0..100 {
        outcome = stage_probe_service(&mut fixture, &mut io);
        if outcome.is_err() {
            break;
        }
    }
    assert_eq!(outcome, Err(SemanticRefusal::Unavailable));
    let (phase, _, counts, _) = fixture.machine.diagnostic_snapshot_for_test();
    assert_eq!(phase, "AwaitH0");
    let Some((attempted, _)) = counts else {
        panic!("the stranded quantum retains its collection counts");
    };
    assert!(attempted > 0, "attempted={attempted}");
    // Every ring byte left the script: collected ones in the quantum,
    // the rest queued — nothing stranded on the ring while the
    // machine awaits downstream.
    assert_eq!(io.drain.source_mut().inner_mut().remaining(), 0);
    assert_eq!(io.drain.source_mut().staged_len(), 5000 - attempted);
}

#[test]
fn joint_service_names_staging_saturation() {
    let mut fixture = MachineScene::with_initial_files(1, &[0], true);
    let pushed = stage_probe_push(&mut fixture.scene, 5000);
    let mut io = StageProbeIo {
        drain: crate::events::EventDrain::over_domain(
            crate::events::StagedEvents::with_caps(
                crate::events::ScriptedRecords::records(pushed, 5000),
                64,
                1024 * 1024,
            ),
            fixture
                .scene
                .drain
                .consumption_cut()
                .expect("scene drain takes a cut")
                .events()
                .clone(),
        ),
        producers: fixture.scene.producers.clone(),
    };
    // One service: the 64-entry queue fills from the 5,000-record
    // backlog and the service names the saturation.
    let _ = stage_probe_service(&mut fixture, &mut io);
    let gaps = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_scope_gaps_for_test();
    assert!(
        gaps.contains(&(
            crate::inventory_semantics::EVENTS_STAGE_SATURATED_SUBJECT.to_string(),
            crate::inventory_semantics::EVENTS_STAGE_SATURATED_REASON.to_string()
        )),
        "saturation gap staged: {gaps:?}"
    );
}

/// A gated lane refuses service before staging: nothing moves into the
/// queue and the ring keeps every record for the next ungated service.
#[test]
fn joint_gated_lane_service_stages_nothing() {
    let mut fixture = MachineScene::with_initial_files(1, &[0], true);
    let pushed = stage_probe_push(&mut fixture.scene, 5000);
    let mut io = StageProbeIo {
        drain: crate::events::EventDrain::over_domain(
            crate::events::StagedEvents::with_caps(
                crate::events::ScriptedRecords::records(pushed, 5000),
                8192,
                8 * 1024 * 1024,
            ),
            fixture
                .scene
                .drain
                .consumption_cut()
                .expect("scene drain takes a cut")
                .events()
                .clone(),
        ),
        producers: fixture.scene.producers.clone(),
    };
    fixture.scene.real.lane.request_semantic_stop();
    assert_eq!(
        stage_probe_service(&mut fixture, &mut io),
        Err(SemanticRefusal::Unavailable)
    );
    assert_eq!(io.drain.source_mut().staged_len(), 0);
    assert_eq!(io.drain.source_mut().inner_mut().remaining(), 5000);
}

/// A finish service never stages: the finish gates the lane through
/// the real stop path before Q, producers are already gated, and there
/// is no ring pressure during finish. The probe stays empty and the
/// ring keeps every record for the bounded finish drain.
#[test]
fn joint_finish_service_stages_nothing() {
    let mut fixture = MachineScene::with_initial_files(1, &[0], true);
    let probe_pushed = stage_probe_push(&mut fixture.scene, 256);
    let pid = std::process::id();
    for (name, sequence) in [("C_CreateObject", 1), ("C_SignInit", 2), ("C_SignFinal", 3)] {
        fixture.scene.push(pid, 0, name, sequence);
    }
    fixture.enable_finish_fixture(Vec::new());
    fixture.begin_finish().unwrap();
    let count = probe_pushed.len();
    let mut probe = StageFinishProbe {
        drain: crate::events::EventDrain::over(crate::events::StagedEvents::with_caps(
            crate::events::ScriptedRecords::records(probe_pushed, count),
            8192,
            8 * 1024 * 1024,
        )),
        stops: Vec::new(),
    };
    let MachineScene {
        scene,
        machine,
        native,
        finish,
        live_discovery,
    } = &mut fixture;
    let mut io = HeldMachineIo {
        drain: &mut scene.drain,
        h0: &scene.real.h0,
        producers: &scene.producers,
        attached: scene.attached.as_ref().unwrap(),
        native,
        finish: finish.as_mut(),
        live_discovery: live_discovery.as_mut(),
        stage_probe: Some(&mut probe),
    };
    let mut published = false;
    for _ in 0..64 {
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 100_000,
            deadline: Instant::now() + Duration::from_secs(60),
        };
        match machine.poll_finish_with_io(
            &mut scene.real.lane,
            &mut scene.real.scene.coordinator,
            &mut io,
            &mut budget,
        ) {
            Ok(
                crate::discovery::engine::inventory_coordinator::JointCommitProgress::Published(_),
            ) => {
                published = true;
                break;
            }
            Ok(crate::discovery::engine::inventory_coordinator::JointCommitProgress::Pending) => {}
            Err(reason) => panic!("finish polls pass, got {reason:?}"),
        }
    }
    assert!(
        published,
        "finish never reached Published in 64 polls; the empty-stops check would be vacuous"
    );
    assert!(
        probe.stops.is_empty(),
        "the finish service never stages: {:?}",
        probe.stops
    );
    assert_eq!(probe.drain.source_mut().staged_len(), 0);
    assert_eq!(probe.drain.source_mut().inner_mut().remaining(), count);
    assert!(
        finish.as_ref().expect("finish fixture ran").stop_requests > 0,
        "the finish ran through the real stop path"
    );
}

struct MachineScene {
    scene: JointScene,
    machine: crate::inventory_semantics::LiveJointMachine,
    native: MachineNativeRows,
    finish: Option<FinishMachineFixture>,
    live_discovery: Option<LiveMachineDiscovery>,
}

struct LiveMachineDiscovery {
    drain: crate::events::DiscoveryDrain<ScriptedRecords>,
    fail_read: bool,
    calls: usize,
}

impl LiveMachineDiscovery {
    fn records(count: usize) -> Self {
        let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
        record.pid_tgid = (7u64 << 32) | 7;
        record.hook_ts_ns = 1;
        let bytes = unsafe {
            std::slice::from_raw_parts(
                (&record as *const p11scope_ebpf_common::DiscoveryRecord).cast::<u8>(),
                std::mem::size_of_val(&record),
            )
        }
        .to_vec();
        Self::bytes(vec![bytes; count])
    }

    fn bytes(records: Vec<Vec<u8>>) -> Self {
        let count = records.len();
        Self {
            drain: crate::events::DiscoveryDrain::over(ScriptedRecords::records(records, count)),
            fail_read: false,
            calls: 0,
        }
    }

    fn consumer(&self) -> usize {
        self.drain.source().consumer()
    }

    fn remaining(&self) -> usize {
        self.drain.source().remaining()
    }
}
