
/// Failure twin: demand past passes AND ticks still defers honestly
/// (attached plus deferred sums to demand, nothing lost or hidden). 100000
/// demand: one pass defers 67232, 10 tick pairs drain 20480, the second
/// pass attaches 32768 more and still defers 13984.
#[test]
fn multi_lane_over_ceiling_demand_still_defers_honestly() {
    let log = Log::default();
    let mut host = ReceiptHost::with_absorbed_provider(100000);
    let mut lane = NativeLane::start(
        checking_lane(&log, AttachBackend::Multi),
        &mut host,
        windows(),
        None,
    )
    .map_err(|(_, reason)| reason)
    .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipts[1],
        (32768, 67232),
        "one Multi pass attaches 32768 and defers the rest: {:?}",
        host.receipts
    );
    for _ in 0..10 {
        lane.tick(&mut host);
        lane.collecting_tick(true);
    }
    assert_eq!(
        lane.backlog.endpoints.len(),
        46752,
        "10 tick pairs drain exactly 20 windows of 1024 from the 67232 backlog"
    );
    assert_eq!(
        extend_calls(&log),
        22,
        "activation plus one pass plus 20 tick extends before the second pass"
    );
    lane.after_pass(&mut host);
    let (attached, deferred) = host.receipts.last().copied().unwrap();
    assert_eq!(
        (attached, deferred),
        (32768, 13984),
        "the second pass attaches a full window and still defers honestly: {:?}",
        host.receipts
    );
    let total_attached: usize = host.receipts.iter().map(|(attached, _)| *attached).sum();
    assert_eq!(
        total_attached + deferred,
        100000,
        "every endpoint lands in exactly one bucket: {:?}",
        host.receipts
    );
}

/// Stop-path twin: the tick cadence plus the bounded stop ends with zero
/// deferred when demand is past one pass but within tick reach (40000:
/// one pass defers 7232, ticks drain it before the second pass).
#[test]
fn multi_lane_stop_after_tick_cadence_reports_zero_deferred() {
    let log = Log::default();
    let mut host = ReceiptHost::with_absorbed_provider(40000);
    let mut lane = NativeLane::start(
        checking_lane(&log, AttachBackend::Multi),
        &mut host,
        windows(),
        None,
    )
    .map_err(|(_, reason)| reason)
    .unwrap();
    lane.after_pass(&mut host);
    for _ in 0..200 {
        lane.tick(&mut host);
        lane.collecting_tick(true);
    }
    assert!(
        lane.backlog.endpoints.is_empty(),
        "ticks drain the backlog before the second pass: {} left",
        lane.backlog.endpoints.len(),
    );
    lane.after_pass(&mut host);
    let stopped = lane.stop(&mut host, &|| false);
    assert_eq!(
        stopped.summary.attached, 40000,
        "ticks plus passes attach all demand before stop: {:?}",
        host.receipts
    );
    assert_eq!(stopped.summary.failed, 0);
    assert_eq!(
        host.receipts.last().copied().unwrap().1,
        0,
        "zero deferred at stop: {:?}",
        host.receipts
    );
    assert_eq!(
        extend_calls(&log),
        11,
        "the stop runs no further extends past activation, two passes and 8 ticks"
    );
}

/// The Singles arm of the cadence (64 entries / 10 ms per tick): 2000
/// demand, one pass attaches 512 and defers 1488, 24 ticks of 64 drain the
/// rest before the second pass. Same tick-before-pass observation as the
/// Multi twin, over host targets and cached pins alike.
#[test]
fn singles_lane_tick_cadence_drains_backlog() {
    let log = Log::default();
    let mut host = ReceiptHost::with_absorbed_provider(2000);
    let mut lane = NativeLane::start(
        checking_lane(&log, AttachBackend::Singles),
        &mut host,
        windows(),
        None,
    )
    .map_err(|(_, reason)| reason)
    .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipts[1],
        (512, 1488),
        "one Singles pass still attempts 512 and defers the rest: {:?}",
        host.receipts
    );
    for _ in 0..200 {
        lane.tick(&mut host);
        lane.collecting_tick(true);
    }
    assert!(
        lane.backlog.endpoints.is_empty(),
        "ticks drain the 1488-endpoint backlog with no second pass: {} left",
        lane.backlog.endpoints.len(),
    );
    assert_eq!(
        extend_calls(&log),
        26,
        "activation plus one pass plus 24 tick extends of 64 drain 1488 \
         (23 full plus one partial); the rest of the 200 tick pairs skip"
    );
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipts,
        vec![(0, 0), (512, 1488), (1488, 0), (0, 0)],
        "the buffered tick progress forwards as its own receipt ahead of the \
         pass receipt: {:?}",
        host.receipts,
    );
}

/// Drain-only collection ticks (F9): with `extend` false the tick still
/// drains the ring but starts no extend, so a 1488-endpoint backlog sits
/// untouched until an extending tick runs.
#[test]
fn collection_tick_without_extend_drains_but_leaves_the_backlog() {
    let log = Log::default();
    let mut host = ReceiptHost::with_absorbed_provider(2000);
    let mut lane = NativeLane::start(
        checking_lane(&log, AttachBackend::Singles),
        &mut host,
        windows(),
        None,
    )
    .map_err(|(_, reason)| reason)
    .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(host.receipts[1], (512, 1488));
    assert_eq!(extend_calls(&log), 2, "activation plus one pass");
    let services = || {
        entries(&log)
            .iter()
            .filter(|entry| *entry == "service")
            .count()
    };
    let drained_before = services();
    for _ in 0..3 {
        lane.collecting_tick(false);
    }
    assert_eq!(
        extend_calls(&log),
        2,
        "drain-only ticks start no extends: {:?}",
        entries(&log)
    );
    assert_eq!(
        lane.backlog.endpoints.len(),
        1488,
        "the backlog sits untouched while the stop pends"
    );
    assert_eq!(
        services(),
        drained_before + 3,
        "each drain-only tick still drains the ring: {:?}",
        entries(&log)
    );
    lane.collecting_tick(true);
    assert_eq!(
        extend_calls(&log),
        3,
        "an extending tick resumes the cadence"
    );
    assert_eq!(
        lane.backlog.endpoints.len(),
        1424,
        "one 64-entry Singles tick drains the backlog head"
    );
}

/// Refusal twin: a mid-run extend refusal stops the cadence — later ticks
/// skip (no extends), the flush reports the gap once, and the refused pass
/// receipt keeps the remainder honestly deferred. 40000 demand: one pass
/// attaches 32768, two tick pairs attach 4096, then the refusal latches
/// with 3136 still deferred.
#[test]
fn multi_lane_tick_refusal_skips_later_ticks_and_reports_one_gap() {
    let log = Log::default();
    let mut host = ReceiptHost::with_absorbed_provider(40000);
    let mut lane = NativeLane::start(
        checking_lane(&log, AttachBackend::Multi),
        &mut host,
        windows(),
        None,
    )
    .map_err(|(_, reason)| reason)
    .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(host.receipts[1], (32768, 7232));
    for _ in 0..2 {
        lane.tick(&mut host);
        lane.collecting_tick(true);
    }
    assert_eq!(
        lane.backlog.endpoints.len(),
        3136,
        "two tick pairs drain 4096 before the refusal latches"
    );
    lane.capture.refuse_extends = true;
    for _ in 0..10 {
        lane.tick(&mut host);
        lane.collecting_tick(true);
    }
    assert_eq!(
        lane.backlog.endpoints.len(),
        3136,
        "ticks after the refusal attach nothing and lose nothing"
    );
    lane.after_pass(&mut host);
    assert_eq!(
        extend_calls(&log),
        8,
        "activation plus one pass plus 4 draining ticks plus the refused tick \
         plus the refused pass: every later tick skips without extending"
    );
    assert_eq!(
        host.receipts,
        vec![(0, 0), (32768, 7232), (4096, 0), (0, 3136)],
        "the flush forwards the 4096 pre-refusal tick attaches with the \
         latched refusal, and the refused pass keeps the 3136 remainder \
         deferred: {:?}",
        host.receipts,
    );
    let total_attached: usize = host.receipts.iter().map(|(attached, _)| *attached).sum();
    assert_eq!(
        total_attached, 36864,
        "one pass plus two tick pairs attach 36864 before the refusal: {:?}",
        host.receipts
    );
    assert_eq!(
        host.gaps.len(),
        1,
        "the refusal is reported once, by the flush, not again by the pass: {:?}",
        host.gaps
    );
    assert_eq!(host.gaps[0].0, "native capture refused an extend");
}

/// Descriptor twin: after EMFILE the ticks latch — one exhausting extend,
/// then no more until the next pass — and each pass re-probes once. 40000
/// demand: one pass attaches 32768, one tick pair attaches 2048, then the
/// exhaustion latches with 5184 still deferred; the pass re-probes and
/// defers honestly, and exhaustion reports no refusal gap.
#[test]
fn multi_lane_tick_exhaustion_latches_until_the_next_pass() {
    let log = Log::default();
    let mut host = ReceiptHost::with_absorbed_provider(40000);
    let mut lane = NativeLane::start(
        checking_lane(&log, AttachBackend::Multi),
        &mut host,
        windows(),
        None,
    )
    .map_err(|(_, reason)| reason)
    .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(host.receipts[1], (32768, 7232));
    lane.tick(&mut host);
    lane.collecting_tick(true);
    assert_eq!(
        lane.backlog.endpoints.len(),
        5184,
        "one tick pair drains 2048 before the exhaustion"
    );
    lane.capture.exhaust_fds = true;
    for _ in 0..5 {
        lane.tick(&mut host);
        lane.collecting_tick(true);
    }
    assert_eq!(
        extend_calls(&log),
        5,
        "activation plus one pass plus the draining pair plus one exhausting \
         tick: every later tick skips without extending"
    );
    assert_eq!(
        lane.backlog.endpoints.len(),
        5184,
        "latched ticks attach nothing and lose nothing"
    );
    lane.after_pass(&mut host);
    assert_eq!(
        extend_calls(&log),
        6,
        "the next pass re-probes descriptors once"
    );
    assert_eq!(
        host.receipts,
        vec![(0, 0), (32768, 7232), (2048, 0), (0, 5184)],
        "the flush forwards the 2048 pre-exhaustion tick attaches, and the \
         exhausted pass keeps the 5184 remainder deferred: {:?}",
        host.receipts
    );
    assert!(
        host.gaps.is_empty(),
        "exhaustion defers without a refusal gap: {:?}",
        host.gaps
    );
    for _ in 0..3 {
        lane.tick(&mut host);
        lane.collecting_tick(true);
    }
    assert_eq!(
        extend_calls(&log),
        6,
        "the exhausted pass latches the ticks again until the next pass"
    );
    assert_eq!(lane.backlog.endpoints.len(), 5184);
}

/// Ticks that drain one object fully keep the backlog objects as a
/// superset: after two Singles ticks the 560 queued endpoints all belong
/// to the second object, while the objects still list the drained first
/// one — no per-tick rebuild over the whole backlog.
#[test]
fn tick_drains_keep_backlog_objects_as_a_superset() {
    use crate::discovery::inventory_attach_set::AttachObjectId;
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(two_object_delta(600));
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipts[1],
        (512, 688),
        "one Singles pass attaches 512 and defers the rest: {:?}",
        host.receipts
    );
    assert_eq!(
        lane.backlog.objects,
        vec![AttachObjectId::scripted(0), AttachObjectId::scripted(1),],
        "the pass receipt lists the deferred objects exactly"
    );
    lane.collecting_tick(true);
    lane.collecting_tick(true);
    assert_eq!(
        lane.backlog.endpoints.len(),
        560,
        "two 64-entry ticks drain 128 endpoints"
    );
    assert!(
        lane.backlog
            .endpoints
            .iter()
            .all(|endpoint| endpoint.object == AttachObjectId::scripted(1)),
        "the first object's 88 deferred endpoints drained fully"
    );
    assert_eq!(
        lane.backlog.objects,
        vec![AttachObjectId::scripted(0), AttachObjectId::scripted(1),],
        "the drained first object stays listed: a superset, not a rebuild"
    );
}

/// The flush folds the buffered ticks' worst single-attach wall time into
/// the forwarded receipt (a max over ticks, not last-wins): three tick
/// pairs report 1000, 3000, 2000 and the flush carries 3000, while the
/// pass receipts keep their own per-extend values.
#[test]
fn flush_carries_the_buffered_ticks_worst_attach_wall_time() {
    let log = Log::default();
    let mut host = ReceiptHost::with_absorbed_provider(40000);
    let mut lane = NativeLane::start(
        checking_lane(&log, AttachBackend::Multi),
        &mut host,
        windows(),
        None,
    )
    .map_err(|(_, reason)| reason)
    .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(host.receipts[1], (32768, 7232));
    for max in [1000, 3000, 2000] {
        lane.capture.attach_ns_max = max;
        lane.tick(&mut host);
        lane.collecting_tick(true);
    }
    lane.capture.attach_ns_max = 0;
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipts,
        vec![(0, 0), (32768, 7232), (6144, 0), (1088, 0)],
        "three tick pairs drain 6144 before the second pass: {:?}",
        host.receipts
    );
    assert_eq!(
        host.receipt_max,
        vec![0, 0, 3000, 0],
        "the flush folds the ticks' worst wall time; pass receipts keep \
         their own: {:?}",
        host.receipt_max
    );
}

/// A real coordinator over a scripted process source for the tick-carry
/// seam tests: the lane drives it directly (no catalog flow), so the
/// attach set stays empty and every endpoint reads unclaimed.
fn info_coordinator() -> InventoryCoordinator<ScriptedSource> {
    let source = ScriptedSource::default();
    source.spawn(PID, START);
    InventoryCoordinator::new(
        crate::attach::Scope::System,
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        source,
        RegistryLimits::default_limits(),
    )
    .unwrap()
}

/// The lane's backlog stands in for endpoints a pass deferred: the lane's
/// own extends always pre-fold their deferrals, so the preset isolates
/// what the stop itself must still gap.
fn preset_backlog<L>(lane: &mut NativeLane<L>, count: u32) {
    lane.backlog = fabricated_delta(count);
}

/// A tick-produced `info_return_deferred` count reaches the coordinator's
/// join through the pass flush: one tick reports three EMFILE-deferred
/// info returns, the pass forwards them, and the join counts three.
#[test]
fn tick_produced_info_return_deferred_reaches_the_coordinator_join() {
    let log = Log::default();
    let mut coordinator = info_coordinator();
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut coordinator, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    preset_backlog(&mut lane, 128);
    lane.capture.extend_info.deferred = 3;
    lane.tick(&mut coordinator);
    lane.capture.extend_info = ScriptedExtendInfo::default();
    lane.after_pass(&mut coordinator);
    let (_, observations) = coordinator.provider_info_snapshot();
    assert_eq!(
        observations.gaps.return_deferred, 3,
        "the tick's deferred info returns reach the join"
    );
}

/// A tick-produced `info_return_refused_hazard` count reaches the
/// coordinator's join through the pass flush, beside the deferred gap.
#[test]
fn tick_produced_info_return_refused_hazard_reaches_the_coordinator_join() {
    let log = Log::default();
    let mut coordinator = info_coordinator();
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut coordinator, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    preset_backlog(&mut lane, 128);
    lane.capture.extend_info.refused_hazard = 2;
    lane.tick(&mut coordinator);
    lane.capture.extend_info = ScriptedExtendInfo::default();
    lane.after_pass(&mut coordinator);
    let (_, observations) = coordinator.provider_info_snapshot();
    assert_eq!(
        observations.gaps.return_refused_hazard, 2,
        "the tick's refused-hazard info returns reach the join"
    );
}

/// Tick-produced `info_revoke_failed` counts reach the registry gaps: the
/// stale INFO_KIND cells keep authorizing probe reads until the retry, so
/// each failure still reaches the operator with its count.
#[test]
fn tick_produced_info_revoke_failures_reach_the_registry_gaps() {
    let log = Log::default();
    let mut coordinator = info_coordinator();
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut coordinator, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    preset_backlog(&mut lane, 128);
    lane.capture.extend_info.revoke_failed = 2;
    lane.tick(&mut coordinator);
    lane.capture.extend_info = ScriptedExtendInfo::default();
    lane.after_pass(&mut coordinator);
    coordinator.commit_batch(false).unwrap();
    let gaps = coordinator.registry().gaps();
    assert!(
        gaps.iter().any(|gap| gap.subject.contains("provider info")
            && gap
                .reason
                .contains("info revocation failed for 2 endpoint(s)")),
        "the tick's revocation failures note a gap: {gaps:?}"
    );
}

/// The flush carries every attach-side INFO count a tick produced, in one
/// forwarded receipt: deferred, refused-hazard, revoked and revoke-failed
/// alike. The pass receipt keeps its own (zero) counts.
#[test]
fn flush_carries_every_info_count_a_tick_produced() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(fabricated_delta(600));
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(host.receipts[1], (512, 88));
    lane.capture.extend_info = ScriptedExtendInfo {
        deferred: 3,
        refused_hazard: 2,
        revoked: 5,
        revoke_failed: 1,
    };
    lane.tick(&mut host);
    lane.capture.extend_info = ScriptedExtendInfo::default();
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipts,
        vec![(0, 0), (512, 88), (64, 0), (24, 0)],
        "one 64-entry tick drains before the second pass: {:?}",
        host.receipts
    );
    assert_eq!(
        host.receipt_info,
        vec![(0, 0, 0, 0), (0, 0, 0, 0), (3, 2, 5, 1), (0, 0, 0, 0)],
        "the flush forwards the tick's INFO counts; the pass receipt keeps \
         its own: {:?}",
        host.receipt_info
    );
}

/// Tick and pass receipts treat `info_revoked` alike: no coordinator fold
/// consumes the revocation-completion count on any path (revocation loss
/// is disclosed once at absorb time via `info_aliased_endpoint`), so the
/// assertion is receipt parity — the flush carries exactly what a pass
/// receipt carries — not a gap.
#[test]
fn tick_and_pass_carry_info_revoked_alike() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(fabricated_delta(600));
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    lane.capture.extend_info.revoked = 2;
    lane.tick(&mut host);
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipt_info[2],
        (0, 0, 2, 0),
        "the flush carries the tick's revocation count: {:?}",
        host.receipt_info
    );
    assert_eq!(
        host.receipt_info[3],
        (0, 0, 2, 0),
        "the pass receipt carries its own revocation count: {:?}",
        host.receipt_info
    );
}

/// Healthy twin: a tick that produces no INFO counts stages no INFO gaps —
/// the carry forwards only what ticks produced, never invented counts.
#[test]
fn tick_without_info_stages_no_info_gaps() {
    let log = Log::default();
    let mut coordinator = info_coordinator();
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut coordinator, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    preset_backlog(&mut lane, 128);
    lane.tick(&mut coordinator);
    lane.after_pass(&mut coordinator);
    let (_, observations) = coordinator.provider_info_snapshot();
    assert_eq!(observations.gaps.return_deferred, 0);
    assert_eq!(observations.gaps.return_refused_hazard, 0);
    coordinator.commit_batch(false).unwrap();
    let gaps = coordinator.registry().gaps();
    assert!(
        !gaps.iter().any(|gap| gap.subject.contains("provider info")),
        "no revocation gap without revocation failures: {gaps:?}"
    );
}

/// Healthy twin: the pass path already folds INFO counts into the join —
/// the tick fix must not disturb it.
#[test]
fn pass_produced_info_still_folds_into_the_join() {
    let log = Log::default();
    let mut coordinator = info_coordinator();
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut coordinator, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    preset_backlog(&mut lane, 128);
    lane.capture.extend_info.deferred = 4;
    lane.after_pass(&mut coordinator);
    let (_, observations) = coordinator.provider_info_snapshot();
    assert_eq!(
        observations.gaps.return_deferred, 4,
        "the pass receipt's deferred info returns reach the join"
    );
}

/// Healthy twin: a stop with an empty backlog stages no deferral gaps —
/// the stop note fires only for endpoints still deferred when it lands.
#[test]
fn stop_without_backlog_stages_no_deferral_summary() {
    use crate::discovery::engine::inventory_coordinator::DEFERRED_ATTACH_SUBJECT;
    let log = Log::default();
    let mut coordinator = info_coordinator();
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut coordinator, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut coordinator);
    assert!(lane.backlog.endpoints.is_empty());
    lane.stop(&mut coordinator, &|| false);
    coordinator.commit_batch(false).unwrap();
    let gaps = coordinator.registry().gaps();
    assert!(
        !gaps
            .iter()
            .any(|gap| gap.subject == DEFERRED_ATTACH_SUBJECT),
        "no deferral gaps without deferred endpoints: {gaps:?}"
    );
}

/// Carrier completeness: the tick merge handles every receipt field and
/// every deferred-delta field explicitly (no `..` rest anywhere, here or
/// in the merge), so a new field fails to compile until it chooses its
/// merge. Rows accumulate in order, counts saturate-add, the wall-time
/// max folds, the first refusal wins and the last custody wins; the
/// tick's deferred re-queues into the backlog (objects keep their
/// superset) and never accumulates in the buffer.
#[test]
fn merge_tick_receipt_carries_every_field() {
    use crate::attach::capture::EndpointFailure;
    use crate::discovery::inventory_attach_set::{AttachObjectId, EndpointId};
    use scopekit_elf::ElfAbi;
    let domain = NativeDomainId::mint();
    let endpoint = |id: u32| AttachEndpoint {
        id: EndpointId(id),
        object: AttachObjectId::scripted(0),
        file_offset: 0x1000 + u64::from(id) * 16,
        abi: ElfAbi::Lp64,
        info_kind: None,
    };
    let mut buffer = ExtendReceipt {
        attached: vec![AttachedEndpoint {
            id: EndpointId(1),
            object: AttachObjectId::scripted(0),
            at_ns: 10,
        }],
        info_return_deferred: 10,
        info_lane_unavailable: 1,
        info_lane_reason: Some("first lane cause".into()),
        refused: Some("first refusal".into()),
        custody: Some(ScopeCustody::PidHeld),
        attach_ns_total: 50,
        attach_ns_max: 100,
        exec_coverage: Some(ExecCoverage::scripted(domain, 7)),
        ..ExtendReceipt::default()
    };
    let tick = ExtendReceipt {
        activated_roots: true,
        exec_coverage: Some(ExecCoverage::scripted(domain, 9)),
        attached: vec![AttachedEndpoint {
            id: EndpointId(2),
            object: AttachObjectId::scripted(0),
            at_ns: 20,
        }],
        failed: vec![EndpointFailure {
            id: EndpointId(3),
            object: AttachObjectId::scripted(0),
            reason: "tick failure".into(),
            link_retained: false,
        }],
        known: vec![EndpointId(4)],
        deferred: TargetDelta {
            endpoints: vec![endpoint(200), endpoint(201)],
            objects: vec![AttachObjectId::scripted(9)],
            info_revoked: vec![EndpointId(202)],
        },
        fd_exhausted: true,
        info_return_deferred: 3,
        info_return_refused_hazard: 2,
        info_revoked: 5,
        info_revoke_failed: 1,
        info_lane_unavailable: 4,
        info_lane_reason: Some("second lane cause".into()),
        halt_closed_links: 7,
        refused: Some("second refusal".into()),
        custody: Some(ScopeCustody::System),
        attach_ns_total: 100,
        attach_ns_max: 40,
        groups: vec![crate::attach::capture::AttachGroup {
            serial: 6,
            object: AttachObjectId::scripted(0),
            program: "tick-group",
            members: vec![EndpointId(2)],
            links: 1,
        }],
    };
    let mut backlog = fabricated_delta(10);
    merge_tick_receipt(&mut buffer, tick, &mut backlog, 4);
    assert_eq!(
        buffer
            .attached
            .iter()
            .map(|attached| attached.id.0)
            .collect::<Vec<_>>(),
        vec![1, 2],
        "attached rows accumulate in tick order"
    );
    assert_eq!(buffer.failed.len(), 1);
    assert_eq!(buffer.failed[0].id, EndpointId(3));
    assert_eq!(buffer.known, vec![EndpointId(4)]);
    assert_eq!(buffer.info_return_deferred, 13);
    assert_eq!(buffer.info_return_refused_hazard, 2);
    assert_eq!(buffer.info_revoked, 5);
    assert_eq!(buffer.info_revoke_failed, 1);
    assert_eq!(buffer.info_lane_unavailable, 5);
    assert_eq!(buffer.info_lane_reason.as_deref(), Some("first lane cause"));
    assert_eq!(buffer.halt_closed_links, 7);
    assert_eq!(buffer.refused.as_deref(), Some("first refusal"));
    assert_eq!(buffer.custody, Some(ScopeCustody::System));
    assert_eq!(buffer.attach_ns_total, 150);
    assert_eq!(buffer.attach_ns_max, 100);
    assert!(buffer.fd_exhausted);
    assert!(buffer.activated_roots);
    assert_eq!(
        buffer.exec_coverage,
        Some(ExecCoverage::scripted(domain, 7)),
        "the first coverage wins"
    );
    assert_eq!(buffer.groups.len(), 1);
    assert_eq!(buffer.groups[0].serial, 6);
    assert!(
        buffer.deferred.endpoints.is_empty()
            && buffer.deferred.objects.is_empty()
            && buffer.deferred.info_revoked.is_empty(),
        "the buffer never holds deferred"
    );
    assert_eq!(
        backlog
            .endpoints
            .iter()
            .map(|endpoint| endpoint.id.0)
            .collect::<Vec<_>>(),
        vec![200, 201, 4, 5, 6, 7, 8, 9],
        "the tick's deferred re-queues ahead of the untouched suffix"
    );
    assert!(
        backlog.objects.is_empty(),
        "the objects keep their superset, never a per-tick rebuild"
    );
    assert_eq!(backlog.info_revoked, vec![EndpointId(202)]);
}

/// The forward predicate fires on endpoint progress, a refusal, coverage
/// or any INFO count — and on nothing else: custody, descriptor
/// exhaustion and attach-cost diagnostics alone forward no receipt.
#[test]
fn tick_receipt_forwards_only_on_forwardable_progress() {
    use crate::discovery::inventory_attach_set::EndpointId;
    let mut receipt = ExtendReceipt::default();
    assert!(!tick_receipt_forwards(&receipt));
    receipt.custody = Some(ScopeCustody::System);
    receipt.fd_exhausted = true;
    receipt.attach_ns_total = 100;
    receipt.attach_ns_max = 40;
    receipt.halt_closed_links = 7;
    receipt.groups = vec![crate::attach::capture::AttachGroup {
        serial: 1,
        object: crate::discovery::inventory_attach_set::AttachObjectId::scripted(0),
        program: "ignored-group",
        members: Vec::new(),
        links: 1,
    }];
    assert!(
        !tick_receipt_forwards(&receipt),
        "custody, exhaustion and diagnostics alone forward nothing"
    );
    for set in [
        ExtendReceipt {
            attached: vec![AttachedEndpoint {
                id: EndpointId(1),
                object: crate::discovery::inventory_attach_set::AttachObjectId::scripted(0),
                at_ns: 10,
            }],
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            failed: vec![crate::attach::capture::EndpointFailure {
                id: EndpointId(1),
                object: crate::discovery::inventory_attach_set::AttachObjectId::scripted(0),
                reason: "tick failure".into(),
                link_retained: false,
            }],
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            known: vec![EndpointId(1)],
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            refused: Some("tick refused".into()),
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            info_return_deferred: 1,
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            info_return_refused_hazard: 1,
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            info_revoked: 1,
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            info_revoke_failed: 1,
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            info_lane_unavailable: 1,
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            info_lane_reason: Some("lane cause".into()),
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            activated_roots: true,
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            exec_coverage: Some(ExecCoverage::scripted(NativeDomainId::mint(), 3)),
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            deferred: fabricated_delta(1),
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            deferred: TargetDelta {
                endpoints: Vec::new(),
                objects: vec![crate::discovery::inventory_attach_set::AttachObjectId::scripted(0)],
                info_revoked: Vec::new(),
            },
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            deferred: TargetDelta {
                endpoints: Vec::new(),
                objects: Vec::new(),
                info_revoked: vec![crate::discovery::inventory_attach_set::EndpointId(9)],
            },
            ..ExtendReceipt::default()
        },
    ] {
        assert!(tick_receipt_forwards(&set));
    }
}

/// A PID target that ended with every provider attached: the refused
/// extend that follows left nothing out. With a provider still to attach
/// its calls were not seen, and the refusal stays a gap.
#[test]
fn a_refusal_after_the_target_ended_is_a_gap_only_with_providers_to_attach() {
    for (owed, gaps) in [(false, 0), (true, 1)] {
        let log = Log::default();
        let mut host = ReceiptHost::with_absorbed_provider(100);
        let mut lane = NativeLane::start(
            checking_lane(&log, AttachBackend::Multi),
            &mut host,
            windows(),
            None,
        )
        .map_err(|(_, reason)| reason)
        .unwrap();
        if !owed {
            lane.after_pass(&mut host);
        }
        lane.capture.refuse_extends = true;
        lane.capture.target_ended = true;
        lane.after_pass(&mut host);
        assert_eq!(host.gaps.len(), gaps, "owed {owed}: {:?}", host.gaps);
    }
}
