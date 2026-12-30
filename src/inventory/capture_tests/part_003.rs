
/// `run` with a collection tick.
fn run_ticking(
    scene: &mut Scene,
    lane: ScriptedLane,
    passes: usize,
    collection_tick: Duration,
) -> (Stopped<ScriptedLane>, Vec<CallerEvent>) {
    let log = Rc::clone(&scene.log);
    let started = NativeLane::start(lane, scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    // Completed passes stop after publication (F9): counting scans
    // would fire during the Nth apply, before its native half, and the
    // restored post-apply split would skip its extension.
    let publishes = move || {
        log.borrow()
            .iter()
            .filter(|entry| *entry == "publish:pass")
            .count()
    };
    let stop = move || publishes() >= passes;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(600)),
        stop: &stop,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick,
    };
    let mut published = Vec::new();
    let stopped = run_classic(
        scene,
        Some(started),
        &clock,
        &mut |scene: &mut Scene, point| {
            match point {
                Publish::Pass { report, .. } => {
                    scene.note("publish:pass");
                    published.extend(report.events.iter().cloned());
                }
                Publish::Retiring {
                    attached, budget, ..
                } => {
                    scene.note(format!(
                        "publish:retiring {attached} {}",
                        budget.as_millis()
                    ));
                }
                Publish::Stop { events, .. } => {
                    scene.note("publish:stop");
                    published.extend(events.iter().cloned());
                }
            }
            Ok(())
        },
    )
    .unwrap()
    .expect("a native run stops its lane");
    (stopped, published)
}

fn entries(log: &Log) -> Vec<String> {
    log.borrow().clone()
}

const STARTUP: [&str; 4] = [
    "begin_capture_coverage",
    "extend[]",
    "note_extend_receipt(activating)",
    "note_native_lane",
];

fn pass(extend: &str) -> Vec<String> {
    [
        "collect",
        "scan",
        "take_target_delta",
        extend,
        "note_extend_receipt",
        "service",
        "stage:lifecycle",
        "read",
        "stage:witness",
        // Keymeta Task 7 (spec §17.4): one INFO quantum per pass,
        // staged after the witnesses its join resolves against.
        "stage:info",
        "commit",
        "publish:pass",
    ]
    .map(String::from)
    .to_vec()
}

const STOP: [&str; 16] = [
    // Two endpoints: the 200 ms base and 50 ms for each.
    "publish:retiring 2 300",
    // A complete lifecycle drain right before the terminal read.
    "service",
    "stage:lifecycle",
    "read",
    "stage:witness",
    "end_capture_coverage",
    "begin_stop",
    "poll",
    "service",
    "stage:lifecycle",
    "read",
    "stage:witness",
    // Keymeta Task 7 (spec §17.4): the terminal INFO drain over the
    // quiescent ring, certifying the cross-check.
    "stage:info",
    "stage:finish",
    "commit",
    "publish:stop",
];

/// Invariants 1, 2 and 4 as one exact call sequence: activation before the
/// I3: the activation extend carries the host's pending delta (pre-arm
/// proved offsets absorbed before passes), not an empty delta. A host with
/// two pending pre-arm endpoints sees them in the activating extend, so the
/// module is watched before it is mapped; an empty host still activates
/// empty (the contract order below is unchanged).
#[test]
fn activation_extend_carries_pending_prearm_delta() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    // Real pre-arm pinning: two proved standard-name exports.
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("prearm-act.c");
    std::fs::write(
        &src,
        "unsigned long C_Initialize(void *p){(void)p;return 0;}\n\
         unsigned long C_GetFunctionList(void *l){(void)l;return 0;}\n",
    )
    .unwrap();
    let so = dir.path().join("prearm-act.so");
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    let pinning = crate::discovery::identity::pin_prearm_proved_in_views_with_budget(
        &[so],
        &[],
        None,
        0,
        0,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .expect("test pre-arm proves");
    scene.coordinator.set_prearm_pinning(pinning);
    scene.coordinator.absorb_prearm_plan(1_000);
    let lane = ScriptedLane::new(&log);
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    assert_eq!(started.attached, 2, "activation attaches the pre-arm delta");
    let log_entries = entries(&log);
    assert!(
        log_entries.iter().any(|entry| entry == "extend[0,1]"),
        "the activating extend carries the pending pre-arm endpoints, not empty: {log_entries:?}"
    );
}

/// A provider .so with the given standard-name exports, for pre-arm
/// pinning with an exact endpoint count.
fn prearm_provider_with_exports(dir: &tempfile::TempDir, name: &str, exports: &[&str]) -> PathBuf {
    let src = dir.path().join(format!("{name}.c"));
    let mut body = String::new();
    for export in exports {
        body.push_str(&format!(
            "unsigned long {export}(void *p){{(void)p;return 0;}}\n"
        ));
    }
    std::fs::write(&src, body).unwrap();
    let so = dir.path().join(format!("{name}.so"));
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    so
}

/// A scene with pre-armed endpoints pending plus a started lane whose
/// activation window attaches exactly one of them: the activation
/// defers the rest, before pass one runs. The tempdir outlives the
/// lane through the returned handle.
fn prearmed_start_with_single_entry_window(
    log: &Log,
    exports: &[&str],
) -> (Scene, NativeLane<ScriptedLane>, tempfile::TempDir) {
    let mut scene = Scene::new(log);
    let dir = tempfile::tempdir().unwrap();
    let so = prearm_provider_with_exports(&dir, "prearm-span", exports);
    let pinning = crate::discovery::identity::pin_prearm_proved_in_views_with_budget(
        &[so],
        &[],
        None,
        0,
        0,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .expect("test pre-arm proves");
    scene.coordinator.set_prearm_pinning(pinning);
    scene.coordinator.absorb_prearm_plan(1_000);
    let mut lane_windows = windows();
    lane_windows.extend_entries = 1;
    let lane = NativeLane::start(ScriptedLane::new(log), &mut scene, lane_windows, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    (scene, lane, dir)
}

/// Activation deferrals are not scan passes: a zero-pass startup stop
/// whose activation deferred summarizes without a pass span — never
/// `deferred over 1 pass` for zero passes. The activation receipt still
/// stages its per-receipt row.
#[test]
fn zero_pass_activation_deferral_summarizes_without_a_pass_span() {
    use crate::discovery::engine::inventory_coordinator::{
        DEFERRED_ATTACH_SUBJECT, is_deferral_receipt_reason,
    };
    let log = Log::default();
    let (mut scene, started, _dir) =
        prearmed_start_with_single_entry_window(&log, &["C_Initialize", "C_GetFunctionList"]);
    assert_eq!(started.attached, 1, "activation attaches one of two");
    assert_eq!(
        started.backlog.endpoints.len(),
        1,
        "activation defers one of two"
    );
    assert_eq!(started.passes, 0, "no scan pass ran");
    started.stop_cancelled_unscoped_startup(&mut scene, &|| false);
    scene.coordinator.commit_batch(false).unwrap();
    let gaps = scene.coordinator.registry().gaps();
    let rows = gaps
        .iter()
        .filter(|gap| {
            gap.subject == DEFERRED_ATTACH_SUBJECT && is_deferral_receipt_reason(&gap.reason)
        })
        .count();
    assert_eq!(rows, 1, "the activation receipt stages its row: {gaps:?}");
    let summary = gaps.iter().find(|gap| {
        gap.subject == DEFERRED_ATTACH_SUBJECT
            && gap.reason.contains("1 endpoint(s)")
            && gap.reason.contains("still deferred at stop")
    });
    assert!(
        summary.is_some(),
        "the stop summarizes the activation deferral: {gaps:?}"
    );
    assert_eq!(
        summary.unwrap().reason.as_str(),
        "attach unfinished at stop: 1 endpoint(s) deferred at stop (1 still deferred at stop); \
         counted uses are lower bounds",
        "zero passes never render as a pass span"
    );
}

/// Only scan passes count toward the pass span: activation deferrals
/// join the distinct total, but the span counts the one pass receipt
/// that deferred, with the per-pass peak beside it.
#[test]
fn post_activation_pass_counts_only_scan_passes() {
    let log = Log::default();
    let (mut scene, mut lane, _dir) = prearmed_start_with_single_entry_window(
        &log,
        &["C_Initialize", "C_GetFunctionList", "C_GetInfo"],
    );
    assert_eq!(lane.backlog.endpoints.len(), 2);
    lane.after_pass(&mut scene);
    lane.stop(&mut scene, &|| false);
    scene.coordinator.commit_batch(false).unwrap();
    let gaps = scene.coordinator.registry().gaps();
    let summary = gaps.iter().find(|gap| {
        gap.subject == crate::discovery::engine::inventory_coordinator::DEFERRED_ATTACH_SUBJECT
            && gap.reason.contains("2 endpoint(s)")
            && gap.reason.contains("still deferred at stop")
    });
    assert!(
        summary.is_some(),
        "the stop summarizes activation plus pass deferrals: {gaps:?}"
    );
    assert_eq!(
        summary.unwrap().reason.as_str(),
        "attach unfinished at stop: 2 endpoint(s) deferred over 1 pass (peak 1 in one pass; 1 \
         attached by stop; 1 still deferred at stop); counted uses are lower bounds",
        "the activation receipt is not a pass"
    );
}

/// Activation deferrals all attached by later passes finish late
/// without a pass span: no pass receipt ever deferred them.
#[test]
fn activation_deferrals_attached_by_passes_finish_late_without_a_pass_span() {
    use crate::discovery::engine::inventory_coordinator::{
        DEFERRED_ATTACH_SUBJECT, is_deferral_folded_reason,
    };
    let log = Log::default();
    let (mut scene, mut lane, _dir) =
        prearmed_start_with_single_entry_window(&log, &["C_Initialize", "C_GetFunctionList"]);
    lane.after_pass(&mut scene);
    lane.stop(&mut scene, &|| false);
    scene.coordinator.commit_batch(false).unwrap();
    let gaps = scene.coordinator.registry().gaps();
    let summary = gaps.iter().find(|gap| {
        gap.subject == DEFERRED_ATTACH_SUBJECT && is_deferral_folded_reason(&gap.reason)
    });
    assert!(
        summary.is_some(),
        "the stop summarizes the late-attached activation deferral: {gaps:?}"
    );
    assert_eq!(
        summary.unwrap().reason.as_str(),
        "attach finished late: 1 endpoint(s) deferred at stop (all attached by stop); counted \
         uses are lower bounds",
        "a pass span needs a pass receipt behind it"
    );
}

/// A host that reverses every extend window: the lane must send the
/// host's drain order, not the merged delta order.
struct ReverseOrderHost {
    set: InventoryAttachSet,
    delta: TargetDelta,
    start_pending: bool,
}

impl LaneHost<Pin> for ReverseOrderHost {
    fn begin_capture_coverage(&mut self, _scope: CaptureScopeCoverage) {}
    fn abandon_capture_coverage(&mut self) {}
    fn note_extend_receipt(&mut self, _receipt: &ExtendReceipt, _kind: ReceiptKind) {}
    fn note_capture_custody(&mut self, _custody: &ScopeCustody) {}
    fn has_pending_targets(&self) -> bool {
        self.start_pending
    }
    fn take_target_delta(&mut self) -> TargetDelta {
        std::mem::take(&mut self.delta)
    }
    fn capture_targets(&self) -> &dyn CaptureTargets {
        &self.set
    }
    fn stage_native(
        &mut self,
        _batch: NativeBatch,
        _identity: &mut dyn NativeIdentity<Pin>,
        _now_ns: u64,
    ) -> NativeReceipt {
        NativeReceipt::default()
    }
    fn end_capture_coverage(&mut self, _at_ns: u64) {}
    fn note_native_lane(&mut self) {}
    fn note_scope_gap(&mut self, _subject: String, _reason: String) {}
    fn note_refresh_loss(&mut self, _reason: String) {}
    fn order_drain_targets(&self, endpoints: &mut [AttachEndpoint], _backend: AttachBackend) {
        endpoints.reverse();
    }
}

#[test]
fn extend_sends_the_host_drain_order() {
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let mut set = InventoryAttachSet::new(InventoryBudget::new(4096, 4096 * 8).unwrap());
    let policy = AdmissionPolicy::Inventory(set.budget());
    let modules = [fx::module(&pins, &a, &[0x1000, 0x1010, 0x1020, 0x1030])];
    let absorbed = set.absorb(&fx::lower_named(&modules, &pins, policy), &pins);
    assert_eq!(absorbed.delta.endpoints.len(), 4);
    let log = Log::default();
    let mut host = ReverseOrderHost {
        set,
        delta: absorbed.delta,
        start_pending: false,
    };
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    let log_entries = entries(&log);
    assert!(
        log_entries.iter().any(|entry| entry == "extend[3,2,1,0]"),
        "the pass extend carries the host-ordered endpoints: {log_entries:?}"
    );
}

/// The activation extend carries the host's drain order over its pending
/// pre-arm delta, not endpoint-ID order: a big pre-arm must not delay
/// smallest-module-first by a window.
#[test]
fn activation_extend_uses_the_host_drain_order() {
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let mut set = InventoryAttachSet::new(InventoryBudget::new(4096, 4096 * 8).unwrap());
    let policy = AdmissionPolicy::Inventory(set.budget());
    let modules = [fx::module(&pins, &a, &[0x1000, 0x1010, 0x1020, 0x1030])];
    let absorbed = set.absorb(&fx::lower_named(&modules, &pins, policy), &pins);
    assert_eq!(absorbed.delta.endpoints.len(), 4);
    let log = Log::default();
    let mut host = ReverseOrderHost {
        set,
        delta: absorbed.delta,
        start_pending: true,
    };
    NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let log_entries = entries(&log);
    assert!(
        log_entries.iter().any(|entry| entry == "extend[3,2,1,0]"),
        "the activating extend carries the host-ordered pending delta: {log_entries:?}"
    );
}

/// A workload born mid-run sorts into the merged window: the pass extend
/// orders the deferred backlog plus the fresh delta together, not the
/// fresh arrivals behind the whole old backlog.
#[test]
fn mid_run_arrivals_merge_with_the_deferred_backlog_in_host_order() {
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let mut set = InventoryAttachSet::new(InventoryBudget::new(4096, 4096 * 8).unwrap());
    let policy = AdmissionPolicy::Inventory(set.budget());
    let modules = [fx::module(&pins, &a, &[0x1000, 0x1010, 0x1020, 0x1030])];
    let absorbed = set.absorb(&fx::lower_named(&modules, &pins, policy), &pins);
    assert_eq!(absorbed.delta.endpoints.len(), 4);
    let mut first = absorbed.delta.endpoints;
    let fresh = first.split_off(2);
    let log = Log::default();
    let mut host = ReverseOrderHost {
        set,
        delta: TargetDelta {
            endpoints: first,
            objects: Vec::new(),
            info_revoked: Vec::new(),
        },
        start_pending: false,
    };
    let mut scripted = ScriptedLane::new(&log);
    scripted.defer_next = 1;
    let mut lane = NativeLane::start(scripted, &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    assert!(
        entries(&log).iter().any(|entry| entry == "extend[1,0]"),
        "the first pass orders its window and defers one endpoint: {:?}",
        entries(&log)
    );
    host.delta = TargetDelta {
        endpoints: fresh,
        objects: Vec::new(),
        info_revoked: Vec::new(),
    };
    lane.after_pass(&mut host);
    let log_entries = entries(&log);
    assert!(
        log_entries.iter().any(|entry| entry == "extend[3,2,0]"),
        "the second pass orders the deferred backlog and fresh arrivals together: {log_entries:?}"
    );
}

/// A host that serves one delta and records every extend receipt as
/// (attached, deferred), so the twins below observe the pass quantum the
/// lane actually sends. Drain order is ID order: these tests isolate the
/// quantum, not the ordering.
struct ReceiptHost {
    _dir: Option<tempfile::TempDir>,
    set: InventoryAttachSet,
    delta: TargetDelta,
    receipts: Vec<(usize, usize)>,
    /// Every receipt's worst single-attach wall time, in receipt order.
    receipt_max: Vec<u64>,
    /// Every receipt's attach-side INFO counts, in receipt order:
    /// (`info_return_deferred`, `info_return_refused_hazard`,
    /// `info_revoked`, `info_revoke_failed`).
    receipt_info: Vec<(u64, u64, u64, u64)>,
    /// Every terminal stop-backlog note, in order.
    stop_backlogs: Vec<TargetDelta>,
    /// Stop-backlog drain calls served, in order.
    drain_calls: usize,
    /// Scripted drain answers remaining: the drain reports more work
    /// this many times, then reports empty (the cooperative resume
    /// twin scripts this).
    drain_true_remaining: usize,
    /// Terminal call order (`note_stop_backlog`, `drain_stop_backlog`
    /// per call, `end_capture_coverage`).
    order: Vec<&'static str>,
    gaps: Vec<(String, String)>,
}

impl ReceiptHost {
    fn with_delta(delta: TargetDelta) -> Self {
        Self {
            _dir: None,
            set: InventoryAttachSet::new(InventoryBudget::new(32768, 32768 * 8).unwrap()),
            delta,
            receipts: Vec::new(),
            receipt_max: Vec::new(),
            receipt_info: Vec::new(),
            stop_backlogs: Vec::new(),
            drain_calls: 0,
            drain_true_remaining: 0,
            order: Vec::new(),
            gaps: Vec::new(),
        }
    }

    /// One provider with `count` endpoints absorbed through the real attach
    /// set, so the set retains a pin per object: the lane's collection-tick
    /// cache clones them, and the targets-checking lane fails closed when a
    /// lookup misses. The fabricated delta (empty set) cannot serve that
    /// path — every cached lookup would miss.
    fn with_absorbed_provider(count: u64) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = fx::provider(&dir, "tick.so", "tick-provider");
        let pins = fx::pass_pins(&[(&path, "sha-tick")]);
        let limit = count + 128;
        let mut set = InventoryAttachSet::new(InventoryBudget::new(limit, limit * 8).unwrap());
        let policy = AdmissionPolicy::Inventory(set.budget());
        let modules = [fx::module(&pins, &path, &fx::offsets(count))];
        let absorbed = set.absorb(&fx::lower_named(&modules, &pins, policy), &pins);
        assert_eq!(
            absorbed.delta.endpoints.len(),
            count as usize,
            "the attach set admits the whole {count}-endpoint provider"
        );
        Self {
            _dir: Some(dir),
            set,
            delta: absorbed.delta,
            receipts: Vec::new(),
            receipt_max: Vec::new(),
            receipt_info: Vec::new(),
            stop_backlogs: Vec::new(),
            drain_calls: 0,
            drain_true_remaining: 0,
            order: Vec::new(),
            gaps: Vec::new(),
        }
    }
}

impl LaneHost<Pin> for ReceiptHost {
    fn note_all_hooked(&mut self, _at_ns: Option<u64>) {
        self.order.push("all_hooked");
    }
    fn begin_capture_coverage(&mut self, _scope: CaptureScopeCoverage) {}
    fn abandon_capture_coverage(&mut self) {}
    fn note_stop_backlog(&mut self, backlog: TargetDelta) {
        self.stop_backlogs.push(backlog);
        self.order.push("note_stop_backlog");
    }
    fn drain_stop_backlog(&mut self) -> bool {
        self.drain_calls += 1;
        self.order.push("drain_stop_backlog");
        if self.drain_true_remaining > 0 {
            self.drain_true_remaining -= 1;
            true
        } else {
            false
        }
    }
    fn note_extend_receipt(&mut self, receipt: &ExtendReceipt, _kind: ReceiptKind) {
        self.receipts
            .push((receipt.attached.len(), receipt.deferred.endpoints.len()));
        self.receipt_max.push(receipt.attach_ns_max);
        self.receipt_info.push((
            receipt.info_return_deferred,
            receipt.info_return_refused_hazard,
            receipt.info_revoked,
            receipt.info_revoke_failed,
        ));
    }
    fn note_capture_custody(&mut self, _custody: &ScopeCustody) {}
    fn take_target_delta(&mut self) -> TargetDelta {
        std::mem::take(&mut self.delta)
    }
    fn capture_targets(&self) -> &dyn CaptureTargets {
        &self.set
    }
    fn stage_native(
        &mut self,
        _batch: NativeBatch,
        _identity: &mut dyn NativeIdentity<Pin>,
        _now_ns: u64,
    ) -> NativeReceipt {
        NativeReceipt::default()
    }
    fn end_capture_coverage(&mut self, _at_ns: u64) {
        self.order.push("end_capture_coverage");
    }
    fn note_native_lane(&mut self) {}
    fn note_scope_gap(&mut self, subject: String, reason: String) {
        self.gaps.push((subject, reason));
    }
    fn note_refresh_loss(&mut self, _reason: String) {}
}

/// `count` fabricated endpoints of one scripted object, in ID order: the
/// scripted lane attaches blindly, so no catalog lowering is needed to
/// observe the pass quantum.
fn fabricated_delta(count: u32) -> TargetDelta {
    use crate::discovery::inventory_attach_set::{AttachObjectId, EndpointId};
    TargetDelta {
        endpoints: (0..count)
            .map(|id| AttachEndpoint {
                id: EndpointId(id),
                object: AttachObjectId::scripted(0),
                file_offset: 0x1000 + u64::from(id) * 16,
                abi: scopekit_elf::ElfAbi::Lp64,
                info_kind: None,
            })
            .collect(),
        objects: Vec::new(),
        info_revoked: Vec::new(),
    }
}

/// `per_object` endpoints each of two scripted objects, in ID order: the
/// first object's endpoints drain first, so a partial tick drain leaves
/// one object fully drained while the other still queues.
fn two_object_delta(per_object: u32) -> TargetDelta {
    use crate::discovery::inventory_attach_set::{AttachObjectId, EndpointId};
    TargetDelta {
        endpoints: (0..2 * per_object)
            .map(|id| AttachEndpoint {
                id: EndpointId(id),
                object: AttachObjectId::scripted(id / per_object),
                file_offset: 0x1000 + u64::from(id) * 16,
                abi: scopekit_elf::ElfAbi::Lp64,
                info_kind: None,
            })
            .collect(),
        objects: vec![AttachObjectId::scripted(0), AttachObjectId::scripted(1)],
        info_revoked: vec![],
    }
}

fn multi_lane(log: &Log) -> ScriptedLane {
    let mut lane = ScriptedLane::new(log);
    lane.backend = crate::attach::AttachWay::given(BackendSelection::Multi, crate::attach::HookScope::System, AttachBackend::Multi, None);
    lane
}

/// A targets-checking lane on `backend`: every extend fails closed when its
/// targets resolve no pin, so the collection-tick cache path is pinned, not
/// just the pass path over host targets.
fn checking_lane(log: &Log, backend: AttachBackend) -> ScriptedLane {
    let mut lane = ScriptedLane::new(log);
    lane.backend = {
        let selection = match backend {
            AttachBackend::Multi => BackendSelection::Multi,
            AttachBackend::Singles => BackendSelection::Singles,
        };
        AttachWay::given(selection, HookScope::System, backend, None)
    };
    lane.check_targets = true;
    lane
}

/// How many extends the scripted lane ran: activation, passes, and ticks.
/// Ticks that skip (empty backlog, latched refusal) run no extend, so this
/// count pins exactly how many tick extends drained the backlog.
fn extend_calls(log: &Log) -> usize {
    entries(log)
        .iter()
        .filter(|entry| entry.starts_with("extend["))
        .count()
}

/// p11-kit's shape on the busy desktop: 6734 endpoints of the most-mapped
/// provider. One Multi pass must carry the whole provider, not 512 of it:
/// coverage stays unknown until every endpoint is attached.
#[test]
fn multi_lane_attaches_a_whole_provider_in_one_pass() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(fabricated_delta(6734));
    let mut lane = NativeLane::start(multi_lane(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipts.len(),
        2,
        "activation plus one pass: {:?}",
        host.receipts
    );
    assert_eq!(
        host.receipts[1],
        (6734, 0),
        "one Multi pass attaches the whole 6734-endpoint provider"
    );
}

/// The watch begins when nothing that a look found waits for its hooks any
/// more: not at the activation, and not while 512 of 600 are set.
#[test]
fn the_watch_begins_when_the_hooks_of_the_first_look_are_set() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(TargetDelta::default());
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    assert!(!host.order.contains(&"all_hooked"), "no look yet");
    host.delta = fabricated_delta(600);
    lane.after_pass(&mut host);
    assert_eq!(host.receipts.last(), Some(&(512, 88)));
    assert!(!host.order.contains(&"all_hooked"), "88 still wait");
    lane.after_pass(&mut host);
    assert_eq!(host.receipts.last(), Some(&(88, 0)));
    assert!(host.order.contains(&"all_hooked"));
}

/// Old kernels keep the exact provisional Singles quantum: 512 attach
/// attempts per pass, the rest deferred in order.
#[test]
fn singles_lane_keeps_the_512_entry_pass_quantum() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(fabricated_delta(6734));
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipts.len(),
        2,
        "activation plus one pass: {:?}",
        host.receipts
    );
    assert_eq!(
        host.receipts[1],
        (512, 6222),
        "one Singles pass still attempts 512 and defers the rest"
    );
}

/// Owner run 2026-11-13: 20167 demand, 2 passes, 8192 per pass, 3783
/// deferred at stop (pass0 11975 = 20167-8192; stop 3783 = 20167-2*8192).
/// The fix raises the Multi per-pass bound to the 32768 endpoint ceiling
/// (wall binds, measured ~1.8 s for 20167) and drains any remainder on
/// ticks. This test uses 40000 demand (past the raised bound) so one pass
/// still defers (32768 attached, 7232 deferred, entry-bound with wall
/// remaining — scripted time never advances, so the deadline never binds)
/// and ticks must drain the rest. The drain is observed BEFORE the second
/// pass — an empty backlog plus 8 tick extends — so a neutered tick path
/// fails here even though the second pass could drain the rest alone. The
/// targets-checking lane fails closed on a missing pin, so the
/// collection-tick cache path is pinned too.
#[test]
fn multi_lane_tick_cadence_drains_backlog_within_wall_budget() {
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
    assert_eq!(
        windows().multi_extend_budget,
        Duration::from_secs(4),
        "the wall budget binds, not the test clock"
    );
    assert_eq!(
        windows().multi_extend_entries,
        32768,
        "the raised per-pass bound is the endpoint ceiling"
    );
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipts[1],
        (32768, 7232),
        "one Multi pass attaches 32768 and defers the rest (entry-bound, wall remains)"
    );
    for _ in 0..200 {
        lane.tick(&mut host);
        lane.collecting_tick(true);
    }
    assert!(
        lane.backlog.endpoints.is_empty(),
        "ticks drain the 7232-endpoint backlog with no second pass: {} left",
        lane.backlog.endpoints.len(),
    );
    assert_eq!(
        extend_calls(&log),
        10,
        "activation plus one pass plus 8 tick extends of 1024 drain 7232 \
         (7 full plus one partial); the rest of the 200 tick pairs skip"
    );
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipts,
        vec![(0, 0), (32768, 7232), (7232, 0), (0, 0)],
        "the buffered tick progress forwards as its own receipt ahead of the \
         pass receipt; a neutered tick path forwards nothing and the second \
         pass receipt reads (7232, 0) instead: {:?}",
        host.receipts,
    );
    let total_attached: usize = host.receipts.iter().map(|(attached, _)| *attached).sum();
    assert_eq!(
        total_attached, 40000,
        "all demand attaches across passes plus ticks: {:?}",
        host.receipts
    );
}

/// The owner demand (20167) now attaches in one pass under the raised
/// 32768 bound (wall binds, ~1.8 s measured); ticks are unneeded but
/// harmless.
#[test]
fn multi_lane_raised_bound_carries_owner_demand_in_one_pass() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(fabricated_delta(20167));
    let mut lane = NativeLane::start(multi_lane(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipts[1],
        (20167, 0),
        "one Multi pass carries the full 20167-endpoint owner demand"
    );
    for _ in 0..10 {
        lane.tick(&mut host);
        lane.collecting_tick(true);
    }
    lane.after_pass(&mut host);
    assert_eq!(host.receipts.last().copied().unwrap(), (0, 0));
}

/// The owner run's exact shape (2026-11-13): 20167 demand over two passes.
/// On the old 8192 bound the receipts read [(0,0),(8192,11975),(8192,3783)]
/// — 11975 deferred after pass 0, 3783 still deferred at stop. Under the
/// raised bound one pass carries the whole demand and the second pass is
/// empty; no ticks are needed.
#[test]
fn multi_lane_owner_two_pass_shape_ends_zero_deferred() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(fabricated_delta(20167));
    let mut lane = NativeLane::start(multi_lane(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipts,
        vec![(0, 0), (20167, 0), (0, 0)],
        "two passes over the 20167-endpoint owner demand end with zero \
         deferred: {:?}",
        host.receipts,
    );
}

/// Healthy twin: demand within one pass stays attached; ticks with an
/// empty backlog start no new extends.
#[test]
fn multi_lane_ticks_keep_a_whole_provider_attached() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(fabricated_delta(6734));
    let mut lane = NativeLane::start(multi_lane(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(host.receipts[1], (6734, 0));
    let receipts_before = host.receipts.len();
    for _ in 0..10 {
        lane.tick(&mut host);
        lane.collecting_tick(true);
    }
    assert_eq!(
        host.receipts.len(),
        receipts_before,
        "ticks with an empty backlog start no new extends: {:?}",
        host.receipts
    );
    lane.after_pass(&mut host);
    assert_eq!(host.receipts.last().copied().unwrap(), (0, 0));
}
