
/// Head-service pins on a scripted engine: a tracking view for the
/// head is tolerated (identity excludes it), while a loader context
/// or a queued request on the head fails with the head-specific
/// verdicts (before the foreign bucket, which would otherwise claim
/// head prepares).
#[test]
fn suffix_head_view_pins_service_without_tracking() {
    const WHAT: &str = "suffix-head-pins";
    struct Sleeper {
        child: Child,
    }
    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    let owned_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("an owned sleeper"),
    };
    let head_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("a head sleeper"),
    };
    let owned_pid = owned_peer.child.id();
    let head_pid = head_peer.child.id();
    let owned: BTreeSet<u32> = BTreeSet::from([owned_pid]);
    let mut engine = Engine::empty();
    assert!(head_view_ids(&engine, head_pid).is_empty());
    assert!(head_loader_ids(&engine, head_pid).is_empty());
    let view_owned = ProcessViewId::for_test(0);
    engine
        .view_table.views
        .push(ProcessView::open(view_owned, owned_pid).expect("owned view"));
    engine.view_table.ids.set_next(1);
    let prepared = engine
        .loader_registry
        .preflight(LoaderContextSpec {
            view: view_owned,
            loader: PinnedObjectId(9),
            mapping: None,
            hook: scopekit_elf::SymbolFact {
                virtual_address: 0x2100,
                file_offset: 0x2100,
            },
            state_address: None,
        })
        .expect("scripted preflight");
    engine
        .loader_registry
        .prepare(prepared)
        .expect("scripted prepare");

    // Appearance tolerated: the head view joins mid-slice and the
    // owned identity is unchanged, so the tick proceeds.
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert_eq!(start.views.len(), 1);
    let view_head = ProcessViewId::for_test(1);
    engine
        .view_table.views
        .push(ProcessView::open(view_head, head_pid).expect("head view"));
    assert_eq!(head_view_ids(&engine, head_pid), vec![view_head]);
    let census = suffix_tick_census(&engine, &owned, Some(head_pid), &start, false);
    assert!(census.views_stable);
    assert_eq!(census.head_contexts, 0);
    assert!(!census.head_requested);
    assert_eq!(suffix_tick_verdict(census), Ok(SuffixTickVerdict::Steady));

    // Queued request below capacity is legitimate admission (Shape C
    // ruling): the scripted map is nearly empty, so free space
    // verifiably exists and the verdict passes; the live loop would
    // latch here. The deferral row is filed first: any queued
    // request must carry it. At-capacity requests still fail
    // (dedicated latch tests below).
    engine
        .publish.counters
        .object_skips
        .push(crate::discovery::scan::Skipped {
            subject: "live discovery refresh".to_string(),
            reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
                .to_string(),
        });
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(
        engine.request_refresh_consumed(head_pid, Some(1_000)),
        "{WHAT}: the head request queues"
    );
    let census = suffix_tick_census(&engine, &owned, Some(head_pid), &start, false);
    assert!(census.head_requested);
    assert_eq!(census.map_start, 0);
    assert_eq!(census.map_end, 1);
    assert_eq!(census.unfinished_rows, 1);
    assert_eq!(census.foreign_prepares, 0);
    assert_eq!(suffix_tick_verdict(census), Ok(SuffixTickVerdict::Steady));

    // Armed head fails as head service with the contexts message
    // first (the request is still queued from above).
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    let prepared = engine
        .loader_registry
        .preflight(LoaderContextSpec {
            view: view_head,
            loader: PinnedObjectId(9),
            mapping: None,
            hook: scopekit_elf::SymbolFact {
                virtual_address: 0x2100,
                file_offset: 0x2100,
            },
            state_address: None,
        })
        .expect("head preflight succeeds while slots are free");
    engine
        .loader_registry
        .prepare(prepared)
        .expect("head prepare succeeds");
    let census = suffix_tick_census(&engine, &owned, Some(head_pid), &start, false);
    assert_eq!(census.head_contexts, 1);
    assert_eq!(census.foreign_prepares, 0);
    assert_eq!(
        suffix_tick_verdict(census),
        Err("the deferred head holds loader contexts")
    );
}

/// Fill the refresh queue scripted: `others` distinct fake pids plus
/// optionally the head, asserting every intake is accepted (a refusal
/// would mean the premise miscounted). Fake pids never touch /proc:
/// admission short of capacity is pure map insertion.
fn fill_refresh_queue(
    engine: &mut Engine,
    head_pid: u32,
    others: usize,
    with_head: bool,
    base: u32,
) {
    for i in 0..others {
        assert!(
            engine.request_refresh_consumed(base + i as u32, Some(1_000_000 + i as u64)),
            "filler {i} queues"
        );
    }
    if with_head {
        assert!(
            engine.request_refresh_consumed(head_pid, Some(2_000_000)),
            "the head request queues"
        );
    }
    assert_eq!(engine.refresh_queue.len(), others + usize::from(with_head));
}

/// Killing test 1: at-capacity head intake is RED, judged at intake
/// time from the ledger (not tick bounds). A full owned queue refuses
/// the head (bound pin, nothing queued); a relief intake at occupancy
/// 256 fails even after a later drain (hungerg twin: end-map space
/// does not excuse intake-time fullness); a last-slot intake at
/// occupancy 255 is legitimate. Snapshots precede intakes so every
/// ledger slice covers its quantum, exactly like the live floors.
#[test]
fn suffix_head_request_at_capacity_fails() {
    struct Sleeper {
        child: Child,
    }
    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    let owned_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("an owned sleeper"),
    };
    let head_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("a head sleeper"),
    };
    let owned_pid = owned_peer.child.id();
    let head_pid = head_peer.child.id();
    let owned: BTreeSet<u32> = BTreeSet::from([owned_pid]);
    let spawn_views = |engine: &mut Engine| {
        engine
            .view_table.views
            .push(ProcessView::open(ProcessViewId::for_test(0), owned_pid).expect("owned view"));
        engine
            .view_table.views
            .push(ProcessView::open(ProcessViewId::for_test(1), head_pid).expect("head view"));
        engine.view_table.ids.set_next(2);
    };
    // Phase A (bound pin): 256 owned fillers admit; the head waiter
    // finds no relief victim and refuses, filing the deferral row.
    // Nothing queues, so the latch stays put and clean.
    let mut engine = Engine::empty();
    spawn_views(&mut engine);
    for i in 0..256 {
        assert!(
            engine.request_refresh_consumed_for_view(
                5_000_000 + i,
                Some(1_000_000 + i as u64),
                ProcessViewId::for_test(9_000 + i),
            ),
            "owned filler {i} queues"
        );
    }
    assert_eq!(engine.refresh_queue.len(), 256);
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(
        !engine.request_refresh_consumed(head_pid, Some(2_000_000)),
        "the head refuses at a full owned map"
    );
    assert!(
        engine
            .refresh_queue
            .refresh_ledger()
            .iter()
            .all(|entry| !(entry.pid == head_pid && entry.kind == RefreshEventKind::Admitted)),
        "no head admission is recorded"
    );
    assert_eq!(unfinished_rows(&engine), 1);
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &HeadLatch::Unadmitted);
    assert_eq!(out.latch, HeadLatch::Unadmitted);
    assert_eq!(out.latch_violation, None);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    // Phase B (relief RED): 256 dead ownerless fillers admit; the
    // live head waiter evicts one and takes its slot at occupancy
    // 256. Intake at capacity fails closed with the occupancy.
    let mut engine = Engine::empty();
    spawn_views(&mut engine);
    engine
        .publish.counters
        .object_skips
        .push(crate::discovery::scan::Skipped {
            subject: "live discovery refresh".to_string(),
            reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
                .to_string(),
        });
    fill_refresh_queue(&mut engine, head_pid, 256, false, 5_000_000);
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(
        engine.request_refresh_consumed(head_pid, Some(2_000_000)),
        "the head relief-admits at a full dead map"
    );
    let admission = engine
        .refresh_queue
        .refresh_ledger()
        .iter()
        .find(|entry| entry.pid == head_pid && entry.kind == RefreshEventKind::Admitted)
        .expect("head admission recorded")
        .clone();
    assert_eq!(admission.occupancy, 256);
    assert!(
        engine
            .refresh_queue
            .refresh_ledger()
            .iter()
            .any(|entry| entry.kind == RefreshEventKind::Removed),
        "relief evicts a departed filler"
    );
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &HeadLatch::Unadmitted);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    assert_eq!(
        out.latch_violation,
        Some(HeadLatchViolation::AtCapacity { occupancy: 256 })
    );
    // Phase C (relief plus drain still RED): the hungerg twin
    // verbatim — a filler drains after the relief intake, so the end
    // map shows space, but the intake instant was full.
    let mut engine = Engine::empty();
    spawn_views(&mut engine);
    engine
        .publish.counters
        .object_skips
        .push(crate::discovery::scan::Skipped {
            subject: "live discovery refresh".to_string(),
            reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
                .to_string(),
        });
    fill_refresh_queue(&mut engine, head_pid, 256, false, 5_000_000);
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(
        engine.request_refresh_consumed(head_pid, Some(2_000_000)),
        "the head relief-admits"
    );
    engine.refresh_queue.remove_for_test(&5_000_001);
    assert_eq!(engine.refresh_queue.len(), 255);
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &HeadLatch::Unadmitted);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    assert_eq!(
        out.latch_violation,
        Some(HeadLatchViolation::AtCapacity { occupancy: 256 })
    );
    // Phase D (last-slot GREEN control): 255 fillers plus the head
    // takes the final slot at occupancy 255.
    let mut engine = Engine::empty();
    spawn_views(&mut engine);
    engine
        .publish.counters
        .object_skips
        .push(crate::discovery::scan::Skipped {
            subject: "live discovery refresh".to_string(),
            reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
                .to_string(),
        });
    fill_refresh_queue(&mut engine, head_pid, 255, false, 5_000_000);
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(
        engine.request_refresh_consumed(head_pid, Some(2_000_002)),
        "the head takes the last slot"
    );
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &HeadLatch::Unadmitted);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    assert_eq!(out.latch_violation, None);
}

/// Killing test 2 (brief): the run 46325124434 shape (head request
/// at map 234) is GREEN, and stays GREEN only while service follows.
/// Driven through the real suffix post function with chained floors:
/// admission latches the exact serial, a serviced production
/// completion proves service, renewal extends the lineage, and
/// carriage persists.
/// Every quantum asserts verdict and latch separately (layered).
#[test]
fn suffix_head_request_below_capacity_admits_then_pins_service() {
    struct Sleeper {
        child: Child,
    }
    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    let owned_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("an owned sleeper"),
    };
    let head_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("a head sleeper"),
    };
    let owned_pid = owned_peer.child.id();
    let head_pid = head_peer.child.id();
    let owned: BTreeSet<u32> = BTreeSet::from([owned_pid]);
    let mut engine = Engine::empty();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), owned_pid).expect("owned view"));
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), head_pid).expect("head view"));
    engine.view_table.ids.set_next(2);
    // The deferral row, as filed live at dispatch.
    engine
        .publish.counters
        .object_skips
        .push(crate::discovery::scan::Skipped {
            subject: "live discovery refresh".to_string(),
            reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
                .to_string(),
        });
    let mut latch = HeadLatch::Unadmitted;
    // Tick A (admission at 234): snapshot first so the slice covers
    // the intake, then 233 fillers plus the head. The head takes
    // serial 234 on a fresh engine.
    fill_refresh_queue(&mut engine, head_pid, 233, false, 5_000_000);
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(
        engine.request_refresh_consumed(head_pid, Some(2_000_000)),
        "the head admits at map 233"
    );
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(out.census.map_start, 233);
    assert_eq!(out.census.map_end, 234);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    assert_eq!(out.latch_violation, None);
    assert_eq!(
        out.latch,
        HeadLatch::Admitted {
            lineage: BTreeSet::from([234])
        }
    );
    latch = out.latch;
    // Tick B (carried): no queue events; the request persists with
    // its row and the latch holds.
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(out.census.map_start, 234);
    assert_eq!(out.census.map_end, 234);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    assert_eq!(out.latch_violation, None);
    assert!(matches!(out.latch, HeadLatch::Admitted { .. }));
    latch = out.latch;
    // Tick C (renewed then serviced): a consumed re-queue bumps the
    // serial (lineage extends), then a serviced production
    // completion drops the renewed generation and the latch proves
    // service.
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(
        engine.request_refresh_consumed(head_pid, Some(2_000_001)),
        "the head renews"
    );
    let snapshot = engine.refresh_queue.snapshot();
    let mut serviced = BTreeMap::new();
    serviced.insert(
        head_pid,
        *snapshot.get(&head_pid).expect("head snapshotted"),
    );
    engine.refresh_queue.complete(&serviced, &BTreeSet::new());
    assert!(!engine.refresh_queue.contains_key(&head_pid));
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(out.census.map_start, 234);
    assert_eq!(out.census.map_end, 233);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    assert_eq!(out.latch_violation, None);
    assert_eq!(out.latch, HeadLatch::Serviced);
    latch = out.latch;
    // Tick D (carried after service): nothing queued, row sticky.
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(out.census.map_start, 233);
    assert_eq!(out.census.map_end, 233);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    assert_eq!(out.latch_violation, None);
    assert_eq!(out.latch, HeadLatch::Serviced);
}
/// Killing test 3: absence without a completion record is RED even
/// when the sticky row is present (the row proves deferral carriage,
/// never service); row loss is RED in every combination. Each phase
/// asserts both layers. Violations terminate a latch chain, so each
/// RED shape gets a fresh engine.
#[test]
fn suffix_head_request_without_service_or_row_fails() {
    struct Sleeper {
        child: Child,
    }
    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    let owned_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("an owned sleeper"),
    };
    let head_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("a head sleeper"),
    };
    let owned_pid = owned_peer.child.id();
    let head_pid = head_peer.child.id();
    let owned: BTreeSet<u32> = BTreeSet::from([owned_pid]);
    let row = || crate::discovery::scan::Skipped {
        subject: "live discovery refresh".to_string(),
        reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
            .to_string(),
    };
    // Queued-row variants share one engine: admit once, then mutate
    // only the rows (the latch never sees a removal).
    let mut engine = Engine::empty();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), owned_pid).expect("owned view"));
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), head_pid).expect("head view"));
    engine.view_table.ids.set_next(2);
    engine.publish.counters.object_skips.push(row());
    fill_refresh_queue(&mut engine, head_pid, 233, false, 5_000_000);
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(
        engine.request_refresh_consumed(head_pid, Some(2_000_000)),
        "the head admits"
    );
    let mut latch = HeadLatch::Unadmitted;
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    assert_eq!(out.latch_violation, None);
    latch = out.latch;
    // Queued without the row: verdict RED, latch clean.
    engine.publish.counters.object_skips.clear();
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(
        out.verdict,
        Err("the head request lacks its unfinished row")
    );
    assert_eq!(out.latch_violation, None);
    // Queued with a duplicated row: same verdict failure.
    engine.publish.counters.object_skips.push(row());
    engine.publish.counters.object_skips.push(row());
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(
        out.verdict,
        Err("the head request lacks its unfinished row")
    );
    assert_eq!(out.latch_violation, None);
    // Silent removal WITH the row: the verdict stays green (row
    // accounting holds) but the latch fails — disappearance without
    // a completion record is never service. Fresh engine.
    let mut engine = Engine::empty();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), owned_pid).expect("owned view"));
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), head_pid).expect("head view"));
    engine.view_table.ids.set_next(2);
    engine.publish.counters.object_skips.push(row());
    fill_refresh_queue(&mut engine, head_pid, 233, false, 5_000_000);
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(
        engine.request_refresh_consumed(head_pid, Some(2_000_000)),
        "the head admits"
    );
    let mut latch = HeadLatch::Unadmitted;
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(out.latch_violation, None);
    latch = out.latch;
    engine.refresh_queue.remove_for_test(&head_pid);
    assert_eq!(unfinished_rows(&engine), 1);
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    assert_eq!(
        out.latch_violation,
        Some(HeadLatchViolation::SilentRemoval { cause: None })
    );
    // Drained with the row vanished: both layers fail, each with its
    // own reason (silent removal + lost accounting).
    engine.publish.counters.object_skips.clear();
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(
        out.verdict,
        Err("the admitted head lost its unfinished row")
    );
    assert_eq!(
        out.latch_violation,
        Some(HeadLatchViolation::SilentRemoval { cause: None })
    );
}

/// Ledger completeness: every production queue mutation records
/// exactly its event (admission with intake occupancy, renewal with
/// both serials, serviced completion, escalation-shed completion,
/// each removal cause), while idempotent retries, mismatched
/// completions, failed reclaims and foreign clears record nothing.
/// The latch trusts only this ledger.
#[test]
fn refresh_ledger_records_every_queue_event() {
    struct Sleeper {
        child: Child,
    }
    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    let spawn = || Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("a sleeper"),
    };
    let owned_peer = spawn();
    let head_peer = spawn();
    let owned_pid = owned_peer.child.id();
    let head_pid = head_peer.child.id();
    let mut engine = Engine::empty();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), owned_pid).expect("owned view"));
    engine.view_table.ids.set_next(1);
    // Admission records pid, serial and intake occupancy.
    assert!(engine.request_refresh_consumed(head_pid, Some(1_000)));
    let entry = engine.refresh_queue.refresh_ledger()[0].clone();
    assert_eq!(entry.pid, head_pid);
    assert_eq!(entry.serial, 1);
    assert_eq!(entry.occupancy, 0);
    assert_eq!(entry.kind, RefreshEventKind::Admitted);
    assert_eq!(entry.ordinal, 1);
    // Consumed re-queue records a renewal with both serials.
    assert!(engine.request_refresh_consumed(head_pid, Some(2_000)));
    let entry = engine.refresh_queue.refresh_ledger()[1].clone();
    assert_eq!(entry.kind, RefreshEventKind::Renewed);
    assert_eq!(entry.serial, 2);
    assert_eq!(entry.prev_serial, Some(1));
    // Idempotent retry records nothing.
    let before = engine.refresh_queue.refresh_ledger().len();
    assert!(engine.request_refresh_with(head_pid, Some(3_000), false, None, None));
    assert_eq!(engine.refresh_queue.refresh_ledger().len(), before);
    // Production completion drops the renewed generation and records
    // exactly it.
    let snapshot = engine.refresh_queue.snapshot();
    let mut serviced = BTreeMap::new();
    serviced.insert(head_pid, *snapshot.get(&head_pid).expect("snapshotted"));
    engine.refresh_queue.complete(&serviced, &BTreeSet::new());
    assert!(!engine.refresh_queue.contains_key(&head_pid));
    let entry = engine.refresh_queue.refresh_ledger()[2].clone();
    assert_eq!(entry.kind, RefreshEventKind::Completed);
    assert_eq!(entry.pid, head_pid);
    assert_eq!(entry.serial, 2);
    // A marked completion (the repeated-drop escalation) records the
    // shed generation as escalated, never serviced; the mark is
    // consumed by that call, so the next completion reads plain.
    assert!(engine.request_refresh_consumed(head_pid, Some(5_000)));
    engine.refresh_queue.mark_next_complete_escalated_for_test();
    let snapshot = engine.refresh_queue.snapshot();
    engine.refresh_queue.complete(&snapshot, &BTreeSet::new());
    assert!(!engine.refresh_queue.contains_key(&head_pid));
    let entry = engine
        .refresh_queue
        .refresh_ledger()
        .last()
        .expect("row")
        .clone();
    assert_eq!(entry.kind, RefreshEventKind::CompletedEscalated);
    assert_eq!(entry.pid, head_pid);
    assert_eq!(entry.serial, 3);
    assert!(engine.request_refresh_consumed(head_pid, Some(6_000)));
    let snapshot = engine.refresh_queue.snapshot();
    engine.refresh_queue.complete(&snapshot, &BTreeSet::new());
    let entry = engine
        .refresh_queue
        .refresh_ledger()
        .last()
        .expect("row")
        .clone();
    assert_eq!(entry.kind, RefreshEventKind::Completed);
    // Stale-snapshot completion drops nothing and records nothing.
    assert!(engine.request_refresh_consumed(head_pid, Some(4_000)));
    let mut stale = BTreeMap::new();
    stale.insert(head_pid, 2);
    let before = engine.refresh_queue.refresh_ledger().len();
    engine.refresh_queue.complete(&stale, &BTreeSet::new());
    assert!(engine.refresh_queue.contains_key(&head_pid));
    assert_eq!(engine.refresh_queue.refresh_ledger().len(), before);
    // Failed entries stay and record nothing.
    let snapshot = engine.refresh_queue.snapshot();
    let mut failed = BTreeSet::new();
    failed.insert(head_pid);
    engine.refresh_queue.complete(&snapshot, &failed);
    assert!(engine.refresh_queue.contains_key(&head_pid));
    assert_eq!(engine.refresh_queue.refresh_ledger().len(), before);
    // Exit reclaim records its cause; a successor renewal defeats it
    // (fail-closed) and records only the renewal.
    assert!(engine.request_refresh_consumed(5_000_001, Some(100)));
    assert!(engine.refresh_queue.reclaim_on_exit(5_000_001, 999));
    let entry = engine
        .refresh_queue
        .refresh_ledger()
        .last()
        .expect("row")
        .clone();
    assert_eq!(entry.kind, RefreshEventKind::Removed);
    assert_eq!(entry.cause, Some(RefreshRemovalCause::ExitReclaim));
    assert!(engine.request_refresh_consumed(5_000_002, Some(100)));
    assert!(engine.request_refresh_consumed(5_000_002, Some(200)));
    let before = engine.refresh_queue.refresh_ledger().len();
    assert!(!engine.refresh_queue.reclaim_on_exit(5_000_002, 150));
    assert_eq!(engine.refresh_queue.refresh_ledger().len(), before);
    // Owner clear records its cause; a foreign view is a no-op.
    assert!(engine.request_refresh_consumed(owned_pid, Some(300)));
    engine
        .refresh_queue
        .clear_for_view(ProcessViewId::for_test(0), owned_pid);
    let entry = engine
        .refresh_queue
        .refresh_ledger()
        .last()
        .expect("row")
        .clone();
    assert_eq!(entry.kind, RefreshEventKind::Removed);
    assert_eq!(entry.cause, Some(RefreshRemovalCause::OwnerClear));
    let before = engine.refresh_queue.refresh_ledger().len();
    engine
        .refresh_queue
        .clear_for_view(ProcessViewId::for_test(7), owned_pid);
    assert_eq!(engine.refresh_queue.refresh_ledger().len(), before);
    // Relief records the victim eviction, then the waiter admission
    // carries occupancy 256.
    engine.refresh_queue.clear_for_test();
    for i in 0..256 {
        assert!(
            engine.request_refresh_consumed(6_000_000 + i, Some(1_000 + i as u64)),
            "dead filler {i} queues"
        );
    }
    let before = engine.refresh_queue.refresh_ledger().len();
    assert!(
        engine.request_refresh_consumed(head_pid, Some(2_000_000)),
        "the head relief-admits"
    );
    let rows = &engine.refresh_queue.refresh_ledger()[before..];
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].kind, RefreshEventKind::Removed);
    assert_eq!(rows[0].cause, Some(RefreshRemovalCause::ReliefEvict));
    assert_eq!(rows[1].kind, RefreshEventKind::Admitted);
    assert_eq!(rows[1].pid, head_pid);
    assert_eq!(rows[1].occupancy, 256);
    // Ordinals stay gapless across every path above.
    assert!(
        engine
            .refresh_queue
            .refresh_ledger()
            .iter()
            .enumerate()
            .all(|(i, entry)| entry.ordinal == i + 1),
        "ledger ordinals stay gapless"
    );
}

/// Gap quanta: the post-suffix drain admits, completes, carries and
/// reds exactly like a suffix tick through the shared post function.
/// Admission in the gap latches; silent removal and row loss fail
/// with their exact violations.
#[test]
fn gap_quantum_post_covers_gap_service() {
    struct Sleeper {
        child: Child,
    }
    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    let head_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("a head sleeper"),
    };
    let head_pid = head_peer.child.id();
    let row = || crate::discovery::scan::Skipped {
        subject: "live discovery refresh".to_string(),
        reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
            .to_string(),
    };
    // Admission in the gap latches with its lineage.
    let mut engine = Engine::empty();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), head_pid).expect("head view"));
    engine.view_table.ids.set_next(2);
    engine.publish.counters.object_skips.push(row());
    fill_refresh_queue(&mut engine, head_pid, 100, false, 5_000_000);
    let floor = engine.refresh_queue.refresh_ledger().len();
    assert!(engine.request_refresh_consumed(head_pid, Some(2_000_000)));
    let out = gap_quantum_post(&engine, head_pid, floor, &HeadLatch::Unadmitted);
    assert_eq!(out.violation, None);
    // Serviced completion in the gap proves service.
    let snapshot = engine.refresh_queue.snapshot();
    let mut serviced = BTreeMap::new();
    serviced.insert(head_pid, *snapshot.get(&head_pid).expect("snapshotted"));
    let floor = engine.refresh_queue.refresh_ledger().len();
    engine.refresh_queue.complete(&serviced, &BTreeSet::new());
    let out = gap_quantum_post(&engine, head_pid, floor, &out.latch);
    assert_eq!(out.violation, None);
    assert_eq!(out.latch, HeadLatch::Serviced);
    // Silent removal in the gap fails even with the row present.
    let mut engine = Engine::empty();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), head_pid).expect("head view"));
    engine.view_table.ids.set_next(2);
    engine.publish.counters.object_skips.push(row());
    fill_refresh_queue(&mut engine, head_pid, 100, false, 5_000_000);
    let floor = engine.refresh_queue.refresh_ledger().len();
    assert!(engine.request_refresh_consumed(head_pid, Some(2_000_000)));
    let out = gap_quantum_post(&engine, head_pid, floor, &HeadLatch::Unadmitted);
    assert_eq!(out.violation, None);
    let latch = out.latch;
    engine.refresh_queue.remove_for_test(&head_pid);
    let floor = engine.refresh_queue.refresh_ledger().len();
    let out = gap_quantum_post(&engine, head_pid, floor, &latch);
    assert_eq!(
        out.violation,
        Some(ServiceQuantumViolation::Latch(
            HeadLatchViolation::SilentRemoval { cause: None }
        ))
    );
    // Row loss in the gap fails with the row reason.
    let mut engine = Engine::empty();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), head_pid).expect("head view"));
    engine.view_table.ids.set_next(2);
    fill_refresh_queue(&mut engine, head_pid, 100, true, 5_000_000);
    let floor = 0;
    let out = gap_quantum_post(&engine, head_pid, floor, &HeadLatch::Unadmitted);
    assert_eq!(
        out.violation,
        Some(ServiceQuantumViolation::Rows(
            "the head request lacks its unfinished row"
        ))
    );
    // Relief intake in the gap fails: no twin ticket exists pre-kill,
    // so the exemption never applies here.
    let mut engine = Engine::empty();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), head_pid).expect("head view"));
    engine.view_table.ids.set_next(2);
    engine.publish.counters.object_skips.push(row());
    fill_refresh_queue(&mut engine, head_pid, 256, false, 5_000_000);
    let floor = engine.refresh_queue.refresh_ledger().len();
    assert!(
        engine.request_refresh_consumed(head_pid, Some(2_000_000)),
        "the head relief-admits"
    );
    let out = gap_quantum_post(&engine, head_pid, floor, &HeadLatch::Unadmitted);
    assert_eq!(
        out.violation,
        Some(ServiceQuantumViolation::Latch(
            HeadLatchViolation::AtCapacity { occupancy: 256 }
        ))
    );
}
