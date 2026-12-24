
/// Kill quanta: normal sighting latches, the freed-slot exemption
/// covers only the designed single-tick free+admit path, and
/// serviced completion proves service. Every arm runs through the
/// real kill post function.
#[test]
fn kill_quantum_post_covers_kill_service() {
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
    let mut engine = Engine::empty();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), head_pid).expect("head view"));
    engine.view_table.ids.set_next(2);
    engine.publish.counters.object_skips.push(row());
    // Normal sighting below capacity latches clean.
    fill_refresh_queue(&mut engine, head_pid, 200, false, 5_000_000);
    let floor = engine.refresh_queue.refresh_ledger().len();
    assert!(engine.request_refresh_consumed(head_pid, Some(2_000_000)));
    let out = kill_quantum_post(&engine, head_pid, floor, &HeadLatch::Unadmitted, false);
    assert_eq!(out.violation, None);
    let latch = out.latch;
    // Serviced completion proves service.
    let snapshot = engine.refresh_queue.snapshot();
    let mut serviced = BTreeMap::new();
    serviced.insert(head_pid, *snapshot.get(&head_pid).expect("snapshotted"));
    let floor = engine.refresh_queue.refresh_ledger().len();
    engine.refresh_queue.complete(&serviced, &BTreeSet::new());
    let out = kill_quantum_post(&engine, head_pid, floor, &latch, false);
    assert_eq!(out.violation, None);
    assert_eq!(out.latch, HeadLatch::Serviced);
    // Freed-slot exemption: at-capacity intake is legitimate only
    // when the twin freed the slot this tick.
    for (freed, clean) in [(true, true), (false, false)] {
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
        let out = kill_quantum_post(&engine, head_pid, floor, &HeadLatch::Unadmitted, freed);
        if clean {
            assert_eq!(out.violation, None);
        } else {
            assert_eq!(
                out.violation,
                Some(ServiceQuantumViolation::Latch(
                    HeadLatchViolation::AtCapacity { occupancy: 256 }
                ))
            );
        }
    }
    drop(latch);
    // Row loss in a kill tick fails with the row reason, not the
    // latch: the request is legitimately admitted and carried.
    let mut engine = Engine::empty();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), head_pid).expect("head view"));
    engine.view_table.ids.set_next(2);
    fill_refresh_queue(&mut engine, head_pid, 100, true, 5_000_000);
    let floor = 0;
    let out = kill_quantum_post(&engine, head_pid, floor, &HeadLatch::Unadmitted, false);
    assert_eq!(
        out.violation,
        Some(ServiceQuantumViolation::Rows(
            "the head request lacks its unfinished row"
        ))
    );
}

/// Total dropped passes filed on this engine (diagnostic
/// aggregates by error text). The live twin pins zero at every
/// boundary; the escalation twin pins its three forced drops.
fn dropped_pass_total(engine: &Engine) -> u64 {
    engine.newcomer.dropped_pass_gaps.values().map(|gap| gap.count).sum()
}

/// Drop escalation (false-green close): three consecutive dropped
/// passes shed the head request through the real
/// `complete_serviced_after_repeated_drops` path. The shed
/// generation records `CompletedEscalated`, never `Completed`; the
/// shared kill post fails the quantum with the typed escalation
/// violation and the latch never reaches `Serviced`. RED by typed
/// record, not by terminal state alone.
#[test]
fn head_request_drop_escalation_completion_is_not_service() {
    const HEAD_PID: u32 = 6_000_001;
    let row = || crate::discovery::scan::Skipped {
        subject: "live discovery refresh".to_string(),
        reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
            .to_string(),
    };
    let mut engine = Engine::empty();
    engine.publish.counters.object_skips.push(row());
    assert!(
        engine.request_refresh_consumed(HEAD_PID, Some(1_000_000)),
        "the head request admits"
    );
    let serial = *engine
        .refresh_queue
        .snapshot()
        .get(&HEAD_PID)
        .expect("snapshotted");
    let out = kill_quantum_post(&engine, HEAD_PID, 0, &HeadLatch::Unadmitted, false);
    assert_eq!(out.violation, None);
    let latch = out.latch;
    let floor = engine.refresh_queue.refresh_ledger().len();
    // Two drops retain the serviced request for retry (transient
    // recovery); the third sheds it (escalation).
    let error = anyhow::anyhow!("test-forced escalation drop");
    let serviced = engine.refresh_queue.snapshot();
    let failed = BTreeSet::new();
    engine.note_dropped_tick(&error, &serviced, &failed);
    engine.note_dropped_tick(&error, &serviced, &failed);
    assert!(
        engine.refresh_queue.contains_key(&HEAD_PID),
        "fewer than three drops retain the serviced request for retry"
    );
    engine.note_dropped_tick(&error, &serviced, &failed);
    assert!(
        !engine.refresh_queue.contains_key(&HEAD_PID),
        "the third consecutive drop sheds the serviced request"
    );
    // Provenance: the shed generation reads escalated; no serviced
    // completion exists for the head; three drops were filed.
    let ledger = engine.refresh_queue.refresh_ledger();
    assert!(
        ledger.iter().any(|entry| entry.pid == HEAD_PID
            && entry.serial == serial
            && entry.kind == RefreshEventKind::CompletedEscalated),
        "the escalation shed records its provenance"
    );
    assert!(
        !ledger
            .iter()
            .any(|entry| entry.pid == HEAD_PID && entry.kind == RefreshEventKind::Completed),
        "no serviced completion exists for the shed head"
    );
    assert_eq!(
        dropped_pass_total(&engine),
        3,
        "three drops ran through the real drop path"
    );
    // The shared kill post fails the shed quantum with the typed
    // escalation violation; the latch never claims service.
    let out = kill_quantum_post(&engine, HEAD_PID, floor, &latch, false);
    assert_eq!(
        out.violation,
        Some(ServiceQuantumViolation::Latch(
            HeadLatchViolation::DroppedPassEscalation { serial }
        ))
    );
    assert_ne!(out.latch, HeadLatch::Serviced);
}

/// Slow host (brief): the serviced completion record arrives after
/// the suffix. Carried quanta stay green across suffix, gap and kill
/// boundaries, and the record proves service when it lands.
#[test]
fn head_request_slow_host_completes_late() {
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
    engine
        .publish.counters
        .object_skips
        .push(crate::discovery::scan::Skipped {
            subject: "live discovery refresh".to_string(),
            reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
                .to_string(),
        });
    let mut latch = HeadLatch::Unadmitted;
    // Suffix admission, then a carried suffix tick with no events.
    fill_refresh_queue(&mut engine, head_pid, 233, false, 5_000_000);
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(engine.request_refresh_consumed(head_pid, Some(2_000_000)));
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    assert_eq!(out.latch_violation, None);
    latch = out.latch;
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    assert_eq!(out.latch_violation, None);
    latch = out.latch;
    // Gap carries, then the kill completion lands.
    let floor = engine.refresh_queue.refresh_ledger().len();
    let out = gap_quantum_post(&engine, head_pid, floor, &latch);
    assert_eq!(out.violation, None);
    latch = out.latch;
    let snapshot = engine.refresh_queue.snapshot();
    let mut serviced = BTreeMap::new();
    serviced.insert(head_pid, *snapshot.get(&head_pid).expect("snapshotted"));
    let floor = engine.refresh_queue.refresh_ledger().len();
    engine.refresh_queue.complete(&serviced, &BTreeSet::new());
    let out = kill_quantum_post(&engine, head_pid, floor, &latch, false);
    assert_eq!(out.violation, None);
    assert_eq!(out.latch, HeadLatch::Serviced);
}

/// Fast host (brief): admission and completion land in one quantum.
/// The ordered replay transitions through Admitted to Serviced
/// instead of missing the admission (hungerg twin).
#[test]
fn head_request_fast_host_completes_early() {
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
    engine
        .publish.counters
        .object_skips
        .push(crate::discovery::scan::Skipped {
            subject: "live discovery refresh".to_string(),
            reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
                .to_string(),
        });
    fill_refresh_queue(&mut engine, head_pid, 233, false, 5_000_000);
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(engine.request_refresh_consumed(head_pid, Some(2_000_000)));
    let snapshot = engine.refresh_queue.snapshot();
    let mut serviced = BTreeMap::new();
    serviced.insert(head_pid, *snapshot.get(&head_pid).expect("snapshotted"));
    engine.refresh_queue.complete(&serviced, &BTreeSet::new());
    assert!(!engine.refresh_queue.contains_key(&head_pid));
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &HeadLatch::Unadmitted);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    assert_eq!(out.latch_violation, None);
    assert_eq!(out.latch, HeadLatch::Serviced);
}

/// Foreign generation (brief): a completion record for a serial the
/// head never held does not prove service; neither does a forged
/// early completion nor a double completion. Forged records can only
/// be injected (production record/drop atomicity forbids them).
#[test]
fn head_request_foreign_generation_fails() {
    use RefreshEventKind::Completed;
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
    engine
        .publish.counters
        .object_skips
        .push(crate::discovery::scan::Skipped {
            subject: "live discovery refresh".to_string(),
            reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
                .to_string(),
        });
    fill_refresh_queue(&mut engine, head_pid, 233, false, 5_000_000);
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(engine.request_refresh_consumed(head_pid, Some(2_000_000)));
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &HeadLatch::Unadmitted);
    assert_eq!(out.latch_violation, None);
    let latch = out.latch;
    // Foreign completion, then the drain: the record matches no
    // lineage serial, and the disappearance has no proof.
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    engine
        .refresh_queue
        .inject_refresh_event_for_test(head_pid, 999_999, None, 0, Completed, None);
    engine.refresh_queue.remove_for_test(&head_pid);
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(
        out.latch_violation,
        Some(HeadLatchViolation::ForeignGeneration { serial: 999_999 })
    );
    // Forged early completion while still queued: Serviced-with-work
    // is a contradiction.
    let mut engine = Engine::empty();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), owned_pid).expect("owned view"));
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), head_pid).expect("head view"));
    engine.view_table.ids.set_next(2);
    engine
        .publish.counters
        .object_skips
        .push(crate::discovery::scan::Skipped {
            subject: "live discovery refresh".to_string(),
            reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
                .to_string(),
        });
    fill_refresh_queue(&mut engine, head_pid, 233, false, 5_000_000);
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(engine.request_refresh_consumed(head_pid, Some(2_000_000)));
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &HeadLatch::Unadmitted);
    let latch = out.latch;
    let serial = engine
        .refresh_queue
        .get(&head_pid)
        .expect("head queued")
        .serial;
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    engine
        .refresh_queue
        .inject_refresh_event_for_test(head_pid, serial, None, 0, Completed, None);
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(
        out.latch_violation,
        Some(HeadLatchViolation::LedgerGap {
            detail: "reappearance without re-admission"
        })
    );
}

/// The live-boundary head-service helper reads all four fields and
/// the dispatch viewless predicate both ways: each violation is
/// visible, each clean state reads clean.
#[test]
fn head_service_state_pins_all_four_fields() {
    use ArmOutcomeKind::{Deferred, NotArmable};
    const WHAT: &str = "head-service-helper";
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
    let mut engine = Engine::empty();
    // Viewless both ways: absent before the view joins, present after.
    assert!(head_viewless(&engine, head_pid));
    let view_head = ProcessViewId::for_test(0);
    engine
        .view_table.views
        .push(ProcessView::open(view_head, head_pid).expect("head view"));
    engine.view_table.ids.set_next(1);
    assert!(!head_viewless(&engine, head_pid));

    // Clean under a generations scope: no ticket, no request, no
    // attempt, and the provider-free view stays gated.
    engine.inputs.scope = Scope::System;
    assert_eq!(
        head_service_state(&engine, head_pid, 0),
        HeadServiceState {
            contexts: 0,
            requested: false,
            arm_attempts: 0,
            all_gated: true,
        }
    );
    // A loader context on the head view reads as service.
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
    assert_eq!(head_service_state(&engine, head_pid, 0).contexts, 1);

    // A queued head request reads as service.
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine
        .view_table.views
        .push(ProcessView::open(view_head, head_pid).expect("head view"));
    assert!(
        engine.request_refresh_consumed(head_pid, Some(1_000)),
        "{WHAT}: the head request queues"
    );
    let state = head_service_state(&engine, head_pid, 0);
    assert!(state.requested);
    assert_eq!(state.contexts, 0);

    // An attributed arm record reads as an attempt, sliced by floor.
    engine.record_arm_outcome(view_head, Some(head_pid), NotArmable);
    let floor = engine.arm_outcomes().len();
    engine.record_arm_outcome(
        view_head,
        Some(head_pid),
        Deferred {
            site: ArmDeferralSite::PinsWait,
        },
    );
    assert_eq!(head_service_state(&engine, head_pid, 0).arm_attempts, 2);
    assert_eq!(head_service_state(&engine, head_pid, floor).arm_attempts, 1);

    // Ungated scope reads every view ungated.
    engine.inputs.scope = Scope::Pid(head_pid);
    assert!(!head_service_state(&engine, head_pid, 0).all_gated);
}

/// Zero episode loss: no queue refusal, no dropped newcomer, and no
/// request-queue or loader-arming loss entry. Discovery-informational
/// skips (scope notes, ambient misses, cold-table notes) are expected
/// on a shared host and are not episode loss.
fn assert_no_episode_loss(engine: &Engine, what: &str) {
    assert_eq!(
        engine.intake.discovery_truncated, 0,
        "{what}: no refusal in the episode"
    );
    assert_eq!(
        engine.newcomer.newcomer_ages.dropped_unknown, 0,
        "{what}: no dropped newcomer in the episode"
    );
    let loss: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| {
            skip.subject == "live discovery refresh" || skip.subject == "live loader arming"
        })
        .collect();
    assert!(loss.is_empty(), "{what}: zero episode loss: {loss:?}");
}

/// Resolve the live view position for an owned pid, fresh on every call
/// (arming may reshape the view list, so positions never persist).
/// One-line live census for the twin/control phase boundaries: total
/// views, owned views, minted loader ids (count plus any missing from
/// 1..=256), ambient views, queued retirements and exploratory evictions.
fn twin_census(engine: &Engine, owned: &BTreeSet<u32>, tag: &str, what: &str) {
    let minted = minted_ids(engine);
    let missing: Vec<u16> = (1..=256).filter(|id| !minted.contains(id)).collect();
    let owned_views = engine
        .view_table.views
        .iter()
        .filter(|view| owned.contains(&view.pid()))
        .count();
    let ambient_views = engine.view_table.views.len().saturating_sub(owned_views);
    println!(
        "t8: {what}: census {tag}: views={} owned_views={} ambient_views={} minted={} missing={:?} retire_intents={} pending_retire={} explore_evict={} truncated={}",
        engine.view_table.views.len(),
        owned_views,
        ambient_views,
        minted.len(),
        missing,
        engine.retire.retirement_intents.len(),
        engine.retire.pending_retirements.len(),
        engine.turnover.exploratory_evictions,
        engine.intake.discovery_truncated
    );
}

fn live_position(engine: &Engine, pid: u32, what: &str) -> usize {
    engine
        .view_table.views
        .iter()
        .position(|view| view.pid() == pid && view.still_the_same())
        .unwrap_or_else(|| panic!("{what}: owned pid {pid} has no live view"))
}

/// A tiny hand-rolled group for the gate/envelope test: two provider
/// children on distinct files plus the head. Small on purpose: static
/// discovery attributes one module per unique file, so per-view arming
/// at 255 needs live EXEC upgrades (the privileged control proves the
/// full 255 live); this test pins the ownership gate, the head-0 rule
/// and the exact 256 envelope instead.
struct SmallGroup {
    dir: tempfile::TempDir,
    gate: PathBuf,
    children: Vec<LiveChild>,
}

impl SmallGroup {
    fn spawn(fixtures: &FixtureBuild, second: &Path, what: &str) -> Self {
        let tmp = tempfile::Builder::new()
            .prefix("t8-ticket-gate-")
            .tempdir()
            .expect("gate dir must create");
        let gate = tmp.path().join("gate");
        let mut children = Vec::new();
        for (role, name, provider) in [
            ("retain", "one", fixtures.early.to_str().unwrap()),
            ("retain", "two", second.to_str().unwrap()),
        ] {
            let log = tmp.path().join(format!("{name}.log"));
            let out = std::fs::File::create(&log).expect("child log must create");
            let err = out.try_clone().unwrap();
            let child = Command::new(&fixtures.driver)
                .arg(provider)
                .arg(role)
                .arg(UNPRIVILEGED_REPEAT.to_string())
                .arg(gate.to_str().unwrap())
                .env_clear()
                .stdin(Stdio::null())
                .stdout(out)
                .stderr(err)
                .die_with_parent()
                .spawn()
                .unwrap_or_else(|error| panic!("{what}: spawn {name}: {error}"));
            children.push(LiveChild { role, child, log });
        }
        let head_log = tmp.path().join("head.log");
        let head_out = std::fs::File::create(&head_log).expect("head log must create");
        let head_err = head_out.try_clone().unwrap();
        let head = Command::new(&fixtures.head)
            .arg(gate.to_str().unwrap())
            .env_clear()
            .stdin(Stdio::null())
            .stdout(head_out)
            .stderr(head_err)
            .die_with_parent()
            .spawn()
            .unwrap_or_else(|error| panic!("{what}: spawn head: {error}"));
        children.push(LiveChild {
            role: "head",
            child: head,
            log: head_log,
        });
        let deadline = Instant::now() + Duration::from_secs(60);
        while children.iter().any(|child| !child.has_prefix("READY pid=")) {
            assert!(Instant::now() < deadline, "{what}: READY wave timed out");
            assert!(
                children.iter_mut().all(|child| child
                    .child
                    .try_wait()
                    .expect("try_wait")
                    .is_none()),
                "{what}: a child exited before READY"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        Self {
            dir: tmp,
            gate,
            children,
        }
    }

    fn pids(&self) -> BTreeSet<u32> {
        self.children.iter().map(LiveChild::pid).collect()
    }

    fn release_and_wait_ledgers(&mut self, what: &str) {
        std::fs::write(&self.gate, b"release\n").expect("gate release must write");
        let deadline = Instant::now() + Duration::from_secs(60);
        while self
            .children
            .iter()
            .any(|child| !child.has_prefix("LEDGER "))
        {
            assert!(Instant::now() < deadline, "{what}: LEDGER wave timed out");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn terminate_all(&mut self, what: &str) {
        for child in &mut self.children {
            assert_eq!(child.terminate(what), 0, "{what}: {} exits 0", child.role);
        }
        for pid in self.pids() {
            assert!(proc_reaped(pid), "{what}: owned child {pid} must reap");
        }
        self.children.clear();
        let dir = self.dir.path().to_path_buf();
        std::fs::remove_dir_all(&dir).expect("the cell removes its gate dir");
        assert!(!dir.exists(), "{what}: the cell removes its gate dir");
    }
}

impl Drop for SmallGroup {
    fn drop(&mut self) {
        for child in &mut self.children {
            // SAFETY: best-effort SIGTERM to the owned child pid.
            unsafe {
                libc::kill(child.pid() as libc::pid_t, libc::SIGTERM);
            }
        }
        for child in &mut self.children {
            let deadline = Instant::now() + Duration::from_secs(10);
            while child.child.try_wait().unwrap_or(None).is_none() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            let _ = child.child.kill();
            let _ = child.child.wait();
        }
    }
}
