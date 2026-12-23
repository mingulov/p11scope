
#[test]
fn a_cookie_answer_needs_the_pidfd_live_before_and_after_the_lookup() {
    let domain = NativeDomainId::mint();
    let found = query_cookie_with(
        domain,
        || Ok(false),
        |value| {
            *value = 17;
            Ok(())
        },
    );
    assert_eq!(found, CookieQuery::Cookie(DomainCookie::new(domain, 17)));
    let CookieQuery::Cookie(cookie) = found else {
        unreachable!()
    };
    assert_eq!(cookie.domain(), domain);
    assert_ne!(NativeDomainId::mint(), domain, "domains are never shared");
    let absent = query_cookie_with(
        domain,
        || Ok(false),
        |_| Err(std::io::Error::from_raw_os_error(libc::ENOENT)),
    );
    assert_eq!(absent, CookieQuery::NoCookie);
    let mut looked_up = false;
    let before = query_cookie_with(
        domain,
        || Ok(true),
        |_| {
            looked_up = true;
            Ok(())
        },
    );
    assert_eq!(before, CookieQuery::Exited);
    assert!(!looked_up, "a dead pidfd is never looked up");
    let polls = std::cell::Cell::new(0);
    let after = query_cookie_with(
        domain,
        || {
            polls.set(polls.get() + 1);
            Ok(polls.get() > 1)
        },
        |value| {
            *value = 17;
            Ok(())
        },
    );
    assert_eq!(
        after,
        CookieQuery::Exited,
        "exit during the lookup voids it"
    );
    assert!(matches!(
        query_cookie_with(domain, || Ok(false), |_| Ok(())),
        CookieQuery::Unavailable(reason) if reason.contains("zero")
    ));
}

#[test]
fn pid_scope_marks_an_exec_of_its_target_and_ignores_other_processes() {
    let mut book = test_book(8, 8, Some(40));
    assert_eq!(book.custody(), ScopeCustody::PidHeld);
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_EXEC;
    record.pid_tgid = (41u64 << 32) | 41;
    record.hook_ts_ns = 5;
    book.observe_record(&record);
    assert_eq!(book.custody(), ScopeCustody::PidHeld);
    record.pid_tgid = (40u64 << 32) | 40;
    record.hook_ts_ns = 6;
    book.observe_record(&record);
    record.hook_ts_ns = 9;
    book.observe_record(&record);
    assert!(
        matches!(book.custody(), ScopeCustody::PidUnproven { at_ns: 6, ref reason } if reason.contains("exec")),
        "{:?}",
        book.custody()
    );
    let mut system = test_book(8, 8, None);
    system.observe_record(&record);
    assert_eq!(system.custody(), ScopeCustody::System);
}

// ---- Review fixes (RED first) ----

fn owner(poison: u64, admission: u64, reclamation: u64) -> ThreadOwnerControl {
    ThreadOwnerControl {
        limit: 64,
        poison,
        admission_failures: admission,
        reclamation_failures: reclamation,
        ..ThreadOwnerControl::default()
    }
}

fn full_health(evidence: [u64; 9], owner: ThreadOwnerControl) -> CaptureHealth {
    CaptureHealth {
        evidence: Some(evidence),
        owner: Some(owner),
        ..health([0; 4], [0; 3], 0)
    }
}

#[test]
fn owner_poison_owner_failures_and_any_evidence_rise_are_regressions() {
    // I1: scope_auth drops every entry once OWNER_CTL is poisoned, and an
    // ABI refusal drops an entry counting only EVIDENCE; both silence use.
    let mut book = test_book(8, 8, None);
    assert_eq!(
        regression(&mut book, &full_health([0; 9], owner(0, 0, 0))),
        None
    );
    let poison = regression(&mut book, &full_health([0; 9], owner(1, 0, 0)));
    assert!(
        poison.as_deref().is_some_and(|r| r.contains("poison")),
        "{poison:?}"
    );
    assert_eq!(
        regression(&mut book, &full_health([0; 9], owner(1, 0, 0))),
        None,
        "one poison transition is one regression"
    );
    let failures = regression(&mut book, &full_health([0; 9], owner(1, 1, 0)));
    assert!(
        failures
            .as_deref()
            .is_some_and(|r| r.contains("admission_failures")),
        "{failures:?}"
    );
    let reclamation = regression(&mut book, &full_health([0; 9], owner(1, 1, 2)));
    assert!(
        reclamation
            .as_deref()
            .is_some_and(|r| r.contains("reclamation_failures")),
        "{reclamation:?}"
    );
    for cell in 0..9 {
        let mut evidence = [0; 9];
        evidence[cell] = 1;
        let mut fresh = test_book(8, 8, None);
        let rose = regression(&mut fresh, &full_health(evidence, owner(0, 0, 0)));
        assert!(
            rose.as_deref()
                .is_some_and(|r| r.contains(&format!("EVIDENCE[{cell}]"))),
            "EVIDENCE[{cell}] rise was not a regression: {rose:?}"
        );
    }
}

#[test]
fn an_older_deferred_backlog_attaches_after_a_newer_delta() {
    // I6: extend(new) before the older deferred IDs must not fail them.
    let mut fixture = SetFixture::new(64);
    let first = fixture.pass("a.so", 4);
    let mut harness = Harness::new(64, None);
    let receipt = harness.extend_with_custody(
        first,
        &fixture.set,
        ExtendWindow::new(1, Instant::now() + Duration::from_secs(30)).unwrap(),
        &mut || Ok(()),
    );
    assert_eq!(ids(&receipt.attached), [0]);
    let backlog = receipt.deferred;
    let newer = fixture.pass("b.so", 2);
    assert_eq!(ids(&harness.extend(newer, &fixture.set).attached), [4, 5]);
    let older = harness.extend(backlog, &fixture.set);
    assert!(older.failed.is_empty(), "{:?}", older.failed);
    assert_eq!(ids(&older.attached), [1, 2, 3]);
    // The table stays sorted for the per-ID binary searches, and an ID is
    // never recorded twice.
    assert_eq!(harness.targets.entry_ids(), [0, 1, 2, 3, 4, 5]);
    let again = InventoryEndpoint {
        id: 2,
        object: PinnedObjectId(0),
        file_offset: 0,
        abi: scopekit_elf::ElfAbi::Lp64,
        info_kind: None,
    };
    let error = harness.targets.record_entry(again).unwrap_err();
    assert!(
        format!("{error:#}").contains("already recorded"),
        "{error:#}"
    );
    assert_eq!(harness.targets.entry_ids(), [0, 1, 2, 3, 4, 5]);
}

#[test]
fn a_row_inserted_behind_the_cursor_mid_sweep_is_reported_next_sweep() {
    // M5: hash order puts a new row before the cursor; never lost.
    let mut rows = FakeRows::default();
    for cookie in [10, 20, 30] {
        rows.insert(key(cookie, 0), Some(value(40, 0)));
    }
    let mut cursor = CallerUseCursor::new(64);
    let read = |cursor: &mut CallerUseCursor, rows: &mut FakeRows, max| {
        cursor.read_with(
            rows,
            max,
            Instant::now() + Duration::from_secs(5),
            4,
            |_| Some(0),
            |_, _| None,
        )
    };
    let first = read(&mut cursor, &mut rows, 2);
    assert_eq!(first.rows.len(), 2);
    rows.insert(key(5, 0), Some(value(40, 0)));
    let rest = read(&mut cursor, &mut rows, 100);
    assert!(rest.sweep_completed);
    assert_eq!(
        rest.rows
            .iter()
            .map(|(k, _)| k.image.task_cookie)
            .collect::<Vec<_>>(),
        [30]
    );
    let next = read(&mut cursor, &mut rows, 100);
    assert!(next.sweep_completed);
    assert_eq!(
        next.rows
            .iter()
            .map(|(k, _)| k.image.task_cookie)
            .collect::<Vec<_>>(),
        [5],
        "the row behind the cursor arrives in the next sweep"
    );
}

#[test]
fn an_emfile_attach_stops_the_window_defers_and_retries_without_republishing() {
    // I4: descriptor exhaustion is not an entry failure. The entry stays
    // published-unattached; a later extend retries only its attach.
    let mut fixture = SetFixture::new(64);
    let delta = fixture.pass("a.so", 5);
    let mut harness = Harness::new(64, None);
    harness.io.emfile.insert(2);
    let receipt = harness.extend(delta, &fixture.set);
    assert!(receipt.fd_exhausted);
    assert_eq!(ids(&receipt.attached), [0, 1]);
    assert!(receipt.failed.is_empty(), "{:?}", receipt.failed);
    assert_eq!(delta_ids(&receipt.deferred), [2, 3, 4]);
    assert!(harness.book.published.contains_key(&2) && !harness.book.knows(2));
    assert!(
        !harness.book.published.contains_key(&3),
        "the window stopped at EMFILE"
    );
    harness.io.emfile.clear();
    let retry = harness.extend(receipt.deferred, &fixture.set);
    assert!(!retry.fd_exhausted && retry.failed.is_empty(), "{retry:?}");
    assert_eq!(ids(&retry.attached), [2, 3, 4]);
    let publishes_of_2 = harness
        .ops()
        .iter()
        .filter(|op| matches!(op, Op::Publish(2, _)))
        .count();
    assert_eq!(publishes_of_2, 1, "the retry republished");
    assert_eq!(harness.attached_ops(), [0, 1, 2, 3, 4]);
}

#[test]
fn the_fd_preflight_refuses_a_named_fds_capacity() {
    // N + 2 roots + DISCOVERY + reserve must fit the free soft
    // limit; the optional INFO ring is never preflighted (its
    // open is the soft probe).
    let need = 128 + 3 + ATTACH_PREFLIGHT_FD_RESERVE;
    assert!(fd_preflight(AttachBackend::Singles, 128, need + 10, 10).is_ok());
    let refused = fd_preflight(AttachBackend::Singles, 128, need + 10, 11).unwrap_err();
    assert_eq!(refused.resource, FD_RESOURCE);
    assert!(
        refused.to_string().starts_with("capacity limited (fds)"),
        "{refused}"
    );
    let error = anyhow::Error::new(refused.clone());
    assert_eq!(
        error.downcast_ref::<CaptureCapacityLimited>(),
        Some(&refused)
    );
    assert!(
        fd_preflight(AttachBackend::Singles, u64::MAX, 1 << 20, 0).is_err(),
        "N saturates, never wraps"
    );
    assert!(fds_in_use().unwrap() > 2);
}

fn stat(state: char, start_time: u64) -> std::io::Result<LeaderStat> {
    Ok(LeaderStat {
        state,
        flags: 0x40_0000,
        start_time,
    })
}

#[test]
fn custody_polls_prove_the_pidfd_and_the_leader_thread() {
    assert_eq!(
        poll_custody_with(Some(7), || Ok(false), || stat('S', 7)),
        CustodyPoll::Held
    );
    // Probe-backed: a leader that exited while a worker runs silences the
    // OneProcess entries though the pidfd stays live.
    for state in ['Z', 'X'] {
        assert!(matches!(
            poll_custody_with(Some(7), || Ok(false), || stat(state, 7)),
            CustodyPoll::Unproven(reason) if reason.contains("leader")
        ));
    }
    assert!(matches!(
        poll_custody_with(Some(7), || Ok(false), || stat('R', 8)),
        CustodyPoll::Unproven(reason) if reason.contains("start time")
    ));
    assert!(matches!(
        poll_custody_with(Some(7), || Ok(false), || Err(std::io::Error::from_raw_os_error(libc::EACCES))),
        CustodyPoll::Unproven(reason) if reason.contains("unreadable")
    ));
    let mut read = false;
    assert!(matches!(
        poll_custody_with(
            Some(7),
            || Ok(true),
            || {
                read = true;
                stat('S', 7)
            }
        ),
        CustodyPoll::Exited
    ));
    assert!(!read, "an exited pidfd is never followed by a stat read");
    let polls = std::cell::Cell::new(0);
    assert!(
        matches!(
            poll_custody_with(
                Some(7),
                || {
                    polls.set(polls.get() + 1);
                    Ok(polls.get() > 1)
                },
                || stat('Z', 7)
            ),
            CustodyPoll::Exited
        ),
        "an exit during the stat read voids it"
    );
    // The live test process: its leader runs.
    let me = PidPin::open(std::process::id()).unwrap();
    assert_eq!(poll_custody(Some(&me)), CustodyPoll::Held);
    assert!(matches!(poll_custody(None), CustodyPoll::Lost(_)));

    // Unproven is dated at the last held poll, sticky, first reason wins.
    let mut book = test_book(8, 8, Some(40));
    book.absorb_poll(CustodyPoll::Held, 150);
    book.absorb_poll(CustodyPoll::Unproven("leader exited".into()), 300);
    book.absorb_poll(CustodyPoll::Held, 400);
    book.absorb_poll(CustodyPoll::Unproven("other".into()), 500);
    assert_eq!(
        book.custody(),
        ScopeCustody::PidUnproven {
            at_ns: 150,
            reason: "leader exited".into()
        }
    );
    book.absorb_poll(CustodyPoll::Lost("the PID target exited".into()), 600);
    assert!(matches!(
        book.custody(),
        ScopeCustody::PidLost { at_ns: 150, ref reason } if reason.contains("PID custody lost")
    ));
    let mut system = test_book(8, 8, None);
    system.absorb_poll(CustodyPoll::Unproven("x".into()), 1);
    assert_eq!(system.custody(), ScopeCustody::System);
}

#[test]
fn original_pid_exit_fact_requires_the_retained_pidfd_and_exact_scope() {
    struct OwnedChild(std::process::Child);
    impl Drop for OwnedChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = OwnedChild(
        std::process::Command::new("/bin/sleep")
            .arg("60")
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let pin = PidPin::open(child.0.id()).unwrap();
    let scope = ScopeIncarnation {
        pid: pin.pid(),
        start_time: pin.start_time(),
    };
    let budget = InventoryBudget::new(1, 8).unwrap();
    let mut book = CaptureBook::new(budget, 1, Some(scope), 100);
    poll_book(&mut book, Some(&pin));
    assert_eq!(book.custody(), ScopeCustody::PidHeld);
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    poll_book(&mut book, Some(&pin));
    let ScopeCustody::PidExited { proof, .. } = book.custody() else {
        panic!("a successful original pidfd poll must retain the exit fact");
    };
    assert_eq!((proof.domain(), proof.scope()), (book.domain, scope));
    let mut missing_after_exit = CaptureBook::new(budget, 1, Some(scope), 100);
    poll_book(&mut missing_after_exit, Some(&pin));
    assert!(matches!(
        missing_after_exit.custody(),
        ScopeCustody::PidExited { .. }
    ));
    poll_book(&mut missing_after_exit, None);
    assert!(
        matches!(missing_after_exit.custody(), ScopeCustody::PidLost { .. }),
        "a later missing original pin must revoke the exit fact"
    );
    let fallback = PidPin::test_proc_only(std::process::id());
    let fallback_scope = ScopeIncarnation {
        pid: fallback.pid(),
        start_time: fallback.start_time(),
    };
    assert!(
        OriginalPidExit::from_poll(book.domain, fallback_scope, &fallback, &CustodyPoll::Exited)
            .is_none()
    );
    for wrong in [
        ScopeIncarnation {
            pid: scope.pid + 1,
            ..scope
        },
        ScopeIncarnation {
            start_time: scope.start_time.map(|start| start + 1),
            ..scope
        },
        ScopeIncarnation {
            start_time: None,
            ..scope
        },
    ] {
        assert!(
            OriginalPidExit::from_poll(book.domain, wrong, &pin, &CustodyPoll::Exited).is_none()
        );
    }
    let failed_poll = poll_custody_with(
        scope.start_time,
        || Err("owned pidfd poll failed".into()),
        || stat('S', scope.start_time.unwrap()),
    );
    assert!(matches!(failed_poll, CustodyPoll::Lost(_)));
    assert!(OriginalPidExit::from_poll(book.domain, scope, &pin, &failed_poll).is_none());
    // An error after the exit fact revokes it even though the first loss
    // and its public text remain sticky.
    book.absorb_poll(failed_poll, 200);
    assert!(matches!(book.custody(), ScopeCustody::PidLost { .. }));
    let mut earlier = CaptureBook::new(budget, 1, Some(scope), 100);
    earlier.mark_unproven(90, "an earlier exec was unproven".into());
    poll_book(&mut earlier, Some(&pin));
    assert!(matches!(earlier.custody(), ScopeCustody::PidLost { .. }));
    let mut missing = CaptureBook::new(budget, 1, Some(scope), 100);
    poll_book(&mut missing, None);
    poll_book(&mut missing, Some(&pin));
    assert!(
        matches!(missing.custody(), ScopeCustody::PidLost { .. }),
        "later exit cannot upgrade an earlier missing pin"
    );
}

#[test]
fn pid_scope_lifecycle_loss_makes_custody_unproven() {
    // I3: ring loss, malformed records, and a failed discovery quantum may
    // have hidden an exec of the target.
    let ring = CaptureHealth {
        discovery_counters: Some([2, 0, 0, 0, 0]),
        ..CaptureHealth::default()
    };
    let mut book = test_book(8, 8, Some(40));
    book.health_ns = 170;
    book.observe_lifecycle(&CaptureHealth {
        discovery_counters: Some([0; 5]),
        ..CaptureHealth::default()
    });
    assert_eq!(book.custody(), ScopeCustody::PidHeld);
    book.observe_lifecycle(&ring);
    assert!(matches!(
        book.custody(),
        ScopeCustody::PidUnproven { at_ns: 170, ref reason } if reason.contains("ring loss 0 -> 2")
    ));

    let mut book = test_book(8, 8, Some(40));
    book.observe_lifecycle(&CaptureHealth {
        malformed_discovery: 1,
        ..CaptureHealth::default()
    });
    assert!(matches!(
        book.custody(),
        ScopeCustody::PidUnproven { at_ns: 100, ref reason } if reason.contains("malformed")
    ));

    let mut book = test_book(8, 8, Some(40));
    let window = ReadWindow::new(8, Instant::now() + Duration::from_secs(5)).unwrap();
    let batch = service_with(&mut book, window, |_, _, _| {
        let failure = super::super::activation::InventoryDispatchFailure {
            record: None,
            error: anyhow::anyhow!("short DISCOVERY record"),
            dispatched: 0,
        };
        (Err(failure), true, None)
    });
    assert!(batch.failure.is_some());
    assert!(!batch.head_pending && !batch.drained());
    assert!(matches!(
        book.custody(),
        ScopeCustody::PidUnproven { ref reason, .. } if reason.contains("short DISCOVERY record")
    ));

    // System scope has no custody: its loss rides the batches instead.
    let mut system = test_book(8, 8, None);
    system.observe_lifecycle(&ring);
    assert_eq!(system.custody(), ScopeCustody::System);
}

#[test]
fn a_system_lifecycle_loss_rides_every_later_batch() {
    // C5.2 D4: system scope has no custody, but a lost exec or exit record
    // may belong to any watched caller: the earliest loss is sticky on
    // every later batch. PID scope keeps reporting it as unproven custody.
    let window = || ReadWindow::new(1, Instant::now()).unwrap();
    let ring = |loss| CaptureHealth {
        discovery_counters: Some([loss, 0, 0, 0, 0]),
        ..CaptureHealth::default()
    };
    let mut system = test_book(8, 8, None);
    system.observe_lifecycle(&ring(0));
    let batch = read_witnesses_from(None, &mut system, CapturePhase::Active, window());
    assert_eq!(batch.lifecycle_loss, None);
    system.health_ns = 170;
    system.observe_lifecycle(&ring(2));
    system.health_ns = 190;
    system.observe_lifecycle(&ring(3));
    for _ in 0..2 {
        let batch = read_witnesses_from(None, &mut system, CapturePhase::Active, window());
        assert!(
            matches!(&batch.lifecycle_loss, Some(LifecycleLoss { at_ns: 170, reason })
                if reason.contains("ring loss 0 -> 2")),
            "{:?}",
            batch.lifecycle_loss
        );
        assert_eq!(batch.custody, ScopeCustody::System);
    }

    let mut system = test_book(8, 8, None);
    let failed = service_with(&mut system, window(), |_, _, _| {
        let failure = super::super::activation::InventoryDispatchFailure {
            record: None,
            error: anyhow::anyhow!("short DISCOVERY record"),
            dispatched: 0,
        };
        (Err(failure), true, None)
    });
    assert!(failed.failure.is_some());
    let batch = read_witnesses_from(None, &mut system, CapturePhase::Active, window());
    assert!(
        matches!(&batch.lifecycle_loss, Some(LifecycleLoss { at_ns: 100, reason })
            if reason.contains("short DISCOVERY record")),
        "{:?}",
        batch.lifecycle_loss
    );

    let mut pid = test_book(8, 8, Some(40));
    pid.observe_lifecycle(&ring(2));
    let batch = read_witnesses_from(None, &mut pid, CapturePhase::Active, window());
    assert_eq!(batch.lifecycle_loss, None);
    assert!(matches!(batch.custody, ScopeCustody::PidUnproven { .. }));
}

#[test]
fn a_row_naming_a_failed_endpoint_is_integrity_not_a_witness() {
    // M1: a failed endpoint's link may be suspect; its rows never witness.
    let mut book = test_book(8, 8, None);
    let mut fixture = SetFixture::new(8);
    let delta = fixture.pass("a.so", 2);
    for endpoint in &delta.endpoints {
        book.published.insert(endpoint.id.0, endpoint.object);
    }
    book.failed.insert(1, "post-acquisition failure".into());
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    rows.insert(key(2, 0), Some(value(40, 1)));
    let published = book.published.clone();
    let failed = book.failed.clone();
    let read = book.cursor.read_with(
        &mut rows,
        16,
        Instant::now() + Duration::from_secs(5),
        8,
        |endpoint| published.get(&endpoint).map(|object| object.index()),
        |_, value| witness_rejection(&failed, None, value),
    );
    let mut batch = read_witnesses_from(
        None,
        &mut book,
        CapturePhase::Active,
        ReadWindow::new(1, Instant::now()).unwrap(),
    );
    absorb_rows(&mut book, &mut batch, read);
    assert_eq!(batch.rows.len(), 1);
    assert_eq!(batch.rows[0].endpoint, EndpointId(0));
    assert_eq!(batch.integrity.len(), 1);
    assert!(
        batch.integrity[0].reason.contains("failed its attach"),
        "{:?}",
        batch.integrity
    );
    assert_eq!(
        witness_rejection(&BTreeMap::new(), Some(40), &value(41, 0)).as_deref(),
        Some("a CALLER_USE row is from a process outside the PID scope")
    );
}

#[test]
fn a_sweep_that_skipped_a_row_completes_with_gaps() {
    // M4: a lookup failure (or the seen bound) leaves that sweep with gaps.
    let mut rows = FakeRows::default();
    for cookie in [1, 2, 3] {
        rows.insert(key(cookie, 0), Some(value(40, 0)));
    }
    rows.unreadable.insert(2);
    let mut cursor = CallerUseCursor::new(64);
    let read = |cursor: &mut CallerUseCursor, rows: &mut FakeRows| {
        cursor.read_with(
            rows,
            100,
            Instant::now() + Duration::from_secs(5),
            4,
            |_| Some(0),
            |_, _| None,
        )
    };
    let first = read(&mut cursor, &mut rows);
    assert!(
        first.sweep_completed && first.sweep_gaps,
        "{:?}",
        first.read_failures
    );
    assert_eq!(first.rows.len(), 2);
    rows.unreadable.clear();
    let second = read(&mut cursor, &mut rows);
    assert!(second.sweep_completed && !second.sweep_gaps);
    assert_eq!(second.rows.len(), 1, "the skipped row arrives next sweep");
    let mut bounded = CallerUseCursor::new(1);
    let read = bounded.read_with(
        &mut rows,
        100,
        Instant::now() + Duration::from_secs(5),
        4,
        |_| Some(0),
        |_, _| None,
    );
    assert!(read.sweep_completed && read.sweep_gaps && read.unrecorded == 2);
}

#[test]
fn a_failure_makes_every_later_read_unsettled() {
    // M2: once a capture fails its producers detach: never a settled read.
    let mut capture = InventoryCapture {
        state: CaptureState::Moving,
        book: test_book(8, 8, None),
    };
    capture.fail_with("activation failed".into());
    let batch = capture.read_witnesses(ReadWindow::new(1, Instant::now()).unwrap());
    assert!(batch.unsettled);
    assert!(
        batch.health_unproven.is_some(),
        "no object: health unproven"
    );
    assert_eq!(batch.health_regression, None);
}

#[test]
fn cookies_compare_only_within_their_domain() {
    // M6: one minting point; a ticket never equals another domain's.
    let (one, two) = (NativeDomainId::mint(), NativeDomainId::mint());
    assert_ne!(one, two);
    assert_eq!(DomainCookie::new(one, 5), DomainCookie::new(one, 5));
    assert_ne!(DomainCookie::new(one, 5), DomainCookie::new(two, 5));
    let row = WitnessRow {
        domain: two,
        image: ImageIdentity {
            task_cookie: 5,
            exec_id: 1,
        },
        object: SetFixture::new(4).pass("a.so", 1).endpoints[0].object,
        endpoint: EndpointId(0),
        host_tgid: 1,
        recorded_at_ns: 1,
        entry_count: 1,
    };
    assert_eq!(row.cookie(), DomainCookie::new(two, 5));
    assert_eq!(row.cookie().domain(), two);
}

#[test]
fn a_leader_with_pf_exiting_is_unproven_and_polls_stamp_before_the_read() {
    // C3 closure 3: an exiting leader (PF_EXITING, stat field 9) has not
    // reached `Z` yet but its entries are going away.
    let exiting = || {
        Ok(LeaderStat {
            state: 'R',
            flags: 0x40_0004,
            start_time: 7,
        })
    };
    assert!(matches!(
        poll_custody_with(Some(7), || Ok(false), exiting),
        CustodyPoll::Unproven(reason) if reason.contains("exiting")
    ));
    // The real stat of this process parses to its start time, not exiting.
    let me = read_leader_stat(std::process::id()).unwrap();
    assert_eq!(
        me.start_time,
        crate::process::process_start_time(std::process::id()).unwrap()
    );
    assert_eq!(me.flags & 0x4, 0);
    // The held instant is the one taken before the stat read: a leader
    // that exits during the read is never claimed held past it.
    let mut book = test_book(8, 8, Some(40));
    let clock = std::cell::Cell::new(200);
    poll_into(&mut book, &mut || clock.get(), || {
        clock.set(900);
        CustodyPoll::Held
    });
    assert_eq!(book.held_ns, 200);
}

#[test]
fn a_read_with_unproven_health_is_unsettled() {
    // C3 closure 4: a read whose health is unproven is never a settled
    // terminal read, so it can never close a watch as clean.
    let mut book = test_book(8, 8, None);
    let batch = read_witnesses_from(
        None,
        &mut book,
        CapturePhase::Retired,
        ReadWindow::new(1, Instant::now()).unwrap(),
    );
    assert!(batch.health_unproven.is_some());
    assert!(batch.unsettled, "{batch:?}");
}

#[test]
fn a_batch_carries_its_custody_proof_instant() {
    // Closure 2 I-1(b): PID scope reports the last held poll; the machine
    // has no custody to prove.
    let mut book = test_book(8, 8, Some(40));
    book.absorb_poll(CustodyPoll::Held, 170);
    let window = || ReadWindow::new(1, Instant::now()).unwrap();
    let batch = read_witnesses_from(None, &mut book, CapturePhase::Active, window());
    assert_eq!(batch.custody_proven_ns, Some(170));
    let mut system = test_book(8, 8, None);
    let batch = read_witnesses_from(None, &mut system, CapturePhase::Active, window());
    assert_eq!(batch.custody_proven_ns, None);
}

#[test]
fn a_quantum_ending_at_a_busy_head_is_tagged_and_not_drained() {
    // M1/M2 (C4 review): the facade tags the batch with its own domain and
    // reports a busy head, so an empty read never passes for a drain.
    use super::super::activation::InventoryDiscoveryService;
    let window = ReadWindow::new(8, Instant::now() + Duration::from_secs(5)).unwrap();
    let mut book = test_book(8, 8, None);
    let domain = book.domain;

    let batch = service_with(&mut book, window, |_, _, _| {
        (Ok(InventoryDiscoveryService::default()), true, None)
    });
    assert_eq!(batch.domain, domain);
    assert!(batch.head_pending && !batch.drained());

    let batch = service_with(&mut book, window, |_, _, _| {
        (Ok(InventoryDiscoveryService::default()), false, None)
    });
    assert!(!batch.head_pending && batch.drained());

    // A bound or deadline stop already says "not drained": the flag stays
    // reserved for an otherwise-empty read.
    let batch = service_with(&mut book, window, |_, _, _| {
        let service = InventoryDiscoveryService {
            deadline_reached: true,
            ..InventoryDiscoveryService::default()
        };
        (Ok(service), true, None)
    });
    assert!(!batch.head_pending && !batch.drained());
}

/// A live child to pin, killed and reaped by `end`.
struct PinnedChild(std::process::Child);

impl PinnedChild {
    fn spawn() -> Self {
        Self(
            std::process::Command::new("sleep")
                .arg("30")
                .die_with_parent()
                .spawn()
                .expect("spawn sleep"),
        )
    }

    fn pin(&self) -> PidPin {
        PidPin::open(self.0.id()).expect("pin the child")
    }

    fn end(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Drop for PinnedChild {
    fn drop(&mut self) {
        self.end();
    }
}

#[test]
fn reads_after_stop_repoll_custody_instead_of_reusing_the_last_poll() {
    // C5.2 M-3: a retiring or retired read reports custody as of its own
    // poll: a held poll advances the proof instant past the last active
    // poll, and an exit after stop reads lost, never a stale `PidHeld`.
    let window = || ReadWindow::new(1, Instant::now()).unwrap();
    let mut child = PinnedChild::spawn();
    let pid = child.0.id();
    let mut retiring = RetiringCapture {
        inner: RetiringInner::Unactivated(Some(child.pin())),
        book: test_book(8, 8, Some(pid)),
        failure: None,
    };
    let batch = retiring.read_witnesses(window());
    assert_eq!(batch.custody, ScopeCustody::PidHeld);
    assert!(
        batch.custody_proven_ns.is_some_and(|proven| proven > 100),
        "the retiring read reused the active poll: {:?}",
        batch.custody_proven_ns
    );
    child.end();
    let batch = retiring.read_witnesses(window());
    assert!(
        matches!(&batch.custody, ScopeCustody::PidLost { reason, .. } if reason.contains("exited")),
        "{:?}",
        batch.custody
    );

    let mut child = PinnedChild::spawn();
    let pid = child.0.id();
    let mut retired = RetiredCapture {
        inner: None,
        unactivated_pin: Some(child.pin()),
        book: test_book(8, 8, Some(pid)),
        cleanup: CleanupSummary::default(),
        failure: None,
    };
    let batch = retired.read_witnesses(window());
    assert_eq!(batch.custody, ScopeCustody::PidHeld);
    assert!(
        batch.custody_proven_ns.is_some_and(|proven| proven > 100),
        "the retired read reused the active poll: {:?}",
        batch.custody_proven_ns
    );
    child.end();
    let batch = retired.read_witnesses(window());
    assert!(
        matches!(&batch.custody, ScopeCustody::PidLost { reason, .. } if reason.contains("exited")),
        "{:?}",
        batch.custody
    );
}

/// A drained discovery quantum at `at_ns` (scripted clock).
fn drained_service(book: &mut CaptureBook, at_ns: u64) {
    use super::super::activation::InventoryDiscoveryService;
    let window = ReadWindow::new(8, Instant::now() + Duration::from_secs(5)).unwrap();
    let batch = service_with_clock(book, window, &mut || at_ns, |_, _, _| {
        (Ok(InventoryDiscoveryService::default()), false, None)
    });
    assert!(batch.drained());
}
