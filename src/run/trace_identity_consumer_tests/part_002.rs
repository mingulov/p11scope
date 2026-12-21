
fn assert_reduction_routes(
    (proof, key, identities): (ProofSession, semantics::ProcessKey, TraceIdentityStore),
    ts: u64,
) {
    // These are the actual ordinary/direct-quiesce/terminal poll helper,
    // the bounded Q helper, and the original-root-tail callback/reducer.
    for route in 0..5 {
        let mut c = Consumer::new(&proof);
        let ev = event(key, ts, 7);
        match route {
            0..=2 => c.feed(
                proof.test_events_domain(),
                [ev],
                &identities,
                match route {
                    0 => Some(1),
                    1 => Some(crate::events::LIVE_POLL_QUANTUM),
                    _ => None,
                },
            ),
            3 => {
                let mut drain = EventDrain::over_domain(
                    crate::events::root_fence_tests::source([ev]),
                    proof.test_events_domain(),
                );
                let stop = crate::events::event_drain_positions(&drain).producer;
                assert_eq!(
                    drain_trace_events_to_position(
                        &mut drain,
                        stop,
                        &mut c.remaining,
                        &mut c.state,
                        &mut c.tracker,
                        &c.scope,
                        &mut c.tracer,
                        Some(&identities),
                        #[cfg(feature = "h6-reexec-diagnostic")]
                        None,
                        &mut c.stdout,
                        &mut c.stdout_open,
                        &mut c.file
                    )
                    .unwrap(),
                    (0, false)
                );
            }
            4 => {
                let domain = proof.test_events_domain();
                let exit = OriginalRootExit::test_reaped(domain.clone());
                let mut tail = crate::events::OwnedRootTail::new(
                    exit,
                    Instant::now() + Duration::from_secs(1),
                );
                let mut drain =
                    EventDrain::over_domain(crate::events::root_fence_tests::source([ev]), domain);
                let mut write_error = None;
                drain.begin_root_tail(&mut tail).unwrap();
                drain
                    .poll_root_tail(&mut tail, 2, |ev| {
                        reduce_trace_event_with_identities(
                            key.domain,
                            (
                                &mut c.remaining,
                                &mut c.state,
                                &mut c.tracker,
                                &c.scope,
                                &mut c.tracer,
                            ),
                            Some(&identities),
                            #[cfg(feature = "h6-reexec-diagnostic")]
                            None,
                            (&mut c.stdout, &mut c.stdout_open, &mut c.file),
                            &mut write_error,
                            ev,
                        )
                    })
                    .unwrap();
                assert!(write_error.is_none());
                tail.complete().unwrap();
            }
            _ => unreachable!(),
        }
        assert_eq!(c.tracer.raw_calls(), 1, "route {route}");
        assert_eq!(c.state.sessions().opened, 1, "route {route}");
        assert_eq!(
            c.state.semantic_evidence().semantic_history_drops,
            0,
            "route {route}"
        );
        c.assert_named(1);
    }
}

#[test]
fn trace_identity_closed_older_foreign_history_stays_unknown() {
    assert_rejected_history(fixture(), 20);
}

#[test]
fn cgroup_trace_bracket_closed_older_foreign_history_stays_unknown() {
    assert_rejected_history(cgroup_store_fixture(), 115);
}

// Catches receipt admission reopening closed history or accepting an older
// exec after that image was already rejected by the real reducer.
#[test]
fn cgroup_trace_bracket_receipt_cannot_repair_prior_history_rejection() {
    for closed in [false, true] {
        let (proof, receipt) = driver::cgroup_verified_fixture();
        let key = receipt.key();
        let mut identities = TraceIdentityStore::new(proof.clone());
        let mut c = Consumer::new(&proof);
        let first = if closed {
            key
        } else {
            semantics::ProcessKey { exec_id: 1, ..key }
        };
        c.feed(
            proof.test_events_domain(),
            [event(first, 115, 7)],
            &identities,
            None,
        );
        if closed {
            apply_confirmed_retirement(&mut c.tracker, &mut c.state, key);
        }
        c.feed(
            proof.test_events_domain(),
            [event(key, 116, 8)],
            &identities,
            None,
        );
        assert_eq!(c.state.semantic_evidence().semantic_history_drops, 1);
        let rejected = c.stdout.clone();
        identities.admit(receipt).unwrap();
        assert_eq!(identities.lookup(key, 117).path(), Some("/owned/fixture"));
        c.feed(
            proof.test_events_domain(),
            [event(key, 117, 9)],
            &identities,
            None,
        );
        assert!(c.stdout.starts_with(&rejected));
        assert_eq!(c.stdout, *c.file.as_ref().unwrap());
        assert_eq!(c.state.semantic_evidence().semantic_history_drops, 2);
        assert_eq!((c.tracer.raw_calls(), c.state.sessions().opened), (3, 1));
        assert_eq!(c.lines().len(), 3);
        assert!(
            c.lines()
                .iter()
                .all(|line| line.contains("Unknown executable"))
        );
    }
}

fn assert_rejected_history(
    (proof, key, identities): (ProofSession, semantics::ProcessKey, TraceIdentityStore),
    ts: u64,
) {
    for case in 0..4 {
        let mut c = Consumer::new(&proof);
        c.feed(
            proof.test_events_domain(),
            [event(key, ts, 7)],
            &identities,
            None,
        );
        c.assert_named(1);
        let mut ev = event(key, ts + 2, 8);
        let mut domain = proof.test_events_domain();
        match case {
            0 => apply_confirmed_retirement(&mut c.tracker, &mut c.state, key),
            1 => {
                let mut newer = ev;
                newer.image.exec_id += 1;
                c.feed(domain.clone(), [newer], &identities, None);
            }
            2 => domain = EventsDomain::test_standin(key.domain + 1),
            3 => ev.image.task_cookie = 0,
            _ => unreachable!(),
        }
        c.feed(domain, [ev], &identities, None);
        assert!(
            c.lines().last().unwrap().contains("Unknown executable"),
            "case {case}"
        );
        assert_eq!(
            c.state.semantic_evidence().semantic_history_drops,
            1,
            "case {case}"
        );
        assert_eq!(
            identities.lookup(key, ts + 2).path(),
            Some("/owned/fixture"),
            "store alone never authorizes history"
        );
    }
}

#[test]
fn trace_identity_verified_exit_preserves_admissible_delayed_name() {
    let (proof, receipt) = driver::verified_exited_fixture();
    let key = receipt.key();
    let mut identities = TraceIdentityStore::new(proof.clone());
    identities.admit(receipt).unwrap();
    let mut c = Consumer::new(&proof);
    c.feed(
        proof.test_events_domain(),
        [event(key, 22, 7)],
        &identities,
        None,
    );
    assert_eq!(c.state.semantic_evidence().semantic_history_drops, 0);
    assert_eq!(c.tracer.raw_calls(), 1);
    c.assert_named(1);
}

struct BrokenWriter(std::io::ErrorKind);
impl Write for BrokenWriter {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::from(self.0))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn trace_identity_output_failure_and_limit_preserve_counts() {
    assert_output_failure_and_limit(fixture(), 20);
}

#[test]
fn cgroup_trace_bracket_output_failure_and_limit_preserve_counts() {
    assert_output_failure_and_limit(cgroup_store_fixture(), 115);
}

fn assert_output_failure_and_limit(
    (proof, key, identities): (ProofSession, semantics::ProcessKey, TraceIdentityStore),
    ts: u64,
) {
    let records = || (7..10).map(|s| event(key, ts + s, s));
    let mut c = Consumer::new(&proof);
    c.remaining = Some(1);
    c.feed(proof.test_events_domain(), records(), &identities, None);
    assert_eq!(c.remaining, Some(0));
    assert_eq!((c.tracer.raw_calls(), c.state.sessions().opened), (3, 3));
    c.assert_named(1);

    let mut c = Consumer::new(&proof);
    let mut drain = EventDrain::over_domain(
        ScriptedRecords::events(records(), usize::MAX),
        proof.test_events_domain(),
    );
    drain_trace_events_from_with_identities(
        &mut drain,
        (
            &mut c.remaining,
            &mut c.state,
            &mut c.tracker,
            &c.scope,
            &mut c.tracer,
        ),
        Some(&identities),
        #[cfg(feature = "h6-reexec-diagnostic")]
        None,
        (
            &mut BrokenWriter(io::ErrorKind::BrokenPipe),
            &mut c.stdout_open,
            &mut c.file,
        ),
        None,
    )
    .unwrap();
    assert!(!c.stdout_open);
    assert_eq!((c.tracer.raw_calls(), c.state.sessions().opened), (3, 3));
    assert_eq!(
        std::str::from_utf8(c.file.as_ref().unwrap())
            .unwrap()
            .lines()
            .count(),
        3
    );

    let mut c = Consumer::new(&proof);
    let mut drain = EventDrain::over_domain(
        ScriptedRecords::events(records(), usize::MAX),
        proof.test_events_domain(),
    );
    let error = drain_trace_events_from_with_identities(
        &mut drain,
        (
            &mut c.remaining,
            &mut c.state,
            &mut c.tracker,
            &c.scope,
            &mut c.tracer,
        ),
        Some(&identities),
        #[cfg(feature = "h6-reexec-diagnostic")]
        None,
        (
            &mut c.stdout,
            &mut c.stdout_open,
            &mut Some(BrokenWriter(io::ErrorKind::Other)),
        ),
        None,
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("trace output"));
    assert_eq!((c.tracer.raw_calls(), c.state.sessions().opened), (3, 3));
    assert_eq!(drain.source().remaining(), 0);
}
