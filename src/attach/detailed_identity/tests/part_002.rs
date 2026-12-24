impl SampleSource for InterruptSample<'_> {
    fn exited(&mut self) -> Result<bool, TraceProofUnknown> {
        self.inner.exited()
    }
    fn stat(&mut self) -> Result<ExeStat, TraceProofUnknown> {
        self.inner.stat()
    }
    fn link(&mut self, buf: &mut [u8; IMAGE_PATH_CAP + 1]) -> Result<usize, TraceProofUnknown> {
        self.links += 1;
        if self.links == 1 {
            match self.interrupt {
                1 => self.inner.proof.lifecycle(
                    self.inner.view.pid(),
                    self.inner.proof.test_time(),
                    true,
                ),
                2 => self.inner.proof.test_set_time(5_000_009),
                3 => self.inner.proof.test_discovery_tap().observe_failure(),
                _ => {}
            }
        }
        self.inner.link(buf)
    }
    fn birth(
        &mut self,
        proof: &ProofSession,
        work: &mut TraceWorkTicket,
    ) -> Result<u64, TraceWorkError> {
        self.inner.birth(proof, work)
    }
    fn namespace(&mut self) -> Result<crate::process::MountNamespaceId, TraceProofUnknown> {
        self.inner.namespace()
    }
}
fn sample_fixture() -> (ProofSession, crate::process::ProcessView, TraceWorkTicket) {
    let proof = ProofSession::test_session();
    proof.test_health(Ok(0), 7, 8).unwrap();
    proof.test_set_time(8);
    let view = crate::process::ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let work = TraceWorkTicket::test_new(proof.clone(), 8, 5_000_008);
    (proof, view, work)
}
#[test]
fn detailed_proof_physical_sample_uses_borrowed_original_view() {
    let (proof, view, mut work) = sample_fixture();
    let seed = proof
        .sample_from(&view, &mut work, &mut OsSample { view: &view })
        .unwrap();
    let expected = std::fs::read_link(format!("/proc/{}/exe", view.pid())).unwrap();
    assert_eq!(
        seed.identity.path.as_deref(),
        Some(expected.to_str().unwrap())
    );
    assert!(seed.identity.ino > 0);
    assert_eq!(
        proof.usage(),
        (1, seed.identity.path.as_ref().unwrap().len())
    );
    drop(seed);
    assert_eq!(proof.usage(), (0, 0));
}
#[test]
fn detailed_proof_exec_observed_inside_sample_refuses() {
    let (proof, view, mut work) = sample_fixture();
    let mut source = InterruptSample {
        inner: FixtureSample {
            view: &view,
            proof: &proof,
            link: b"/owned/fixture",
            after_first_link: None,
        },
        interrupt: 1,
        links: 0,
    };
    assert!(matches!(
        proof.sample_from(&view, &mut work, &mut source),
        Err(TraceWorkError::Unknown(TraceProofUnknown::ExecChanged))
    ));
    assert_eq!(proof.usage(), (0, 0));
}
#[test]
fn detailed_proof_partial_sample_drops_scratch_and_stops_reads() {
    for interrupt in [2, 3] {
        let (proof, view, mut work) = sample_fixture();
        let mut source = InterruptSample {
            inner: FixtureSample {
                view: &view,
                proof: &proof,
                link: b"/owned/fixture",
                after_first_link: None,
            },
            interrupt,
            links: 0,
        };
        assert!(proof.sample_from(&view, &mut work, &mut source).is_err());
        if interrupt == 2 {
            assert_eq!(source.links, 1, "no second read starts after deadline");
        }
        assert_eq!(proof.usage(), (0, 0));
        assert!(proof.ledger().unwrap().pending.is_empty());
    }
}
#[test]
fn detailed_proof_bounded_link_and_utf8_conversion_rollback() {
    for (bytes, valid) in [
        (vec![b'x'; 4096], true),
        (vec![b'x'; 4097], false),
        (vec![0xff; 1366], false),
        (vec![0xff; 1365], true),
    ] {
        let (proof, view, mut work) = sample_fixture();
        let result = proof.sample_from(
            &view,
            &mut work,
            &mut FixtureSample {
                view: &view,
                proof: &proof,
                link: &bytes,
                after_first_link: None,
            },
        );
        assert_eq!(result.is_ok(), valid);
        if let Ok(seed) = result {
            let path = seed.identity.path.as_ref().unwrap();
            assert!(path.len() <= 4096);
            assert_eq!(
                path.capacity(),
                seed.entry.bytes,
                "retained allocation fits its byte reservation"
            );
            drop(seed);
        }
        assert_eq!(proof.usage(), (0, 0));
    }
    let (proof, view, mut work) = sample_fixture();
    let held = proof.reserve(PATH_CAP - SAMPLE_WORK_BYTES + 1).unwrap();
    let mut source = InterruptSample {
        inner: FixtureSample {
            view: &view,
            proof: &proof,
            link: b"/owned/fixture",
            after_first_link: None,
        },
        interrupt: 0,
        links: 0,
    };
    assert!(matches!(
        proof.sample_from(&view, &mut work, &mut source),
        Err(TraceWorkError::Unknown(TraceProofUnknown::Budget))
    ));
    assert_eq!(source.links, 0);
    drop(held);
    assert_eq!(proof.usage(), (0, 0));
}
#[test]
fn detailed_proof_sample_before_coverage_and_loss_rebaseline() {
    let (_, view, _) = sample_fixture();
    let proof = ProofSession::new(
        EventsDomain::test_standin(7),
        DiscoveryDomain::test_standin(8),
        TraceCoverage {
            scope: CoveredScope::System,
            started_ns: 100,
        },
        true,
    );
    proof.test_health(Ok(0), 7, 8).unwrap();
    proof.test_set_time(8);
    let mut work = TraceWorkTicket::test_new(proof.clone(), 8, 5_000_008);
    assert!(proof.test_sample_view(&view, &mut work).is_err());
    assert_eq!(proof.usage(), (0, 0));
    proof.test_set_time(120);
    let mut work = TraceWorkTicket::test_new(proof.clone(), 120, 5_000_120);
    proof.test_refresh_read(&mut work, Ok(1)).unwrap();
    let seed = proof.test_sample_view(&view, &mut work).unwrap();
    assert_eq!(proof.test_problem(seed.id()), None);
    drop(seed);
    assert_eq!(proof.usage(), (0, 0));
}

#[test]
fn detailed_proof_baseline_completion_precedes_all_sample_reads() {
    for baseline_end in [9, 100] {
        let (proof, view, mut work) = sample_fixture();
        proof.test_health(Ok(0), 7, baseline_end).unwrap();
        let mut source = InterruptSample {
            inner: FixtureSample {
                view: &view,
                proof: &proof,
                link: b"/owned/fixture",
                after_first_link: None,
            },
            interrupt: 0,
            links: 0,
        };
        assert!(matches!(
            proof.sample_from(&view, &mut work, &mut source),
            Err(TraceWorkError::Unknown(TraceProofUnknown::ProofPending))
        ));
        assert_eq!(
            source.links, 0,
            "equal/future baseline completion refuses before proc reads"
        );
        assert_eq!(proof.usage(), (0, 0));
    }
}

#[test]
fn detailed_first_entry_seeds_identity_and_reserves_exactly_once() {
    // 6.05 step 1(a): the first instrumented call seeds identity and
    // reserves exactly one entry through ProofSession::reserve. The BPF
    // half (identity via p11_link_current_identity on call entry) is
    // pinned by the entry-object shape tests; this pins the userspace
    // reservation half at the real sample_from seam: one seed, one
    // charge, registration visible in the ledger.
    let (proof, view, mut work) = sample_fixture();
    let mut source = FixtureSample {
        view: &view,
        proof: &proof,
        link: b"/owned/fixture",
        after_first_link: None,
    };
    let seed = proof
        .sample_from(&view, &mut work, &mut source)
        .expect("first entry seeds identity");
    assert_eq!(seed.identity.path.as_deref(), Some("/owned/fixture"));
    assert_eq!(seed.identity.ino, 2);
    assert_eq!(proof.usage(), (1, "/owned/fixture".len()));
    let ledger = proof.ledger().unwrap();
    assert_eq!(ledger.pids.get(&view.pid()), Some(&seed.id()));
    assert!(ledger.pending.contains_key(&seed.id()));
    drop(ledger);
    drop(seed);
    assert_eq!(proof.usage(), (0, 0));
}

#[test]
fn detailed_second_first_entry_for_same_pid_keeps_no_charge() {
    // 6.05 step 1(a) refusal twin: a second first-entry for an already
    // seeded pid refuses ProofPending and keeps no reservation charge;
    // the refusal is not sticky once the first seed drops.
    let (proof, view, mut work) = sample_fixture();
    let mut source = FixtureSample {
        view: &view,
        proof: &proof,
        link: b"/owned/fixture",
        after_first_link: None,
    };
    let seed = proof
        .sample_from(&view, &mut work, &mut source)
        .expect("first entry seeds identity");
    assert_eq!(proof.usage(), (1, "/owned/fixture".len()));
    let mut retry = TraceWorkTicket::test_new(
        proof.clone(),
        proof.test_time(),
        proof.test_time() + 5_000_000,
    );
    let mut dup = FixtureSample {
        view: &view,
        proof: &proof,
        link: b"/owned/fixture",
        after_first_link: None,
    };
    assert!(matches!(
        proof.sample_from(&view, &mut retry, &mut dup),
        Err(TraceWorkError::Unknown(TraceProofUnknown::ProofPending))
    ));
    assert_eq!(
        proof.usage(),
        (1, "/owned/fixture".len()),
        "duplicate first-entry keeps no charge"
    );
    assert_eq!(proof.ledger().unwrap().pending.len(), 1);
    drop(seed);
    assert_eq!(proof.usage(), (0, 0));
    let mut reseed = TraceWorkTicket::test_new(
        proof.clone(),
        proof.test_time(),
        proof.test_time() + 5_000_000,
    );
    let mut fresh = FixtureSample {
        view: &view,
        proof: &proof,
        link: b"/owned/fixture",
        after_first_link: None,
    };
    let seed = proof
        .sample_from(&view, &mut reseed, &mut fresh)
        .expect("re-seed after drop succeeds");
    assert_eq!(proof.usage(), (1, "/owned/fixture".len()));
    drop(seed);
}

/// 6.05 step 2 sample source with a reused PID: the same PID number
/// reports a different start time than the retained view.
struct ReusedPidSample<'a> {
    inner: FixtureSample<'a>,
}
impl SampleSource for ReusedPidSample<'_> {
    fn exited(&mut self) -> Result<bool, TraceProofUnknown> {
        self.inner.exited()
    }
    fn stat(&mut self) -> Result<ExeStat, TraceProofUnknown> {
        self.inner.stat()
    }
    fn link(&mut self, buf: &mut [u8; IMAGE_PATH_CAP + 1]) -> Result<usize, TraceProofUnknown> {
        self.inner.link(buf)
    }
    fn birth(
        &mut self,
        proof: &ProofSession,
        work: &mut TraceWorkTicket,
    ) -> Result<u64, TraceWorkError> {
        // A PID reuse: the PID number survived but the process did not.
        // Consistently different on every read (not flapping).
        Ok(self.inner.birth(proof, work)?.wrapping_add(1))
    }
    fn namespace(&mut self) -> Result<crate::process::MountNamespaceId, TraceProofUnknown> {
        self.inner.namespace()
    }
}

#[test]
fn detailed_pid_reuse_refuses_and_keeps_no_charge() {
    // 6.05 step 2 mint gate (PID reuse): a first-entry sample whose
    // start time differs from the retained view refuses TargetGone and
    // keeps no reservation charge; the refusal is not sticky once a
    // correctly bound sample arrives.
    let (proof, view, mut work) = sample_fixture();
    let mut reused = ReusedPidSample {
        inner: FixtureSample {
            view: &view,
            proof: &proof,
            link: b"/owned/fixture",
            after_first_link: None,
        },
    };
    assert!(matches!(
        proof.sample_from(&view, &mut work, &mut reused),
        Err(TraceWorkError::Unknown(TraceProofUnknown::TargetGone))
    ));
    assert_eq!(proof.usage(), (0, 0), "reused PID keeps no charge");
    assert!(proof.ledger().unwrap().pending.is_empty());
    assert!(!proof.ledger().unwrap().pids.contains_key(&view.pid()));
    let mut reseed = TraceWorkTicket::test_new(
        proof.clone(),
        proof.test_time(),
        proof.test_time() + 5_000_000,
    );
    let mut fresh = FixtureSample {
        view: &view,
        proof: &proof,
        link: b"/owned/fixture",
        after_first_link: None,
    };
    let seed = proof
        .sample_from(&view, &mut reseed, &mut fresh)
        .expect("correctly bound re-sample succeeds after reuse refusal");
    assert_eq!(proof.usage(), (1, "/owned/fixture".len()));
    drop(seed);
}

/// 6.05 step 2 sample source in a foreign mount namespace: every
/// other read matches the retained view.
struct ForeignNamespaceSample<'a> {
    inner: FixtureSample<'a>,
}
impl SampleSource for ForeignNamespaceSample<'_> {
    fn exited(&mut self) -> Result<bool, TraceProofUnknown> {
        self.inner.exited()
    }
    fn stat(&mut self) -> Result<ExeStat, TraceProofUnknown> {
        self.inner.stat()
    }
    fn link(&mut self, buf: &mut [u8; IMAGE_PATH_CAP + 1]) -> Result<usize, TraceProofUnknown> {
        self.inner.link(buf)
    }
    fn birth(
        &mut self,
        proof: &ProofSession,
        work: &mut TraceWorkTicket,
    ) -> Result<u64, TraceWorkError> {
        self.inner.birth(proof, work)
    }
    fn namespace(&mut self) -> Result<crate::process::MountNamespaceId, TraceProofUnknown> {
        // Consistently foreign on every read (not flapping).
        let current = self.inner.namespace()?;
        Ok(crate::process::MountNamespaceId {
            device: current.device.wrapping_add(1),
            inode: current.inode.wrapping_add(1),
        })
    }
}

#[test]
fn detailed_foreign_namespace_refuses_and_keeps_no_charge() {
    // 6.05 step 2 mint gate (foreign query): a first-entry sample from
    // another mount namespace refuses NamespaceMismatch and keeps no
    // reservation charge; the refusal is not sticky.
    let (proof, view, mut work) = sample_fixture();
    let mut foreign = ForeignNamespaceSample {
        inner: FixtureSample {
            view: &view,
            proof: &proof,
            link: b"/owned/fixture",
            after_first_link: None,
        },
    };
    assert!(matches!(
        proof.sample_from(&view, &mut work, &mut foreign),
        Err(TraceWorkError::Unknown(
            TraceProofUnknown::NamespaceMismatch
        ))
    ));
    assert_eq!(proof.usage(), (0, 0), "foreign namespace keeps no charge");
    assert!(proof.ledger().unwrap().pending.is_empty());
    assert!(!proof.ledger().unwrap().pids.contains_key(&view.pid()));
    let mut reseed = TraceWorkTicket::test_new(
        proof.clone(),
        proof.test_time(),
        proof.test_time() + 5_000_000,
    );
    let mut fresh = FixtureSample {
        view: &view,
        proof: &proof,
        link: b"/owned/fixture",
        after_first_link: None,
    };
    let seed = proof
        .sample_from(&view, &mut reseed, &mut fresh)
        .expect("correctly bound re-sample succeeds after foreign refusal");
    assert_eq!(proof.usage(), (1, "/owned/fixture".len()));
    drop(seed);
}
