    use super::*;
    use crate::attach::detailed_identity::{
        CgroupCandidate, ProofSession, TraceIo, TraceProofUnknown, TraceSeed, TraceWorkError,
        TraceWorkTicket, VerifiedTraceSeed,
    };
    use crate::events::{DiscoveryDrain, EventDrain, ScriptedRecords};
    use p11scope_ebpf_common::{Event, ImageIdentity};
    use std::cell::RefCell;
    use std::ops::ControlFlow;

    pub(crate) struct Io {
        pub(crate) proof: ProofSession,
        link: Vec<u8>,
        pub(crate) cookie: Cell<Option<u64>>,
        cookie_by_pid: RefCell<BTreeMap<u32, u64>>,
        loss: Cell<Result<u64, TraceProofUnknown>>,
        pub(crate) cookie_reads: Cell<usize>,
        pub(crate) health_reads: Cell<usize>,
        pub(crate) samples: Cell<usize>,
        sample_os: bool,
        expire_on_sample: Cell<Option<usize>>,
        slow_sample: Cell<Option<ProcessViewId>>,
        slow_cookie_pid: Cell<Option<u32>>,
        expire_health: Cell<bool>,
    }
    impl TraceIo for Io {
        fn proof(&self) -> Option<&ProofSession> {
            Some(&self.proof)
        }
        fn cookie(
            &self,
            pin: &crate::process::PidPin,
            work: &mut TraceWorkTicket,
        ) -> Result<u64, TraceWorkError> {
            self.cookie_reads.set(self.cookie_reads.get() + 1);
            if self.slow_cookie_pid.get() == Some(pin.pid()) {
                self.proof
                    .test_cookie_read_after(pin, work, self.cookie.get(), || {
                        self.proof.test_set_time(self.proof.test_time() + 5_000_000);
                    })
            } else {
                self.proof.test_cookie_read(pin, work, self.cookie.get())
            }
        }
        fn refresh_health(&self, work: &mut TraceWorkTicket) -> Result<(), TraceWorkError> {
            self.health_reads.set(self.health_reads.get() + 1);
            if self.expire_health.get() {
                self.proof
                    .test_refresh_read_after(work, self.loss.get(), || {
                        self.proof.test_set_time(self.proof.test_time() + 5_000_000);
                    })
            } else {
                self.proof.test_refresh_read(work, self.loss.get())
            }
        }
        fn sample(
            &self,
            view: &ProcessView,
            work: &mut TraceWorkTicket,
        ) -> Result<TraceSeed, TraceWorkError> {
            let n = self.samples.get() + 1;
            self.samples.set(n);
            let result = if self.sample_os {
                self.proof.test_sample_os_view(view, work)
            } else if self.slow_sample.get() == Some(view.id()) {
                self.proof.test_sample_view_after_link(view, work, &mut || {
                    self.proof.test_set_time(self.proof.test_time() + 5_000_000);
                })
            } else {
                self.proof
                    .test_sample_view_with_link(view, work, &self.link)
            };
            if self.expire_on_sample.get() == Some(n) {
                self.proof.test_set_time(self.proof.test_time() + 5_000_000);
            }
            result
        }
        fn sample_cgroup(
            &self,
            candidate: &mut CgroupCandidate,
            view: &ProcessView,
            work: &mut TraceWorkTicket,
        ) -> Result<(), TraceWorkError> {
            let starts = self
                .proof
                .test_cgroup_snapshot(candidate.id())
                .unwrap()
                .starts;
            let mut after = || self.proof.test_set_time(self.proof.test_time() + 5_000_000);
            let result = self.proof.test_sample_cgroup(
                candidate,
                view,
                work,
                (
                    &self.link,
                    (self.slow_sample.get() == Some(view.id())).then_some(&mut after),
                ),
                || {
                    self.cookie_reads.set(self.cookie_reads.get() + 1);
                    Ok(self
                        .cookie_by_pid
                        .borrow()
                        .get(&view.pid())
                        .copied()
                        .or(self.cookie.get()))
                },
                |work| self.refresh_health(work),
            );
            let after = self
                .proof
                .test_cgroup_snapshot(candidate.id())
                .unwrap()
                .starts;
            self.samples
                .set(self.samples.get() + usize::from(after - starts));
            result
        }
        fn confirm_cgroup(
            &self,
            candidate: &mut CgroupCandidate,
            view: &ProcessView,
            work: &mut TraceWorkTicket,
        ) -> Result<(), TraceWorkError> {
            self.proof.test_confirm_cgroup(candidate, view, work, || {
                self.cookie_reads.set(self.cookie_reads.get() + 1);
                if self.slow_cookie_pid.get() == Some(view.pid()) {
                    self.proof.test_set_time(self.proof.test_time() + 5_000_000);
                }
                Ok(self
                    .cookie_by_pid
                    .borrow()
                    .get(&view.pid())
                    .copied()
                    .or(self.cookie.get()))
            })
        }
    }
    pub(crate) fn fixture() -> (Engine, Io) {
        let mut engine = Engine::empty();
        engine.inputs.scope = Scope::System;
        engine.frame.frame_work_budget_ns = 100_000_000;
        engine
            .view_table.views
            .push(ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap());
        let proof = ProofSession::test_session();
        proof.test_set_time(6);
        (
            engine,
            Io {
                proof,
                link: b"/owned/fixture".to_vec(),
                cookie: Cell::new(None),
                cookie_by_pid: RefCell::new(BTreeMap::new()),
                loss: Cell::new(Ok(0)),
                cookie_reads: Cell::new(0),
                health_reads: Cell::new(0),
                samples: Cell::new(0),
                sample_os: false,
                expire_on_sample: Cell::new(None),
                slow_sample: Cell::new(None),
                slow_cookie_pid: Cell::new(None),
                expire_health: Cell::new(false),
            },
        )
    }
    pub(crate) fn service(engine: &mut Engine, io: &mut Io) -> Vec<VerifiedTraceSeed> {
        let mut accepted = Vec::new();
        engine
            .with_trace_frame(io, |engine, io, work| {
                engine.service_trace_images(io, work, |seed| accepted.push(seed));
                Ok(())
            })
            .unwrap();
        accepted
    }
    pub(crate) fn os_pid_fixture(pid: u32) -> (Engine, Io, crate::process::ViewAdmission) {
        let (mut engine, mut io) = fixture();
        engine.inputs.scope = Scope::Pid(pid);
        engine.view_table.views.clear();
        engine
            .view_table.views
            .push(ProcessView::open(ProcessViewId::for_test(0), pid).unwrap());
        io.proof = ProofSession::test_scope(&engine.inputs.scope, true);
        io.proof.test_set_time(6);
        io.sample_os = true;
        let admission = engine.view_table.views[0].view_admission();
        (engine, io, admission)
    }
    pub(crate) fn retains_view(engine: &Engine, admission: &crate::process::ViewAdmission) -> bool {
        engine
            .view_table.views
            .first()
            .is_some_and(|view| admission.same_allocation(&view.view_admission()))
    }
    pub(crate) fn seed(engine: &mut Engine, io: &mut Io) {
        assert!(service(engine, io).is_empty());
        assert_eq!(
            engine.trace.trace_seeds.len(),
            1,
            "production service must preseed an original admitted view"
        );
        assert_eq!(
            io.cookie_reads.get(),
            0,
            "no first CALL cookie is required at sampling"
        );
    }
    pub(crate) fn calls(io: &Io, ts: u64, cookie: u64, exec: u64) -> usize {
        calls_pid(io, std::process::id(), ts, cookie, exec)
    }
    fn calls_pid(io: &Io, pid: u32, ts: u64, cookie: u64, exec: u64) -> usize {
        io.proof
            .test_set_time(io.proof.test_time().max(ts.max(20)) + 1);
        let event = Event {
            pid_tgid: u64::from(pid) << 32,
            ts_ns: ts,
            image: ImageIdentity {
                task_cookie: cookie,
                exec_id: exec,
            },
            ..Event::default()
        };
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::events([event], 1),
            io.proof.test_events_domain(),
        );
        drain.attach_trace_tap(io.proof.test_events_tap()).unwrap();
        let mut count = 0;
        drain.poll(Some(2), |_| {
            count += 1;
            ControlFlow::Continue(())
        });
        count
    }
    pub(crate) fn empty(io: &Io) {
        io.proof.test_set_time(io.proof.test_time().max(40));
        let mut drain = DiscoveryDrain::over_domain(
            ScriptedRecords::records([], 0),
            io.proof.test_discovery_domain(),
        );
        drain
            .attach_trace_tap(io.proof.test_discovery_tap())
            .unwrap();
        assert!(drain.dequeue().is_none());
    }
    fn exec(io: &Io, ts: u64, old_tid: u32) {
        exec_pid(io, std::process::id(), ts, old_tid);
    }
    pub(crate) fn exec_pid(io: &Io, pid: u32, ts: u64, old_tid: u32) {
        let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
        // sched_process_exec exposes the post-de_thread leader IDs. The old
        // caller TID distinguishes task replacement in the private finite class.
        record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
        record.case_id =
            p11scope_ebpf_common::classify_exec_task(u64::from(old_tid), record.pid_tgid, 0);
        record.hook_ts_ns = ts;
        record.kind = DISCOVERY_KIND_EXEC;
        assert!(p11scope_ebpf_common::valid_discovery_record(&record));
        let bytes = unsafe {
            std::slice::from_raw_parts(
                (&record as *const DiscoveryRecord).cast::<u8>(),
                std::mem::size_of::<DiscoveryRecord>(),
            )
        }
        .to_vec();
        let mut drain = DiscoveryDrain::over_domain(
            ScriptedRecords::records([bytes], 1),
            io.proof.test_discovery_domain(),
        );
        drain
            .attach_trace_tap(io.proof.test_discovery_tap())
            .unwrap();
        assert!(drain.dequeue().is_some());
    }
    fn verify(engine: &mut Engine, io: &mut Io) -> Vec<VerifiedTraceSeed> {
        assert_eq!(calls(io, 20, 11, 0), 1);
        io.cookie.set(Some(11));
        assert!(
            service(engine, io).is_empty(),
            "later health alone cannot replace complete lifecycle drain"
        );
        empty(io);
        service(engine, io)
    }
    pub(crate) fn verified_fixture() -> (ProofSession, VerifiedTraceSeed) {
        verified_fixture_with_link(b"/owned/fixture")
    }
    pub(crate) fn verified_fixture_with_link(link: &[u8]) -> (ProofSession, VerifiedTraceSeed) {
        let (mut engine, mut io) = fixture();
        io.link = link.to_vec();
        seed(&mut engine, &mut io);
        let mut accepted = verify(&mut engine, &mut io);
        assert_eq!(accepted.len(), 1);
        engine.view_table.views.clear();
        assert!(service(&mut engine, &mut io).is_empty());
        (io.proof.clone(), accepted.pop().unwrap())
    }
    pub(crate) fn exhaust_consumer_frame(engine: &mut Engine, io: &mut Io) {
        engine
            .with_trace_frame(io, |engine, io, work| {
                assert!(work.state.is_some(), "the actual frame must own a ticket");
                for _ in 0..100 {
                    engine.service_trace_images(io, work, |_| panic!("no CALL witness yet"));
                }
                while work.external_read(&io.proof).is_ok() {}
                let state = work.state.as_ref().unwrap().lock().unwrap();
                assert_eq!((state.visits, state.reads), (0, 0));
                assert!(state.health_attempted);
                Ok(())
            })
            .unwrap();
    }
    pub(crate) fn verified_exited_fixture() -> (ProofSession, VerifiedTraceSeed) {
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let mut child = Child(
            std::process::Command::new("/bin/sleep")
                .arg("600")
                .die_with_parent()
                .spawn()
                .unwrap(),
        );
        let (mut engine, mut io) = fixture();
        engine.view_table.views.clear();
        engine
            .view_table.views
            .push(ProcessView::open(ProcessViewId::for_test(0), child.0.id()).unwrap());
        seed(&mut engine, &mut io);
        assert_eq!(calls_pid(&io, child.0.id(), 20, 11, 0), 1);
        io.cookie.set(Some(11));
        assert!(service(&mut engine, &mut io).is_empty());
        empty(&io);
        let mut accepted = service(&mut engine, &mut io);
        assert_eq!(accepted.len(), 1);
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        engine.view_table.views.clear();
        assert!(service(&mut engine, &mut io).is_empty());
        (io.proof.clone(), accepted.pop().unwrap())
    }
    pub(crate) fn verified_duplicate_fixture()
    -> (ProofSession, VerifiedTraceSeed, VerifiedTraceSeed) {
        let (mut engine, mut io) = fixture();
        seed(&mut engine, &mut io);
        let mut accepted = verify(&mut engine, &mut io);
        assert_eq!(accepted.len(), 1);
        let first = accepted.pop().unwrap();
        if engine.trace.trace_seeds.is_empty() {
            assert!(service(&mut engine, &mut io).is_empty());
        }
        assert_eq!(engine.trace.trace_seeds.len(), 1);
        assert_eq!(calls(&io, io.proof.test_time() + 1, 11, 0), 1);
        assert!(service(&mut engine, &mut io).is_empty());
        empty(&io);
        let mut accepted = service(&mut engine, &mut io);
        assert_eq!(accepted.len(), 1);
        engine.view_table.views.clear();
        assert!(service(&mut engine, &mut io).is_empty());
        (io.proof.clone(), first, accepted.pop().unwrap())
    }
    pub(crate) fn verified_conflicting_fixture()
    -> (ProofSession, VerifiedTraceSeed, VerifiedTraceSeed) {
        let (mut engine, mut io) = fixture();
        seed(&mut engine, &mut io);
        let mut accepted = verify(&mut engine, &mut io);
        assert_eq!(accepted.len(), 1);
        let first = accepted.pop().unwrap();
        // Cancel any automatic prior-link candidate before sampling the renamed
        // link. The same original admitted ProcessView/pidfd remains in custody.
        for id in engine.trace.trace_seeds.keys().copied().collect::<Vec<_>>() {
            engine.drop_trace_seed(id);
        }
        io.link = b"/renamed/fixture".to_vec();
        assert!(service(&mut engine, &mut io).is_empty());
        assert_eq!(engine.trace.trace_seeds.len(), 1);
        assert_eq!(calls(&io, io.proof.test_time() + 1, 11, 0), 1);
        assert!(service(&mut engine, &mut io).is_empty());
        empty(&io);
        let mut accepted = service(&mut engine, &mut io);
        assert_eq!(accepted.len(), 1);
        engine.view_table.views.clear();
        assert!(service(&mut engine, &mut io).is_empty());
        (io.proof.clone(), first, accepted.pop().unwrap())
    }
    #[test]
    fn detailed_proof_seed_precedes_first_cookie() {
        let (mut engine, mut io) = fixture();
        seed(&mut engine, &mut io);
        let accepted = verify(&mut engine, &mut io);
        assert_eq!(accepted.len(), 1);
        assert_eq!(accepted[0].path(), "/owned/fixture");
        assert_eq!(accepted[0].key().generation, 11);
        assert_eq!(accepted[0].eligible_after_ns(), 10);
    }
    #[test]
    fn detailed_proof_driver_requires_later_health_and_empty_drain() {
        let (mut engine, mut io) = fixture();
        seed(&mut engine, &mut io);
        assert_eq!(calls(&io, 20, 11, 0), 1);
        io.cookie.set(Some(11));
        let mut accepted = Vec::new();
        engine
            .with_trace_frame(&mut io, |engine, io, work| {
                assert!(accepted.is_empty());
                engine.service_trace_images(io, work, |seed| accepted.push(seed));
                assert!(accepted.is_empty());
                Ok(())
            })
            .unwrap();
        assert!(
            io.health_reads.get() >= 2,
            "production service must refresh after confirmation"
        );
        empty(&io);
        accepted.extend(service(&mut engine, &mut io));
        assert_eq!(accepted.len(), 1);
        assert!(!accepted[0].path().is_empty());
        assert_eq!(accepted[0].eligible_after_ns(), 10);
    }
    #[test]
    fn detailed_proof_same_executable_and_nonleader_exec_refuse() {
        for tid in [std::process::id(), std::process::id() + 1] {
            let (mut engine, mut io) = fixture();
            seed(&mut engine, &mut io);
            exec(&io, 9, tid);
            assert!(verify(&mut engine, &mut io).is_empty());
        }
    }
    #[test]
    fn detailed_proof_owned_initial_exec_requires_new_seed() {
        let (_, mut io) = fixture();
        let (mut engine, context) = Engine::retiring_loader_context(std::process::id());
        engine.frame.frame_work_budget_ns = 100_000_000;
        seed(&mut engine, &mut io);
        engine.owned_run.owned_initial_exec = Some(OwnedInitialExec {
            view: ProcessViewId::for_test(0),
            context,
            revalidated: true,
        });
        exec(&io, 9, std::process::id());
        assert!(
            engine.acknowledge_owned_initial_exec(ProcessViewId::for_test(0)),
            "ordinary owned handoff is accepted independently"
        );
        assert!(verify(&mut engine, &mut io).is_empty());
        io.proof.test_set_time(50);
        assert!(service(&mut engine, &mut io).is_empty());
        assert!(
            !engine.trace.trace_seeds.is_empty(),
            "a successor requires a genuinely new sample"
        );
    }
    #[test]
    fn detailed_proof_view_id_reuse_cannot_borrow_successor() {
        let (mut engine, mut io) = fixture();
        seed(&mut engine, &mut io);
        let id = engine.view_table.views[0].id();
        engine.view_table.views[0] = ProcessView::open(id, std::process::id()).unwrap();
        assert!(verify(&mut engine, &mut io).is_empty());
        assert_eq!(
            io.cookie_reads.get(),
            0,
            "compare original allocation before borrowing successor pin"
        );
    }
    #[test]
    fn detailed_proof_view_removal_cancels_pending() {
        let (mut engine, mut io) = fixture();
        seed(&mut engine, &mut io);
        engine.view_table.views.clear();
        service(&mut engine, &mut io);
        assert!(engine.trace.trace_seeds.is_empty());
        assert_eq!(io.proof.usage(), (0, 0));
    }
    #[test]
    fn detailed_proof_terminal_ticket_never_renews() {
        let (mut engine, mut io) = fixture();
        seed(&mut engine, &mut io);
        assert_eq!(calls(&io, 20, 11, 0), 1);
        io.cookie.set(Some(11));
        let mut ticket = engine.begin_trace_terminal_work(std::time::Duration::from_millis(1));
        io.proof.test_set_time(2_000_021);
        let before = (io.cookie_reads.get(), io.health_reads.get());
        engine.service_trace_images(&io, &mut ticket, |_| panic!("expired proof cannot settle"));
        let mut retry = engine.begin_trace_terminal_work(std::time::Duration::from_secs(100));
        engine.service_trace_images(&io, &mut retry, |_| panic!("terminal allowance renewed"));
        assert_eq!(before, (io.cookie_reads.get(), io.health_reads.get()));
        assert_eq!(calls(&io, 30, 11, 0), 1, "ordinary reduction remains live");
    }
    #[test]
    fn detailed_proof_service_deadline_is_shared_and_resumes() {
        let (mut engine, mut io) = fixture();
        seed(&mut engine, &mut io);
        engine
            .with_trace_frame(&mut io, |engine, io, work| {
                let outer = engine
                    .trace.trace_frame_deadline_ns
                    .expect("trace must establish existing frame deadline");
                engine.with_live_frame(|inner| {
                    assert_eq!(inner.frame.frame_deadline_ns, Some(outer));
                    Ok(())
                })?;
                io.proof.test_set_time(6_000_000);
                let before = io.health_reads.get();
                engine.service_trace_images(io, work, |_| panic!("expired ticket"));
                assert_eq!(io.health_reads.get(), before);
                Ok(())
            })
            .unwrap();
        assert_eq!(engine.frame.frame_deadline_ns, None);
    }
    #[test]
    fn detailed_proof_full_pool_skips_unneeded_health_reads() {
        let (mut engine, mut io) = fixture();
        let held: Vec<_> = (0..16384).map(|_| io.proof.reserve(0).unwrap()).collect();
        assert!(service(&mut engine, &mut io).is_empty());
        assert_eq!(io.health_reads.get(), 0);
        drop(held);
        io.proof.test_set_time(6);
        seed(&mut engine, &mut io);
    }
    #[test]
    fn detailed_proof_transferred_labels_share_pending_budget() {
        let (mut engine, mut io) = fixture();
        seed(&mut engine, &mut io);
        let accepted = verify(&mut engine, &mut io);
        assert_eq!(accepted.len(), 1);
        assert!(io.proof.usage().0 >= 1);
        assert!(io.proof.usage().1 >= 14);
        engine.view_table.views.clear();
        service(&mut engine, &mut io);
        assert_eq!(io.proof.usage(), (1, 14));
        drop(accepted);
        assert_eq!(io.proof.usage(), (0, 0));
    }
    #[test]
    fn detailed_proof_busy_head_plateaus() {
        let (mut engine, mut io) = fixture();
        seed(&mut engine, &mut io);
        for _ in 0..16385 {
            assert_eq!(calls(&io, 20, 11, 0), 1);
            io.cookie.set(Some(11));
            assert!(service(&mut engine, &mut io).is_empty());
            assert_eq!(engine.trace.trace_seeds.len(), 1);
            assert_eq!(io.proof.usage(), (1, 14));
        }
    }
    #[test]
    fn detailed_proof_later_health_failure_never_heals_old_candidate() {
        let (mut engine, mut io) = fixture();
        seed(&mut engine, &mut io);
        assert_eq!(calls(&io, 20, 11, 0), 1);
        io.cookie.set(Some(11));
        io.loss.set(Err(TraceProofUnknown::Unreadable));
        assert!(service(&mut engine, &mut io).is_empty());
        io.loss.set(Ok(0));
        empty(&io);
        assert!(
            service(&mut engine, &mut io).is_empty(),
            "a later finite baseline cannot repair old sample"
        );
    }
    #[test]
    fn detailed_proof_namespace_and_cgroup_gap_refuse() {
        for scope in [Scope::System, Scope::Pid(std::process::id() + 1)] {
            let (mut engine, mut io) = fixture();
            let agreeing = !matches!(&scope, Scope::System);
            io.proof = ProofSession::test_scope(&scope, agreeing);
            io.proof.test_set_time(6);
            assert!(service(&mut engine, &mut io).is_empty());
            assert!(engine.trace.trace_seeds.is_empty());
            assert_eq!(io.proof.usage(), (0, 0));
            assert_eq!(
                io.health_reads.get(),
                0,
                "cheap scope/namespace refusal precedes I/O"
            );
        }
        // C1 supersedes only cgroup's zero-entry expectation: registration is
        // charged, unsampled and unpublishable until the later C2 protocol.
        let (mut engine, mut io) = cgroup_fixture();
        assert!(service(&mut engine, &mut io).is_empty());
        assert_eq!(engine.trace.trace_seeds.len(), 1);
        assert_eq!(io.proof.usage(), (1, 0));
        no_cgroup_io(&io);
        let (mut engine, mut io) = fixture();
        seed(&mut engine, &mut io);
        assert_eq!(verify(&mut engine, &mut io).len(), 1);
    }
    #[test]
    fn detailed_proof_missing_zero_and_wrong_cookie_refuse() {
        for cookie in [None, Some(0), Some(12)] {
            let (mut engine, mut io) = fixture();
            seed(&mut engine, &mut io);
            assert_eq!(calls(&io, 20, 11, 0), 1);
            io.cookie.set(cookie);
            assert!(service(&mut engine, &mut io).is_empty());
            empty(&io);
            assert!(service(&mut engine, &mut io).is_empty());
        }
        let (mut engine, mut io) = fixture();
        seed(&mut engine, &mut io);
        assert_eq!(verify(&mut engine, &mut io).len(), 1);
    }

    // ParkedSleep elements own kill+wait on drop, in order; no manual
    // Drop needed. Push guards directly — never release into here.
    struct Children(Vec<ParkedSleep>);
    #[test]
    fn detailed_proof_multiview_expiry_resumes_saved_seeding_phase() {
        let (mut engine, mut io) = fixture();
        let mut children = Children(Vec::new());
        for id in 1..=2 {
            // Custody before readiness: the guard owns the child
            // across the fallible open, then moves into the fixture
            // table (whose ParkedSleep elements own kill+wait on drop).
            let guard =
                ParkedSleep::spawn_unparked(std::process::Command::new("/bin/sleep").arg("600"));
            engine
                .view_table.views
                .push(ProcessView::open(ProcessViewId::for_test(id), guard.pid()).unwrap());
            children.0.push(guard);
        }
        io.expire_on_sample.set(Some(1));
        assert!(service(&mut engine, &mut io).is_empty());
        assert_eq!(io.samples.get(), 1);
        assert_eq!(engine.trace.trace_seeds.len(), 1);
        assert_eq!(engine.trace.trace_view_cursor, 1);
        assert!(
            matches!(engine.trace.trace_phase, TracePhase::Seeding),
            "expiry retains the next phase opportunity"
        );
        assert_eq!(
            calls(&io, 20, 11, 0),
            1,
            "ordinary delivery proceeds after expiry"
        );
        assert!(service(&mut engine, &mut io).is_empty());
        assert_eq!(engine.trace.trace_seeds.len(), 3);
        assert_eq!(io.samples.get(), 3);
        assert_eq!(
            io.health_reads.get(),
            1,
            "a valid baseline survives a scheduler deferral"
        );
    }
    #[test]
    fn detailed_proof_nested_and_duplicate_service_share_counters() {
        let (mut engine, mut io) = fixture();
        let mut leaked = None;
        engine
            .with_trace_frame(&mut io, |engine, io, work| {
                let deadline = engine.frame.frame_deadline_ns;
                let allocation = work.clone();
                engine.with_trace_frame(io, |inner, io, nested| {
                    assert!(nested.same_allocation(&allocation));
                    assert_eq!(inner.frame.frame_deadline_ns, deadline);
                    inner.service_trace_images(io, nested, |_| {});
                    Ok(())
                })?;
                let state = work.state.as_ref().unwrap().clone();
                assert!(state.lock().unwrap().health_attempted);
                for _ in 0..100 {
                    engine.service_trace_images(io, work, |_| {});
                }
                assert_eq!(state.lock().unwrap().visits, 0);
                assert_eq!(io.health_reads.get(), 1);
                while work.external_read(&io.proof).is_ok() {}
                assert_eq!(state.lock().unwrap().reads, 0);
                assert_eq!(work.external_read(&io.proof), Err(TraceWorkError::Deferred));
                leaked = Some(work.clone());
                Ok(())
            })
            .unwrap();
        let before = (
            io.samples.get(),
            io.cookie_reads.get(),
            io.health_reads.get(),
        );
        engine.service_trace_images(&io, &mut leaked.unwrap(), |_| panic!("closed ticket"));
        assert_eq!(
            before,
            (
                io.samples.get(),
                io.cookie_reads.get(),
                io.health_reads.get()
            )
        );
    }
    #[test]
    fn detailed_proof_foreign_ticket_and_cancelled_scope_do_no_io() {
        let (mut engine, mut io) = fixture();
        let mut foreign = TraceWorkTicket::test_new(ProofSession::test_session(), 6, 5_000_006);
        engine
            .with_trace_frame(&mut io, |engine, io, _work| {
                engine.service_trace_images(io, &mut foreign, |_| panic!("foreign ticket"));
                Ok(())
            })
            .unwrap();
        assert_eq!(
            (
                io.samples.get(),
                io.cookie_reads.get(),
                io.health_reads.get()
            ),
            (0, 0, 0)
        );
        engine.set_cancel_flag(crate::run::mint_test_stop_token(true));
        assert!(service(&mut engine, &mut io).is_empty());
        assert_eq!((io.samples.get(), io.health_reads.get()), (0, 0));
    }
    #[test]
    fn detailed_proof_terminal_positive_uses_one_ticket_and_no_new_seed() {
        let (mut engine, mut io) = fixture();
        seed(&mut engine, &mut io);
        calls(&io, 20, 11, 0);
        io.cookie.set(Some(11));
        let mut terminal = engine.begin_trace_terminal_work(std::time::Duration::from_secs(1));
        let mut accepted = Vec::new();
        engine.service_trace_images(&io, &mut terminal, |seed| accepted.push(seed));
        assert!(accepted.is_empty());
        empty(&io);
        engine.service_trace_images(&io, &mut terminal, |seed| accepted.push(seed));
        assert_eq!(accepted.len(), 1);
        assert_eq!(io.samples.get(), 1);
        assert!(engine.trace.trace_seeds.is_empty());
        assert!(
            terminal.same_allocation(
                &engine.begin_trace_terminal_work(std::time::Duration::from_secs(5))
            )
        );
        assert_eq!(io.health_reads.get(), 2);
        assert_eq!(accepted[0].key().generation, 11);
        assert_eq!(accepted[0].path(), "/owned/fixture");
    }
    #[test]
    fn detailed_proof_old_receipt_is_immutable_after_finite_loss_and_reseed() {
        let (mut engine, mut io) = fixture();
        seed(&mut engine, &mut io);
        let accepted = verify(&mut engine, &mut io);
        let old_key = accepted[0].key();
        let old_boundary = accepted[0].eligible_after_ns();
        io.loss.set(Ok(1));
        io.proof.test_set_time(100);
        calls(&io, 120, 12, 1);
        io.cookie.set(Some(12));
        assert!(service(&mut engine, &mut io).is_empty());
        assert!(service(&mut engine, &mut io).is_empty());
        io.proof.test_set_time(200);
        assert!(service(&mut engine, &mut io).is_empty());
        assert_eq!(calls(&io, 220, 12, 1), 1);
        assert!(service(&mut engine, &mut io).is_empty());
        empty(&io);
        let newer = service(&mut engine, &mut io);
        assert_eq!(newer.len(), 1);
        assert_eq!(newer[0].key().generation, 12);
        assert!(newer[0].eligible_after_ns() > old_boundary);
        assert_eq!(accepted[0].key(), old_key);
        assert_eq!(accepted[0].eligible_after_ns(), old_boundary);
        assert_eq!(accepted[0].path(), "/owned/fixture");
    }
    #[test]
    fn detailed_proof_equal_drain_and_preseed_events_remain_pending() {
        let (mut engine, mut io) = fixture();
        seed(&mut engine, &mut io);
        assert_eq!(calls(&io, 5, 11, 0), 1);
        assert_eq!(calls(&io, 10, 11, 0), 1);
        io.cookie.set(Some(11));
        assert!(service(&mut engine, &mut io).is_empty());
        assert_eq!(io.cookie_reads.get(), 0);
        calls(&io, 20, 11, 0);
        assert!(service(&mut engine, &mut io).is_empty());
        // Cookie completes at22; the health driver is later, while drain equality refuses.
        let mut drain = DiscoveryDrain::over_domain(
            ScriptedRecords::records([], 0),
            io.proof.test_discovery_domain(),
        );
        drain
            .attach_trace_tap(io.proof.test_discovery_tap())
            .unwrap();
        io.proof.test_set_time(22);
        assert!(drain.dequeue().is_none());
        io.proof.test_set_time(25);
        assert!(service(&mut engine, &mut io).is_empty());
        empty(&io);
        let accepted = service(&mut engine, &mut io);
        assert_eq!(accepted.len(), 1);
        assert_eq!(accepted[0].eligible_after_ns(), 10);
    }
    #[test]
    fn detailed_proof_baseline_request_rechecks_capacity_before_health() {
        let (mut engine, mut io) = fixture();
        // Custody before readiness: the guard is constructed owned
        // from the spawn statement, so no fallible step can precede an
        // owner; the table holds ParkedSleep elements.
        let children = Children(vec![ParkedSleep::spawn_unparked(
            std::process::Command::new("/bin/sleep").arg("600"),
        )]);
        let view = ProcessView::open(ProcessViewId::for_test(1), children.0[0].pid()).unwrap();
        engine.view_table.views.insert(0, view);
        io.proof = ProofSession::test_scope(&Scope::Pid(std::process::id()), true);
        io.proof.test_set_time(6);
        assert!(service(&mut engine, &mut io).is_empty());
        assert_eq!(io.health_reads.get(), 0);
        let held: Vec<_> = (0..16384).map(|_| io.proof.reserve(0).unwrap()).collect();
        assert!(service(&mut engine, &mut io).is_empty());
        assert_eq!(
            io.health_reads.get(),
            0,
            "a deferred baseline request cannot bypass capacity refusal"
        );
        drop(held);
        for _ in 0..6 {
            service(&mut engine, &mut io);
            if !engine.trace.trace_seeds.is_empty() {
                break;
            }
        }
        assert_eq!(engine.trace.trace_seeds.len(), 1);
        assert_eq!(io.health_reads.get(), 1);
    }
    #[test]
    fn detailed_proof_transferred_reservation_prevents_extra_admission() {
        let (mut engine, mut io) = fixture();
        seed(&mut engine, &mut io);
        let accepted = verify(&mut engine, &mut io);
        engine.view_table.views.clear();
        service(&mut engine, &mut io);
        assert_eq!(io.proof.usage(), (1, 14));
        let held: Vec<_> = (0..16383).map(|_| io.proof.reserve(0).unwrap()).collect();
        engine
            .view_table.views
            .push(ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap());
        let before = io.health_reads.get();
        assert!(service(&mut engine, &mut io).is_empty());
        assert!(engine.trace.trace_seeds.is_empty());
        assert_eq!(io.health_reads.get(), before);
        assert_eq!(io.proof.usage(), (16384, 14));
        drop(accepted);
        service(&mut engine, &mut io);
        assert_eq!(engine.trace.trace_seeds.len(), 1);
        drop(held);
    }
