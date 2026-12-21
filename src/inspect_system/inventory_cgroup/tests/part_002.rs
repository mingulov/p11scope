
/// Cgroup twin of the domination pin: the job wedges on an inner
/// `thread::scope` join (the sharded-work shape) and the wait still
/// abandons; after the release the detached worker drains.
#[test]
fn cgroup_scoped_worker_wedge_abandons_after_an_operator_stop() {
    use std::os::fd::FromRawFd as _;
    let mut fds = [0 as libc::c_int; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe works");
    let read_fd = fds[0];
    // SAFETY: `pipe` returned two owned FDs; the write end moves into the File.
    let write = unsafe { std::fs::File::from_raw_fd(fds[1]) };
    let drained = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let drained_by_worker = std::sync::Arc::clone(&drained);
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let outcome = crate::inventory_capture::collect_cgroup_off_thread(
            Box::new(move || {
                std::thread::scope(|scope| {
                    scope.spawn(|| {
                        let mut byte = [0u8; 1];
                        let _ = unsafe {
                            libc::read(read_fd, byte.as_mut_ptr() as *mut libc::c_void, 1)
                        };
                    });
                });
                drained_by_worker.store(true, std::sync::atomic::Ordering::SeqCst);
                scripted_collection(CgroupWalkLimits::default().work_units)
            }),
            std::time::Duration::from_millis(1),
            &mut || {},
            None,
            &|| true,
            std::time::Duration::from_millis(50),
            std::time::Duration::from_millis(50),
            &crate::scope::inventory_cgroup::CollectionProgress::new(),
        );
        let _ = done_tx.send(outcome);
    });
    let outcome = done_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("the wait stays bounded");
    assert!(
        matches!(
            outcome,
            crate::inventory_capture::CollectionOutcome::Abandoned(
                crate::inventory_capture::CollectionAbandonCause::OperatorStop
            )
        ),
        "a wedged inner scope abandons after a stop"
    );
    drop(write);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !drained.load(std::sync::atomic::Ordering::SeqCst) {
        assert!(
            std::time::Instant::now() < deadline,
            "the detached worker drains after the release"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// The scripted facts both budget shapes must lower identically: the
/// reconciled provider object with its exact pid mapping and
/// unresolved verdict (the empty aggregate cannot summarize the
/// scripted pin, so `assemble` takes its degraded record path), the
/// swept attribution count, and the scanned member row.
fn assert_scripted_catalog(catalog: &crate::inspect_system::Catalog) {
    assert_eq!(
        catalog
            .processes
            .iter()
            .map(|process| (process.pid, process.status.clone()))
            .collect::<Vec<_>>(),
        vec![(SCRIPTED_PID, MemberStatus::Scanned)],
        "the scripted member lowers"
    );
    assert_eq!(catalog.enumerated, 1, "the scripted roll lowers");
    assert_eq!(catalog.selected, 1, "the scripted selection lowers");
    assert_eq!(catalog.scanned, 1, "the scripted scan count lowers");
    assert_eq!(
        catalog.objects.len(),
        1,
        "the reconciled module lowers to one object"
    );
    let object = &catalog.objects[0];
    assert_eq!(object.path, "/usr/lib/test-provider.so");
    assert_eq!(
        object.mappings,
        vec![(SCRIPTED_PID, Some(crate::process::ProcessViewId(0)))],
        "the object maps the scripted member view"
    );
    assert_eq!(
        object.observations.len(),
        1,
        "the object carries its deep-scan observation"
    );
    assert_eq!(object.observations[0].pid, SCRIPTED_PID);
    assert_eq!(
        object.observations[0].path, "/usr/lib/test-provider.so",
        "the observation names the scripted module"
    );
    assert_eq!(
        object.admission,
        crate::inspect_system::AdmissionRecord::Unresolved {
            reasons: vec![
                "pinned identity retired during aggregation; it was not attached".to_string()
            ]
        },
        "the unresolvable pin degrades, never vanishes"
    );
    assert_eq!(catalog.maps_matched, 1, "the swept attribution lowers");
}

#[test]
fn catalog_exhaustion_keeps_provider_bound_facts() {
    // Data-rich twin: with a reconciled provider module and a swept
    // attribution already collected, final-charge exhaustion keeps
    // the bound and attributed facts beside the members; the
    // transaction still incompletes with the work-limit stop.
    let mut collection = scripted_collection(0);
    let catalog = collection.catalog(&BTreeSet::from([SCRIPTED_PID]));
    assert_scripted_catalog(&catalog);
    assert_eq!(
        collection.outcome(),
        ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::Membership(
            CgroupIncomplete::WorkLimit
        )),
        "the exhaustion gap still stages"
    );
}

#[test]
fn catalog_scripted_facts_kept_with_work_left() {
    // Healthy-budget twin: the same scripted facts lower identically
    // when the final charge succeeds. The outcome notes
    // `ScanIncomplete` (not `Complete`) because the scripted
    // collection skips the walk, leaving the originals roll empty.
    let mut collection = scripted_collection(CgroupWalkLimits::default().work_units);
    let catalog = collection.catalog(&BTreeSet::from([SCRIPTED_PID]));
    assert_scripted_catalog(&catalog);
    assert_eq!(
        collection.outcome(),
        ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::ScanIncomplete),
        "the skipped walk discloses its incomplete roll"
    );
}

#[test]
fn operator_stop_after_traversal_interrupts_later_collection_stages() {
    let child =
        crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let (_fixture, root) = fixture(child.id());
    let request = request(root);
    let control = request.control.clone();
    let collection = collect_with(
        request,
        &[],
        &HookRegistry::default(),
        policy(),
        &mut |stage| {
            if stage == CollectionStage::Traversed {
                control.cancel();
            }
        },
    );
    assert_eq!(
        collection
            .collection
            .as_ref()
            .unwrap()
            .budget
            .attempted_io_bytes(),
        0
    );
    assert_eq!(
        collection.outcome(),
        ScopedCollectionOutcome::Cancelled(CollectionStop::OperatorStop)
    );
}

#[test]
fn deadline_inside_deep_scan_cannot_produce_a_complete_receipt() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let child =
        crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let pid = child.id();
    let (_fixture, root) = fixture(pid);
    let armed = Arc::new(AtomicBool::new(false));
    let checks = Arc::new(AtomicUsize::new(0));
    let clock_armed = armed.clone();
    let clock_checks = checks.clone();
    let now = std::time::Instant::now();
    let later = now + std::time::Duration::from_secs(1);
    let mut request = request(root);
    request.control = CollectionControl::with_clock(Some(later), move || {
        if clock_armed.load(Ordering::SeqCst)
            && clock_checks.fetch_add(1, Ordering::SeqCst) >= 3
        {
            later
        } else {
            now
        }
    });
    let collection = collect_with(
        request,
        &[],
        &HookRegistry::default(),
        policy(),
        &mut |stage| {
            if stage == CollectionStage::DeepScan {
                armed.store(true, Ordering::SeqCst);
            }
        },
    );
    assert!(
        checks.load(Ordering::SeqCst) >= 4,
        "deadline was polled inside the real scanner, after the outer deep-scan check"
    );
    assert_eq!(
        collection.outcome(),
        ScopedCollectionOutcome::Cancelled(CollectionStop::Deadline)
    );
    assert!(
        collection
            .collection
            .as_ref()
            .unwrap()
            .members
            .iter()
            .all(|member| member.complete_scan.is_none())
    );
}

#[test]
fn stop_before_confirmation_prevents_final_scope_authority() {
    let child =
        crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let pid = child.id();
    let (_fixture, root) = fixture(pid);
    let request = request(root);
    let control = request.control.clone();
    let mut collection = collect_with(
        request,
        &[],
        &HookRegistry::default(),
        policy(),
        &mut |stage| {
            if stage == CollectionStage::Confirm {
                control.cancel();
            }
        },
    );
    assert!(
        collection
            .collection
            .as_ref()
            .unwrap()
            .budget
            .attempted_io_bytes()
            > 0,
        "actual deep scan ran before the stop"
    );
    sampled(&mut collection, pid);
    assert!(collection.permit(pid).is_none());
    assert_eq!(
        collection.outcome(),
        ScopedCollectionOutcome::Cancelled(CollectionStop::OperatorStop)
    );
}

#[test]
fn deadline_after_a_returning_sweep_read_stops_later_member_work() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let first =
        crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let second =
        crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let (_fixture, root) = fixture(first.id());
    std::fs::write(
        _fixture.path().join("cgroup.procs"),
        format!("{}\n{}\n", first.id(), second.id()),
    )
    .unwrap();
    let armed = Arc::new(AtomicBool::new(false));
    let returned = Arc::new(AtomicBool::new(false));
    let clock_returned = returned.clone();
    let now = std::time::Instant::now();
    let deadline = now + std::time::Duration::from_secs(1);
    let mut request = request(root);
    request.max_scan_pids = Some(1);
    request.control = CollectionControl::with_clock(Some(deadline), move || {
        if clock_returned.load(Ordering::SeqCst) {
            deadline
        } else {
            now
        }
    });
    let mut entered_sweep = false;
    let entered_deep = Arc::new(AtomicBool::new(false));
    let reads = Arc::new(AtomicUsize::new(0));
    let deep_reads = Arc::new(AtomicUsize::new(0));
    let read_armed = armed.clone();
    let read_returned = returned.clone();
    let read_stage = entered_deep.clone();
    let read_count = reads.clone();
    let deep_read_count = deep_reads.clone();
    let collection = crate::discovery::scan::maps_read_test::observe(
        move |bytes| {
            if bytes > 0 {
                read_count.fetch_add(1, Ordering::SeqCst);
                if read_stage.load(Ordering::SeqCst) {
                    deep_read_count.fetch_add(1, Ordering::SeqCst);
                }
                if read_armed.load(Ordering::SeqCst) {
                    read_returned.store(true, Ordering::SeqCst);
                }
            }
        },
        || {
            collect_with(
                request,
                &[],
                &HookRegistry::default(),
                policy(),
                &mut |stage| {
                    if stage == CollectionStage::Sweep {
                        entered_sweep = true;
                        armed.store(true, Ordering::SeqCst);
                    }
                    if stage == CollectionStage::DeepScan {
                        entered_deep.store(true, Ordering::SeqCst);
                    }
                },
            )
        },
    );
    assert!(
        returned.load(Ordering::SeqCst),
        "an actual maps read returned"
    );
    assert!(entered_sweep);
    assert!(
        collection
            .collection
            .as_ref()
            .unwrap()
            .budget
            .attempted_io_bytes()
            > 0,
        "at least one real sweep maps read returned before the stop"
    );
    assert_eq!(
        reads.load(Ordering::SeqCst),
        1,
        "no second member maps read after stop"
    );
    assert_eq!(
        deep_reads.load(Ordering::SeqCst),
        0,
        "no deep maps read after stop"
    );
    assert_eq!(
        collection.outcome(),
        ScopedCollectionOutcome::Cancelled(CollectionStop::Deadline)
    );
}

#[test]
fn object_confirmation_stop_after_returning_metadata_blocks_next_check() {
    use std::os::unix::fs::MetadataExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct ReturningChecks {
        file: File,
        control: CollectionControl,
        reads: AtomicUsize,
    }
    impl ObjectChecks for ReturningChecks {
        fn nonunique_inodes(&self, _: PinnedObjectId) -> Result<Option<&'static str>, String> {
            Ok(None)
        }
        fn unchanged(&self, _: PinnedObjectId) -> Result<bool, String> {
            self.file.metadata().map_err(|error| error.to_string())?;
            self.reads.fetch_add(1, Ordering::SeqCst);
            self.control.cancel();
            Ok(true)
        }
        fn mapped_identity(
            &self,
            _: PinnedObjectId,
        ) -> Result<crate::discovery::identity::MappedFile, String> {
            let metadata = self.file.metadata().map_err(|error| error.to_string())?;
            self.reads.fetch_add(1, Ordering::SeqCst);
            Ok(crate::discovery::identity::MappedFile {
                identity: crate::discovery::identity::FileIdentity {
                    dev: metadata.dev(),
                    ino: metadata.ino(),
                },
                fs_magic: None,
            })
        }
    }
    let control = CollectionControl::new(None);
    let work = SharedCollectionWork::new(
        CgroupWalkLimits::default(),
        control.clone(),
        CgroupFence::default().issue(),
    );
    let checks = ReturningChecks {
        file: tempfile::tempfile().unwrap(),
        control,
        reads: AtomicUsize::new(0),
    };
    let controlled = ControlledObjectChecks {
        checks: &checks,
        work: &work,
    };
    assert_eq!(controlled.unchanged(PinnedObjectId(0)), Ok(true));
    assert!(controlled.mapped_identity(PinnedObjectId(0)).is_err());
    assert_eq!(checks.reads.load(Ordering::SeqCst), 1);
    assert_eq!(
        work.stopped(),
        Some(CollectionOutcome::Cancelled(CollectionStop::OperatorStop))
    );
}

#[test]
fn stopped_prepared_collection_keeps_custody_but_never_authority() {
    let child =
        crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let pid = child.id();
    let (_fixture, root) = fixture(pid);
    let request = request(root);
    let control = request.control.clone();
    let mut collection = collect(request, &[], &HookRegistry::default(), policy());
    let original = collection.original_weak(pid).unwrap();
    control.cancel();
    sampled(&mut collection, pid);
    assert!(original.upgrade().is_some());
    assert!(collection.permit(pid).is_none());
    assert_eq!(
        collection.outcome(),
        ScopedCollectionOutcome::Cancelled(CollectionStop::OperatorStop)
    );
    drop(collection);
    assert!(original.upgrade().is_none());
}

#[test]
fn unproven_member_gap_degrades_per_caller_without_incompleting_transaction() {
    use crate::discovery::overlay_witness::GAP_WITNESS_UNAVAILABLE;
    // Only the diagnosed Unavailable family is producible in scoped
    // collection (the witness early-outs before any query there):
    // the member scan ran to completion, so it degrades per caller
    // (JK-22: degrade, never stop) instead of marking the shared
    // transaction incomplete.
    for reason in [
        GAP_WITNESS_UNAVAILABLE,
        // The diagnosed scoped-collection variant from the failing
        // inventory-cgroup cell (overlay provider, witness deactivated).
        "original_file_unproven: kernel witness unavailable: scoped collection deactivates the kernel proof",
    ] {
        assert!(
            !member_gap_truncates_transaction(reason),
            "unproven proof outcome must not truncate its transaction: {reason}"
        );
    }
}

#[test]
fn replaced_member_gap_degrades_per_caller_without_incompleting_transaction() {
    // Twin of the unproven test above: a member running a file
    // replaced on disk was scanned to completion; its
    // replaced-file gap stays on the member instead of marking
    // the shared transaction incomplete (which would suspend
    // every other member's tracking behind one upgraded
    // library). Reverting the exemption turns this RED.
    assert!(
        !member_gap_truncates_transaction(crate::discovery::scan::REPLACED_PROVIDER_REASON),
        "replaced-file gap must not truncate its transaction"
    );
}

#[test]
fn cut_short_member_gaps_still_incomplete_their_transaction() {
    use crate::discovery::overlay_witness::{
        GAP_ANCHOR_BINDING_FAILED, GAP_BUDGET_EXHAUSTED, GAP_WITNESS_REFUSED,
    };
    use crate::discovery::scan::{
        IO_CEILING_REASON, MAPPING_CHANGED_REASON, SCAN_DEADLINE_REASON, WORK_CEILING_REASON,
    };
    // Twin: scans cut short (ceilings, deadlines, changed mappings,
    // guard mismatches, unknown reasons) keep failing closed, as do
    // the unproven outcomes scoped collection cannot produce today
    // (proven-stale, spent budget, failed anchor): if the witness
    // ever runs there, those outcomes must truncate, never silently
    // degrade.
    for reason in [
        IO_CEILING_REASON,
        WORK_CEILING_REASON,
        SCAN_DEADLINE_REASON,
        MAPPING_CHANGED_REASON,
        GAP_WITNESS_REFUSED,
        GAP_BUDGET_EXHAUSTED,
        GAP_ANCHOR_BINDING_FAILED,
        "opened object identity 1:2 inode 3 does not match mapped object 1:2 inode 4",
        // Owner rule 2026-11-09 (data-always): a deleted mapping may
        // still carry executable code, so it fails closed. (The
        // replaced-file gap degrades per caller instead; see
        // replaced_member_gap_degrades_per_caller_without_incompleting_transaction.)
        "deleted mapping",
        "some future unknown omission",
    ] {
        assert!(
            member_gap_truncates_transaction(reason),
            "cut-short signal must truncate its transaction: {reason}"
        );
    }
}

#[test]
fn benign_member_gaps_stay_non_truncating() {
    use crate::discovery::scan::{
        HINT_NOT_MAPPED_REASON, NO_ABSOLUTE_PATHNAME_REASON, NO_TABLE_FOUND_MARKER,
    };
    // Twin: verified-absence vocabulary never truncated and still must not.
    let no_table = format!("libfoo.so: {NO_TABLE_FOUND_MARKER}; action suffix");
    for reason in [
        no_table.as_str(),
        HINT_NOT_MAPPED_REASON,
        NO_ABSOLUTE_PATHNAME_REASON,
        "ambiguous \\012 pathname",
        "non-UTF-8 pathname",
    ] {
        assert!(
            !member_gap_truncates_transaction(reason),
            "benign absence must not truncate its transaction: {reason}"
        );
    }
}

#[test]
fn scripted_unproven_member_gap_keeps_transaction_complete() {
    // Call-site test: the CollectionWork-diagnosed unproven gap
    // flows through the real collect path without incompleting
    // the transaction. Reverting the call site to
    // `scan_skip_truncates` turns this RED.
    let child =
        crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let pid = child.id();
    let (_fixture, root) = fixture(pid);
    let mut req = request(root);
    req.scripted_member_gaps = vec![
        "original_file_unproven: kernel witness unavailable: scoped collection deactivates the kernel proof"
            .into(),
    ];
    let collection = collect(req, &[], &HookRegistry::default(), policy());
    assert_eq!(collection.member_pids().collect::<Vec<_>>(), vec![pid]);
    assert_eq!(collection.outcome(), ScopedCollectionOutcome::Complete);
}

#[test]
fn scripted_ceiling_member_gap_incompletes_its_transaction() {
    // Twin: a cut-short gap through the same seam still
    // incompletes the transaction, proving the seam reaches the
    // fold (the unproven test above is not vacuous).
    use crate::discovery::scan::IO_CEILING_REASON;
    let child =
        crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let pid = child.id();
    let (_fixture, root) = fixture(pid);
    let mut req = request(root);
    req.scripted_member_gaps = vec![IO_CEILING_REASON.into()];
    let collection = collect(req, &[], &HookRegistry::default(), policy());
    assert_eq!(collection.member_pids().collect::<Vec<_>>(), vec![pid]);
    assert_eq!(
        collection.outcome(),
        ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::ScanIncomplete)
    );
}

#[test]
fn scripted_replaced_member_gap_keeps_transaction_complete() {
    use crate::discovery::scan::REPLACED_PROVIDER_REASON;
    // Call-site test through the real collect path: one member
    // with the replaced-file gap beside a healthy member gives
    // a Complete transaction, the healthy member still
    // activates, and the gap stays on its own member.
    // Reverting the REPLACED exemption turns the outcome RED.
    let gapped_child =
        crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let healthy_child =
        crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let gapped = gapped_child.id();
    let healthy = healthy_child.id();
    let two = tempfile::tempdir().unwrap();
    std::fs::write(
        two.path().join("cgroup.procs"),
        format!("{gapped}\n{healthy}\n"),
    )
    .unwrap();
    let Scope::Cgroup { dir, .. } = crate::scope::cgroup(two.path()).unwrap() else {
        unreachable!()
    };
    let mut req = request(dir);
    req.scripted_member_gaps = vec![REPLACED_PROVIDER_REASON.into()];
    req.scripted_member_gaps_only = Some(gapped);
    let collection = collect(req, &[], &HookRegistry::default(), policy());
    let mut pids = collection.member_pids().collect::<Vec<_>>();
    pids.sort_unstable();
    let mut want = vec![gapped, healthy];
    want.sort_unstable();
    assert_eq!(pids, want);
    assert_eq!(collection.outcome(), ScopedCollectionOutcome::Complete);
    assert!(
        collection.preparation(healthy).is_some(),
        "the healthy member still activates"
    );
    let members = &collection
        .collection
        .as_ref()
        .expect("a collected transaction keeps its members")
        .members;
    let reasons = |pid: u32| {
        members
            .iter()
            .find(|member| member.pid == pid)
            .expect("both members were scanned")
            .gaps
            .iter()
            .map(|gap| gap.reason.as_str())
            .collect::<Vec<_>>()
    };
    assert!(
        reasons(gapped).contains(&REPLACED_PROVIDER_REASON),
        "the gap stays on its own member"
    );
    assert!(
        !reasons(healthy).contains(&REPLACED_PROVIDER_REASON),
        "the gap never leaks to the healthy member"
    );
}

/// Capped selection classifies each kernel-thread candidate once,
/// one charged credit per stat read, and reads nothing once the
/// shared work is spent: at the 64/65 boundary 64 credits read 64
/// stats; with no credit left it reads none.
#[test]
fn capped_selection_charges_each_stat_read_once() {
    let sweep: crate::discovery::engine::SweepSnapshots =
        (1..=65u32).map(|pid| (pid, Vec::new())).collect();
    for allowed in [64usize, 0] {
        let mut reads = 0usize;
        let mut charges = 0usize;
        let mut budget = CaptureWorkBudget::default();
        let _ = super::capped_member_selection(
            &sweep,
            &BTreeSet::new(),
            64,
            &mut budget,
            &mut |_| {
                reads += 1;
                Err(std::io::Error::from(std::io::ErrorKind::NotFound))
            },
            &mut || {
                if charges < allowed {
                    charges += 1;
                    true
                } else {
                    false
                }
            },
        );
        assert_eq!(
            reads, allowed,
            "one charged read per candidate ({allowed} credits)"
        );
    }
}

/// The capped census reads one charged stat per member, stops once
/// the verdict is known, reads nothing under the raw cap, and reads
/// nothing more once credits run out (answering over-cap).
#[test]
fn charged_census_reads_within_credits_and_stops_at_the_verdict() {
    let pids: Vec<u32> = (1..=70).collect();
    for (allowed, cap, expect_reads, expect) in [
        (usize::MAX, 64usize, 65usize, true),
        (10, 64, 10, true),
        (0, 64, 0, true),
        (usize::MAX, 70, 0, false),
    ] {
        let mut reads = 0usize;
        let mut charges = 0usize;
        let verdict = super::charged_census_over_cap(
            &pids,
            cap,
            &mut |_| {
                reads += 1;
                true
            },
            &mut || {
                if charges < allowed {
                    charges += 1;
                    true
                } else {
                    false
                }
            },
        );
        assert_eq!(verdict, expect, "credits {allowed}, cap {cap}");
        assert_eq!(reads, expect_reads, "credits {allowed}, cap {cap}");
    }
}
