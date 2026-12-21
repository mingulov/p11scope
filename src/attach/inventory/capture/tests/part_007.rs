
/// Keymeta Task 7 hazard admission (spec §17.4, control): a clean
/// verdict links info returns and publishes kinds as before, and
/// the retained approval serves later extends without re-probing.
#[test]
fn info_returns_admitted_after_clean_verdict_link_returns() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mut fixture = SetFixture::new(64);
    let first = absorb_named(&mut fixture, "a.so", &[("C_GetTokenInfo", 0x1010)]);
    let mut harness = Harness::new(64, None);
    let probes = std::sync::Arc::new(AtomicUsize::new(0));
    let counting = probes.clone();
    harness.book.set_info_return_gate(Box::new(move |_, _| {
        counting.fetch_add(1, Ordering::SeqCst);
        Ok(crate::uretprobe_hazard::ReturnProbeAdmission::for_test())
    }));
    let receipt = harness.extend(first, &fixture.set);
    assert_eq!(receipt.info_return_refused_hazard, 0);
    assert_eq!(ids(&receipt.attached), [0]);
    assert_eq!(probes.load(Ordering::SeqCst), 1, "the gate is consulted");
    let second = absorb_named(&mut fixture, "b.so", &[("C_GetInfo", 0x1000)]);
    let receipt = harness.extend(second, &fixture.set);
    assert_eq!(receipt.info_return_refused_hazard, 0);
    assert_eq!(
        probes.load(Ordering::SeqCst),
        1,
        "the retained approval serves the second extend"
    );
    let log = harness.io.log.lock().unwrap();
    assert_eq!(log.programs.get(&0), Some(&"p11_info_entry_lp64"));
    assert_eq!(log.programs.get(&1), Some(&"p11_info_entry_lp64"));
    assert!(
        log.ops.iter().any(|op| matches!(op, Op::Return(0))),
        "info returns link on clean verdicts: {:?}",
        log.ops
    );
    assert!(
        log.ops
            .iter()
            .any(|op| matches!(op, Op::PublishInfoKind(0, _))),
        "kinds publish on clean verdicts: {:?}",
        log.ops
    );
}

/// Keymeta Task 7 revocation authority (spec §17.4): a failed
/// revoke write keeps the endpoint revoked userspace-side — the
/// failure counts, the write requeues, usage stays intact, no kind
/// re-publishes — and the next extend retries the cell write to
/// success. A stable endpoint beside it keeps its kind throughout:
/// no revoke op, no purge, no downgrade.
#[test]
fn revoke_write_failure_keeps_endpoint_revoked_and_retries() {
    let mut fixture = SetFixture::new(64);
    let delta = absorb_named(
        &mut fixture,
        "a.so",
        &[("C_GetInfo", 0x1000), ("C_GetTokenInfo", 0x1010)],
    );
    let mut harness = Harness::new(64, None);
    let first = harness.extend(delta, &fixture.set);
    assert_eq!(ids(&first.attached), [0, 1], "entries still link");
    // Revoke endpoint 0 only; its cell write fails this extend.
    harness.io.fail_revokes.insert(0);
    let revoke = TargetDelta {
        endpoints: vec![],
        objects: vec![],
        info_revoked: vec![EndpointId(0)],
    };
    let receipt = harness.extend(revoke, &fixture.set);
    assert_eq!(receipt.info_revoked, 0, "no cell cleared");
    assert_eq!(receipt.info_revoke_failed, 1, "the failure counts");
    assert_eq!(
        harness.book.pending_info_revoke,
        std::collections::VecDeque::from([EndpointId(0)]),
        "the write requeues"
    );
    // Usage stays intact on the revoked endpoint, and nothing
    // re-publishes a kind for it.
    assert!(harness.book.attached.contains(&0));
    assert!(!harness.book.failed.contains_key(&0));
    // The stable endpoint keeps its kind: revoked nowhere.
    let revoked: Vec<u32> = harness
        .ops()
        .into_iter()
        .filter_map(|op| match op {
            Op::RevokeInfoKind(id) => Some(id),
            _ => None,
        })
        .collect();
    assert_eq!(revoked, [0], "only the revoked endpoint writes");
    // The fault clears: the next extend retries the queued write to
    // success and publishes nothing new for the revoked endpoint.
    harness.io.fail_revokes.clear();
    let ops_before = harness.ops().len();
    let receipt = harness.extend(TargetDelta::default(), &fixture.set);
    assert_eq!(receipt.info_revoked, 1, "the retry clears the cell");
    assert_eq!(receipt.info_revoke_failed, 0);
    assert!(
        harness.book.pending_info_revoke.is_empty(),
        "nothing requeues after success"
    );
    let fresh: Vec<Op> = harness.ops().into_iter().skip(ops_before).collect();
    assert!(
        fresh
            .iter()
            .all(|op| !matches!(op, Op::PublishInfoKind(0, _))),
        "no kind re-publishes for the revoked endpoint: {fresh:?}"
    );
    assert!(
        fresh.contains(&Op::RevokeInfoKind(0)),
        "the retry writes the cell: {fresh:?}"
    );
}

/// Keymeta Task 7 revocation pacing (spec §17.4, INV-2): a large
/// revoke delta writes at most one extend's allowance of cells —
/// the rest requeue for later extends instead of consuming the
/// whole service window ahead of every attach.
#[test]
fn revoke_paces_large_deltas_within_one_extend() {
    let fixture = SetFixture::new(4096);
    let mut harness = Harness::new(4096, None);
    let revoke = TargetDelta {
        endpoints: vec![],
        objects: vec![],
        info_revoked: (0..200u32).map(EndpointId).collect(),
    };
    let receipt = harness.extend(revoke, &fixture.set);
    assert!(
        receipt.info_revoked <= 64,
        "one extend writes a bounded slice: {}",
        receipt.info_revoked
    );
    assert_eq!(
        receipt.info_revoked as usize + harness.book.pending_info_revoke.len(),
        200,
        "every staged endpoint writes or requeues"
    );
    assert!(
        !harness.book.pending_info_revoke.is_empty(),
        "the remainder waits for the next extend"
    );
    // The next extends drain the queue to completion.
    for _ in 0..4 {
        let _ = harness.extend(TargetDelta::default(), &fixture.set);
    }
    assert!(
        harness.book.pending_info_revoke.is_empty(),
        "pacing finishes, never strands: {:?}",
        harness.book.pending_info_revoke.len()
    );
}

/// Keymeta Task 7 revocation pacing (spec §17.4, INV-2): no cell
/// write starts at or past the extend deadline — an expired window
/// requeues every staged endpoint with zero map writes.
#[test]
fn revoke_writes_nothing_past_the_extend_deadline() {
    let mut harness = Harness::new(4096, None);
    let mut delta = TargetDelta {
        endpoints: vec![],
        objects: vec![],
        info_revoked: (0..200u32).map(EndpointId).collect(),
    };
    let mut receipt = ExtendReceipt::default();
    let expired = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
    revoke_info_kinds(
        &mut harness.io,
        &mut harness.book,
        &mut delta,
        &mut receipt,
        expired,
    );
    assert_eq!(receipt.info_revoked, 0, "an expired window writes nothing");
    assert_eq!(receipt.info_revoke_failed, 0, "pacing is not failure");
    assert_eq!(
        harness.book.pending_info_revoke.len(),
        200,
        "every staged endpoint requeues"
    );
    assert!(
        harness.ops().is_empty(),
        "zero map writes past the deadline: {:?}",
        harness.ops()
    );
}

/// Keymeta Task 7 revocation fairness (spec §17.4, INV-2): 64
/// persistently failing cells must not starve a healthy endpoint —
/// an unattempted cell gets its turn instead of waiting behind the
/// same failures on every extend.
#[test]
fn revoke_fairness_healthy_cell_behind_persistent_failures() {
    let fixture = SetFixture::new(4096);
    let mut harness = Harness::new(4096, None);
    for failing in 0..64u32 {
        harness.io.fail_revokes.insert(failing);
    }
    let revoke = TargetDelta {
        endpoints: vec![],
        objects: vec![],
        info_revoked: (0..65u32).map(EndpointId).collect(),
    };
    let _ = harness.extend(revoke, &fixture.set);
    for _ in 0..2 {
        let _ = harness.extend(TargetDelta::default(), &fixture.set);
    }
    let healthy_attempts = harness
        .ops()
        .into_iter()
        .filter(|op| matches!(op, Op::RevokeInfoKind(64)))
        .count();
    assert!(
        healthy_attempts >= 1,
        "the healthy cell gets a turn within three extends: {healthy_attempts} attempts, {:?}",
        harness.ops().len()
    );
}

/// Keymeta Task 7 revocation pacing (spec §17.4, INV-2): a cell
/// whose initial lookup crosses the extend deadline writes nothing
/// past it — the cell requeues at its pending substep (pacing, not
/// failure) and the next extend resumes to clear it.
#[test]
fn revoke_deadline_crossed_mid_cell_yields_and_resumes() {
    let fixture = SetFixture::new(64);
    let mut harness = Harness::new(64, None);
    harness.io.slow_revoke_reads.insert(0);
    // A published cell, so the revoke needs the write the deadline
    // gates (a zero cell would complete on the lookup alone).
    harness.io.revoke_cells.insert(0, 1);
    let revoke = TargetDelta {
        endpoints: vec![],
        objects: vec![],
        info_revoked: vec![EndpointId(0)],
    };
    // A generous window (no plausible scheduling stall trips the
    // attempt gate) with a far longer lookup, so the crossing is
    // established by construction.
    let tight = ExtendWindow::new(1024, Instant::now() + Duration::from_millis(50)).unwrap();
    let receipt = harness.extend_with_custody(revoke, &fixture.set, tight, &mut || Ok(()));
    assert_eq!(receipt.info_revoked, 0, "no cell clears past the deadline");
    assert_eq!(
        receipt.info_revoke_failed, 0,
        "a yield is pacing, not failure"
    );
    assert_eq!(
        harness.book.pending_info_revoke,
        std::collections::VecDeque::from([EndpointId(0)]),
        "the cell requeues at its pending substep"
    );
    assert!(
        !harness
            .ops()
            .iter()
            .any(|op| matches!(op, Op::WriteInfoKindCell(..))),
        "no zero-write starts past the crossed deadline: {:?}",
        harness.ops()
    );
    // The next extend resumes at the write: one more attempt clears.
    let receipt = harness.extend(TargetDelta::default(), &fixture.set);
    assert_eq!(receipt.info_revoked, 1, "the resume clears the cell");
    let attempts = harness
        .ops()
        .into_iter()
        .filter(|op| matches!(op, Op::RevokeInfoKind(0)))
        .count();
    assert_eq!(attempts, 2, "one yield plus one resume");
    let subops: Vec<Op> = harness
        .ops()
        .into_iter()
        .filter(|op| matches!(op, Op::ReadInfoKindCell(_) | Op::WriteInfoKindCell(..)))
        .collect();
    assert_eq!(
        subops,
        [
            Op::ReadInfoKindCell(0),
            Op::WriteInfoKindCell(0, 0),
            Op::ReadInfoKindCell(0),
        ],
        "the resume writes and reads back without redoing the lookup"
    );
}

/// Keymeta Task 7 info-return failure (spec §17.4, N4): a
/// deterministic (non-EMFILE) return refusal fails the endpoint
/// disclosed with its entry link retained. The usage entry keeps
/// recording in BPF, but every row naming the failed endpoint is
/// integrity evidence, never a witness
/// (`a_row_naming_a_failed_endpoint_is_integrity_not_a_witness`
/// pins the witness half).
#[test]
fn deterministic_info_return_refusal_fails_the_endpoint_with_links_retained() {
    let mut fixture = SetFixture::new(64);
    let delta = absorb_named(&mut fixture, "a.so", &[("C_GetTokenInfo", 0x1010)]);
    assert_eq!(delta_ids(&delta), [0]);
    let mut harness = Harness::new(64, None);
    harness.io.refuse_returns.insert(0);
    let receipt = harness.extend(delta, &fixture.set);
    assert!(receipt.attached.is_empty(), "nothing marks attached");
    assert_eq!(receipt.failed.len(), 1);
    assert_eq!(receipt.failed[0].id, EndpointId(0));
    assert!(
        receipt.failed[0].reason.contains("refused return"),
        "disclosed refusal: {:?}",
        receipt.failed[0]
    );
    assert!(
        receipt.failed[0].link_retained,
        "the entry link stays held: {:?}",
        receipt.failed[0]
    );
    assert!(
        harness.book.failed.contains_key(&0),
        "a failed endpoint's rows are integrity evidence"
    );
    assert_eq!(
        harness.io.log.lock().unwrap().live,
        1,
        "the entry link is retained"
    );
}

/// Keymeta Task 7 Multi retry (spec §17.4, N4): two deferred info
/// return groups retried in one extend keep distinct serials with
/// exact per-group link counts. Each return group carries its entry
/// group's serial (the `ReturnGroup` variant distinguishes custody),
/// so the second group's row never recounts the first group's links.
#[test]
fn multi_info_return_retry_keeps_distinct_serials_and_exact_links() {
    let mut fixture = SetFixture::new(64);
    let first = absorb_named(&mut fixture, "a.so", &[("C_GetInfo", 0x1000)]);
    let second = absorb_named(&mut fixture, "b.so", &[("C_GetTokenInfo", 0x1010)]);
    let mut both = first;
    both.append(second);
    assert_eq!(delta_ids(&both), [0, 1]);
    let mut harness = Harness::multi(64, None);
    harness.io.emfile_returns.insert(0);
    harness.io.emfile_returns.insert(1);
    let entry_receipt = harness.extend(both, &fixture.set);
    assert_eq!(entry_receipt.info_return_deferred, 2);
    assert_eq!(harness.book.info_return_pending.len(), 2);
    // Entry serials, keyed by object.
    let mut entry_serial = BTreeMap::new();
    for row in &entry_receipt.groups {
        entry_serial.insert(row.object, row.serial);
    }
    assert_eq!(entry_serial.len(), 2);
    // One retry extend links both return groups.
    harness.io.emfile_returns.clear();
    let receipt = harness.extend(TargetDelta::default(), &fixture.set);
    let returns: Vec<&AttachGroup> = receipt
        .groups
        .iter()
        .filter(|row| row.program == "p11_info_return")
        .collect();
    assert_eq!(
        returns.len(),
        2,
        "both return groups link: {:?}",
        receipt.groups
    );
    let serials: BTreeSet<u32> = returns.iter().map(|row| row.serial).collect();
    assert_eq!(
        serials.len(),
        2,
        "distinct return serials: {:?}",
        receipt.groups
    );
    for row in returns {
        assert_eq!(row.links, 1, "exact per-group links: {row:?}");
        assert_eq!(
            entry_serial.get(&row.object),
            Some(&row.serial),
            "return group pairs with its entry group: {row:?}"
        );
    }
    harness.assert_group_invariants();
}

/// Keymeta Task 7 Multi retry (spec §17.4, N4): a retried return
/// group reports its surviving sites only — refused sites land in
/// `receipt.failed`, never in the group's members.
#[test]
fn multi_info_return_retry_reports_surviving_sites_only() {
    let mut fixture = SetFixture::new(64);
    let delta = absorb_named(
        &mut fixture,
        "a.so",
        &[("C_GetInfo", 0x1000), ("C_GetTokenInfo", 0x1010)],
    );
    assert_eq!(delta_ids(&delta), [0, 1]);
    let mut harness = Harness::multi(64, None);
    harness.io.emfile_returns.insert(0);
    harness.io.emfile_returns.insert(1);
    let receipt = harness.extend(delta, &fixture.set);
    assert_eq!(receipt.info_return_deferred, 1);
    assert_eq!(harness.book.info_return_pending.len(), 1);
    // The retry refuses endpoint 1's site: only endpoint 0 survives.
    harness.io.emfile_returns.clear();
    harness.io.refuse.insert(1);
    let receipt = harness.extend(TargetDelta::default(), &fixture.set);
    let returns: Vec<&AttachGroup> = receipt
        .groups
        .iter()
        .filter(|row| row.program == "p11_info_return")
        .collect();
    assert_eq!(
        returns.len(),
        1,
        "the surviving site keeps its row: {:?}",
        receipt.groups
    );
    assert_eq!(
        returns[0].members,
        vec![EndpointId(0)],
        "refused sites leave the members: {:?}",
        returns[0]
    );
    assert!(
        receipt
            .failed
            .iter()
            .any(|failed| failed.id == EndpointId(1)),
        "the refused site fails disclosed: {:?}",
        receipt.failed
    );
}

/// Keymeta Task 7 revocation pacing (spec §17.4, INV-2): an expired
/// extend visits no pending info return — 4096 revoked Singles stay
/// queued with zero attach attempts instead of filtering the whole
/// revoked prefix past the deadline.
#[test]
fn expired_extend_visits_no_pending_info_return() {
    let mut fixture = SetFixture::new(4096);
    let entries: Vec<(&'static str, u64)> = (0..4096u32)
        .map(|n| ("C_GetTokenInfo", 0x1000 + u64::from(n) * 0x10))
        .collect();
    let delta = absorb_named(&mut fixture, "a.so", &entries);
    assert_eq!(delta.endpoints.len(), 4096);
    let mut harness = Harness::new(4096, None);
    for endpoint in &delta.endpoints {
        harness.io.emfile_returns.insert(endpoint.id.0);
    }
    // One extend admits 1024 entries: resubmit the deferred rest
    // until every return parks (re-parks re-count, so the queued
    // length — not the receipt sum — proves the setup).
    let mut unsubmitted = delta;
    for _ in 0..8 {
        if unsubmitted.endpoints.is_empty() {
            break;
        }
        let receipt = harness.extend(std::mem::take(&mut unsubmitted), &fixture.set);
        unsubmitted = receipt.deferred;
    }
    assert!(unsubmitted.endpoints.is_empty());
    assert_eq!(harness.book.info_return_pending.len(), 4096);
    // Revoke every endpoint, then retry under an expired window.
    let revoke = TargetDelta {
        endpoints: vec![],
        objects: vec![],
        info_revoked: (0..4096u32).map(EndpointId).collect(),
    };
    let expired = ExtendWindow::new(
        1024,
        Instant::now().checked_sub(Duration::from_secs(1)).unwrap(),
    )
    .unwrap();
    let ops_before = harness.ops().len();
    let _ = harness.extend_with_custody(revoke, &fixture.set, expired, &mut || Ok(()));
    assert_eq!(
        harness.book.info_return_pending.len(),
        4096,
        "an expired extend consumes no revoked prefix"
    );
    assert_eq!(
        harness.ops().len(),
        ops_before,
        "zero attach attempts past the deadline: {:?}",
        harness.ops().len()
    );
}

/// Keymeta Task 7 revocation pacing (spec §17.4, INV-2): a Multi
/// return group larger than one extend's visit allowance filters a
/// bounded prefix and requeues with its progress — no whole-group
/// scan — and a revocation staged before the resume drops its site
/// at publication instead of linking it.
#[test]
fn multi_info_return_filter_yields_and_revalidates_across_extends() {
    // Eighty sites ride one return link (past one extend's visit
    // allowance, inside one link's 96-site cap).
    let mut fixture = SetFixture::new(128);
    let entries: Vec<(&'static str, u64)> = (0..80u32)
        .map(|n| ("C_GetInfo", 0x1000 + u64::from(n) * 0x10))
        .collect();
    let delta = absorb_named(&mut fixture, "a.so", &entries);
    assert_eq!(delta.endpoints.len(), 80);
    let mut harness = Harness::multi(128, None);
    for endpoint in &delta.endpoints {
        harness.io.emfile_returns.insert(endpoint.id.0);
    }
    let first = harness.extend(delta, &fixture.set);
    assert_eq!(first.info_return_deferred, 1);
    assert_eq!(harness.book.info_return_pending.len(), 1);
    // One retry extend filters a bounded prefix and requeues the
    // group: nothing links yet and no site is lost.
    harness.io.emfile_returns.clear();
    let _ = harness.extend(TargetDelta::default(), &fixture.set);
    assert_eq!(
        harness.book.info_return_pending.len(),
        1,
        "the interrupted group requeues instead of scanning whole"
    );
    let (sites, validated) = match &harness.book.info_return_pending[0] {
        InfoReturnPending::Multi {
            sites, validated, ..
        } => (sites.len(), *validated),
        InfoReturnPending::Singles(_) => panic!("a Multi group stays a Multi group"),
    };
    assert_eq!(sites, 80, "every site survives the interruption");
    assert_eq!(validated, 64, "the filter resumes after its bounded prefix");
    assert!(
        !harness
            .group_ops()
            .iter()
            .any(|(program, _)| *program == "p11_info_return"),
        "no return group links before its filter completes: {:?}",
        harness.group_ops()
    );
    // A revocation staged before the resume drops its site: the
    // resumed filter revalidates against the staged set.
    let revoke = TargetDelta {
        endpoints: vec![],
        objects: vec![],
        info_revoked: vec![EndpointId(0)],
    };
    let _ = harness.extend(revoke, &fixture.set);
    for _ in 0..4 {
        if harness.book.info_return_pending.is_empty() {
            break;
        }
        let _ = harness.extend(TargetDelta::default(), &fixture.set);
    }
    assert!(
        harness.book.info_return_pending.is_empty(),
        "the resumed filter completes instead of stranding the group"
    );
    let returns: Vec<Vec<u32>> = harness
        .group_ops()
        .into_iter()
        .filter_map(|(program, ids)| (program == "p11_info_return").then_some(ids))
        .collect();
    assert_eq!(
        returns.len(),
        1,
        "one return group links after the resume: {returns:?}"
    );
    assert_eq!(
        returns[0].len(),
        79,
        "the revoked site never links: {:?}",
        returns[0].len()
    );
    assert!(
        !returns[0].contains(&0),
        "the revoked site drops at publication: {:?}",
        returns[0]
    );
    assert!(
        !harness
            .ops()
            .iter()
            .any(|op| matches!(op, Op::PublishInfoKind(0, _))),
        "no kind publishes for the revoked site"
    );
}

/// Keymeta Task 7 revocation pacing (spec §17.4, INV-2): an expired
/// retry moves no pending queue storage — 4096 queued Singles keep
/// their backing buffers with zero attach attempts, not a whole-queue
/// copy to different storage preserving order.
#[test]
fn expired_retry_moves_no_pending_queue_storage() {
    let mut fixture = SetFixture::new(4096);
    let entries: Vec<(&'static str, u64)> = (0..4096u32)
        .map(|n| ("C_GetTokenInfo", 0x1000 + u64::from(n) * 0x10))
        .collect();
    let delta = absorb_named(&mut fixture, "a.so", &entries);
    assert_eq!(delta.endpoints.len(), 4096);
    let mut harness = Harness::new(4096, None);
    for endpoint in &delta.endpoints {
        harness.io.emfile_returns.insert(endpoint.id.0);
    }
    let mut unsubmitted = delta;
    for _ in 0..8 {
        if unsubmitted.endpoints.is_empty() {
            break;
        }
        let receipt = harness.extend(std::mem::take(&mut unsubmitted), &fixture.set);
        unsubmitted = receipt.deferred;
    }
    assert!(unsubmitted.endpoints.is_empty());
    assert_eq!(harness.book.info_return_pending.len(), 4096);
    let first_before = match &harness.book.info_return_pending[0] {
        InfoReturnPending::Singles(endpoint) => endpoint.id.0,
        InfoReturnPending::Multi { .. } => panic!("Singles stay Singles"),
    };
    let last_before = match &harness.book.info_return_pending[4095] {
        InfoReturnPending::Singles(endpoint) => endpoint.id.0,
        InfoReturnPending::Multi { .. } => panic!("Singles stay Singles"),
    };
    let (front_before, back_before) = harness.book.info_return_pending.as_slices();
    let front_ptr_before = front_before.as_ptr() as usize;
    let back_ptr_before = back_before.as_ptr() as usize;
    let front_len_before = front_before.len();
    let back_len_before = back_before.len();
    let revoke = TargetDelta {
        endpoints: vec![],
        objects: vec![],
        info_revoked: (0..4096u32).map(EndpointId).collect(),
    };
    let expired = ExtendWindow::new(
        1024,
        Instant::now().checked_sub(Duration::from_secs(1)).unwrap(),
    )
    .unwrap();
    let ops_before = harness.ops().len();
    let _ = harness.extend_with_custody(revoke, &fixture.set, expired, &mut || Ok(()));
    assert_eq!(
        harness.book.info_return_pending.len(),
        4096,
        "an expired retry consumes no revoked prefix"
    );
    assert_eq!(
        harness.ops().len(),
        ops_before,
        "zero attach attempts past the deadline"
    );
    let (front_after, back_after) = harness.book.info_return_pending.as_slices();
    assert_eq!(
        front_after.as_ptr() as usize,
        front_ptr_before,
        "the expired retry moves no front backing storage"
    );
    assert_eq!(
        back_after.as_ptr() as usize,
        back_ptr_before,
        "the expired retry moves no back backing storage"
    );
    assert_eq!(
        (front_after.len(), back_after.len()),
        (front_len_before, back_len_before),
        "the expired retry keeps both backing slices"
    );
    let first_after = match &harness.book.info_return_pending[0] {
        InfoReturnPending::Singles(endpoint) => endpoint.id.0,
        InfoReturnPending::Multi { .. } => panic!("Singles stay Singles"),
    };
    let last_after = match &harness.book.info_return_pending[4095] {
        InfoReturnPending::Singles(endpoint) => endpoint.id.0,
        InfoReturnPending::Multi { .. } => panic!("Singles stay Singles"),
    };
    assert_eq!(
        (first_after, last_after),
        (first_before, last_before),
        "the expired retry preserves queue order without moving storage"
    );
}

/// Keymeta Task 7 revocation pacing (spec §17.4, INV-2): a Multi
/// yield keeps its site storage across extends — an 80-site group
/// past one extend's visit allowance resumes in place with its
/// unvisited suffix uncopied, not rebuilt into a new vector.
#[test]
fn multi_yield_keeps_site_storage_without_copying_unvisited() {
    let mut fixture = SetFixture::new(128);
    let entries: Vec<(&'static str, u64)> = (0..80u32)
        .map(|n| ("C_GetInfo", 0x1000 + u64::from(n) * 0x10))
        .collect();
    let delta = absorb_named(&mut fixture, "a.so", &entries);
    assert_eq!(delta.endpoints.len(), 80);
    let mut harness = Harness::multi(128, None);
    for endpoint in &delta.endpoints {
        harness.io.emfile_returns.insert(endpoint.id.0);
    }
    let first = harness.extend(delta, &fixture.set);
    assert_eq!(first.info_return_deferred, 1);
    assert_eq!(harness.book.info_return_pending.len(), 1);
    let sites_ptr_before = match &harness.book.info_return_pending[0] {
        InfoReturnPending::Multi { sites, .. } => sites.as_ptr() as usize,
        InfoReturnPending::Singles(_) => panic!("a Multi group stays a Multi group"),
    };
    harness.io.emfile_returns.clear();
    let _ = harness.extend(TargetDelta::default(), &fixture.set);
    assert_eq!(
        harness.book.info_return_pending.len(),
        1,
        "the interrupted group requeues instead of scanning whole"
    );
    let (sites_len, validated, sites_ptr_after) = match &harness.book.info_return_pending[0] {
        InfoReturnPending::Multi {
            sites, validated, ..
        } => (sites.len(), *validated, sites.as_ptr() as usize),
        InfoReturnPending::Singles(_) => panic!("a Multi group stays a Multi group"),
    };
    assert_eq!(sites_len, 80, "every site survives the interruption");
    assert_eq!(validated, 64, "the filter resumes after its bounded prefix");
    assert_eq!(
        sites_ptr_after, sites_ptr_before,
        "the yield keeps the same site storage instead of copying unvisited sites"
    );
    assert!(
        !harness
            .group_ops()
            .iter()
            .any(|(program, _)| *program == "p11_info_return"),
        "no return group links before its filter completes: {:?}",
        harness.group_ops()
    );
}

/// Keymeta Task 7 revocation pacing (spec §17.4, INV-2): an EMFILE
/// after a completed Multi filter keeps the original site storage —
/// a 32-site group (within one extend's visit allowance) that
/// filters fully and then meets exhausted descriptors requeues its
/// original vector, cursor and mask, not a rebuilt survivors-only
/// copy — and links once descriptors free.
#[test]
fn multi_emfile_after_full_validation_keeps_original_site_storage() {
    let mut fixture = SetFixture::new(128);
    let entries: Vec<(&'static str, u64)> = (0..32u32)
        .map(|n| ("C_GetInfo", 0x1000 + u64::from(n) * 0x10))
        .collect();
    let delta = absorb_named(&mut fixture, "a.so", &entries);
    assert_eq!(delta.endpoints.len(), 32);
    let mut harness = Harness::multi(128, None);
    for endpoint in &delta.endpoints {
        harness.io.emfile_returns.insert(endpoint.id.0);
    }
    let first = harness.extend(delta, &fixture.set);
    assert_eq!(first.info_return_deferred, 1);
    assert_eq!(harness.book.info_return_pending.len(), 1);
    let sites_ptr_before = match &harness.book.info_return_pending[0] {
        InfoReturnPending::Multi { sites, .. } => sites.as_ptr() as usize,
        InfoReturnPending::Singles(_) => panic!("a Multi group stays a Multi group"),
    };
    // The filter completes (32 visits, within the 64 allowance) and
    // the attach meets EMFILE: the group requeues instead of linking.
    let second = harness.extend(TargetDelta::default(), &fixture.set);
    assert_eq!(second.info_return_deferred, 1);
    assert_eq!(
        harness.book.info_return_pending.len(),
        1,
        "the EMFILE group requeues instead of dropping"
    );
    let (sites_len, validated, sites_ptr_after) = match &harness.book.info_return_pending[0] {
        InfoReturnPending::Multi {
            sites, validated, ..
        } => (sites.len(), *validated, sites.as_ptr() as usize),
        InfoReturnPending::Singles(_) => panic!("a Multi group stays a Multi group"),
    };
    assert_eq!(sites_len, 32, "every site survives the EMFILE");
    assert_eq!(validated, 32, "the completed filter stays complete");
    assert_eq!(
        sites_ptr_after, sites_ptr_before,
        "the EMFILE keeps the original site storage instead of a survivors-only copy"
    );
    assert!(
        !harness
            .group_ops()
            .iter()
            .any(|(program, _)| *program == "p11_info_return"),
        "no return group links on EMFILE: {:?}",
        harness.group_ops()
    );
    // Descriptors free: the requeued original links once.
    harness.io.emfile_returns.clear();
    let _ = harness.extend(TargetDelta::default(), &fixture.set);
    assert!(
        harness.book.info_return_pending.is_empty(),
        "the requeued group completes instead of stranding"
    );
    let returns: Vec<Vec<u32>> = harness
        .group_ops()
        .into_iter()
        .filter_map(|(program, ids)| (program == "p11_info_return").then_some(ids))
        .collect();
    assert_eq!(returns.len(), 1, "one return group links: {returns:?}");
    assert_eq!(
        returns[0].len(),
        32,
        "every site links: {:?}",
        returns[0].len()
    );
}

/// Keymeta Task 7 revocation pacing (spec §17.4, INV-2): a new
/// epoch with many excluded sites charges each excluded index —
/// a 96-site group with 64 revoked sites that meets one more
/// revocation revalidates a bounded prefix (the 64 excluded) and
/// requeues, instead of walking all 96 indexes on 32 set lookups.
#[test]
fn multi_epoch_change_with_many_excluded_charges_each_site() {
    let mut fixture = SetFixture::new(128);
    let entries: Vec<(&'static str, u64)> = (0..96u32)
        .map(|n| ("C_GetInfo", 0x1000 + u64::from(n) * 0x10))
        .collect();
    let delta = absorb_named(&mut fixture, "a.so", &entries);
    assert_eq!(delta.endpoints.len(), 96);
    let mut harness = Harness::multi(128, None);
    for endpoint in &delta.endpoints {
        harness.io.emfile_returns.insert(endpoint.id.0);
    }
    let first = harness.extend(delta, &fixture.set);
    assert_eq!(first.info_return_deferred, 1);
    assert_eq!(harness.book.info_return_pending.len(), 1);
    harness.io.emfile_returns.clear();
    // Sixty-four revocations: the next filter visits and excludes
    // them, spending its whole allowance and requeueing.
    let revoke = TargetDelta {
        endpoints: vec![],
        objects: vec![],
        info_revoked: (0..64u32).map(EndpointId).collect(),
    };
    let _ = harness.extend(revoke, &fixture.set);
    assert_eq!(
        harness.book.info_return_pending.len(),
        1,
        "the interrupted filter requeues"
    );
    let validated = match &harness.book.info_return_pending[0] {
        InfoReturnPending::Multi { validated, .. } => *validated,
        InfoReturnPending::Singles(_) => panic!("a Multi group stays a Multi group"),
    };
    assert_eq!(validated, 64, "the filter resumes after its bounded prefix");
    // One more revocation bumps the epoch: the 64 excluded indexes
    // still cost visits, so the rebuild yields again instead of
    // completing on 32 set lookups.
    let bump = TargetDelta {
        endpoints: vec![],
        objects: vec![],
        info_revoked: vec![EndpointId(64)],
    };
    let _ = harness.extend(bump, &fixture.set);
    assert_eq!(
        harness.book.info_return_pending.len(),
        1,
        "the epoch rebuild yields on its excluded prefix instead of scanning whole"
    );
    let validated = match &harness.book.info_return_pending[0] {
        InfoReturnPending::Multi { validated, .. } => *validated,
        InfoReturnPending::Singles(_) => panic!("a Multi group stays a Multi group"),
    };
    assert_eq!(validated, 64, "each excluded index spends one visit credit");
    assert!(
        !harness
            .group_ops()
            .iter()
            .any(|(program, _)| *program == "p11_info_return"),
        "no return group links before the rebuild completes: {:?}",
        harness.group_ops()
    );
    // The rebuild finishes over the next extends and links only the
    // survivors (65..95).
    for _ in 0..4 {
        if harness.book.info_return_pending.is_empty() {
            break;
        }
        let _ = harness.extend(TargetDelta::default(), &fixture.set);
    }
    assert!(
        harness.book.info_return_pending.is_empty(),
        "the rebuild completes instead of stranding the group"
    );
    let returns: Vec<Vec<u32>> = harness
        .group_ops()
        .into_iter()
        .filter_map(|(program, ids)| (program == "p11_info_return").then_some(ids))
        .collect();
    assert_eq!(returns.len(), 1, "one return group links: {returns:?}");
    assert_eq!(
        returns[0].len(),
        31,
        "only survivors link: {:?}",
        returns[0].len()
    );
    assert!(
        returns[0].iter().all(|id| *id >= 65),
        "no revoked site links: {:?}",
        returns[0]
    );
}
