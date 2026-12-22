
#[test]
fn row_and_refresh_brackets_bound_interleaved_counts() {
    // Independent hand-scripted instants: row PRE=100, row lookup=120,
    // refresh PRE=140, refresh lookup=160, common POST=180. A count read
    // during either quantum cannot be observed before that lookup.
    let mut book = test_book(8, 8, None);
    let mut fixture = SetFixture::new(8);
    let delta = fixture.pass("a.so", 2);
    for endpoint in &delta.endpoints {
        book.published.insert(endpoint.id.0, endpoint.object);
    }
    struct InterleavedRows<'a> {
        inner: FakeRows,
        clock: &'a std::cell::Cell<u64>,
        lookups: std::collections::VecDeque<(u64, u64)>,
    }
    impl CallerUseIo for InterleavedRows<'_> {
        fn next_key(&mut self, after: Option<&CallerObjectKey>) -> Result<Option<CallerObjectKey>> {
            self.inner.next_key(after)
        }

        fn lookup(&mut self, key: &CallerObjectKey) -> Result<Option<CallerObjectUse>> {
            let (lookup_ns, count) = self.lookups.pop_front().expect("scripted count lookup");
            let mut value = self.inner.lookup(key)?;
            value.as_mut().unwrap().entry_count = count;
            self.clock.set(lookup_ns + 20);
            Ok(value)
        }
    }
    let clock = std::cell::Cell::new(100);
    let mut rows = InterleavedRows {
        inner: FakeRows::default(),
        clock: &clock,
        lookups: [(120, 5), (160, 6)].into(),
    };
    rows.inner.insert(key(1, 0), Some(value(40, 0)));
    let window = ReadWindow::new(16, Instant::now() + Duration::from_secs(5)).unwrap();
    let mut batch = read_witnesses_from(None, &mut book, CapturePhase::Active, window);
    read_rows_from_with_clock(&mut rows, &mut book, &mut batch, window, 8, &mut || {
        clock.get()
    });
    assert_eq!(batch.rows[0].entry_count, 5);
    assert_eq!(
        batch.counts[0].count, 6,
        "a call between lookups advances the count"
    );
    assert_eq!(batch.rows_anchor_ns, 100, "row PRE precedes its lookup");
    assert_eq!(
        batch.counts_read_ns, 140,
        "refresh PRE precedes its own lookup"
    );
    assert!(
        batch.counts_read_ns > 120,
        "refresh PRE follows the row lookup"
    );
    assert!(
        batch.rows_read_ns >= 160,
        "observation POST bounds the refresh lookup"
    );
    assert_eq!(batch.rows_read_ns, 180);
}

#[test]
fn count_refresh_with_a_zero_row_bound_reads_nothing() {
    let mut rows = FakeRows {
        batch_supported: true,
        ..Default::default()
    };
    rows.insert(key(1, 0), Some(value(40, 0)));
    let mut cursor = witnessed(&mut rows, 64);
    set_count(&mut rows, 1, 6);
    rows.syscalls = 0;
    rows.batch_calls = 0;
    let read = cursor.refresh_with(&mut rows, 0, Instant::now() + Duration::from_secs(5));
    assert!(read.row_bound_reached && read.visited == 0);
    assert!(read.updates.is_empty());
    assert_eq!(rows.syscalls, 0);
    assert_eq!(rows.batch_calls, 0);
}

#[test]
fn count_refresh_clamps_at_the_saturation_ceiling() {
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    let mut cursor = witnessed(&mut rows, 64);
    set_count(&mut rows, 1, CALLER_ENTRY_COUNT_SATURATED + 4);
    let window = Instant::now() + Duration::from_secs(5);
    let read = cursor.refresh_with(&mut rows, 100, window);
    assert_eq!(read.updates.len(), 1);
    assert_eq!(
        read.updates[0].1.saturated_entry_count(),
        CALLER_ENTRY_COUNT_SATURATED
    );
    // Past the ceiling the published count rests: no further updates.
    set_count(&mut rows, 1, u64::MAX);
    let again = cursor.refresh_with(&mut rows, 100, window);
    assert!(again.updates.is_empty() && again.gaps.is_empty());
}

#[test]
fn witness_reads_carry_first_sight_counts_and_refresh_them_within_the_same_window() {
    let mut book = test_book(8, 8, None);
    let mut fixture = SetFixture::new(8);
    let delta = fixture.pass("a.so", 2);
    for endpoint in &delta.endpoints {
        book.published.insert(endpoint.id.0, endpoint.object);
    }
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    rows.insert(
        key(2, 0),
        Some(CallerObjectUse {
            entry_count: 3,
            ..value(40, 1)
        }),
    );
    let window = ReadWindow::new(16, Instant::now() + Duration::from_secs(5)).unwrap();
    // First read: rows carry their first-sight counts; the refresh finds no
    // advance past the just-seeded baselines.
    let mut first = read_witnesses_from(None, &mut book, CapturePhase::Active, window);
    read_rows_from_with(&mut rows, &mut book, &mut first, window, 8);
    assert_eq!(first.rows.len(), 2);
    assert_eq!(first.rows[0].entry_count, 1);
    assert_eq!(first.rows[1].entry_count, 3);
    assert!(first.counts.is_empty());
    assert!(first.refresh_sweep_completed && !first.refresh_sweep_gaps);
    // Second read: the new row reports with its count, the advanced row
    // refreshes, the quiet row stays silent.
    rows.insert(key(3, 0), Some(value(40, 0)));
    set_count(&mut rows, 1, 9);
    let mut second = read_witnesses_from(None, &mut book, CapturePhase::Active, window);
    read_rows_from_with(&mut rows, &mut book, &mut second, window, 8);
    assert_eq!(second.rows.len(), 1);
    assert_eq!(second.rows[0].entry_count, 1);
    assert_eq!(second.counts.len(), 1);
    assert_eq!(second.counts[0].object, delta.endpoints[0].object);
    assert_eq!(second.counts[0].image.task_cookie, 1);
    assert_eq!(second.counts[0].image.exec_id, 7);
    assert_eq!(second.counts[0].count, 9);
    assert!(second.refresh_sweep_completed);
}

#[test]
fn a_count_decrease_in_a_witness_read_lands_in_integrity_never_in_counts() {
    let mut book = test_book(8, 8, None);
    let mut fixture = SetFixture::new(8);
    let delta = fixture.pass("a.so", 2);
    for endpoint in &delta.endpoints {
        book.published.insert(endpoint.id.0, endpoint.object);
    }
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    let window = ReadWindow::new(16, Instant::now() + Duration::from_secs(5)).unwrap();
    let mut first = read_witnesses_from(None, &mut book, CapturePhase::Active, window);
    read_rows_from_with(&mut rows, &mut book, &mut first, window, 8);
    set_count(&mut rows, 1, 9);
    let mut second = read_witnesses_from(None, &mut book, CapturePhase::Active, window);
    read_rows_from_with(&mut rows, &mut book, &mut second, window, 8);
    assert_eq!(second.counts.len(), 1);
    set_count(&mut rows, 1, 4);
    let mut third = read_witnesses_from(None, &mut book, CapturePhase::Active, window);
    read_rows_from_with(&mut rows, &mut book, &mut third, window, 8);
    assert!(third.counts.is_empty(), "a decrease is never published");
    assert_eq!(third.integrity.len(), 1);
    assert_eq!(third.integrity_total, 1);
    assert_eq!(book.integrity_total, 1);
    assert!(
        third.integrity[0].reason.contains("decreased 9->4")
            && third.integrity[0].reason.contains("stays 9"),
        "{}",
        third.integrity[0].reason
    );
}

#[test]
fn count_refresh_records_read_failures_and_marks_gappy_sweeps() {
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    rows.insert(key(2, 0), Some(value(40, 0)));
    let mut cursor = witnessed(&mut rows, 64);
    set_count(&mut rows, 1, 6);
    set_count(&mut rows, 2, 7);
    rows.unreadable.insert(2);
    let window = Instant::now() + Duration::from_secs(5);
    let read = cursor.refresh_with(&mut rows, 100, window);
    assert_eq!(updates_of(&read), [(1, 6)]);
    assert_eq!(read.read_failures.len(), 1);
    assert!(
        read.sweep_completed && read.sweep_gaps,
        "the sweep skipped a row"
    );
    // The skipped row is retried by the next sweep, never dropped.
    rows.unreadable.clear();
    let retried = cursor.refresh_with(&mut rows, 100, window);
    assert_eq!(updates_of(&retried), [(2, 7)]);
    assert!(retried.sweep_completed && !retried.sweep_gaps);
}

/// A corrupt re-read names an endpoint the capture never published, or
/// one bound to another object: integrity evidence with the raw key and
/// value, never a `published` indexing panic and never a published
/// count (H-C3R2).
#[test]
fn a_refresh_value_naming_an_unpublished_or_rebound_endpoint_is_integrity() {
    let mut book = test_book(8, 8, None);
    let mut fixture = SetFixture::new(8);
    let first = fixture.pass("a.so", 1);
    let second = fixture.pass("b.so", 1);
    for endpoint in first.endpoints.iter().chain(&second.endpoints) {
        book.published.insert(endpoint.id.0, endpoint.object);
    }
    let other = second.endpoints[0];
    assert_ne!(
        other.object, first.endpoints[0].object,
        "the second provider retains another object"
    );
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    rows.insert(key(2, 0), Some(value(40, 0)));
    let window = ReadWindow::new(16, Instant::now() + Duration::from_secs(5)).unwrap();
    let mut seen = read_witnesses_from(None, &mut book, CapturePhase::Active, window);
    read_rows_from_with(&mut rows, &mut book, &mut seen, window, 8);
    assert_eq!(seen.rows.len(), 2);
    assert!(seen.counts.is_empty());
    // Both rows advance, but their re-read values name endpoints that
    // no longer validate: never published, and bound to another object.
    set_count(&mut rows, 1, 9);
    set_count(&mut rows, 2, 9);
    let (_, one) = rows
        .rows
        .get_mut(&super::super::callers::row_key(&key(1, 0)))
        .unwrap();
    one.as_mut().unwrap().witness_endpoint = 7;
    let (_, two) = rows
        .rows
        .get_mut(&super::super::callers::row_key(&key(2, 0)))
        .unwrap();
    two.as_mut().unwrap().witness_endpoint = other.id.0;
    let mut reread = read_witnesses_from(None, &mut book, CapturePhase::Active, window);
    read_rows_from_with(&mut rows, &mut book, &mut reread, window, 8);
    assert!(reread.counts.is_empty(), "no corrupt count publishes");
    assert_eq!(reread.integrity.len(), 2);
    assert_eq!(reread.integrity_total, 2);
    assert_eq!(book.integrity_total, 2);
    let reasons: Vec<&str> = reread
        .integrity
        .iter()
        .map(|row| row.reason.as_str())
        .collect();
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("never published")),
        "{reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("bound to object")),
        "{reasons:?}"
    );
    assert!(
        reread.integrity.iter().all(|row| row.value.is_some()),
        "the corrupt values stay as evidence"
    );
}

/// The descriptor preflight admits exactly the usage shape on
/// every build and flag: Singles N=4096 needs 4096 + 3 + 64 =
/// 4163 free descriptors (2 roots + DISCOVERY + reserve), and one
/// fewer refuses. The optional INFO ring is never preflighted —
/// even with `--provider-info` requested, where exactly 4163
/// free must still admit (the ring open at activation is the
/// soft probe, degrading the INFO lane alone on `EMFILE`).
/// Info returns stay excluded the same way.
#[test]
fn fd_preflight_counts_two_roots_plus_discovery_ring() {
    for backend in [AttachBackend::Singles, AttachBackend::Multi] {
        let links = entry_link_bound(backend, 4096);
        let need = links + 3 + ATTACH_PREFLIGHT_FD_RESERVE;
        assert!(
            fd_preflight(backend, 4096, need + 100, 100).is_ok(),
            "{backend:?}: 4096 entries fit in {need} free descriptors"
        );
        assert!(
            fd_preflight(backend, 4096, need - 1 + 100, 100).is_err(),
            "{backend:?}: 4096 entries refuse {} free descriptors",
            need - 1
        );
    }
    assert_eq!(entry_link_bound(AttachBackend::Singles, 4096), 4096);
}

/// One named-entries pass over a fresh provider: entries are
/// (function name, file offset) pairs, so info endpoints absorb
/// with their kinds. Scan-only entries lower as `unknown` names (a
/// positional guess, never presented); the names below stand in for
/// the operator-authorized claim a manifest-backed lowering would
/// produce, which is exactly the input `absorb` reads.
fn absorb_named(
    fixture: &mut SetFixture,
    name: &str,
    entries: &[(&'static str, u64)],
) -> TargetDelta {
    let path = fx::provider(&fixture.dir, name, &format!("provider-{name}"));
    fixture.paths.push(path);
    let files: Vec<(&std::path::Path, String)> = fixture
        .paths
        .iter()
        .map(|path| (path.as_path(), format!("sha-{}", path.display())))
        .collect();
    let borrowed: Vec<(&std::path::Path, &str)> = files
        .iter()
        .map(|(path, sha)| (*path, sha.as_str()))
        .collect();
    let pins = fx::pass_pins(&borrowed);
    let offsets: Vec<u64> = entries.iter().map(|(_, offset)| *offset).collect();
    let scanned = fx::module(&pins, fixture.paths.last().unwrap(), &offsets);
    let mut plan = fx::lower_named(
        &[scanned],
        &pins,
        AdmissionPolicy::Inventory(fixture.set.budget()),
    );
    for index in 0..plan.slots.len() {
        if !plan.is_active(index as u32) {
            continue;
        }
        let offset = plan.slots[index].file_offset;
        if let Some((entry_name, _)) = entries.iter().find(|(_, want)| *want == offset) {
            plan.slots[index].names = vec![entry_name.to_string()];
        }
    }
    fixture.set.absorb(&plan, &pins).delta
}

/// Keymeta Task 7 (spec §17.4): info endpoints link the inventory
/// info entry pair (per ABI); every other endpoint keeps its usage
/// entry. Cold-only proof at selection time.
#[test]
fn info_entry_selection_pins_the_cold_pair() {
    use p11scope_manifest::elf::ElfAbi;
    assert_eq!(
        entry_program_for(ElfAbi::Lp64, None),
        "p11_usage_entry_lp64"
    );
    assert_eq!(
        entry_program_for(ElfAbi::Ilp32, None),
        "p11_usage_entry_ia32"
    );
    for kind in [1, 2, 3] {
        assert_eq!(
            entry_program_for(ElfAbi::Lp64, Some(kind)),
            "p11_info_entry_lp64",
            "kind {kind}"
        );
        assert_eq!(
            entry_program_for(ElfAbi::Ilp32, Some(kind)),
            "p11_info_entry_ia32",
            "kind {kind}"
        );
    }
}

/// Keymeta Task 7 Singles routing (spec §17.4, fix8 I1): the info
/// entries substitute usage entries (+0 entry links) and each info
/// endpoint attempts one return link (+1 per info endpoint). The
/// kind publishes once per endpoint, after its return link.
#[test]
fn singles_info_endpoints_substitute_entries_and_attempt_one_return_each() {
    use p11scope_ebpf_common::inventory_info::{INFO_KIND_PROVIDER, INFO_KIND_TOKEN};
    let mut fixture = SetFixture::new(64);
    let delta = absorb_named(
        &mut fixture,
        "a.so",
        &[
            ("C_GetInfo", 0x1000),
            ("C_GetTokenInfo", 0x1010),
            ("C_Sign", 0x1020),
        ],
    );
    assert_eq!(delta_ids(&delta), [0, 1, 2]);
    assert_eq!(delta.endpoints[0].info_kind, Some(INFO_KIND_PROVIDER));
    assert_eq!(delta.endpoints[1].info_kind, Some(INFO_KIND_TOKEN));
    assert_eq!(delta.endpoints[2].info_kind, None);
    let mut harness = Harness::new(64, None);
    let receipt = harness.extend(delta, &fixture.set);
    assert_eq!(ids(&receipt.attached), [0, 1, 2]);
    assert_eq!(receipt.info_return_deferred, 0);
    let log = harness.io.log.lock().unwrap();
    assert_eq!(log.programs.get(&0), Some(&"p11_info_entry_lp64"));
    assert_eq!(log.programs.get(&1), Some(&"p11_info_entry_lp64"));
    assert_eq!(log.programs.get(&2), Some(&"p11_usage_entry_lp64"));
    let returns: Vec<u32> = log
        .ops
        .iter()
        .filter_map(|op| match op {
            Op::Return(id) => Some(*id),
            _ => None,
        })
        .collect();
    assert_eq!(returns, [0, 1], "one attempted return per info endpoint");
    let published: Vec<(u32, u8)> = log
        .ops
        .iter()
        .filter_map(|op| match op {
            Op::PublishInfoKind(endpoint, kind) => Some((*endpoint, *kind)),
            _ => None,
        })
        .collect();
    assert_eq!(
        published,
        [(0, INFO_KIND_PROVIDER), (1, INFO_KIND_TOKEN)],
        "each kind publishes once, after its return link"
    );
}

/// Keymeta Task 7 Multi routing (spec §17.4, fix8 I1): the info
/// endpoints split out of their usage groups into their own groups
/// per (object, info entry program): +G entry-group links and +G
/// return-group links, where G is the number of distinct (object,
/// ABI) info pairs (one provider object × one ABI here). Each info
/// entry group attempts its return group inline, before its members
/// mark attached, so every member still lands in exactly one receipt
/// bucket.
#[test]
fn multi_info_endpoints_split_into_their_own_entry_and_return_groups() {
    let mut fixture = SetFixture::new(64);
    let delta = absorb_named(
        &mut fixture,
        "a.so",
        &[
            ("C_GetInfo", 0x1000),
            ("C_GetTokenInfo", 0x1010),
            ("C_Sign", 0x1020),
        ],
    );
    let mut harness = Harness::multi(64, None);
    let receipt = harness.extend(delta, &fixture.set);
    assert_eq!(ids(&receipt.attached), [0, 1, 2]);
    assert_eq!(receipt.info_return_deferred, 0);
    assert_eq!(
        harness.group_ops(),
        [
            ("p11_info_entry_lp64", vec![0, 1]),
            ("p11_info_return", vec![0, 1]),
            ("p11_usage_entry_lp64", vec![2]),
        ],
        "info entry group (+G) with its return group (+G), then the usage group"
    );
    harness.assert_group_invariants();
}

/// Keymeta Task 7 EMFILE deferral (spec §17.4, N4): a return link
/// that meets EMFILE leaves the endpoint attached (the usage entry
/// still records), reports the named counted `info_return_deferred`
/// gap, keeps kind 0 (no stash, zero `INFO_START` rows), and retries
/// from the private pending list on a later extend: the retry links
/// the return, publishes `INFO_KIND` once, and info records flow.
#[test]
fn info_return_emfile_defers_with_the_named_gap_and_retries() {
    use p11scope_ebpf_common::inventory_info::INFO_KIND_TOKEN;
    let mut fixture = SetFixture::new(64);
    let delta = absorb_named(
        &mut fixture,
        "a.so",
        &[("C_GetInfo", 0x1000), ("C_GetTokenInfo", 0x1010)],
    );
    let mut harness = Harness::new(64, None);
    harness.io.emfile_returns.insert(1);
    let receipt = harness.extend(delta, &fixture.set);
    assert_eq!(ids(&receipt.attached), [0, 1], "entries still link");
    assert_eq!(receipt.info_return_deferred, 1);
    assert!(!receipt.fd_exhausted, "the capture never stops");
    assert_eq!(harness.book.info_return_pending.len(), 1);
    let published: Vec<(u32, u8)> = harness
        .ops()
        .into_iter()
        .filter_map(|op| match op {
            Op::PublishInfoKind(endpoint, kind) => Some((endpoint, kind)),
            _ => None,
        })
        .collect();
    assert_eq!(published.len(), 1, "kind 0 keeps endpoint 1 unpublished");
    assert_eq!(published[0].0, 0);
    // The retry links the return and publishes the kind once.
    harness.io.emfile_returns.clear();
    let receipt = harness.extend(TargetDelta::default(), &fixture.set);
    assert_eq!(receipt.info_return_deferred, 0);
    assert!(harness.book.info_return_pending.is_empty());
    let published: Vec<(u32, u8)> = harness
        .ops()
        .into_iter()
        .filter_map(|op| match op {
            Op::PublishInfoKind(endpoint, kind) => Some((endpoint, kind)),
            _ => None,
        })
        .collect();
    assert_eq!(published.len(), 2);
    assert!(published.contains(&(1, INFO_KIND_TOKEN)));
    let returns = harness
        .ops()
        .into_iter()
        .filter(|op| matches!(op, Op::Return(_)))
        .count();
    assert_eq!(returns, 2, "both info returns end linked");
}

/// Keymeta Task 7 revocation (spec §17.4): a later pass that proves
/// an attached endpoint's names aliased clears its INFO_KIND cell
/// (barring new stashes), purges its pending info return (never
/// retried, never published) and leaves usage coverage intact —
/// the endpoint stays attached with its entry link held.
#[test]
fn extend_revokes_info_kinds_purges_pendings_and_keeps_usage() {
    let mut fixture = SetFixture::new(64);
    let delta = absorb_named(
        &mut fixture,
        "a.so",
        &[("C_GetInfo", 0x1000), ("C_GetTokenInfo", 0x1010)],
    );
    let mut harness = Harness::new(64, None);
    harness.io.emfile_returns.insert(1);
    let first = harness.extend(delta, &fixture.set);
    assert_eq!(ids(&first.attached), [0, 1], "entries still link");
    assert_eq!(first.info_return_deferred, 1);
    assert_eq!(harness.book.info_return_pending.len(), 1);
    let revoke = TargetDelta {
        endpoints: vec![],
        objects: vec![],
        info_revoked: vec![EndpointId(0), EndpointId(1)],
    };
    let receipt = harness.extend(revoke, &fixture.set);
    assert_eq!(receipt.info_revoked, 2);
    assert_eq!(receipt.info_revoke_failed, 0);
    assert!(
        harness.book.info_return_pending.is_empty(),
        "revocation purges pending info returns"
    );
    let revoked: Vec<u32> = harness
        .ops()
        .into_iter()
        .filter_map(|op| match op {
            Op::RevokeInfoKind(id) => Some(id),
            _ => None,
        })
        .collect();
    assert_eq!(revoked, [0, 1], "both cells clear");
    assert!(harness.book.attached.contains(&0));
    assert!(harness.book.attached.contains(&1));
    assert!(!harness.book.failed.contains_key(&0));
    assert!(!harness.book.failed.contains_key(&1));
    // No retry after the purge: clearing EMFILE and extending links
    // nothing new and publishes nothing for the revoked endpoint.
    harness.io.emfile_returns.clear();
    let ops_before = harness.ops().len();
    let _ = harness.extend(TargetDelta::default(), &fixture.set);
    assert_eq!(
        harness.ops().len(),
        ops_before,
        "purged pendings never retry"
    );
    let published: Vec<(u32, u8)> = harness
        .ops()
        .into_iter()
        .filter_map(|op| match op {
            Op::PublishInfoKind(endpoint, kind) => Some((endpoint, kind)),
            _ => None,
        })
        .collect();
    assert!(
        published.iter().all(|(endpoint, _)| *endpoint == 0),
        "only the pre-revocation publish stands: {published:?}"
    );
}

/// Keymeta Task 7 revocation (spec §17.4): an endpoint revoked
/// before its first extend attaches as usage-only — the info entry
/// never links, no return links, no kind publishes — while the
/// revocation still counts.
#[test]
fn extend_downgrades_revoked_fresh_endpoints_to_usage_only() {
    let mut fixture = SetFixture::new(64);
    let mut delta = absorb_named(&mut fixture, "a.so", &[("C_GetTokenInfo", 0x1010)]);
    assert!(delta.endpoints[0].info_kind.is_some());
    delta.info_revoked.push(delta.endpoints[0].id);
    let mut harness = Harness::new(64, None);
    let receipt = harness.extend(delta, &fixture.set);
    assert_eq!(receipt.info_revoked, 1);
    assert_eq!(receipt.info_revoke_failed, 0);
    assert_eq!(ids(&receipt.attached), [0], "the usage entry still links");
    let log = harness.io.log.lock().unwrap();
    assert_eq!(
        log.programs.get(&0),
        Some(&"p11_usage_entry_lp64"),
        "a revoked fresh endpoint links the usage entry"
    );
    assert!(
        !log.ops.iter().any(|op| matches!(op, Op::Return(_))),
        "no info return links: {:?}",
        log.ops
    );
    assert!(
        !log.ops
            .iter()
            .any(|op| matches!(op, Op::PublishInfoKind(..))),
        "no kind publishes: {:?}",
        log.ops
    );
    assert!(
        log.ops.iter().any(|op| matches!(op, Op::RevokeInfoKind(0))),
        "the cell clears: {:?}",
        log.ops
    );
}

/// Keymeta Task 7 hazard admission (spec §17.4): on a kernel the
/// self-probe reports affected — the 6.11–6.13
/// uretprobe-vs-seccomp behavior, injected here as a verdict, never
/// a version range (`uretprobe_hazard` proves the kernel and
/// forbids `uname`) — an info endpoint attaches usage-only: the
/// usage entry links, no return links, no kind publishes, and the
/// refusal counts the named gap.
#[test]
fn info_returns_refused_on_affected_kernels_attach_usage_only() {
    let mut fixture = SetFixture::new(64);
    let delta = absorb_named(&mut fixture, "a.so", &[("C_GetTokenInfo", 0x1010)]);
    assert!(delta.endpoints[0].info_kind.is_some());
    let mut harness = Harness::new(64, None);
    harness.book.set_info_return_gate(Box::new(|_, _| {
        Err(crate::uretprobe_hazard::Action::Refuse(
            "this kernel filters the uretprobe trampoline's syscall through seccomp \
             (self-probe: the probe child was killed by SIGSYS) and a sibling thread \
             may be confined or the target may install a filter after attach, so \
             attaching a uretprobe might kill it"
                .into(),
        ))
    }));
    let receipt = harness.extend(delta, &fixture.set);
    assert_eq!(receipt.info_return_refused_hazard, 1);
    assert_eq!(ids(&receipt.attached), [0], "the usage entry still links");
    let log = harness.io.log.lock().unwrap();
    assert_eq!(
        log.programs.get(&0),
        Some(&"p11_usage_entry_lp64"),
        "a hazard-refused endpoint links the usage entry"
    );
    assert!(
        !log.ops.iter().any(|op| matches!(op, Op::Return(_))),
        "no info return links: {:?}",
        log.ops
    );
    assert!(
        !log.ops
            .iter()
            .any(|op| matches!(op, Op::PublishInfoKind(..))),
        "no kind publishes: {:?}",
        log.ops
    );
}

/// Keymeta Task 7 hazard admission (spec §17.4): on an unknown
/// kernel — the probe could not reach a verdict — a Multi info
/// group downgrades every member: usage entries link in their
/// groups, no return group links, no kind publishes, and the
/// refusal counts one per member.
#[test]
fn info_returns_refused_on_unknown_kernels_skip_multi_return_groups() {
    let mut fixture = SetFixture::new(64);
    let delta = absorb_named(
        &mut fixture,
        "a.so",
        &[("C_GetInfo", 0x1000), ("C_GetTokenInfo", 0x1010)],
    );
    let mut harness = Harness::multi(64, None);
    harness.book.set_info_return_gate(Box::new(|_, _| {
        Err(crate::uretprobe_hazard::Action::Refuse(
            "this kernel could not be shown to exempt the uretprobe trampoline's \
             syscall (the probe child exited 3); a sibling thread may be confined \
             or the target may install a filter after attach, so attaching a \
             uretprobe might kill it"
                .into(),
        ))
    }));
    let receipt = harness.extend(delta, &fixture.set);
    assert_eq!(receipt.info_return_refused_hazard, 2);
    assert_eq!(ids(&receipt.attached), [0, 1]);
    assert_eq!(
        harness.group_ops(),
        [("p11_usage_entry_lp64", vec![0, 1])],
        "usage entries link in their group: {:?}",
        harness.group_ops()
    );
    assert!(
        !harness
            .ops()
            .iter()
            .any(|op| matches!(op, Op::PublishInfoKind(..))),
        "no kind publishes: {:?}",
        harness.ops()
    );
}

/// Keymeta Task 7 hazard admission (spec §17.4): the first refusal
/// sticks for the capture — later extends downgrade without
/// re-probing, so an affected kernel sees exactly one self-probe no
/// matter how many info endpoints arrive afterwards.
#[test]
fn info_return_refusal_is_sticky_and_probes_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mut fixture = SetFixture::new(64);
    let first = absorb_named(&mut fixture, "a.so", &[("C_GetTokenInfo", 0x1010)]);
    let mut harness = Harness::new(64, None);
    let probes = std::sync::Arc::new(AtomicUsize::new(0));
    let counting = probes.clone();
    harness.book.set_info_return_gate(Box::new(move |_, _| {
        counting.fetch_add(1, Ordering::SeqCst);
        Err(crate::uretprobe_hazard::Action::Refuse(
            "this kernel filters the uretprobe trampoline's syscall".into(),
        ))
    }));
    let receipt = harness.extend(first, &fixture.set);
    assert_eq!(receipt.info_return_refused_hazard, 1);
    assert_eq!(probes.load(Ordering::SeqCst), 1);
    // The verdict source turns clean, but the capture already
    // refused: the next info endpoint still downgrades, with no
    // second probe.
    harness.book.set_info_return_gate(Box::new(|_, _| {
        Ok(crate::uretprobe_hazard::ReturnProbeAdmission::for_test())
    }));
    let second = absorb_named(&mut fixture, "b.so", &[("C_GetInfo", 0x1000)]);
    let receipt = harness.extend(second, &fixture.set);
    assert_eq!(receipt.info_return_refused_hazard, 1);
    assert_eq!(probes.load(Ordering::SeqCst), 1, "no second probe");
    let log = harness.io.log.lock().unwrap();
    assert_eq!(log.programs.get(&1), Some(&"p11_usage_entry_lp64"));
    assert!(
        !log.ops.iter().any(|op| matches!(op, Op::Return(_))),
        "no info return links: {:?}",
        log.ops
    );
}

/// A failed INFO lane (its programs refused to load, or its ring
/// refused to open) degrades alone: info endpoints link their
/// usage entries, no return links and no kind publishes happen,
/// each downgrade counts, the named cause rides the first
/// receipt exactly once, and usage endpoints beside them attach
/// untouched.
#[test]
fn info_lane_unavailable_attaches_usage_only_and_names_the_gap_once() {
    let mut fixture = SetFixture::new(64);
    let delta = absorb_named(
        &mut fixture,
        "a.so",
        &[("C_GetTokenInfo", 0x1010), ("C_Sign", 0x2000)],
    );
    assert!(delta.endpoints[0].info_kind.is_some());
    assert!(delta.endpoints[1].info_kind.is_none());
    let mut harness = Harness::new(64, None);
    harness.book.info_lane_gap =
        Some("provider-info program p11_info_entry_lp64 failed to load: injected".into());
    let receipt = harness.extend(delta, &fixture.set);
    assert_eq!(ids(&receipt.attached), [0, 1], "usage rows still attach");
    assert_eq!(receipt.info_lane_unavailable, 1);
    assert_eq!(
        receipt.info_lane_reason.as_deref(),
        Some("provider-info program p11_info_entry_lp64 failed to load: injected")
    );
    assert_eq!(receipt.info_return_refused_hazard, 0);
    {
        let log = harness.io.log.lock().unwrap();
        assert_eq!(
            log.programs.get(&0),
            Some(&"p11_usage_entry_lp64"),
            "a degraded info endpoint links the usage entry"
        );
        assert!(
            !log.ops.iter().any(|op| matches!(op, Op::Return(_))),
            "no info return links: {:?}",
            log.ops
        );
        assert!(
            !log.ops
                .iter()
                .any(|op| matches!(op, Op::PublishInfoKind(..))),
            "no kind publishes: {:?}",
            log.ops
        );
    }
    // Later info endpoints keep downgrading counted, but the
    // named cause is reported only on the first receipt.
    let second = absorb_named(&mut fixture, "b.so", &[("C_GetInfo", 0x1000)]);
    let receipt = harness.extend(second, &fixture.set);
    assert_eq!(ids(&receipt.attached), [2]);
    assert_eq!(receipt.info_lane_unavailable, 1);
    assert_eq!(receipt.info_lane_reason, None);
}

/// Keymeta Task 7 hazard admission (spec §17.4): a Singles info
/// return parked by EMFILE drops at its retry once the gate
/// refuses — counted once — instead of linking.
#[test]
fn info_return_refusal_drops_pending_singles_returns() {
    let mut fixture = SetFixture::new(64);
    let delta = absorb_named(&mut fixture, "a.so", &[("C_GetTokenInfo", 0x1010)]);
    let mut harness = Harness::new(64, None);
    harness.io.emfile_returns.insert(0);
    let first = harness.extend(delta, &fixture.set);
    assert_eq!(first.info_return_deferred, 1);
    assert_eq!(harness.book.info_return_pending.len(), 1);
    harness.io.emfile_returns.clear();
    harness.book.set_info_return_gate(Box::new(|_, _| {
        Err(crate::uretprobe_hazard::Action::Refuse(
            "this kernel filters the uretprobe trampoline's syscall".into(),
        ))
    }));
    let returns_before = harness
        .ops()
        .iter()
        .filter(|op| matches!(op, Op::Return(_)))
        .count();
    let receipt = harness.extend(TargetDelta::default(), &fixture.set);
    assert_eq!(receipt.info_return_refused_hazard, 1);
    assert!(
        harness.book.info_return_pending.is_empty(),
        "the refused pending drops instead of retrying"
    );
    assert_eq!(
        harness
            .ops()
            .iter()
            .filter(|op| matches!(op, Op::Return(_)))
            .count(),
        returns_before,
        "no return links after the refusal"
    );
}

/// Keymeta Task 7 hazard admission (spec §17.4): a parked Multi
/// info-return group drops whole at its retry once the gate
/// refuses — counted per site — instead of filtering or linking.
#[test]
fn info_return_refusal_drops_pending_multi_groups() {
    let mut fixture = SetFixture::new(64);
    let delta = absorb_named(
        &mut fixture,
        "a.so",
        &[
            ("C_GetInfo", 0x1000),
            ("C_GetTokenInfo", 0x1010),
            ("C_GetMechanismInfo", 0x1020),
        ],
    );
    let mut harness = Harness::multi(64, None);
    for endpoint in &delta.endpoints {
        harness.io.emfile_returns.insert(endpoint.id.0);
    }
    let first = harness.extend(delta, &fixture.set);
    assert_eq!(first.info_return_deferred, 1);
    assert_eq!(harness.book.info_return_pending.len(), 1);
    harness.io.emfile_returns.clear();
    harness.book.set_info_return_gate(Box::new(|_, _| {
        Err(crate::uretprobe_hazard::Action::Refuse(
            "this kernel filters the uretprobe trampoline's syscall".into(),
        ))
    }));
    let receipt = harness.extend(TargetDelta::default(), &fixture.set);
    assert_eq!(receipt.info_return_refused_hazard, 3);
    assert!(
        harness.book.info_return_pending.is_empty(),
        "the refused group drops instead of retrying"
    );
    assert!(
        !harness
            .group_ops()
            .iter()
            .any(|(program, _)| *program == "p11_info_return"),
        "no return group links after the refusal: {:?}",
        harness.group_ops()
    );
}
