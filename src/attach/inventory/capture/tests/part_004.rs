/// The C5.2 review scenario up to the clean health read: the ring was
/// last proven drained at 60; a nonleader exec at 150 left a malformed
/// record that is still in the ring when health reads clean at 200.
fn book_with_a_pending_bad_record(scope_pid: Option<u32>) -> CaptureBook {
    let mut book = CaptureBook::new(
        budget(8),
        8,
        scope_pid.map(|pid| ScopeIncarnation {
            pid,
            start_time: None,
        }),
        50,
    );
    drained_service(&mut book, 60);
    book.observe_lifecycle(&CaptureHealth {
        discovery_counters: Some([0; 5]),
        ..CaptureHealth::default()
    });
    book.health_ns = 200;
    book
}

#[test]
fn an_undatable_lifecycle_loss_is_dated_at_the_last_proven_drain() {
    // C5.2 review fix 1: a record that cannot be decoded (or decodes as
    // malformed) carries no instant and may have sat in the ring before
    // the last clean health read. It is dated at the start of the last
    // drain that emptied the ring, never at that health read.
    let window = ReadWindow::new(8, Instant::now() + Duration::from_secs(5)).unwrap();
    for scope in [Some(40), None] {
        // The service at 220 cannot decode the pending record.
        let mut book = book_with_a_pending_bad_record(scope);
        let failed = service_with_clock(&mut book, window, &mut || 220, |_, _, _| {
            let failure = super::super::activation::InventoryDispatchFailure {
                record: None,
                error: anyhow::anyhow!("short DISCOVERY record"),
                dispatched: 0,
            };
            (Err(failure), true, None)
        });
        assert!(failed.failure.is_some());
        let at = match (book.custody(), book.lifecycle_loss()) {
            (ScopeCustody::PidUnproven { at_ns, .. }, None) => at_ns,
            (ScopeCustody::System, Some(loss)) => loss.at_ns,
            other => panic!("{other:?}"),
        };
        assert_eq!(at, 60, "{scope:?}: dated past the last proven drain");

        // The drain at 220 dequeues it as malformed; health at 260 sees
        // the count. The drain at 220 itself proves nothing about it.
        let mut book = book_with_a_pending_bad_record(scope);
        drained_service(&mut book, 220);
        book.observe_lifecycle(&CaptureHealth {
            discovery_counters: Some([0; 5]),
            malformed_discovery: 1,
            ..CaptureHealth::default()
        });
        let at = match (book.custody(), book.lifecycle_loss()) {
            (ScopeCustody::PidUnproven { at_ns, .. }, None) => at_ns,
            (ScopeCustody::System, Some(loss)) => loss.at_ns,
            other => panic!("{other:?}"),
        };
        assert_eq!(at, 60, "{scope:?}: dated past the drain before the read");
    }
    // Ring loss is a producer counter: it rose after the last health read
    // that saw it lower, so that read still dates it.
    let mut book = book_with_a_pending_bad_record(Some(40));
    book.observe_lifecycle(&CaptureHealth {
        discovery_counters: Some([3, 0, 0, 0, 0]),
        ..CaptureHealth::default()
    });
    assert!(matches!(
        book.custody(),
        ScopeCustody::PidUnproven { at_ns: 200, .. }
    ));
}

#[test]
fn a_serviced_drain_carries_its_high_water_fill() {
    use super::super::activation::InventoryDiscoveryService;
    let window = ReadWindow::new(8, Instant::now() + Duration::from_secs(5)).unwrap();
    for (outcome, expected) in [
        (Ok(InventoryDiscoveryService::default()), Some(1_234u64)),
        (
            Err(super::super::activation::InventoryDispatchFailure {
                record: None,
                error: anyhow::anyhow!("short DISCOVERY record"),
                dispatched: 0,
            }),
            Some(5_678u64),
        ),
    ] {
        let mut book = book_with_a_pending_bad_record(Some(40));
        let batch = service_with_clock(&mut book, window, &mut || 100, |_, _, _| {
            (outcome, false, expected)
        });
        assert_eq!(batch.drain_high_water_bytes, expected);
    }
    // A drain that sampled nothing reports none.
    let mut book = book_with_a_pending_bad_record(Some(40));
    let batch = service_with_clock(&mut book, window, &mut || 100, |_, _, _| {
        (Ok(InventoryDiscoveryService::default()), false, None)
    });
    assert_eq!(batch.drain_high_water_bytes, None);
}

/// A discovery quantum that fails to decode a record at `at_ns`.
fn failed_service(book: &mut CaptureBook, at_ns: u64) {
    let window = ReadWindow::new(8, Instant::now() + Duration::from_secs(5)).unwrap();
    let batch = service_with_clock(book, window, &mut || at_ns, |_, _, _| {
        let failure = super::super::activation::InventoryDispatchFailure {
            record: None,
            error: anyhow::anyhow!("short DISCOVERY record"),
            dispatched: 0,
        };
        (Err(failure), true, None)
    });
    assert!(batch.failure.is_some());
}

fn loss_at(book: &CaptureBook) -> u64 {
    match (book.custody(), book.lifecycle_loss()) {
        (ScopeCustody::PidUnproven { at_ns, .. } | ScopeCustody::PidLost { at_ns, .. }, None) => {
            at_ns
        }
        (ScopeCustody::System, Some(loss)) => loss.at_ns,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_read_carries_the_lifecycle_drain_horizon() {
    // C5.2 closure I-1: the last pass drains the ring at 1000; a record
    // reserved at 1010 is still pending at the clean terminal read at
    // 1020 and is dequeued only after stop. The read is capped at the
    // drain horizon, and the loss found later dates at or after it.
    let window = || ReadWindow::new(1, Instant::now()).unwrap();
    for scope in [Some(40), None] {
        let mut book = CaptureBook::new(
            budget(8),
            8,
            scope.map(|pid| ScopeIncarnation {
                pid,
                start_time: None,
            }),
            50,
        );
        let batch = read_witnesses_from(None, &mut book, CapturePhase::Active, window());
        assert_eq!(batch.lifecycle_proven_ns, 50, "no producer before creation");
        drained_service(&mut book, 1000);
        let terminal = read_witnesses_from(None, &mut book, CapturePhase::Retired, window());
        assert_eq!(terminal.lifecycle_proven_ns, 1000);
        failed_service(&mut book, 1040);
        assert!(loss_at(&book) >= terminal.lifecycle_proven_ns);
    }
}

#[test]
fn a_book_keeps_the_earliest_loss_instant() {
    // C5.2 closure I-1(b), L-2: a later-found loss dated earlier wins, and a
    // lost custody never hides an earlier-dated unproven one (probe B):
    // drained at 60, held poll at 200, an undecodable record at 220, then
    // the target exits.
    let mut book = book_with_a_pending_bad_record(Some(40));
    book.absorb_poll(CustodyPoll::Held, 200);
    failed_service(&mut book, 220);
    book.absorb_poll(CustodyPoll::Lost("the PID target exited".into()), 250);
    assert!(
        matches!(book.custody(), ScopeCustody::PidLost { at_ns: 60, ref reason } if reason.contains("exited")),
        "{:?}",
        book.custody()
    );
    let mut book = test_book(8, 8, Some(40));
    book.mark_unproven(150, "an exec of the PID target was observed".into());
    book.mark_unproven(120, "a lifecycle record was lost".into());
    book.mark_unproven(130, "later".into());
    assert!(matches!(
        book.custody(),
        ScopeCustody::PidUnproven { at_ns: 120, ref reason } if reason.contains("record was lost")
    ));
    // Probe A: a ring-loss rise and a malformed rise in one observation
    // date at the earlier of the two (the malformed record's floor).
    for scope in [Some(40), None] {
        let mut book = book_with_a_pending_bad_record(scope);
        book.observe_lifecycle(&CaptureHealth {
            discovery_counters: Some([3, 0, 0, 0, 0]),
            malformed_discovery: 1,
            ..CaptureHealth::default()
        });
        assert_eq!(loss_at(&book), 60, "{scope:?}");
    }
}

#[test]
fn only_a_complete_drain_moves_the_undatable_floor_and_from_its_start() {
    // C5.2 closure M-1: a quantum that stops at its bound, its deadline, or
    // a busy head leaves records in the ring, so it proves nothing.
    use super::super::activation::InventoryDiscoveryService;
    let window = ReadWindow::new(8, Instant::now() + Duration::from_secs(5)).unwrap();
    let partials: [(InventoryDiscoveryService, bool); 3] = [
        (
            InventoryDiscoveryService {
                record_bound_reached: true,
                ..InventoryDiscoveryService::default()
            },
            false,
        ),
        (
            InventoryDiscoveryService {
                deadline_reached: true,
                ..InventoryDiscoveryService::default()
            },
            false,
        ),
        (InventoryDiscoveryService::default(), true),
    ];
    for (service, head_pending) in partials {
        let mut book = book_with_a_pending_bad_record(Some(40));
        let batch = service_with_clock(&mut book, window, &mut || 150, |_, _, _| {
            (Ok(service), head_pending, None)
        });
        assert!(!batch.drained());
        failed_service(&mut book, 220);
        assert_eq!(loss_at(&book), 60, "a partial quantum moved the floor");
    }
    // A drain that runs from 300 to 340 proves records before 300 only.
    let mut book = book_with_a_pending_bad_record(Some(40));
    let clock = std::cell::Cell::new(300);
    let batch = service_with_clock(
        &mut book,
        window,
        &mut || {
            let now = clock.get();
            clock.set(now + 40);
            now
        },
        |_, _, _| (Ok(InventoryDiscoveryService::default()), false, None),
    );
    assert!(batch.drained() && batch.finished_ns == 340);
    failed_service(&mut book, 400);
    assert_eq!(loss_at(&book), 300);
}

#[test]
fn a_clock_failure_never_becomes_the_undatable_floor() {
    // C5.2 closure L-1: CLOCK_MONOTONIC failure stamps u64::MAX, safe for a
    // read stamp but not for a floor.
    let mut book = book_with_a_pending_bad_record(Some(40));
    drained_service(&mut book, u64::MAX);
    failed_service(&mut book, 220);
    assert_eq!(loss_at(&book), 60);
    let mut book = CaptureBook::new(
        budget(8),
        8,
        Some(ScopeIncarnation {
            pid: 40,
            start_time: None,
        }),
        u64::MAX,
    );
    failed_service(&mut book, 220);
    assert_eq!(loss_at(&book), 0, "an unstamped creation proves no drain");
}

// ---- C5.11: uprobe-multi attach groups -----------------------------------

#[test]
fn a_multi_extend_attaches_one_group_per_object_after_publishing_every_member() {
    let mut fixture = SetFixture::new(64);
    let _ = fixture.pass("a.so", 3);
    let _ = fixture.pass("b.so", 2);
    let mut both = TargetDelta {
        endpoints: fixture.set.endpoints().copied().collect(),
        objects: vec![],
        info_revoked: vec![],
    };
    assert_eq!(delta_ids(&both), [0, 1, 2, 3, 4]);
    let mut harness = Harness::multi(64, None);
    let receipt = harness.extend(std::mem::take(&mut both), &fixture.set);
    assert_eq!(ids(&receipt.attached), [0, 1, 2, 3, 4]);
    assert!(receipt.failed.is_empty() && receipt.deferred.endpoints.is_empty());
    assert_eq!(
        harness.group_ops(),
        [
            ("p11_usage_entry_lp64", vec![0, 1, 2]),
            ("p11_usage_entry_lp64", vec![3, 4])
        ],
        "one link per (object, program)"
    );
    assert!(harness.attached_ops().is_empty(), "no Singles attach");
    // Every member's binding is published before its group's link exists.
    let ops = harness.ops();
    for (position, op) in ops.iter().enumerate() {
        if let Op::Group(_, members) = op {
            for id in members {
                let publish = ops
                    .iter()
                    .position(|op| matches!(op, Op::Publish(endpoint, _) if endpoint == id))
                    .unwrap();
                assert!(publish < position, "member {id} published after its group");
            }
        }
    }
    assert_eq!(harness.links.len(), 2);
    assert_eq!(receipt.groups.len(), 2);
    assert_eq!(receipt.groups[0].members.len(), 3);
    assert_eq!(receipt.groups[1].links, 1);
    // A group's members share one attach instant, stamped after its checks.
    assert_eq!(receipt.attached[0].at_ns, receipt.attached[2].at_ns);
    assert!(receipt.attached[2].at_ns < receipt.attached[3].at_ns);
    harness.assert_group_invariants();
}

#[test]
fn a_later_multi_extend_adds_a_new_group_and_never_touches_an_existing_one() {
    let mut fixture = SetFixture::new(64);
    let first = fixture.pass("a.so", 3);
    let mut harness = Harness::multi(64, None);
    let receipt = harness.extend(first.clone(), &fixture.set);
    assert_eq!(ids(&receipt.attached), [0, 1, 2]);
    let live_before = harness.io.log.lock().unwrap().live;
    let ops_before = harness.ops().len();

    // The next pass re-presents A and adds B: only B forms a group.
    let second = fixture.pass("b.so", 2);
    let mut both = first;
    both.append(second);
    let receipt = harness.extend(both, &fixture.set);
    assert_eq!(ids(&receipt.attached), [3, 4]);
    assert_eq!(
        receipt.known.iter().map(|id| id.0).collect::<Vec<_>>(),
        [0, 1, 2]
    );
    // The old group's link was neither closed nor recreated: one more link
    // only, and the IO saw exactly one new group (B's), nothing for A.
    assert_eq!(harness.io.log.lock().unwrap().live, live_before + 1);
    assert_eq!(
        harness.ops()[ops_before..]
            .iter()
            .filter(|op| matches!(op, Op::Group(..)))
            .cloned()
            .collect::<Vec<_>>(),
        [Op::Group("p11_usage_entry_lp64", vec![3, 4])]
    );
    assert_eq!(harness.book.groups.len(), 2);
    assert_eq!(
        harness.book.groups[0]
            .members
            .iter()
            .map(|id| id.0)
            .collect::<Vec<_>>(),
        [0, 1, 2],
        "the first group's members are unchanged"
    );
    harness.assert_group_invariants();

    // A resubmission of everything forms no group at all.
    let all = TargetDelta {
        endpoints: fixture.set.endpoints().copied().collect(),
        objects: vec![],
        info_revoked: vec![],
    };
    let receipt = harness.extend(all, &fixture.set);
    assert!(receipt.attached.is_empty() && receipt.groups.is_empty());
    assert_eq!(harness.group_ops().len(), 2);
    harness.assert_group_invariants();
}

#[test]
fn a_kernel_refused_site_fails_alone_and_its_siblings_stay_in_one_group() {
    let mut fixture = SetFixture::new(64);
    let delta = fixture.pass("a.so", 5);
    let mut harness = Harness::multi(64, None);
    harness.io.refuse.insert(1);
    let receipt = harness.extend(delta.clone(), &fixture.set);
    assert_eq!(ids(&receipt.attached), [0, 2, 3, 4]);
    let failed: Vec<(u32, bool)> = receipt
        .failed
        .iter()
        .map(|failure| (failure.id.0, failure.link_retained))
        .collect();
    assert_eq!(failed, [(1, false)]);
    assert!(receipt.failed[0].reason.contains("in group 0"));
    assert_eq!(
        harness.book.groups[0]
            .members
            .iter()
            .map(|id| id.0)
            .collect::<Vec<_>>(),
        [0, 2, 3, 4]
    );
    // The refused endpoint is never retried.
    harness.io.refuse.clear();
    let again = harness.extend(delta, &fixture.set);
    assert!(again.attached.is_empty() && again.groups.is_empty());
    harness.assert_group_invariants();
}

#[test]
fn a_post_attach_failure_fails_every_member_and_keeps_the_group_link() {
    let mut fixture = SetFixture::new(64);
    let first = fixture.pass("a.so", 3);
    let second = fixture.pass("b.so", 2);
    let mut harness = Harness::multi(64, None);
    // The group link of A carries its first member, 0.
    harness.io.poison.insert(0);
    let mut both = first;
    both.append(second);
    let receipt = harness.extend(both, &fixture.set);
    assert_eq!(ids(&receipt.attached), [3, 4], "B's group is unaffected");
    let failed: Vec<(u32, bool)> = receipt
        .failed
        .iter()
        .map(|failure| (failure.id.0, failure.link_retained))
        .collect();
    assert_eq!(failed, [(0, true), (1, true), (2, true)]);
    // The link stays in custody under its group (closed whole at stop).
    assert_eq!(harness.links.len(), 2);
    assert_eq!(harness.io.log.lock().unwrap().live, 2);
    assert!(harness.book.attached.iter().all(|id| *id >= 3));
}

#[test]
fn fd_exhaustion_defers_the_group_and_the_rest_published_for_an_attach_only_retry() {
    let mut fixture = SetFixture::new(64);
    let first = fixture.pass("a.so", 2);
    let second = fixture.pass("b.so", 2);
    let mut harness = Harness::multi(64, None);
    harness.io.emfile.insert(0);
    let mut both = first;
    both.append(second);
    let receipt = harness.extend(both, &fixture.set);
    assert!(receipt.fd_exhausted);
    assert!(receipt.attached.is_empty() && receipt.failed.is_empty());
    let mut deferred = delta_ids(&receipt.deferred);
    deferred.sort_unstable();
    assert_eq!(deferred, [0, 1, 2, 3]);
    assert!(harness.links.is_empty());
    let publishes = harness
        .ops()
        .iter()
        .filter(|op| matches!(op, Op::Publish(..)))
        .count();
    assert_eq!(publishes, 4);
    // The retry attaches without republishing.
    harness.io.emfile.clear();
    let receipt = harness.extend(receipt.deferred, &fixture.set);
    assert_eq!(ids(&receipt.attached), [0, 1, 2, 3]);
    let republished = harness
        .ops()
        .iter()
        .filter(|op| matches!(op, Op::Publish(..)))
        .count();
    assert_eq!(republished, 4, "a published entry retries its attach only");
    harness.assert_group_invariants();
}

/// The attach set with a fixed mapper count for every object: what
/// discovery would report for a provider mapped by `mappers` processes.
struct Mapped<'a> {
    set: &'a InventoryAttachSet,
    mappers: MapperEstimate,
}

impl CaptureTargets for Mapped<'_> {
    fn target(&self, object: AttachObjectId) -> Option<&RetainedInventoryTarget> {
        self.set.target(object)
    }

    fn mappers(&self, _object: AttachObjectId) -> MapperEstimate {
        self.mappers
    }
}

fn long_window(n: u64) -> ExtendWindow {
    ExtendWindow::new(n as usize, Instant::now() + Duration::from_secs(30)).unwrap()
}

fn group_sizes(harness: &Harness) -> Vec<usize> {
    harness
        .group_ops()
        .iter()
        .map(|(_, members)| members.len())
        .collect()
}

/// Review M1 (controller ruling): link sizes come from the cost model and
/// the mapper count first, then from the measured per-site cost.
#[test]
fn the_link_size_keeps_whole_tables_for_few_mappers_and_fits_the_target_for_many() {
    let target = MULTI_LINK_TARGET.as_nanos() as u64;
    // Few or unknown mappers: a whole v2.40 / v3.0 table in one link.
    assert_eq!(
        multi_link_sites(MapperEstimate::Unknown, None),
        MULTI_LINK_MAX_SITES
    );
    assert_eq!(
        multi_link_sites(MapperEstimate::System(1), None),
        MULTI_LINK_MAX_SITES
    );
    assert_eq!(
        multi_link_sites(MapperEstimate::System(50), None),
        MULTI_LINK_MAX_SITES
    );
    // 500 mappers: the estimate fits the 200 ms target.
    let sites = multi_link_sites(MapperEstimate::System(500), None);
    let per_site = MULTI_LINK_SITE_BASE_NS + 500 * MULTI_LINK_SITE_PER_MAPPER_NS;
    assert!(
        sites < MULTI_LINK_MAX_SITES && sites as u64 * per_site <= target,
        "{sites}"
    );
    assert!(
        (sites as u64 + 1) * per_site > target,
        "the largest that fits: {sites}"
    );
    // Clamps at both ends.
    assert_eq!(
        multi_link_sites(MapperEstimate::System(1_000_000), None),
        MULTI_LINK_MIN_SITES
    );
    assert_eq!(
        multi_link_sites(MapperEstimate::Unknown, Some(u64::MAX)),
        MULTI_LINK_MIN_SITES
    );
    assert_eq!(
        multi_link_sites(MapperEstimate::Unknown, Some(0)),
        MULTI_LINK_MAX_SITES
    );
    // The measured cost overrides the estimate both ways.
    assert_eq!(
        multi_link_sites(MapperEstimate::System(500), Some(1_000)),
        MULTI_LINK_MAX_SITES
    );
    assert_eq!(
        multi_link_sites(MapperEstimate::System(1), Some(10_000_000)),
        20
    );
    // Review R4: a scope-limited view starts conservatively, whatever a
    // count would say, and only a measurement grows it.
    assert_eq!(
        multi_link_sites(MapperEstimate::ScopeLimited, None),
        MULTI_LINK_SCOPE_LIMITED_SITES
    );
    assert_eq!(
        multi_link_sites(MapperEstimate::ScopeLimited, Some(1_000)),
        MULTI_LINK_MAX_SITES
    );
}

/// Review M1: with few mappers an (object, program) group attaches in
/// links of the maximum size, the remainder in a last one.
#[test]
fn a_large_object_with_few_mappers_attaches_in_maximum_size_links() {
    let n = (MULTI_LINK_MAX_SITES + 54) as u64;
    let mut fixture = SetFixture::new(n);
    let delta = fixture.pass("a.so", n);
    let mut harness = Harness::multi(n, None);
    let source = Mapped {
        set: &fixture.set,
        mappers: MapperEstimate::System(1),
    };
    let receipt = harness.extend_with_custody(delta, &source, long_window(n), &mut || Ok(()));
    assert_eq!(receipt.attached.len(), n as usize);
    assert_eq!(group_sizes(&harness), [MULTI_LINK_MAX_SITES, 54]);
    assert_eq!(receipt.groups.len(), 2);
    harness.assert_group_invariants();
}

/// Review M1: the first link of a provider mapped by 500 processes is
/// sized from the estimate; the next ones from what the first measured
/// (here cheap, so they grow to the maximum).
#[test]
fn a_cheap_measured_link_grows_the_next_links_of_that_object() {
    let n = 150u64;
    let mut fixture = SetFixture::new(n);
    let delta = fixture.pass("a.so", n);
    let mut harness = Harness::multi(n, None);
    // The posed clock, like the neighbours: the measured per-site cost must
    // not depend on how fast this machine links (red on a slow guest).
    let _clock = crate::clock::posed::pose();
    let source = Mapped {
        set: &fixture.set,
        mappers: MapperEstimate::System(500),
    };
    let receipt = harness.extend_with_custody(delta, &source, long_window(n), &mut || Ok(()));
    assert_eq!(receipt.attached.len(), n as usize);
    let first = multi_link_sites(MapperEstimate::System(500), None);
    assert_eq!(
        group_sizes(&harness),
        [
            first,
            MULTI_LINK_MAX_SITES,
            n as usize - first - MULTI_LINK_MAX_SITES
        ]
    );
    harness.assert_group_invariants();
}

/// Review R4: under a scope-limited discovery view (`--pid`) the first
/// link of an object starts at the conservative size and the measured cost
/// grows the next ones to the maximum.
#[test]
fn a_scope_limited_view_starts_small_and_grows_from_what_it_measured() {
    let n = 150u64;
    let mut fixture = SetFixture::new(n);
    let delta = fixture.pass("a.so", n);
    let mut harness = Harness::multi(n, None);
    let source = Mapped {
        set: &fixture.set,
        mappers: MapperEstimate::ScopeLimited,
    };
    let receipt = harness.extend_with_custody(delta, &source, long_window(n), &mut || Ok(()));
    assert_eq!(receipt.attached.len(), n as usize);
    assert_eq!(
        group_sizes(&harness),
        [
            MULTI_LINK_SCOPE_LIMITED_SITES,
            MULTI_LINK_MAX_SITES,
            n as usize - MULTI_LINK_SCOPE_LIMITED_SITES - MULTI_LINK_MAX_SITES
        ]
    );
    harness.assert_group_invariants();
}

/// Review R3: the attach set's own mapper counts reach the link size (the
/// production `CaptureTargets`, not a test double).
#[test]
fn the_attach_sets_noted_mappers_size_the_first_link() {
    let n = 150u64;
    let mut fixture = SetFixture::new(n);
    let delta = fixture.pass("a.so", n);
    let key = fixture
        .set
        .target(delta.endpoints[0].object)
        .unwrap()
        .object_key();
    fixture.set.note_mappers(true, [(&key, 500)]);
    let mut harness = Harness::multi(n, None);
    let receipt = harness.extend_with_custody(delta, &fixture.set, long_window(n), &mut || Ok(()));
    assert_eq!(receipt.attached.len(), n as usize);
    let first = multi_link_sites(MapperEstimate::System(500), None);
    assert!(first < MULTI_LINK_MAX_SITES, "{first}");
    assert_eq!(group_sizes(&harness)[0], first);
    harness.assert_group_invariants();
}

/// Review M1: an expensive measured link shrinks the next one.
#[test]
fn an_expensive_measured_link_shrinks_the_next_link_of_that_object() {
    let n = 200u64;
    let mut fixture = SetFixture::new(n);
    let delta = fixture.pass("a.so", n);
    let mut harness = Harness::multi(n, None);
    let _clock = crate::clock::posed::pose();
    harness.io.site_delay = Duration::from_millis(3);
    let source = Mapped {
        set: &fixture.set,
        mappers: MapperEstimate::System(1),
    };
    let receipt = harness.extend_with_custody(delta, &source, long_window(n), &mut || Ok(()));
    assert_eq!(receipt.attached.len(), n as usize);
    let sizes = group_sizes(&harness);
    assert_eq!(sizes[0], MULTI_LINK_MAX_SITES);
    // 3 ms per site on the posed clock: 200 ms fits 66.
    assert_eq!(sizes[1], 66, "{sizes:?}");
    harness.assert_group_invariants();
}

/// Review M1: the extend deadline is checked between links, so a slow
/// registration overshoots the window by one link at most; the rest
/// stays published-unattached and retries its attach only.
#[test]
fn the_extend_deadline_stops_between_links() {
    let n = (3 * MULTI_LINK_MAX_SITES) as u64;
    let mut fixture = SetFixture::new(n);
    let delta = fixture.pass("a.so", n);
    let mut harness = Harness::multi(n, None);
    let _clock = crate::clock::posed::pose();
    harness.io.group_delay = Duration::from_millis(80);
    let window =
        ExtendWindow::new(n as usize, crate::clock::now() + Duration::from_millis(50)).unwrap();
    let receipt = harness.extend_with_custody(delta, &fixture.set, window, &mut || Ok(()));
    assert_eq!(receipt.attached.len(), MULTI_LINK_MAX_SITES);
    assert_eq!(receipt.deferred.endpoints.len(), 2 * MULTI_LINK_MAX_SITES);
    harness.io.group_delay = Duration::ZERO;
    let publishes_before = harness
        .ops()
        .iter()
        .filter(|op| matches!(op, Op::Publish(..)))
        .count();
    let receipt = harness.extend(receipt.deferred, &fixture.set);
    assert_eq!(receipt.attached.len(), 2 * MULTI_LINK_MAX_SITES);
    let publishes_after = harness
        .ops()
        .iter()
        .filter(|op| matches!(op, Op::Publish(..)))
        .count();
    assert_eq!(publishes_before, publishes_after, "a retry attaches only");
    harness.assert_group_invariants();
}

/// Review I1: an entry submitted twice in one delta, its first copy
/// admitted and its second past the window break, is attached once and
/// never also deferred.
#[test]
fn a_duplicate_past_the_window_break_is_known_not_deferred() {
    let mut fixture = SetFixture::new(64);
    let mut delta = fixture.pass("a.so", 4);
    let first = delta.endpoints[0];
    delta.endpoints.push(first);
    let mut harness = Harness::multi(64, None);
    // The window breaks at entry 3; the rest is [3, 0].
    let window = ExtendWindow::new(3, Instant::now() + Duration::from_secs(30)).unwrap();
    let receipt = harness.extend_with_custody(delta, &fixture.set, window, &mut || Ok(()));
    assert_eq!(ids(&receipt.attached), [0, 1, 2]);
    assert_eq!(delta_ids(&receipt.deferred), [3]);
    assert_eq!(receipt.known.iter().map(|id| id.0).collect::<Vec<_>>(), [0]);
    harness.assert_group_invariants();
}

/// Review L1: an EMFILE halt after a bisect leaf already linked closes that
/// leaf and counts it; nothing reaches custody and the members defer.
#[test]
fn a_halt_after_a_linked_leaf_counts_the_closed_leaf_and_defers_the_group() {
    let mut fixture = SetFixture::new(64);
    let delta = fixture.pass("a.so", 4);
    let mut harness = Harness::multi(64, None);
    harness.io.refuse.insert(0);
    harness.io.emfile.insert(3);
    harness.io.leaves_before_halt = 1;
    let receipt = harness.extend(delta, &fixture.set);
    assert!(receipt.fd_exhausted);
    assert_eq!(receipt.halt_closed_links, 1);
    assert!(receipt.attached.is_empty() && receipt.failed.is_empty());
    let mut deferred = delta_ids(&receipt.deferred);
    deferred.sort_unstable();
    assert_eq!(deferred, [0, 1, 2, 3]);
    assert!(harness.links.is_empty(), "no halted leaf reached custody");
    assert_eq!(
        harness.io.log.lock().unwrap().live,
        0,
        "the leaf was closed"
    );
    assert!(harness.book.groups.is_empty());
    assert!(
        harness.book.link_ns_per_site.is_empty(),
        "a halted attach measures no per-site cost"
    );
    harness.assert_group_invariants();
}

/// Review R3: an unsupported-kernel halt after a bisect leaf already
/// linked counts the closed leaf too, fails the members, and records no
/// per-site cost.
#[test]
fn an_unsupported_halt_after_a_linked_leaf_counts_the_closed_leaf() {
    let mut fixture = SetFixture::new(64);
    let delta = fixture.pass("a.so", 3);
    let mut harness = Harness::multi(64, None);
    harness.io.unsupported = true;
    harness.io.leaves_before_halt = 2;
    let receipt = harness.extend(delta, &fixture.set);
    assert_eq!(receipt.halt_closed_links, 2);
    assert_eq!(receipt.failed.len(), 3);
    assert!(receipt.attached.is_empty() && !receipt.fd_exhausted);
    assert!(harness.links.is_empty(), "no halted leaf reached custody");
    assert_eq!(harness.io.log.lock().unwrap().live, 0, "the leaves closed");
    assert!(harness.book.link_ns_per_site.is_empty());
}

/// Review R3: the measured per-site cost sizes only the object that
/// measured it: an expensive first object never shrinks the first link of
/// a cheap one.
#[test]
fn an_expensive_object_does_not_shrink_another_objects_links() {
    let n = MULTI_LINK_MAX_SITES as u64;
    let mut fixture = SetFixture::new(4 * n);
    let mut harness = Harness::multi(4 * n, None);
    // a.so's sites cost 3 ms each: alone, 200 ms would fit 66 per link.
    harness.io.site_delay = Duration::from_millis(3);
    harness.io.slow = (0..n as u32).collect();
    let a = fixture.pass("a.so", n);
    let receipt = harness.extend(a, &fixture.set);
    assert_eq!(receipt.attached.len(), n as usize);
    assert_eq!(group_sizes(&harness), [MULTI_LINK_MAX_SITES]);
    // b.so arrives in a later pass, a whole table of cheap sites.
    let b = fixture.pass("b.so", n);
    assert_eq!(b.endpoints.len(), n as usize);
    let receipt = harness.extend(b, &fixture.set);
    assert_eq!(receipt.attached.len(), n as usize);
    assert_eq!(
        group_sizes(&harness),
        [MULTI_LINK_MAX_SITES, MULTI_LINK_MAX_SITES],
        "b.so keeps whole-table links"
    );
    assert_eq!(
        harness.book.link_ns_per_site.len(),
        2,
        "one cost per object"
    );
    harness.assert_group_invariants();
}

#[test]
fn a_kernel_refusing_multi_after_preparation_fails_the_group_without_fallback() {
    let mut fixture = SetFixture::new(64);
    let delta = fixture.pass("a.so", 2);
    let mut harness = Harness::multi(64, None);
    harness.io.unsupported = true;
    let receipt = harness.extend(delta, &fixture.set);
    assert!(receipt.attached.is_empty());
    assert_eq!(receipt.failed.len(), 2);
    assert!(
        receipt.failed[0]
            .reason
            .contains("uprobe-multi refused by the running kernel"),
        "{:?}",
        receipt.failed
    );
    assert!(harness.attached_ops().is_empty(), "never a Singles attach");
    assert!(harness.links.is_empty());
}

#[test]
fn pid_custody_lost_after_a_group_fails_its_members_and_defers_later_groups() {
    let mut fixture = SetFixture::new(64);
    let first = fixture.pass("a.so", 2);
    let second = fixture.pass("b.so", 2);
    let mut harness = Harness::multi(64, Some(42));
    let mut both = first;
    both.append(second);
    let mut checks = 0;
    let receipt = harness.extend_with_custody(both, &fixture.set, wide(), &mut || {
        checks += 1;
        Err("the PID target exited".into())
    });
    assert_eq!(checks, 1, "custody is checked after the first group");
    assert!(receipt.attached.is_empty());
    let failed: Vec<(u32, bool)> = receipt
        .failed
        .iter()
        .map(|failure| (failure.id.0, failure.link_retained))
        .collect();
    assert_eq!(failed, [(0, true), (1, true)]);
    assert_eq!(delta_ids(&receipt.deferred), [2, 3]);
    assert!(harness.book.custody_lost.is_some());
    assert_eq!(harness.group_ops().len(), 1);
}

/// Review I2: a group whose every site the kernel refused (a target that
/// died since the extend's custody check refuses with ESRCH) re-checks
/// custody and names its loss, then defers the later groups.
#[test]
fn an_all_refused_group_names_lost_custody_and_defers_later_groups() {
    let mut fixture = SetFixture::new(64);
    let first = fixture.pass("a.so", 2);
    let second = fixture.pass("b.so", 2);
    let mut harness = Harness::multi(64, Some(42));
    harness.io.refuse.extend([0, 1]);
    let mut both = first;
    both.append(second);
    let receipt = harness.extend_with_custody(both, &fixture.set, wide(), &mut || {
        Err("the PID target exited".into())
    });
    assert!(receipt.attached.is_empty());
    let failed: Vec<(u32, bool)> = receipt
        .failed
        .iter()
        .map(|failure| (failure.id.0, failure.link_retained))
        .collect();
    assert_eq!(failed, [(0, false), (1, false)]);
    assert!(
        receipt
            .failed
            .iter()
            .all(|failure| failure.reason.contains("PID custody lost before group")),
        "{:?}",
        receipt.failed
    );
    assert_eq!(delta_ids(&receipt.deferred), [2, 3]);
    assert!(harness.book.custody_lost.is_some());
    harness.assert_group_invariants();
}
