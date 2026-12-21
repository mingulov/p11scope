
#[test]
fn the_default_caller_budget_is_p_65536_with_exact_payload() {
    let mut totals = Vec::new();
    for (n, total) in [(4096, 4_259_840), (8192, 4_325_376)] {
        let endpoints = budget(n);
        let callers = default_caller_budget(endpoints).unwrap();
        assert_eq!(callers.pair_limit(), 65_536);
        assert_eq!(callers.endpoint_budget(), endpoints);
        assert_eq!(endpoints.payload_bytes(), n * 8);
        assert_eq!(callers.additional_payload_bytes(), n * 8 + 65_536 * 64);
        let payload = endpoints
            .payload_bytes()
            .checked_add(callers.additional_payload_bytes())
            .unwrap();
        assert_eq!(
            payload,
            n.checked_mul(16)
                .unwrap()
                .checked_add(65_536_u64.checked_mul(64).unwrap())
                .unwrap()
        );
        assert_eq!(payload, total);
        totals.push(payload);
    }
    assert_eq!(totals[1] - totals[0], 65_536);
}

#[test]
fn the_seen_set_bound_is_exactly_the_caller_use_capacity() {
    // C5.2 review fix 3: the coordinator withholds (never demotes) on a
    // full seen set only because the set fills exactly when the
    // insert-only CALLER_USE map does.
    use super::super::callers::{caller_use_capacity, seen_limit};
    for callers in [
        default_caller_budget(budget(4096)).unwrap(),
        CallerBudget::new(budget(4), 5, 4 * 8 + 5 * 64).unwrap(),
    ] {
        let capacity = caller_use_capacity(callers).unwrap();
        assert_eq!(u64::from(capacity), callers.pair_limit());
        assert_eq!(seen_limit(callers).unwrap(), capacity as usize);
        let mut book = test_book(4, seen_limit(callers).unwrap(), None);
        let batch = read_witnesses_from(
            None,
            &mut book,
            CapturePhase::Active,
            ReadWindow::new(1, Instant::now()).unwrap(),
        );
        assert_eq!(batch.pair_limit, capacity as usize);
    }
}

/// A scripted CALLER_USE map in BTreeMap key order, with a
/// kernel-faithful batch side: rows live in `nbuckets` hash buckets and a
/// batch step walks whole buckets from the continuation's start bucket
/// (v6.12 `__htab_map_lookup_and_delete_batch`: the in/out blobs carry a
/// u32 bucket index, a step stops at the first bucket that no longer fits,
/// and the final step reports ENOENT *with* its rows). `nbuckets == 0`
/// (Default) means 64 buckets, so small-cookie rows keep key order.
#[derive(Default)]
struct FakeRows {
    rows: BTreeMap<super::super::callers::CallerRowKey, (CallerObjectKey, Option<CallerObjectUse>)>,
    syscalls: usize,
    /// lookup() fails for rows with these cookies.
    unreadable: BTreeSet<u64>,
    /// lookup_batch() works (bucket order, skipping rows whose value is
    /// `None`: a real batch carries every pair's value, so a missing one
    /// vanished before the step). Otherwise it reports unsupported and the
    /// refresh falls back to per-key lookup.
    batch_supported: bool,
    batch_calls: usize,
    /// lookup_batch() fails with a transport error (never unsupported).
    fail_batch: bool,
    nbuckets: u32,
    /// Per-cookie batch visits (pairs a batch step returned): exact-once
    /// traversal pins.
    visits: BTreeMap<u64, usize>,
}

/// One fake batch step: the pairs, whether the walk ended (ENOENT),
/// and the out-batch start bucket.
type FakeBatchStep = (Vec<(CallerObjectKey, CallerObjectUse)>, bool, u32);

impl FakeRows {
    fn buckets(&self) -> u32 {
        if self.nbuckets == 0 {
            64
        } else {
            self.nbuckets
        }
    }

    fn bucket_of(nbuckets: u32, key: &CallerObjectKey) -> u32 {
        (key.image.task_cookie as u32) % nbuckets
    }

    /// One kernel-faithful batch step from `start`: whole buckets in
    /// index order while they fit in `max`, exactly like v6.12
    /// `__htab_map_lookup_and_delete_batch` (empty buckets are free, a
    /// first bucket that never fits is ENOSPC, passing the last bucket
    /// is ENOENT *with* the rows collected so far). Returns the pairs,
    /// whether the walk ended, and the out-batch start bucket.
    fn batch_step(&mut self, start: u32, max: usize) -> Result<FakeBatchStep> {
        let nbuckets = self.buckets();
        if start >= nbuckets {
            // The kernel's early ENOENT: nothing collected, no out write.
            return Ok((Vec::new(), true, start));
        }
        // Present rows per bucket, in key order within a bucket.
        let mut buckets: BTreeMap<u32, Vec<(CallerObjectKey, CallerObjectUse)>> = BTreeMap::new();
        for (key, value) in self.rows.values() {
            if let Some(value) = value {
                buckets
                    .entry(Self::bucket_of(nbuckets, key))
                    .or_default()
                    .push((*key, *value));
            }
        }
        let mut pairs = Vec::new();
        let mut bucket = start;
        while bucket < nbuckets {
            let Some(rows) = buckets.get(&bucket) else {
                bucket += 1;
                continue;
            };
            if rows.len() > max.saturating_sub(pairs.len()) {
                if pairs.is_empty() {
                    return Err(std::io::Error::from_raw_os_error(libc::ENOSPC).into());
                }
                return Ok((pairs, false, bucket));
            }
            pairs.extend(rows.iter().copied());
            bucket += 1;
        }
        Ok((pairs, true, bucket))
    }
}

impl FakeRows {
    fn insert(&mut self, key: CallerObjectKey, value: Option<CallerObjectUse>) {
        self.rows
            .insert(super::super::callers::row_key(&key), (key, value));
    }
}

impl CallerUseIo for FakeRows {
    fn next_key(&mut self, after: Option<&CallerObjectKey>) -> Result<Option<CallerObjectKey>> {
        self.syscalls += 1;
        let next = match after {
            None => self.rows.values().next(),
            Some(key) => self
                .rows
                .range((
                    std::ops::Bound::Excluded(super::super::callers::row_key(key)),
                    std::ops::Bound::Unbounded,
                ))
                .next()
                .map(|(_, row)| row),
        };
        Ok(next.map(|(key, _)| *key))
    }

    fn lookup(&mut self, key: &CallerObjectKey) -> Result<Option<CallerObjectUse>> {
        self.syscalls += 1;
        if self.unreadable.contains(&key.image.task_cookie) {
            bail!("lookup of cookie {} failed", key.image.task_cookie);
        }
        Ok(self
            .rows
            .get(&super::super::callers::row_key(key))
            .and_then(|(_, value)| *value))
    }

    fn lookup_batch(&mut self, after: Option<&BatchToken>, max: usize) -> Result<CallerBatchStep> {
        self.batch_calls += 1;
        if self.fail_batch {
            bail!("injected batch failure");
        }
        if !self.batch_supported {
            return Err(BatchUnsupported.into());
        }
        // Kernel-faithful: the token's first u32 is the start bucket
        // (`None`: from the beginning), and the out token carries the
        // next bucket — exactly what the kernel reads and writes.
        let start = after.map_or(0, BatchToken::bucket);
        let (pairs, completed, next) = self.batch_step(start, max)?;
        for (key, _) in &pairs {
            *self.visits.entry(key.image.task_cookie).or_default() += 1;
        }
        Ok(CallerBatchStep {
            pairs,
            completed,
            next_batch: (!completed).then(|| BatchToken::from_bucket(next)),
        })
    }
}

fn key(cookie: u64, object: u32) -> CallerObjectKey {
    CallerObjectKey {
        image: ImageIdentity {
            task_cookie: cookie,
            exec_id: 7,
        },
        object_id: object,
        reserved: 0,
    }
}

fn value(tgid: u32, endpoint: u32) -> CallerObjectUse {
    CallerObjectUse {
        recorded_at_ns: 99,
        recent_bucket: 0,
        host_tgid: tgid,
        witness_endpoint: endpoint,
        flags: 1,
        reserved: 0,
        entry_count: 1,
    }
}

#[test]
fn the_caller_cursor_reports_each_row_once_and_keeps_every_invalid_row_as_integrity() {
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0))); // valid
    rows.insert(key(2, 0), Some(value(41, 1))); // foreign tgid under PID scope 40
    rows.insert(key(3, 0), Some(value(40, 3))); // endpoint 3 < N, unpublished
    rows.insert(key(4, 1), Some(value(40, 0))); // endpoint 0 is bound to object 0
    rows.insert(
        key(5, 0),
        Some(CallerObjectUse {
            flags: 3,
            ..value(40, 0)
        }),
    );
    rows.insert(
        CallerObjectKey {
            reserved: 1,
            ..key(6, 0)
        },
        Some(value(40, 0)),
    );
    rows.insert(key(7, 0), None); // vanished between key and lookup
    let mut cursor = CallerUseCursor::new(64);
    let published: BTreeMap<u32, u32> = [(0, 0), (1, 0)].into();
    let read = |cursor: &mut CallerUseCursor, rows: &mut FakeRows, max| {
        cursor.read_with(
            rows,
            max,
            Instant::now() + Duration::from_secs(5),
            4,
            |endpoint| published.get(&endpoint).copied(),
            |_, value| (value.host_tgid != 40).then(|| "foreign".to_string()),
        )
    };
    let first = read(&mut cursor, &mut rows, 3);
    assert_eq!(first.visited, 3);
    assert!(first.row_bound_reached && !first.sweep_completed);
    let second = read(&mut cursor, &mut rows, 100);
    assert!(second.sweep_completed && !second.row_bound_reached);
    let all_rows: Vec<u64> = first
        .rows
        .iter()
        .chain(&second.rows)
        .map(|(key, _)| key.image.task_cookie)
        .collect();
    assert_eq!(all_rows, [1]);
    let faults: Vec<(u64, CallerRowFault)> = first
        .faults
        .iter()
        .chain(&second.faults)
        .map(|(key, _, fault)| (key.image.task_cookie, fault.clone()))
        .collect();
    assert_eq!(
        faults,
        [
            (2, CallerRowFault::Rejected("foreign".into())),
            (3, CallerRowFault::UnpublishedEndpoint),
            (4, CallerRowFault::BindingMismatch { published: 0 }),
            (5, CallerRowFault::InvalidValue),
            (6, CallerRowFault::InvalidKey),
            (7, CallerRowFault::Vanished),
        ]
    );
    assert_eq!(cursor.occupancy(), 7);
    // A new sweep reports only the new row; old rows are never repeated.
    rows.insert(key(8, 0), Some(value(40, 1)));
    let third = read(&mut cursor, &mut rows, 100);
    assert!(third.sweep_completed);
    assert_eq!(third.rows.len(), 1);
    assert_eq!(third.rows[0].0.image.task_cookie, 8);
    assert!(third.faults.is_empty());
    assert_eq!(cursor.sweeps_completed(), 2);
}

#[test]
fn the_caller_cursor_is_bounded_by_its_deadline_and_seen_limit() {
    let mut rows = FakeRows::default();
    for cookie in 1..=4 {
        rows.insert(key(cookie, 0), Some(value(40, 0)));
    }
    let mut cursor = CallerUseCursor::new(2);
    let expired = cursor.read_with(&mut rows, 10, Instant::now(), 4, |_| Some(0), |_, _| None);
    assert!(expired.deadline_reached && expired.visited == 0);
    assert_eq!(rows.syscalls, 0, "an expired deadline issues no syscall");
    let read = cursor.read_with(
        &mut rows,
        10,
        Instant::now() + Duration::from_secs(5),
        4,
        |_| Some(0),
        |_, _| None,
    );
    assert_eq!(read.rows.len(), 2);
    assert_eq!(read.unrecorded, 2, "rows past the bound are counted");
    assert_eq!(cursor.occupancy(), 2);
}

#[test]
fn witness_batches_name_the_attach_object_and_count_integrity_rows() {
    let mut book = test_book(8, 8, None);
    let mut fixture = SetFixture::new(8);
    let delta = fixture.pass("a.so", 2);
    for endpoint in &delta.endpoints {
        book.published.insert(endpoint.id.0, endpoint.object);
    }
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 1)));
    rows.insert(key(2, 5), Some(value(41, 0)));
    let published = book.published.clone();
    let read = book.cursor.read_with(
        &mut rows,
        16,
        Instant::now() + Duration::from_secs(5),
        8,
        |endpoint| published.get(&endpoint).map(|object| object.index()),
        |_, _| None,
    );
    let mut batch = read_witnesses_from(
        None,
        &mut book,
        CapturePhase::Active,
        ReadWindow::new(1, Instant::now()).unwrap(),
    );
    absorb_rows(&mut book, &mut batch, read);
    assert_eq!(batch.rows.len(), 1);
    assert_eq!(batch.rows[0].object, delta.endpoints[1].object);
    assert_eq!(batch.rows[0].endpoint, EndpointId(1));
    assert_eq!(batch.rows[0].domain, book.domain);
    assert_eq!(batch.integrity.len(), 1);
    assert!(batch.integrity[0].reason.contains("bound to object 0"));
    assert_eq!(batch.integrity_total, 1);
    assert_eq!(book.integrity_total, 1);
}

fn control(unavailable: u64) -> ImageIdentityControl {
    ImageIdentityControl {
        limit: 16_384,
        next_ticket: 3,
        unavailable,
        create_failures: 0,
        retry_exhausted: 0,
    }
}

fn health(caller: [u64; 4], usage: [u64; 3], unavailable: u64) -> CaptureHealth {
    CaptureHealth {
        caller_evidence: Some(caller),
        caller_control: Some(control(unavailable)),
        usage_evidence: Some(usage),
        evidence: Some([0; 9]),
        owner: Some(ThreadOwnerControl::default()),
        ..CaptureHealth::default()
    }
}

/// OD34: the 16,385th program image is a named, counted inventory gap, not
/// silence. A scripted caller map at the exact ticket limit (16,384 spent,
/// one identity refusal, one `IdentityUnavailable` pair failure) reads
/// through the real health seam and assesses to one regression naming both
/// counters with counts. The twin pins that a fresh budget stays quiet.
#[test]
fn quota_at_16384_tickets_names_identity_unavailable_with_counts() {
    use super::super::callers::{CallerHealthIo, read_caller_health_with};
    struct QuotaIo {
        unavailable: u64,
        identity_failures: u64,
    }
    impl CallerHealthIo for QuotaIo {
        fn evidence_cell(&mut self, index: u32) -> Result<u64> {
            Ok(if index == 1 {
                self.identity_failures
            } else {
                0
            })
        }
        fn identity_control(&mut self) -> Result<ImageIdentityControl> {
            Ok(ImageIdentityControl {
                limit: 16_384,
                next_ticket: 16_384,
                unavailable: self.unavailable,
                create_failures: 0,
                retry_exhausted: 0,
            })
        }
    }
    fn read(io: QuotaIo) -> CaptureHealth {
        let mut io = io;
        let read = read_caller_health_with(&mut io, Instant::now() + Duration::from_secs(1));
        assert!(read.failures.is_empty());
        CaptureHealth {
            caller_evidence: read.evidence,
            caller_control: read.control,
            usage_evidence: Some([0; 3]),
            evidence: Some([0; 9]),
            owner: Some(ThreadOwnerControl::default()),
            ..CaptureHealth::default()
        }
    }
    let mut book = test_book(8, 8, None);
    let fresh = read(QuotaIo {
        unavailable: 0,
        identity_failures: 0,
    });
    assert_eq!(fresh.caller_evidence, Some([0, 0, 0, 0]));
    assert_eq!(
        fresh.caller_control.map(|control| control.next_ticket),
        Some(16_384)
    );
    assert_eq!(regression(&mut book, &fresh), None);
    let quota = read(QuotaIo {
        unavailable: 1,
        identity_failures: 1,
    });
    let rose = regression(&mut book, &quota).expect("quota must regress");
    assert!(rose.contains("CALLER_EVIDENCE[1] 0->1"), "{rose}");
    assert!(
        rose.contains("COOKIE_CTL(unavailable,create_failures,retry_exhausted)[0] 0->1"),
        "{rose}"
    );
    assert_eq!(
        regression(&mut book, &quota),
        None,
        "the same quota counters regress once"
    );
}
