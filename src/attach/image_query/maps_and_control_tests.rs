// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
// Maps ranges of a real process and the control counters' decisions.

struct ProcFixture {
    directory: tempfile::TempDir,
    pin: crate::process::PidPin,
    original: std::path::PathBuf,
    successor: std::path::PathBuf,
    key: scopekit_procfs::maps::ObjectKey,
    identity: crate::discovery::instances::MappedFileIdentity,
}
impl ProcFixture {
    fn new() -> Self {
        use std::os::unix::fs::MetadataExt as _;
        let directory = tempfile::tempdir().unwrap();
        let pin = crate::process::PidPin::open(std::process::id()).unwrap();
        let birth = pin.start_time().unwrap();
        std::fs::write(
            directory.path().join("stat"),
            format!(
                "{} (fixture) S {} {birth}\n",
                pin.pid(),
                ["0"; 18].join(" ")
            ),
        )
        .unwrap();
        let original = directory.path().join("original");
        let successor = directory.path().join("successor");
        std::fs::write(&original, b"original file").unwrap();
        std::fs::write(&successor, b"successor file").unwrap();
        std::fs::create_dir(directory.path().join("map_files")).unwrap();
        std::os::unix::fs::symlink(&original, directory.path().join("map_files/1000-2000"))
            .unwrap();
        // A maps key may collide across subvolumes; map_files resolves
        // another device domain. Neither is reconstructed from pathname.
        let key = scopekit_procfs::maps::ObjectKey {
            device: scopekit_procfs::maps::Device {
                major: 0,
                minor: 99,
            },
            inode: 7,
        };
        std::fs::write(
            directory.path().join("maps"),
            b"1000-2000 r-xp 00000000 00:63 7 /provider\n",
        )
        .unwrap();
        let metadata = std::fs::metadata(&successor).unwrap();
        let identity = crate::discovery::instances::MappedFileIdentity {
            dev: metadata.dev(),
            ino: metadata.ino(),
        };
        assert_ne!(identity.dev, libc::makedev(0, 99));
        Self {
            directory,
            pin,
            original,
            successor,
            key,
            identity,
        }
    }
    fn replace_map_file(&self) {
        let link = self.directory.path().join("map_files/1000-2000");
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&self.successor, link).unwrap();
    }
}

#[test]
fn actual_proc_ranges_reject_truncation_over_budget_and_calibration_collision() {
    let fixture = ProcFixture::new();
    let proc =
        crate::process::ProcPin::test_open_at(&fixture.pin, fixture.directory.path()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let keys = [fixture.key];
    // Same maps key is insufficient: the original link resolves another file.
    assert!(
        read_confirmed_ranges_with(&proc, &keys, fixture.identity, deadline, 1024, || {})
            .unwrap()
            .is_empty()
    );
    fixture.replace_map_file();
    assert!(
        !read_confirmed_ranges_with(&proc, &keys, fixture.identity, deadline, 1024, || {})
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        read_confirmed_ranges_with(&proc, &keys, fixture.identity, deadline, 8, || {}),
        Err(ImageQueryRefusal::Custody)
    ));
    std::fs::write(
        fixture.directory.path().join("maps"),
        b"1000-2000 r-xp 00000000 00:63 7 /truncated",
    )
    .unwrap();
    assert!(matches!(
        read_confirmed_ranges_with(&proc, &keys, fixture.identity, deadline, 1024, || {}),
        Err(ImageQueryRefusal::Stream)
    ));
    assert!(
        read_confirmed_ranges_with(&proc, &keys, fixture.identity, Instant::now(), 1024, || {})
            .is_err()
    );
}

#[test]
fn calibration_keyed_ranges_keep_own_mount_and_drop_second_mount() {
    use std::os::unix::fs::MetadataExt as _;
    // Pre-6.8 overlay, the probed 6.6.157 D1/D2/D4 shape: the
    // watched file's own mount carries overlay key (0:66, 11), a
    // second mount of the same lower file carries (0:68, 11), and
    // BOTH mounts' maps lines carry the shared backing key
    // (0:52, 11). Watch keys come from the production helper; the
    // raw key alone selects nothing.
    let fixture = ProcFixture::new();
    std::fs::write(
        fixture.directory.path().join("maps"),
        b"1000-2000 r--p 00000000 00:34 11 /merged/provider.so\n\
        3000-4000 r--p 00000000 00:34 11 /merged/provider.so\n",
    )
    .unwrap();
    // The own range resolves to the watched file; the second-mount
    // range resolves to another file behind the same maps line.
    let link = |name: &str| fixture.directory.path().join("map_files").join(name);
    std::fs::remove_file(link("1000-2000")).unwrap();
    std::os::unix::fs::symlink(&fixture.successor, link("1000-2000")).unwrap();
    std::os::unix::fs::symlink(&fixture.original, link("3000-4000")).unwrap();
    let proc =
        crate::process::ProcPin::test_open_at(&fixture.pin, fixture.directory.path()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let metadata = std::fs::metadata(&fixture.successor).unwrap();
    let identity = crate::discovery::instances::MappedFileIdentity {
        dev: metadata.dev(),
        ino: metadata.ino(),
    };
    let raw = scopekit_procfs::maps::ObjectKey {
        device: scopekit_procfs::maps::Device {
            major: 0,
            minor: 66,
        },
        inode: 11,
    };
    assert!(
        read_confirmed_ranges_with(&proc, &[raw], identity, deadline, 1024, || {})
            .unwrap()
            .is_empty(),
        "raw-only keys must select nothing pre-6.8"
    );
    let keys = super::super::instance::maps_keys_for_watch(
        vec![raw],
        p11scope_ebpf_common::InstanceFileKey { dev: 52, ino: 11 },
    );
    assert_eq!(
        read_confirmed_ranges_with(&proc, &keys, identity, deadline, 1024, || {}).unwrap(),
        vec![crate::discovery::instances::MapRange::new(
            0x1000, 0x2000, 0, false
        )]
    );
}

struct ProcScript<'a> {
    script: Script,
    fixture: &'a ProcFixture,
    proc: crate::process::ProcPin<'a>,
    replaced: bool,
}
impl ScanSource for ProcScript<'_> {
    fn budget(&self) -> Result<(), ImageQueryRefusal> {
        self.script.budget()
    }
    fn audit(&mut self) -> Result<bool, ImageQueryRefusal> {
        self.script.audit()
    }
    fn query(&mut self) -> Result<(ImageIdentity, bool), ImageQueryRefusal> {
        self.script.query()
    }
    fn epochs(&mut self) -> Result<CompleteEpochs, ImageQueryRefusal> {
        self.script.epochs()
    }
    fn ranges(&mut self) -> Result<Vec<MapRange>, ImageQueryRefusal> {
        let replace = !self.replaced;
        self.replaced = true;
        read_confirmed_ranges_with(
            &self.proc,
            &[self.fixture.key],
            self.fixture.identity,
            self.script.deadline,
            1024,
            || {
                if replace {
                    self.fixture.replace_map_file();
                }
            },
        )
    }
    fn fence(&self, original: u64) -> bool {
        self.script.fence(original)
    }
}

#[test]
fn equal_birth_nonleader_shape_rejects_mixed_ranges_and_allows_stable_successor() {
    let old = ImageIdentity {
        task_cookie: 7,
        exec_id: 3,
    };
    let new = ImageIdentity {
        task_cookie: 8,
        exec_id: 4,
    };
    for retry in [false, true] {
        let fixture = ProcFixture::new();
        assert!(fixture.original.exists());
        // Exact same admission birth and original pidfd can acquire the
        // retained directory; de_thread is detected by full image brackets.
        let proc =
            crate::process::ProcPin::test_open_at(&fixture.pin, fixture.directory.path()).unwrap();
        let mut scripted = script(0);
        scripted.images = if retry {
            VecDeque::from([old, new, new, new])
        } else {
            VecDeque::from([old, new])
        };
        let mut source = ProcScript {
            script: scripted,
            fixture: &fixture,
            proc,
            replaced: false,
        };
        let result = scan_with(&mut source, domain(), 0, 4);
        if retry {
            let proof = result.unwrap();
            assert!(proof.image() == new);
            assert!(!proof.ranges().is_empty());
            assert_eq!(source.script.audits, 4);
        } else {
            assert!(result.is_err(), "mixed old maps/new map_files sealed");
        }
    }
}

/// A query's own internal pre/post audits consume hook-miss growth: a
/// query that raised invalidates the reads outside it, so the bracket
/// retries instead of sealing the pre-raise fault value.
#[test]
fn a_raising_internal_query_audit_retries_the_positive_seal() {
    let image = ImageIdentity {
        task_cookie: 7,
        exec_id: 0,
    };
    for (case, raised) in [
        ("first", VecDeque::from([true, false, false, false])),
        ("second", VecDeque::from([false, true, false, false])),
    ] {
        let mut source = script(0);
        source.images = VecDeque::from(vec![image; 4]);
        source.query_raised = raised;
        assert!(
            scan_with(&mut source, domain(), 0, 4).is_ok(),
            "{case} raised query seals after retry"
        );
        assert_eq!(source.audits, 4, "{case}: the raised attempt is retried");
    }
}

/// A bracket query's raise union: a raise on either internal side
/// invalidates the reads outside the query.
#[test]
fn query_raised_union_decision_table() {
    assert!(!query_raised_union(false, false));
    assert!(query_raised_union(true, false));
    assert!(query_raised_union(false, true));
    assert!(query_raised_union(true, true));
}

/// Kernel budget trips refuse per item: a recorded deadline/visit
/// cause maps to Deadline (counted, retried next pass), never to a
/// whole-view Stream. Cause values mirror `IMG_FAIL_*`.
#[test]
fn completed_control_maps_budget_trips_to_deadline() {
    let control = QueryControl {
        generation: 11_011,
        deadline_ns: 22_022,
        visit_limit: 33_033,
        count: 44_044,
        visits: 77_077,
        emitted: 88_088,
        failed: 99_099,
    };
    let done = |failed: u64| QueryControl {
        generation: 11_011,
        deadline_ns: 22_022,
        visit_limit: 33_033,
        count: 44_044,
        visits: 55_055,
        emitted: 66_066,
        failed,
    };
    assert_eq!(
        completed_query_refusal(&done(QUERY_FAILED_VISITS), &control, 2),
        Err(ImageQueryRefusal::Deadline)
    );
    assert_eq!(
        completed_query_refusal(&done(QUERY_FAILED_DEADLINE), &control, 2),
        Err(ImageQueryRefusal::Deadline)
    );
    // A trip cause on a desynced completion stays fail-closed.
    let mut stale = done(QUERY_FAILED_VISITS);
    stale.generation = 11_012;
    assert_eq!(
        completed_query_refusal(&stale, &control, 2),
        Err(ImageQueryRefusal::Stream)
    );
    // Generic and unknown causes stay fail-closed; clean runs pass.
    assert_eq!(
        completed_query_refusal(&done(QUERY_FAILED_GENERIC), &control, 2),
        Err(ImageQueryRefusal::Stream)
    );
    assert_eq!(
        completed_query_refusal(&done(424_242), &control, 2),
        Err(ImageQueryRefusal::Stream)
    );
    let clean = QueryControl {
        emitted: 2,
        visits: 54_321,
        ..done(0)
    };
    assert_eq!(completed_query_refusal(&clean, &control, 2), Ok(()));
    // Exact lower boundary: visits == pins + 1 accepts, pins refuses.
    let mut boundary = done(0);
    boundary.emitted = 2;
    boundary.visits = 3;
    assert_eq!(completed_query_refusal(&boundary, &control, 2), Ok(()));
    let mut under = done(0);
    under.emitted = 2;
    under.visits = 2;
    assert_eq!(
        completed_query_refusal(&under, &control, 2),
        Err(ImageQueryRefusal::Stream)
    );
}

/// The cause decision table: only the two budget trips degrade
/// per item; zero, generic and unknown values stay Stream.
#[test]
fn trip_cause_refusal_decision_table() {
    use ImageQueryRefusal::{Deadline, Stream};
    assert_eq!(trip_cause_refusal(0), Stream);
    assert_eq!(trip_cause_refusal(QUERY_FAILED_GENERIC), Stream);
    assert_eq!(trip_cause_refusal(QUERY_FAILED_VISITS), Deadline);
    assert_eq!(trip_cause_refusal(QUERY_FAILED_DEADLINE), Deadline);
    assert_eq!(trip_cause_refusal(u64::MAX), Stream);
}

/// Every echo field and every completion counter guards the seal:
/// each single mismatch refuses, the exact completion passes.
#[test]
fn completed_control_echo_and_counter_matrix() {
    let control = QueryControl {
        generation: 11_011,
        deadline_ns: 22_022,
        visit_limit: 33_033,
        count: 44_044,
        visits: 77_077,
        emitted: 88_088,
        failed: 99_099,
    };
    let done = || QueryControl {
        generation: 11_011,
        deadline_ns: 22_022,
        visit_limit: 33_033,
        count: 44_044,
        visits: 54_321,
        emitted: 2,
        failed: 0,
    };
    assert_eq!(completed_query_refusal(&done(), &control, 2), Ok(()));
    // Exact accept edges: visits == pins + 1 and == VISIT_LIMIT pass.
    let mut boundary = done();
    boundary.visits = 3;
    assert_eq!(completed_query_refusal(&boundary, &control, 2), Ok(()));
    let mut at_limit = done();
    at_limit.visits = VISIT_LIMIT;
    assert_eq!(completed_query_refusal(&at_limit, &control, 2), Ok(()));
    let each_echo = |mutate: fn(&mut QueryControl), case: &str| {
        let mut mismatched = done();
        mutate(&mut mismatched);
        assert_eq!(
            completed_query_refusal(&mismatched, &control, 2),
            Err(ImageQueryRefusal::Stream),
            "{case} echo mismatch refuses"
        );
    };
    each_echo(|done| done.generation += 1, "generation");
    each_echo(|done| done.count += 1, "count");
    each_echo(|done| done.deadline_ns += 1, "deadline_ns");
    each_echo(|done| done.visit_limit += 1, "visit_limit");
    for (case, visits, emitted) in [
        ("under-emitted", 54_321, 0),
        ("over-emitted", 54_321, 3),
        ("under-visited-boundary", 2, 2),
        ("under-visited", 1, 2),
        ("over-visited", VISIT_LIMIT + 1, 2),
    ] {
        let mut counters = done();
        counters.visits = visits;
        counters.emitted = emitted;
        assert_eq!(
            completed_query_refusal(&counters, &control, 2),
            Err(ImageQueryRefusal::Stream),
            "{case} counter mismatch refuses"
        );
    }
}

/// A trip recorded on the terminal callback (or before the last
/// pin emitted) leaves partial counters by construction: visits
/// is spent before the trip check, emitted only after a data row.
/// The recorded cause must therefore win over the clean-run
/// counter guards: a terminal deadline trip on a one-pin run
/// (visits=1, emitted=1) refuses Deadline per item, never Stream.
/// Causes are fed as literals: these are the ABI mirror values.
#[test]
fn terminal_trip_cause_wins_over_partial_counters() {
    let control = QueryControl {
        generation: 11_011,
        deadline_ns: 22_022,
        visit_limit: 33_033,
        count: 44_044,
        visits: 77_077,
        emitted: 88_088,
        failed: 99_099,
    };
    let done = |visits: u64, emitted: u64, failed: u64| QueryControl {
        generation: 11_011,
        deadline_ns: 22_022,
        visit_limit: 33_033,
        count: 44_044,
        visits,
        emitted,
        failed,
    };
    for (case, visits, emitted, failed) in [
        ("terminal deadline", 1, 1, 3),
        ("terminal visits", 1, 1, 2),
        ("visits before first row", 1, 0, 2),
        ("deadline before first row", 0, 0, 3),
    ] {
        assert_eq!(
            completed_query_refusal(&done(visits, emitted, failed), &control, 2),
            Err(ImageQueryRefusal::Deadline),
            "{case}: recorded trip degrades per item"
        );
    }
    // Generic and unknown recorded causes stay fail-closed even
    // with partial counters; a desynced echo stays fail-closed
    // even with a budget cause.
    for failed in [1, 424_242] {
        assert_eq!(
            completed_query_refusal(&done(1, 1, failed), &control, 2),
            Err(ImageQueryRefusal::Stream),
            "recorded cause {failed} stays fail-closed"
        );
    }
    let mut stale = done(1, 1, 3);
    stale.generation = 11_012;
    assert_eq!(
        completed_query_refusal(&stale, &control, 2),
        Err(ImageQueryRefusal::Stream),
        "echo mismatch stays fail-closed"
    );
}

/// The `QUERY_FAILED_*` host mirror of the kernel's `IMG_FAIL_*`
/// values is pinned by exact literal: a drifted constant must
/// fail here, not silently reinterpret the kernel's cause word.
#[test]
fn query_failed_mirror_constants_are_literal_pinned() {
    use ImageQueryRefusal::{Deadline, Stream};
    assert_eq!(QUERY_FAILED_GENERIC, 1);
    assert_eq!(QUERY_FAILED_VISITS, 2);
    assert_eq!(QUERY_FAILED_DEADLINE, 3);
    assert_eq!(trip_cause_refusal(1), Stream);
    assert_eq!(trip_cause_refusal(2), Deadline);
    assert_eq!(trip_cause_refusal(3), Deadline);
    assert_eq!(trip_cause_refusal(0), Stream);
    assert_eq!(trip_cause_refusal(99), Stream);
}

/// A 0-byte `/proc/<pid>/maps` read (a zombie leader with live
/// workers still calling the provider) is a corrupt read, never a
/// witness: the positive path refuses Stream exactly like the
/// absence path's empty-listing refusal.
#[test]
fn empty_maps_listing_refuses_as_corrupt_read() {
    for (case, bytes) in [("zero-byte", b"" as &[u8]), ("blank-lines", b"\n\n")] {
        let fixture = ProcFixture::new();
        std::fs::write(fixture.directory.path().join("maps"), bytes).unwrap();
        let proc =
            crate::process::ProcPin::test_open_at(&fixture.pin, fixture.directory.path()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        assert_eq!(
            read_confirmed_ranges_with(
                &proc,
                &[fixture.key],
                fixture.identity,
                deadline,
                1024,
                || {}
            )
            .err(),
            Some(ImageQueryRefusal::Stream),
            "{case} maps listing refuses"
        );
    }
}
