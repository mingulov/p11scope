
/// Both retained budgets exhausted: the cause names both families, so
/// neither a file-key nor a runtime-key refusal is misnamed.
#[test]
fn undecoded_cause_names_both_retained_budgets_when_both_are_exhausted() {
    let window = InventoryWindowLimits::new(1 << 20, 1 << 20, 64, 4096, 64).unwrap();
    let retained = InventoryRetainedLimits::new(1, 1, 8, 4, 4, 64 * 1024).unwrap();
    let limits = InventoryDiscoveryLimits::new(1 << 20, window, retained).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    assert!(budget.note_table_admitted(table_identity(1)));
    assert!(budget.note_runtime_table_admitted(RuntimeTableIdentity {
        view: ProcessViewId::for_test(1),
        address: 0x1000,
        version_word: 0x2802,
        usable: 68,
        content: 1,
    }));
    assert!(
        !budget.note_table_admitted(table_identity(2)),
        "the second file key is refused"
    );
    assert_eq!(budget.stopped_reason(), None);
    assert_eq!(
        undecoded_file_reason(&budget),
        "provider file was not decoded: retained table and runtime-key budgets reached"
    );
    assert_eq!(
        undecoded_files_reason(3, &budget),
        "3 provider files were not decoded: retained table and runtime-key budgets reached"
    );
    assert!(
        scan_skip_truncates(&undecoded_file_reason(&budget)),
        "a retained-refused file is bounded evidence, never verified absence"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

#[test]
fn p2_bracket_independent_module_survives_refused_neighbor() {
    let mut f = BracketFixture::new(8, true);
    let neighbor = BracketFixture::new(8, true);
    let extra = neighbor
        .maps_a
        .lines()
        .filter(|line| !line.contains("/dependency.so"))
        .map(|line| {
            line.replace("1000-2000", "11000-12000")
                .replace("4000-6000", "14000-16000")
                .replace("7000-8000", "17000-18000")
                .replace("b000-c000", "1b000-1c000")
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    f.maps_a.push_str(&extra);
    f.maps_b = f.maps_a.replacen("4000-6000 rw-p", "4000-4810 rw-p", 1);
    f.mem.set_len(0x1c000).unwrap();
    let mut table = [0; 69 * 8];
    neighbor.mem.read_exact_at(&mut table, 0x4800).unwrap();
    f.mem.write_all_at(&table, 0x14800).unwrap();
    let view = ProcessView::open(ProcessViewId::for_test(71), std::process::id()).unwrap();
    let hints = [f.path.clone(), neighbor.path.clone()];
    let outcome = scan_process_view_with_io(
        &ScanRequest {
            pid: view.pid(),
            hints: &hints,
            hooks: &HookRegistry::builtin(),
        },
        &view,
        &mut CaptureWorkBudget::default(),
        &mut f,
    )
    .unwrap();
    assert_eq!(
        outcome.modules().len(),
        1,
        "only the independent module should survive"
    );
    assert_eq!(
        outcome.modules()[0].path,
        neighbor.path.display().to_string()
    );
    assert_eq!(outcome.modules()[0].tables.len(), 1);
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == f.path.display().to_string()
                && skip.reason == MAPPING_CHANGED_REASON)
    );
}

#[test]
fn p2_bracket_b_checks_deadline() {
    let mut f = BracketFixture::new(8, true);
    f.expire_at_b = true;
    let mut budget = CaptureWorkBudget::default();
    budget.set_deadline(Some(u64::MAX));
    // Data-always: a deadline-starved bracket over a live view keeps
    // the decoded module with the failure named, never an empty view.
    let hints = [f.path.clone()];
    let (outcome, examined) = f.run_examined_with_hints(&hints, &mut budget);
    assert_eq!(outcome.modules().len(), 1);
    assert_eq!(outcome.modules()[0].tables.len(), 1);
    assert!(
        !outcome.modules()[0].tables_scan_finished,
        "a kept module never claims a finished tables scan: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("final mapping validation unavailable"))
    );
    assert!(
        examined.is_empty(),
        "absence evidence still needs the full bracket: {examined:?}"
    );
    assert!(!outcome.mapping_scan_completed());
}

#[test]
fn p2_bracket_stable_and_unrelated_vma_positive_controls() {
    for width in [8, 4] {
        for unrelated in [false, true] {
            let mut f = BracketFixture::new(width, true);
            if unrelated {
                f.maps_a.push_str("d000-e000 rw-p 0 0:0 0 [unrelated]\n");
                f.maps_b.push_str("d000-f000 rw-p 0 0:0 0 [unrelated]\n");
            }
            let mut budget = CaptureWorkBudget::default();
            let outcome = f.run(&mut budget).unwrap();
            assert_eq!(outcome.modules().len(), 1, "{outcome:?}");
            assert_eq!(outcome.modules()[0].tables.len(), 1, "{outcome:?}");
            assert_eq!(outcome.modules()[0].tables[0].entries.len(), 67);
            assert_eq!(outcome.modules()[0].tables[0].null_entries.len(), 1);
            assert_eq!(outcome.modules()[0].interfaces.len(), 1);
            assert_eq!(
                outcome.modules()[0].interfaces[0].name_lossy.as_deref(),
                Some("PKCS 11")
            );
            assert!(outcome.skipped().is_empty(), "{outcome:?}");
            let log = f.log.borrow();
            assert_eq!(log.first().unwrap(), "maps 1");
            assert_eq!(
                &log[log.len() - 3..],
                ["maps 2", "final generation", "publication"]
            );
            assert!(
                log[1..log.len() - 3]
                    .iter()
                    .all(|event| event.starts_with("memory "))
            );
            assert!(
                budget.attempted_io_bytes()
                    >= (f.maps_a.len() + f.maps_b.len()) as u64 + 0x3000 + 32 + 64
            );
        }
    }
}

#[test]
fn source_pins_one_index_per_live_snapshot() {
    // Item-pinned (I1): the engine closure moves; the item lookup follows it.
    let usable_path =
        crate::test_support::split_sources::item_body("src/discovery/engine.rs", "usable_path");
    assert!(usable_path.contains("maps.resolve(mapping.start)"));
    assert!(!usable_path.contains("maps::resolve("));
    assert!(!usable_path.contains("resolve(&"));

    let index_maps_or_refuse = crate::test_support::split_sources::item_body(
        "src/discovery/scan.rs",
        "index_maps_or_refuse",
    );
    assert_eq!(
        index_maps_or_refuse.matches("MapIndex::new(").count(),
        1,
        "shared snapshot index must be constructed exactly once"
    );
}

/// Task 11 fix round 3 (shadow finding 5, scan branch). `parse_maps`,
/// `MapIndex::new` and `candidate_groups` are each O(entries) on a snapshot
/// the target sizes, and none of them charged or polled: a dense map could
/// defer the capture's first check until after all three, and a stop that
/// arrived before the scan broke the group loop with no published reason.
/// The preprocessing is now charged and answers the stop before the first
/// group, publishing exactly what stopped it.
#[test]
fn the_scan_charges_its_map_preprocessing_and_answers_the_stop_before_any_group() {
    let pid = std::process::id();
    let hooks = HookRegistry::builtin();
    let request = ScanRequest {
        pid,
        hints: &[],
        hooks: &hooks,
    };

    let mut budget = CaptureWorkBudget::default();
    assert!(
        !budget.charge(u64::MAX),
        "the work ceiling refuses and sticks"
    );
    let outcome = scan_pid(&request, &mut budget).expect("a stopped capture still scans");
    assert!(
        outcome.modules().is_empty(),
        "a stopped capture scans no group: {:?}",
        outcome.modules().len()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == "capture discovery" && skip.reason == WORK_CEILING_REASON),
        "the stop is published, never a silent break: {:?}",
        outcome.skipped()
    );

    // Isolate map preprocessing from constructor work: the retained view
    // predates exhaustion, and this existing I/O fixture serves five real
    // authored map rows without spending filesystem-proof work first.
    let mut fixture = BracketFixture::new(8, true);
    let view = ProcessView::open(fixture.view.id(), fixture.view.pid()).unwrap();
    let mut budget = CaptureWorkBudget::with_work_ceiling(1);
    let (outcome, examined, _, _) =
        scan_view_with_examined(&request, &view, &mut budget, &mut fixture, true)
            .expect("a bounded retained-view scan");
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == "capture discovery" && skip.reason == WORK_CEILING_REASON),
        "the map preprocessing spends the last units and stops here: {:?}",
        outcome.skipped()
    );
    assert!(outcome.modules().is_empty());
    assert_eq!(
        fixture.maps_reads, 1,
        "the initial snapshot reached preprocessing"
    );
    assert!(
        examined.is_empty(),
        "a stopped snapshot grants no examined-object evidence"
    );
    assert!(!outcome.mapping_scan_completed());
}

#[test]
fn scan_pid_constructor_budget_stops_are_structured_partial_results() {
    use crate::process::cold_view_tests::ColdLeaderSubject;

    for cold in [false, true] {
        let mut group = ColdLeaderSubject::spawn(1);
        if cold {
            group.leave_leader();
        }
        let hooks = HookRegistry::builtin();
        let request = ScanRequest {
            pid: group.pid(),
            hints: &[],
            hooks: &hooks,
        };
        let mut sticky = CaptureWorkBudget::default();
        assert!(!sticky.charge(u64::MAX));
        let mut expired = CaptureWorkBudget::default();
        expired.set_deadline(Some(0));
        let mut cancelled = CaptureWorkBudget::default();
        cancelled.set_collection_work(CollectionWork::new(|_| false));
        let mut budgets = vec![
            sticky,
            CaptureWorkBudget::with_work_ceiling(1),
            expired,
            cancelled,
        ];
        if cold {
            budgets.push(CaptureWorkBudget::new(ScanLimits {
                per_object_bytes: 0,
                total_bytes: 0,
            }));
        }
        for mut budget in budgets {
            let outcome = scan_pid(&request, &mut budget)
                .expect("a capture budget stop is partial, not an unreadable-provider error");
            assert!(outcome.modules().is_empty());
            assert!(
                !outcome.mapping_scan_completed(),
                "no accepted current maps proof exists"
            );
            let reason = budget
                .stopped_reason()
                .expect("the actual budget records the refusal");
            assert!(
                outcome
                    .skipped()
                    .iter()
                    .any(|skip| skip.subject == "capture discovery" && skip.reason == reason),
                "actual stop reason is retained: {:?}",
                outcome.skipped()
            );
            if !cold {
                assert_eq!(budget.attempted_io_bytes(), 0);
            }
        }
        let mut healthy = CaptureWorkBudget::default();
        let outcome = scan_pid(&request, &mut healthy).unwrap();
        assert!(
            outcome
                .modules()
                .iter()
                .any(|module| Path::new(&module.path) == group.program)
        );
        if !cold {
            group.leave_leader();
        }
        group.call_three();
    }
    let hooks = HookRegistry::builtin();
    let missing = ScanRequest {
        pid: u32::MAX,
        hints: &[],
        hooks: &hooks,
    };
    assert!(
        scan_pid(&missing, &mut CaptureWorkBudget::default()).is_err(),
        "ordinary identity failures retain the public error scope"
    );
}

/// Task 9.2-fix5 item A. A process that has already exited cannot have its
/// memory read and cannot read any more of anyone else's: the scan drops
/// it silently like a pid that exited before discovery (the exit ledger
/// counts the generation), and a published skip would carry the pid in
/// both its subject and its message, so a `--cgroup` capture of
/// pkcs11-check's `--isolation file` shape published one undeduplicable
/// public loss per finished subprocess. A refusal is a different thing
/// entirely and stays loud.
#[test]
fn only_a_refusal_to_read_target_memory_is_a_published_loss() {
    use std::io::Error;

    assert_eq!(
        mem_unavailable(&Error::from_raw_os_error(libc::ESRCH)),
        ("gone", false)
    );
    assert_eq!(
        mem_unavailable(&Error::from_raw_os_error(libc::EACCES)),
        ("ptrace", true)
    );
    assert_eq!(
        mem_unavailable(&Error::from_raw_os_error(libc::EPERM)),
        ("ptrace", true)
    );
    assert_eq!(
        mem_unavailable(&Error::from_raw_os_error(libc::EIO)),
        ("unreadable", true)
    );
}

/// Known exit churn and wrapped `ENOENT`/`ESRCH` from the target's
/// own `/proc` custody are the exit-in-progress `gone` class, still
/// published, so the engine's teardown wait and post-scan
/// whole-group proof decide the latch and the record; every other
/// wrapped failure stays `unreadable` and published.
#[test]
fn unproven_exit_findings_are_the_gone_class_and_other_wrapped_failures_stay_unreadable() {
    use std::io::Error;
    for message in COLD_EXIT_CHURN_MESSAGES {
        assert_eq!(
            mem_unavailable(&Error::other(message)),
            ("gone", true),
            "{message}"
        );
    }
    // The producers' own text where it is cheap to get: a released
    // namespace reads exactly like a missing pid's.
    let released =
        crate::process::mount_namespace_id(u32::MAX).expect_err("no task has pid u32::MAX");
    assert_eq!(
        released,
        "cannot identify process mount namespace: No such file or directory (os error 2)"
    );
    for message in [
        released.as_str(),
        // Seen live (Chromium helper teardown, CR-RUN-SIGN on fedora).
        "opening retained proc member: No such file or directory (os error 2)",
        "cold process task census unavailable: No such file or directory (os error 2)",
        "cold member root unavailable: No such file or directory (os error 2)",
        "reading retained proc stat: No such process (os error 3)",
        "cannot identify process mount namespace: No such process (os error 3)",
    ] {
        assert_eq!(
            mem_unavailable(&Error::other(message)),
            ("gone", true),
            "{message}"
        );
    }
    let ceiling = format!("{WORK_CEILING_REASON}: No such file or directory (os error 2)");
    for message in [
        "cold process filesystem proof deadline exhausted",
        "cold process task census unavailable: Input/output error (os error 5)",
        "cannot identify process mount namespace: Permission denied (os error 13)",
        "a retained view crossed leader exit and requires fresh member custody",
        "cold process filesystem requires the original leader at Z (and more)",
        "No such file or directory (os error 2)",
        "opening retained proc member: No such file or directory (os error 2) later",
        ceiling.as_str(),
    ] {
        assert_eq!(
            mem_unavailable(&Error::other(message)),
            ("unreadable", true),
            "{message}"
        );
    }
    assert_eq!(
        mem_unavailable(&Error::from_raw_os_error(libc::ENOENT)),
        ("unreadable", true)
    );
}

/// The scan over a live leader (it has not read dead yet) files every
/// exit finding as `gone`, published with its own reason, never
/// `unreadable`: the race where the group finishes exiting just
/// after the open.
#[test]
fn exit_findings_before_the_leader_reads_dead_scan_as_gone() {
    let pid = std::process::id();
    let view = ProcessView::open(ProcessViewId::for_test(184), pid).expect("own view opens");
    let vanished = [
        "cannot identify process mount namespace: No such file or directory (os error 2)",
        "opening retained proc member: No such file or directory (os error 2)",
    ];
    for message in COLD_EXIT_CHURN_MESSAGES.into_iter().chain(vanished) {
        let outcome = scan_with_wrapped_mem_failure_for_test(
            &ScanRequest {
                pid,
                hints: &[],
                hooks: &HookRegistry::builtin(),
            },
            &view,
            &mut CaptureWorkBudget::default(),
            message,
        )
        .unwrap_or_else(|error| panic!("{message}: a live leader stays loud: {error}"));
        assert_eq!(outcome.unavailable_reason(), Some("gone"), "{message}");
        assert!(
            outcome
                .skipped()
                .iter()
                .any(|skip| skip.subject == mem_open_subject(pid) && skip.reason == message),
            "{message}: the exit finding stays published with its reason: {:?}",
            outcome.skipped()
        );
    }
}

/// The exit shape for the exit-rescan listing stash: the mem open
/// fails as an exit; the closing bracket's maps re-read (`None`
/// refuses) and generation check are scripted.
struct ExitListingFixture {
    first: Vec<u8>,
    again: Option<Vec<u8>>,
    generation: Result<(), String>,
    reads: usize,
}
impl ScanIo for ExitListingFixture {
    type Memory = File;
    fn open_maps(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        self.reads += 1;
        let maps = if self.reads == 1 {
            Some(self.first.clone())
        } else {
            self.again.clone()
        };
        maps.map(|maps| Box::new(std::io::Cursor::new(maps)) as Box<dyn Read>)
            .ok_or_else(|| std::io::Error::other("maps re-read refused"))
    }
    fn open_mem(&mut self, _: &ProcessView, _: &mut CaptureWorkBudget) -> std::io::Result<File> {
        Err(std::io::Error::other(
            "opening retained proc member: No such file or directory (os error 2)",
        ))
    }
    fn final_generation(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        self.generation.clone()
    }
}

/// Scans the fixture child's view under `fixture` with `hints`,
/// returning the outcome and the stashed first-read listing.
fn exit_listing_scan(
    pid: u32,
    mut fixture: ExitListingFixture,
    hints: &[PathBuf],
) -> (ScanOutcome, Option<Vec<ObjectKey>>) {
    let view = ProcessView::open(ProcessViewId::for_test(185), pid).expect("child view opens");
    let mut budget = CaptureWorkBudget::default();
    let outcome = scan_process_view_with_io(
        &ScanRequest {
            pid,
            hints,
            hooks: &HookRegistry::builtin(),
        },
        &view,
        &mut budget,
        &mut fixture,
    )
    .expect("the exit shape scans");
    assert_eq!(outcome.unavailable_reason(), Some("gone"));
    let listing = budget.exit_rescans_mut().take_first_read(pid);
    (outcome, listing)
}

/// The exit-rescan listing is the first read's, decided by the scan
/// itself: a closing bracket that fails only its maps re-read, or
/// that proves a module changed, clears or drops the module but the
/// mapped provider stays listed; a provider object the first read
/// could not open makes the listing unknown, never a shorter one.
#[test]
fn the_exit_listing_is_the_first_reads_and_unknown_when_it_lost_an_object() {
    // The victim file comes from a private parked child, never from
    // this shared libtest process: concurrent tests map and drop
    // short-lived fixture objects there, so a self-maps pick races
    // their TempDir cleanup. The guard holds the child parked
    // through every read below; the assertions are unchanged.
    let _child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let pid = _child.pid();
    let own = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    let so = own
        .lines()
        .filter(|line| {
            line.split_whitespace()
                .nth(1)
                .is_some_and(|p| p.contains('x'))
        })
        .filter_map(|line| line.split_whitespace().nth(5))
        .find(|path| path.starts_with('/') && path.contains(".so"))
        .expect("this test binary maps a shared library")
        .to_string();
    let lines: String = own
        .lines()
        .filter(|line| line.split_whitespace().nth(5) == Some(so.as_str()))
        .map(|line| format!("{line}\n"))
        .collect();
    let hints = vec![PathBuf::from(&so)];
    let fixture = |again: Option<Vec<u8>>, generation: Result<(), String>| ExitListingFixture {
        first: lines.clone().into_bytes(),
        again,
        generation,
        reads: 0,
    };
    // Healthy bracket: the module stays and is the listing.
    let (outcome, listing) = exit_listing_scan(
        pid,
        fixture(Some(lines.clone().into_bytes()), Ok(())),
        &hints,
    );
    let keys: Vec<ObjectKey> = outcome.modules().iter().map(|module| module.key).collect();
    assert_eq!(keys.len(), 1, "{:?}", outcome.skipped());
    assert_eq!(listing, Some(keys.clone()));
    // Final maps re-read refused alone: the bracket clears the module.
    let (outcome, listing) = exit_listing_scan(pid, fixture(None, Ok(())), &hints);
    assert!(outcome.modules().is_empty());
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.starts_with(FINAL_MAPS_UNAVAILABLE_REASON)),
        "{:?}",
        outcome.skipped()
    );
    assert_eq!(
        listing,
        Some(keys.clone()),
        "final-maps-only keeps it listed"
    );
    // The re-read proves the mapping changed: the module drops.
    let moved: String = lines
        .lines()
        .map(|line| {
            let mut fields: Vec<&str> = line.split_whitespace().collect();
            fields[0] = "10000-11000";
            format!("{}\n", fields.join(" "))
        })
        .take(1)
        .collect();
    let (outcome, listing) =
        exit_listing_scan(pid, fixture(Some(moved.into_bytes()), Ok(())), &hints);
    assert!(outcome.modules().is_empty());
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason == MAPPING_CHANGED_REASON),
        "{:?}",
        outcome.skipped()
    );
    assert_eq!(listing, Some(keys), "mapping-changed keeps it listed");
    // A mapped object the first read cannot open: unknown.
    let gone =
        b"7f0000000000-7f0000001000 r-xp 00000000 08:01 4242 /nonexistent-p11scope/libgone.so\n";
    let (outcome, listing) = exit_listing_scan(
        pid,
        ExitListingFixture {
            first: gone.to_vec(),
            again: Some(gone.to_vec()),
            generation: Ok(()),
            reads: 0,
        },
        &[],
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject.contains("libgone.so")),
        "{:?}",
        outcome.skipped()
    );
    assert_eq!(listing, None, "a lost object leaves the listing unknown");
}

/// Scripted maps plus one scripted `/proc/<pid>/mem` errno, for the
/// mid-scan mem-failure tests below.
struct MemErrnoFixture {
    maps: Vec<u8>,
    mem_errno: i32,
}
impl ScanIo for MemErrnoFixture {
    type Memory = File;
    fn open_maps(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        Ok(Box::new(std::io::Cursor::new(self.maps.clone())))
    }
    fn open_mem(&mut self, _: &ProcessView, _: &mut CaptureWorkBudget) -> std::io::Result<File> {
        Err(std::io::Error::from_raw_os_error(self.mem_errno))
    }
    fn final_generation(
        &mut self,
        view: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        view.run_while_same(|| ())
    }
}

/// Scripted maps plus one scripted no-errno `/proc/<pid>/mem`
/// failure: a wrapped cold-proof message, as `ProcScanIo::open_mem`
/// surfaces `with_filesystem` errors via `io::Error::other`.
struct MemMsgFixture {
    maps: Vec<u8>,
    message: String,
}
impl ScanIo for MemMsgFixture {
    type Memory = File;
    fn open_maps(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        Ok(Box::new(std::io::Cursor::new(self.maps.clone())))
    }
    fn open_mem(&mut self, _: &ProcessView, _: &mut CaptureWorkBudget) -> std::io::Result<File> {
        Err(std::io::Error::other(self.message.clone()))
    }
    fn final_generation(
        &mut self,
        view: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        view.run_while_same(|| ())
    }
}

/// Scripted maps plus a mem open that reaps the subject first: the
/// whole group exits between the open and the post-check, so the
/// scan takes the generation-change refusal, never silence.
struct MemKillFixture {
    maps: Vec<u8>,
    child: Option<std::process::Child>,
}
impl ScanIo for MemKillFixture {
    type Memory = File;
    fn open_maps(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        Ok(Box::new(std::io::Cursor::new(self.maps.clone())))
    }
    fn open_mem(&mut self, _: &ProcessView, _: &mut CaptureWorkBudget) -> std::io::Result<File> {
        let mut child = self.child.take().expect("one mem open per scan");
        child.kill().expect("the subject dies on demand");
        child.wait().expect("the subject is reaped");
        Err(std::io::Error::from_raw_os_error(libc::EIO))
    }
    fn final_generation(
        &mut self,
        view: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        view.run_while_same(|| ())
    }
}

fn scan_own_view_with_mem_errno(mem_errno: i32) -> Result<ScanOutcome, String> {
    let pid = std::process::id();
    let view = ProcessView::open(ProcessViewId::for_test(0), pid).expect("own view opens");
    let maps = b"00400000-00401000 r--p 00000000 08:01 1234 /bin/true\n".to_vec();
    let mut io = MemErrnoFixture { maps, mem_errno };
    scan_process_view_with_io(
        &ScanRequest {
            pid,
            hints: &[],
            hooks: &HookRegistry::builtin(),
        },
        &view,
        &mut CaptureWorkBudget::default(),
        &mut io,
    )
}

/// A child that exits between the maps read and the mem open surfaces
/// `ESRCH` from `/proc/<pid>/mem`. On a proven whole-group exit that
/// is the ordinary end of a process, not a memory-unreadable loss
/// (its per-class count on the silent path is owned by the engine
/// exit-scan work and not implemented here). The scan returns the exited error
/// so the engine drops the view silently instead of latching a
/// global `scan_unavailable` that would fail never-mapped cells.
///
/// Controller ruling on this test (BOTH, first half): re-fixture it
/// on a proven-exited view so it still pins the silent exited path
/// described above. A reaped pid cannot reach the scan-level silent
/// path (its pin reads gone, so the mem open takes the
/// generation-change refusal); only a whole-group-proven view that
/// still reads same-generation takes the scan-level exited path.
/// The helper holds that shape with the pidfd unready and every
/// thread past user mode. The live-view twin below keeps the loud
/// side, so the I1 fail-open stays closed.
#[test]
fn mem_esrch_mid_scan_takes_the_exited_path_not_unavailable() {
    let (view, pid, _guard) = hold_traced_group_in_proven_final_exit(ProcessViewId::for_test(89));
    let maps = b"00400000-00401000 r--p 00000000 08:01 1234 /bin/true\n".to_vec();
    let mut io = MemErrnoFixture {
        maps,
        mem_errno: libc::ESRCH,
    };
    let result = scan_process_view_with_io(
        &ScanRequest {
            pid,
            hints: &[],
            hooks: &HookRegistry::builtin(),
        },
        &view,
        &mut CaptureWorkBudget::default(),
        &mut io,
    );
    let error = result.expect_err("ESRCH mem on a proven-exited view must take the exited path");
    assert!(
        error.contains(&format!("pid {pid} exited before discovery")),
        "{error}"
    );
}

/// Controller ruling on `mem_esrch_mid_scan_...` (BOTH, second half):
/// a live view with a scripted mem `ESRCH` stays loud. `ESRCH`
/// proves only the leader mm gone, never a whole-group exit, so the
/// I1 fail-open stays closed. Loud `gone` carries no published skip
/// (see `only_a_refusal_to_read_target_memory_is_a_published_loss`),
/// but the reason still latches `scan_unavailable`.
#[test]
fn mem_esrch_on_a_live_view_stays_unavailable() {
    let result = scan_own_view_with_mem_errno(libc::ESRCH);
    let outcome = result.expect("ESRCH mem on a live view must stay loud, not take Err");
    assert_eq!(
        outcome.unavailable_reason(),
        Some("gone"),
        "ESRCH mem on a live view must stay loud: {outcome:?}"
    );
    assert!(
        outcome.skipped().is_empty(),
        "loud gone carries no published skip: {:?}",
        outcome.skipped()
    );
}

/// `ENOENT` from the mem open proves nothing by itself: a live
/// target whose `/proc` visibility changes between the maps read
/// and the mem open (a committed setuid under hidepid) surfaces
/// the same errno as a reaped child. Only a fresh whole-group
/// proof takes the exited path; a live pid keeps its loud
/// refusal, counted with its own reason.
#[test]
fn mem_enoent_on_a_live_view_stays_unavailable() {
    let pid = std::process::id();
    let result = scan_own_view_with_mem_errno(libc::ENOENT);
    let outcome = result.expect("ENOENT mem on a live view must stay loud, not take Err");
    assert_eq!(
        outcome.unavailable_reason(),
        Some("unreadable"),
        "ENOENT mem on a live view must stay loud: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == format!("/proc/{pid}/mem")),
        "ENOENT mem on a live view stays counted: {:?}",
        outcome.skipped()
    );
}

/// Guard against over-suppression: a mem failure that proves no exit
/// on a live view stays a loud `Unavailable`, never the silent
/// exited path.
#[test]
fn mem_eio_on_a_live_view_stays_unavailable() {
    let result = scan_own_view_with_mem_errno(libc::EIO);
    let outcome = result.expect("EIO mem on a live view must stay Unavailable, not Err");
    assert_eq!(
        outcome.unavailable_reason(),
        Some("unreadable"),
        "EIO mem must stay loud: {outcome:?}"
    );
}

/// A dead leader with a live member must not silence the live
/// group's errno'd mem refusal. Leader-Z proves only the leader
/// dead; the whole-group pin proof keeps the refusal loud and
/// counted.
#[test]
fn mem_eacces_on_dead_leader_with_live_member_stays_unavailable() {
    use crate::process::cold_view_tests::ColdLeaderSubject;
    let mut group = ColdLeaderSubject::spawn(1);
    group.leave_leader();
    let pid = group.pid();
    assert!(
        crate::process::process_is_zombie(pid),
        "fixture precondition: the leader is Z"
    );
    assert!(
        crate::process::generation_dead(pid),
        "fixture precondition: leader-Z reads dead via the bare pid"
    );
    let view = ProcessView::open(ProcessViewId::for_test(77), pid)
        .expect("a cold view opens through the live survivor");
    assert_eq!(
        view.original_exited(),
        Ok(false),
        "fixture precondition: the whole group still runs via the pin"
    );
    assert!(
        view.retained_pin().pidfd().is_ok(),
        "fixture precondition: a pidfd-backed pin, not the fallback"
    );
    let maps = b"00400000-00401000 r--p 00000000 08:01 1234 /bin/true\n".to_vec();
    let mut io = MemErrnoFixture {
        maps,
        mem_errno: libc::EACCES,
    };
    let result = scan_process_view_with_io(
        &ScanRequest {
            pid,
            hints: &[],
            hooks: &HookRegistry::builtin(),
        },
        &view,
        &mut CaptureWorkBudget::default(),
        &mut io,
    );
    let outcome = result.expect("EACCES mem on a live group must stay loud, not take Err");
    assert_eq!(
        outcome.unavailable_reason(),
        Some("ptrace"),
        "dead leader + live member refusal stays loud: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == format!("/proc/{pid}/mem")),
        "dead leader + live member refusal stays counted: {:?}",
        outcome.skipped()
    );
    group.call_three();
}
