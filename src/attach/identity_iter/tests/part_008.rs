
/// Small-scale whole-system shape (privileged): 32 pause children, 3
/// whole-system runs; every child emits, nothing demotes, every
/// verdict is NONE (no anchors installed). Timing is campaign
/// evidence (4096, scripted), not an assert here — except a generous
/// pathology bound. Run as root with `--ignored`.
#[test]
#[ignore = "privileged: small-scale whole-system run shape"]
fn whole_system_run_covers_all_children() {
    ensure_kernel_identity_btf().expect("the shape cell needs an eligible kernel");
    let btf = aya::Btf::from_sys_fs().expect("readable host BTF");
    let mut loaded = load_identity_object_strict(&btf).expect("strict load");
    let mut children = spawn_pause_children(32).expect("spawn 32");
    let pids: Vec<u32> = children.iter().map(MappedChild::pid).collect();
    let observer = std::process::id();
    let arena = AnchorArena::reserve(1).expect("arena");
    let config = arena.config(9, 0, observer);
    validate_arena_config(&config).expect("empty-slot config validates");
    write_identity_config(&mut loaded.ebpf, &config).expect("write config");
    write_scope_bitmap(&mut loaded.ebpf, &pids).expect("write scope");
    let scope: BTreeSet<u32> = pids.iter().copied().collect();
    for round in 0..3 {
        let start = Instant::now();
        let bytes = attach_and_read_run(
            loaded.target_fd.as_fd(),
            None,
            Instant::now() + Duration::from_secs(30),
            8 * 1024 * 1024,
        )
        .unwrap_or_else(|error| panic!("round {round} runs: {error}"));
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(30),
            "round {round} took {elapsed:?}"
        );
        let run = parse(
            &bytes,
            &Expect {
                generation: 9,
                slots: 0,
                scope: &scope,
                enforce_scope: true,
                mode: RunMode::WholeSystem,
                run: RunKind::Target,
            },
        )
        .unwrap_or_else(|error| panic!("round {round} parses: {error:?}"));
        assert_eq!(run.by_pid.len(), 32, "round {round}: every child emits");
        assert!(run.demoted_pids.is_empty(), "round {round}: no demotions");
        for (pid, ranges) in &run.by_pid {
            assert!(!ranges.is_empty(), "round {round}: child {pid} has records");
            assert!(
                ranges.values().all(|v| *v == TargetVerdict::Unmatched),
                "round {round}: no anchors installed, all NONE"
            );
        }
        eprintln!(
            "W3-2 shape cell round {round}: {} records in {elapsed:?}",
            run.by_pid.values().map(BTreeMap::len).sum::<usize>()
        );
    }
    for child in &mut children {
        child.reap();
    }
}

/// A TID-scoped anchor run over a live nonleader installs nothing:
/// the anchor program's leader gate holds even when the iterator
/// visits the thread directly. Run as root with `--ignored`.
#[test]
#[ignore = "privileged: nonleader anchor run installs nothing live"]
fn privileged_identity_nonleader_anchor_installs_nothing() {
    ensure_kernel_identity_btf().expect("the cell needs an eligible kernel");
    let btf = aya::Btf::from_sys_fs().expect("readable host BTF");
    let mut loaded = load_identity_object_strict(&btf).expect("strict load");
    let arena = AnchorArena::reserve(1).expect("reserve 1 slot");
    let exe = std::fs::File::open("/proc/self/exe").expect("open self exe");
    arena.map_slot(0, exe.as_fd()).expect("map slot 0");
    let observer = std::process::id();
    let generation = 3;
    let config = arena.config(generation, 1, observer);
    validate_arena_config(&config).expect("arena config validates");
    write_identity_config(&mut loaded.ebpf, &config).expect("config writes");
    // A live nonleader parked on a channel: its tid is reported from
    // inside the thread, so the TID selector names a running thread.
    let (ready, parked) = std::sync::mpsc::channel::<u32>();
    let worker = std::thread::spawn(move || {
        // SAFETY: gettid takes no arguments.
        let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
        ready.send(tid).expect("tid reports");
        std::thread::park();
    });
    let tid = parked.recv().expect("worker reports its tid");
    assert_ne!(tid, observer, "the worker is a nonleader");
    assert_ne!(tid, 0);
    let link = link_create_task_vma_tid(loaded.anchor_fd.as_fd(), observer, tid)
        .expect("TID link creates");
    let iter = iter_create(link.as_fd()).expect("iterator creates");
    let bytes = read_run(
        iter.as_fd(),
        Instant::now() + Duration::from_secs(5),
        64 * 1024,
    )
    .expect("anchor run reads");
    drop(iter);
    drop(link);
    worker.thread().unpark();
    worker.join().expect("worker joins");
    let run = parse(
        &bytes,
        &Expect {
            generation,
            slots: 1,
            scope: &BTreeSet::from([observer]),
            enforce_scope: true,
            mode: RunMode::PerPid,
            run: RunKind::Anchor,
        },
    )
    .expect("anchor run parses");
    assert!(
        run.anchors.is_empty(),
        "a nonleader anchor run installs nothing: {:?}",
        run.anchors
    );
    assert_eq!(
        bytes.len(),
        32,
        "exactly the END record crosses the iterator"
    );
}
