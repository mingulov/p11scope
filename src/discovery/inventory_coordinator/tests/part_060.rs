/// A program ran before the hooks came, and its calls wait for the pass that
/// says whose they are. Before that pass the library file was changed, and the
/// pass hooks it anew.
#[derive(Clone, Copy, Debug)]
enum FileChange {
    /// Written over and noticed; then the first bytes came back.
    Restored,
    /// A container's own copy was touched.
    TouchedCopy,
    /// Written over with other bytes, which stay.
    OtherBytes,
}

impl FileChange {
    /// Changes the file at `path`, whose old hooks `held` belong to. Nothing
    /// is truncated: a program has the file mapped.
    fn make(
        self,
        path: &std::path::Path,
        held: &crate::discovery::identity::RetainedInventoryTarget,
    ) {
        // Each change gets a time of its own.
        let wait = || std::thread::sleep(std::time::Duration::from_millis(40));
        let turn_last_byte = || {
            use std::os::unix::fs::FileExt as _;
            let last = std::fs::metadata(path).unwrap().len() - 1;
            let file = std::fs::OpenOptions::new().read(true).write(true).open(path).unwrap();
            let mut byte = [0];
            file.read_exact_at(&mut byte, last).unwrap();
            file.write_all_at(&[!byte[0]], last).unwrap();
        };
        let notice = || {
            let until = crate::clock::now() + std::time::Duration::from_secs(20);
            let _ = held.file_answer_until(until);
            assert!(held.is_lost(), "a reading noticed the change");
        };
        wait();
        match self {
            Self::Restored => {
                turn_last_byte();
                notice();
                wait();
                turn_last_byte();
            }
            Self::TouchedCopy => {
                let mode = std::fs::metadata(path).unwrap().permissions();
                std::fs::set_permissions(path, mode).unwrap();
                // A reading that proves nothing says the same.
                notice();
            }
            Self::OtherBytes => {
                turn_last_byte();
                notice();
            }
        }
    }
}

/// All calls in rows, and the subjects of the gaps.
fn calls_and_gaps<Source: ProcessSource>(
    coordinator: &InventoryCoordinator<Source>,
) -> (u64, Vec<String>) {
    let registry = &coordinator.registry;
    let calls = registry.edges().map(|edge| edge.entry_count).sum();
    let gaps = registry.gaps().iter().map(|gap| gap.subject.clone());
    (calls, gaps.collect())
}

fn attached(delta: &TargetDelta, at_ns: u64, custody: ScopeCustody) -> ExtendReceipt {
    let hook = |endpoint: &crate::discovery::inventory_attach_set::AttachEndpoint| {
        crate::attach::capture::AttachedEndpoint {
            id: endpoint.id,
            object: endpoint.object,
            at_ns,
        }
    };
    ExtendReceipt {
        attached: delta.endpoints.iter().map(hook).collect(),
        custody: Some(custody),
        ..ExtendReceipt::default()
    }
}

/// 40 calls before the change and `later` ones through the new hooks. With
/// `in_helper` the provider has functions in a second file, and that one is
/// changed and called.
fn calls_around(change: FileChange, in_helper: bool, later: u64) -> (u64, Vec<String>) {
    use crate::discovery::identity::{ScriptedAnswer, let_kernel_say_for_test};
    use crate::discovery::inventory_attach_set::tests as fx;
    if matches!(change, FileChange::TouchedCopy) {
        let all = std::env::temp_dir().canonicalize().unwrap();
        scopekit_identity::file::opened::fake::let_folder_be_an_overlay(&all);
    }
    let_kernel_say_for_test(ScriptedAnswer::OneFile);
    let mut scene = CaptureScene::new(2);
    let library = scene.path.clone();
    let helper = fx::provider(&scene._dir, "helper.so", "helper");
    let changed = if in_helper { &helper } else { &library };
    let pins_with = |sha: &str| {
        let shas = if in_helper { ["sha-a", sha] } else { [sha, "sha-h"] };
        let files = [(&*library, shas[0]), (&*helper, shas[1])];
        fx::pass_pins(&files[..if in_helper { 2 } else { 1 }])
    };
    let mut targets = vec![(&*library, 0x1000), (&*library, 0x1010)];
    if in_helper {
        targets.push((&*helper, 0x1000));
    }
    let policy = crate::plan::AdmissionPolicy::Inventory(scene.coordinator.attach_set.budget());
    let plan = |pins: &crate::discovery::identity::PinnedObjects| {
        let module = fx::module_with_targets(pins, &library, &targets);
        fx::lower_named(std::slice::from_ref(&module), pins, policy)
    };
    let mut sha = if in_helper { "sha-h" } else { "sha-a" };
    if in_helper {
        let pins = pins_with(sha);
        let more = scene.coordinator.attach_set.absorb(&plan(&pins), &pins);
        scene.delta.endpoints.extend(more.delta.endpoints);
        scene.pins = pins;
    }
    let called = scene.delta.endpoints.len() - 1;

    // The program is known, and the hooks come after it.
    scene.source.spawn(8, 500);
    let adapter = &mut scene.coordinator.adapter;
    let caller = adapter.admit(8, ImageAuthority::ScanPinned, 50).unwrap();
    let record = adapter.record(caller).unwrap();
    let generation = crate::inspect_system::MemberGeneration {
        start_time: record.start_time,
        exe: record.exe.clone(),
    };
    scene.project(8, 60);
    scene.coordinator.commit_batch(false).unwrap();
    let mut native = NativeScene::over(scene, 200);
    native.answer(8, 500, 42);
    native
        .scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::System);
    native.scene.attach_all(210, ScopeCustody::System);
    let mut row = native.row(42, 1, 8, 250, called);
    row.entry_count = 40;
    native.witness(vec![row]);
    let coordinator = &mut native.scene.coordinator;
    assert_eq!(calls_and_gaps(coordinator).0, 0);
    assert_eq!(coordinator.registry.witness_census().pending, 1);

    let old = native.scene.delta.endpoints[called].object;
    change.make(changed, &coordinator.attach_set.target(old).unwrap().share());
    if matches!(change, FileChange::OtherBytes) {
        sha = "sha-other";
    }
    let pins = pins_with(sha);
    let mut catalog = capture_catalog(&pins, &[&library], 8, Some(generation));
    catalog.lowering = Some(crate::inspect_system::CatalogLowering {
        plan: plan(&pins),
        pins: pins_with(sha),
        modules: Vec::new(),
    });
    let at = native.stamps.tick();
    let coordinator = &mut native.scene.coordinator;
    coordinator.apply_catalog(
        catalog,
        &mut UnavailableImageGuard,
        &mut native.cookies,
        u64::MAX,
        at,
    );
    coordinator.commit_batch(false).unwrap();
    let new = coordinator.take_target_delta();
    assert_eq!(new.endpoints.len(), if in_helper { 1 } else { 2 }, "hooked anew");
    let at = native.stamps.tick();
    let receipt = attached(&new, at, ScopeCustody::System);
    coordinator.note_extend_receipt(&receipt, ReceiptKind::Pass);
    if later > 0 {
        let hook = new.endpoints[0];
        let at = native.stamps.tick();
        let mut row = WitnessRow::scripted(native.domain, 42, 1, hook.object, hook.id, 8, at);
        row.entry_count = later;
        native.read(vec![row]);
        native.drain();
        // The old counter is read once more, and has what it had.
        native.counts_read(Vec::new(), vec![(42, 1, called, 40)]);
    }
    for _ in 0..3 {
        native.read(Vec::new());
        native.drain();
        native.scene.coordinator.commit_batch(false).unwrap();
    }
    super::count_script::end_the_counting(&mut native);
    native.scene.coordinator.commit_batch(false).unwrap();
    calls_and_gaps(&native.scene.coordinator)
}

#[test]
fn calls_before_a_change_of_the_library_file_stay_with_their_program() {
    use FileChange::*;
    let mut wrong = Vec::new();
    for (change, in_helper) in [
        (Restored, false),
        (TouchedCopy, false),
        (OtherBytes, false),
        (Restored, true),
        (TouchedCopy, true),
        (OtherBytes, true),
    ] {
        for later in [0, 25] {
            let (calls, gaps) = calls_around(change, in_helper, later);
            let nameless = gaps.iter().any(|gap| gap == "native witness without a module");
            let changed = crate::discovery::inventory_attach_set::CHANGED_SUBJECT;
            let named = gaps.iter().filter(|gap| *gap == changed).count();
            if (calls, nameless, named) != (40 + later, false, 1) {
                wrong.push(format!(
                    "{change:?}, in a second file {in_helper}: {calls} of {}; {gaps:?}",
                    40 + later
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The same with `--cgroup`, which hooks on a way of its own: a real program and
/// a real library, only the kernel's counts are made up. Here the calls wait
/// because the pass comes right after the reading that brought them.
///
/// Without `is_looked_at_again` the capture ends before the next pass.
fn calls_around_in_a_cgroup(
    change: FileChange,
    is_looked_at_again: bool,
) -> (u64, Vec<String>) {
    use crate::discovery::identity::{ScriptedAnswer, let_kernel_say_for_test};
    if matches!(change, FileChange::TouchedCopy) {
        let all = std::env::temp_dir().canonicalize().unwrap();
        scopekit_identity::file::opened::fake::let_folder_be_an_overlay(&all);
        let_kernel_say_for_test(ScriptedAnswer::OneFile);
    }
    let mut scene = OwnCopies::new(1);
    scene.scan_limit = 8;
    let library = scene.copies[0].clone();
    let pid = scene.children[0].id();
    scene.pass();
    let coordinator = &mut scene.coordinator;
    let hooks = coordinator.take_target_delta();
    let count = hooks.endpoints.len();
    assert!(count > 0);
    let now = crate::discovery::caller_registry::now_ns;
    let domain = NativeDomainId::mint();
    let mut receipt = attached(&hooks, now(), ScopeCustody::CgroupHeld);
    receipt.activated_roots = true;
    receipt.exec_coverage = Some(ExecCoverage::scripted(domain, 0));
    coordinator.note_extend_receipt(&receipt, ReceiptKind::Pass);
    let mut identity = OneTicket { domain, ticket: 41 };
    let stamps = Stamps::from(now());
    let mut stage = |coordinator: &mut InventoryCoordinator<OsProcessSource>, batch| {
        coordinator.stage_native(batch, &mut identity, now());
        coordinator.commit_batch(false).unwrap();
    };
    let calls_of = |delta: &TargetDelta, count| {
        let hook = delta.endpoints[0];
        let mut row = WitnessRow::scripted(domain, 41, 1, hook.object, hook.id, pid, now());
        row.entry_count = count;
        stamps.read(domain, vec![row])
    };
    stage(coordinator, calls_of(&hooks, 40));
    assert_eq!(calls_and_gaps(coordinator).0, 0);
    assert_eq!(coordinator.registry.witness_census().pending, 1);

    let old = coordinator.attach_set.target(hooks.endpoints[0].object).unwrap().share();
    change.make(&library, &old);
    if !is_looked_at_again {
        for _ in 0..2 {
            coordinator.note_unseen_at_stop(&[pid], 0);
        }
        coordinator.commit_batch(false).unwrap();
        return calls_and_gaps(coordinator);
    }
    scene.pass();
    let coordinator = &mut scene.coordinator;
    let new = coordinator.take_target_delta();
    assert_eq!(new.endpoints.len(), count, "hooked anew");
    let receipt = attached(&new, now(), ScopeCustody::CgroupHeld);
    coordinator.note_extend_receipt(&receipt, ReceiptKind::Pass);
    for batch in [
        stamps.drain(domain),
        calls_of(&new, 25),
        stamps.drain(domain),
        stamps.read(domain, Vec::new()),
    ] {
        stage(coordinator, batch);
    }
    coordinator.note_unseen_at_stop(&[pid], 0);
    coordinator.commit_batch(false).unwrap();
    calls_and_gaps(coordinator)
}

fn say_changed(gaps: &[String]) -> usize {
    let changed = crate::discovery::inventory_attach_set::CHANGED_SUBJECT;
    gaps.iter().filter(|gap| *gap == changed).count()
}

#[test]
fn calls_before_a_change_stay_with_their_program_in_a_cgroup() {
    for change in [
        FileChange::Restored,
        FileChange::TouchedCopy,
        FileChange::OtherBytes,
    ] {
        let (calls, gaps) = calls_around_in_a_cgroup(change, true);
        assert_eq!((calls, say_changed(&gaps)), (65, 1), "{change:?}: {gaps:?}");
    }
}

/// The hooks left the file, so its later calls are missing. No pass comes that
/// could say it.
#[test]
fn a_library_changed_after_the_last_look_is_told_at_the_end() {
    for change in [FileChange::Restored, FileChange::OtherBytes] {
        let (_, gaps) = calls_around_in_a_cgroup(change, false);
        assert_eq!(say_changed(&gaps), 1, "{change:?}: {gaps:?}");
    }
}
