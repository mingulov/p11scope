
/// A cgroup of programs that each load their own copy of one library, read
/// with a deep scan of one process per pass unless the test says otherwise.
struct OwnCopies {
    dir: tempfile::TempDir,
    copies: Vec<PathBuf>,
    children: Vec<crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild>,
    coordinator: InventoryCoordinator<OsProcessSource>,
    walk: CgroupWalkState,
    scan_limit: usize,
    work_units: usize,
    directories: usize,
    _mounts: FixedMounts,
}

/// The mount list every process of a scene is read with. A pass pays for the
/// list's length, so the machine's own list (11 KB on one, over 30 KB on a
/// container host) would decide what fits an allowance.
struct FixedMounts {
    _table: tempfile::NamedTempFile,
    _pinned: crate::process::PinnedMountinfoGuard,
}

impl FixedMounts {
    const BYTES: usize = 16 * 1024;

    /// The machine's rows for the mounts that hold `paths`, so that their
    /// files are still found, filled up with rows that hold nothing.
    fn holding(paths: &[&Path]) -> Self {
        let machine = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        let mut table: String = machine
            .lines()
            .filter(|row| {
                let point = row.split(' ').nth(4).unwrap();
                paths.iter().any(|path| path.starts_with(point))
            })
            .map(|row| format!("{row}\n"))
            .collect();
        for number in 9_000_000.. {
            let row = format!("{number} 1 999:999 / /no-such-mount-{number} rw - tmpfs none rw\n");
            if table.len() + row.len() > Self::BYTES {
                break;
            }
            table.push_str(&row);
        }
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), table).unwrap();
        let pinned = crate::process::pin_mountinfo_for_test(file.path());
        Self {
            _table: file,
            _pinned: pinned,
        }
    }
}

impl OwnCopies {
    fn new(programs: usize) -> Self {
        let (dir, first, _) = cgroup_provider_scene();
        let own = std::env::current_exe().unwrap();
        let mounts = FixedMounts::holding(&[dir.path(), &own, Path::new("/usr/lib")]);
        let provider = dir.path().join("scoped-provider.so");
        let copies: Vec<PathBuf> = (0..programs)
            .map(|index| dir.path().join(format!("copy-{index}.so")))
            .collect();
        for copy in &copies {
            std::fs::copy(&provider, copy).unwrap();
        }
        let mut coordinator = InventoryCoordinator::new(
            crate::scope::cgroup(dir.path()).unwrap(),
            HookRegistry::builtin(),
            copies.clone(),
            vec![],
            OsProcessSource,
            RegistryLimits::default_limits(),
        )
        .unwrap();
        coordinator.begin_capture_coverage(CaptureScopeCoverage::Cgroup);
        drop(first);
        let children = copies
            .iter()
            .enumerate()
            .map(|(index, copy)| {
                spawn_cgroup_provider_child(dir.path(), copy, &format!("ready-{index}"))
            })
            .collect();
        let scene = Self {
            dir,
            copies,
            children,
            coordinator,
            walk: CgroupWalkState::default(),
            scan_limit: 1,
            work_units: CgroupWalkLimits::default().work_units,
            directories: CgroupWalkLimits::default().directories,
            _mounts: mounts,
        };
        scene.list(0..programs);
        scene
    }

    /// The cgroup holds these programs.
    fn list(&self, programs: impl IntoIterator<Item = usize>) {
        let pids: String = programs
            .into_iter()
            .map(|index| format!("{}\n", self.children[index].id()))
            .collect();
        std::fs::write(self.dir.path().join("cgroup.procs"), pids).unwrap();
    }

    /// One pass; the reasons of its `discovery capped` rows that are new.
    fn pass(&mut self) -> Vec<String> {
        let before = self.capped_rows().len();
        let collection = self.collect();
        self.apply(collection);
        self.capped_rows().split_off(before)
    }

    fn collect(&mut self) -> crate::inspect_system::inventory_cgroup::CgroupCollection {
        self.coordinator
            .cgroup_collector(
                std::mem::take(&mut self.walk),
                CgroupWalkLimits {
                    work_units: self.work_units,
                    directories: self.directories,
                    ..CgroupWalkLimits::default()
                },
                CollectionControl::new(None),
                Some(self.scan_limit),
                scopekit_cgroup::walk::CollectionProgress::new(),
            )
            .unwrap()()
    }

    fn apply(&mut self, collection: crate::inspect_system::inventory_cgroup::CgroupCollection) {
        self.coordinator
            .apply_cgroup_collection(collection, crate::discovery::caller_registry::now_ns())
            .unwrap();
        self.coordinator.commit_batch(false).unwrap();
        self.walk = self.coordinator.take_cgroup_completion().unwrap().state;
    }

    fn capped_rows(&self) -> Vec<String> {
        self.coordinator
            .registry
            .gaps()
            .iter()
            .filter(|gap| gap.subject == "discovery capped")
            .map(|gap| gap.reason.clone())
            .collect()
    }

    /// The programs whose own copy has hooks.
    fn hooked(&self) -> Vec<usize> {
        let set = &self.coordinator.attach_set;
        let paths: std::collections::BTreeSet<PathBuf> = set
            .endpoints()
            .map(|endpoint| PathBuf::from(set.target(endpoint.object).unwrap().path()))
            .collect();
        (0..self.copies.len())
            .filter(|index| paths.contains(&self.copies[*index]))
            .collect()
    }
}

#[test]
fn cgroup_passes_take_the_next_processes_until_all_were_looked_at() {
    let mut scene = OwnCopies::new(3);
    scene.pass();
    assert_eq!(scene.hooked(), [0]);
    scene.pass();
    assert_eq!(scene.hooked(), [0, 1]);
    scene.pass();
    assert_eq!(scene.hooked(), [0, 1, 2]);
}

#[test]
fn a_cgroup_pass_does_not_claim_completeness_before_all_were_looked_at() {
    let mut scene = OwnCopies::new(3);
    let first = scene.pass();
    assert!(
        first
            .iter()
            .any(|reason| reason.contains("2 processes have not been looked at yet")),
        "{first:?}"
    );
    let second = scene.pass();
    assert!(
        second
            .iter()
            .any(|reason| reason.contains("1 processes have not been looked at yet")),
        "{second:?}"
    );
    for reason in first.iter().chain(&second) {
        assert!(!reason.starts_with("attribution complete"), "{reason}");
    }
    let third = scene.pass();
    assert!(
        third
            .iter()
            .any(|reason| reason.starts_with("attribution complete")),
        "{third:?}"
    );
}

#[test]
fn processes_that_come_and_go_do_not_start_the_cgroup_round_again() {
    let mut scene = OwnCopies::new(3);
    scene.list([0, 1]);
    scene.pass();
    assert_eq!(scene.hooked(), [0]);
    // A pass that does not see the first program, like one part of a large
    // cgroup, with a program that is new.
    scene.list([1, 2]);
    scene.pass();
    assert_eq!(scene.hooked(), [0, 1]);
    scene.list([0, 1, 2]);
    scene.pass();
    assert_eq!(scene.hooked(), [0, 1, 2]);
}

#[test]
fn the_libraries_of_sixty_programs_fit_the_allowance_of_one_cgroup_pass() {
    let mut scene = OwnCopies::new(60);
    scene.scan_limit = 128;
    scene.pass();
    assert_eq!(scene.hooked().len(), 60);
}

#[test]
fn a_cgroup_pass_short_of_work_counts_a_part_and_goes_on() {
    let mut scene = OwnCopies::new(6);
    scene.scan_limit = 128;
    scene.work_units = TOO_FEW_FOR_SIX;
    let mut counted = Vec::new();
    for _ in 0..8 {
        scene.pass();
        counted.push(scene.hooked().len());
    }
    assert_eq!(counted[0], 0, "six do not fit: {counted:?}");
    assert!((1..6).contains(&counted[1]), "a part fits: {counted:?}");
    assert_eq!(counted[7], 6, "{counted:?}");
}

const TOO_FEW_FOR_SIX: usize = 1 << 16;

#[test]
fn a_cgroup_pass_short_of_work_does_not_claim_completeness() {
    for units in [1 << 11, 1 << 13, 1 << 14, 1 << 15] {
        let mut scene = OwnCopies::new(6);
        scene.scan_limit = 2;
        scene.work_units = units;
        for pass in 0..5 {
            let rows = scene.pass();
            if scene.hooked().len() < 6 {
                for reason in &rows {
                    assert!(
                        !reason.starts_with("attribution complete"),
                        "{units} units, pass {pass}, hooked {:?}: {reason}",
                        scene.hooked()
                    );
                }
            }
        }
    }
}

#[test]
fn rows_about_programs_not_looked_at_go_when_a_later_pass_looks() {
    let mut scene = OwnCopies::new(3);
    for _ in 0..4 {
        scene.pass();
    }
    assert_eq!(scene.hooked(), [0, 1, 2]);
    let registry = &scene.coordinator.registry;
    let left: Vec<&str> = (registry.gaps().iter().zip(registry.gap_classes()))
        .filter(|(_, class)| **class == crate::discovery::caller_registry::GapClass::Loss)
        .map(|(gap, _)| gap.reason.as_str())
        .filter(|reason| {
            reason.contains("no deep scan examined") && !reason.starts_with("attribution complete")
                || reason.contains("member scan was incomplete")
                || reason.contains("looked at yet")
        })
        .collect();
    assert!(left.is_empty(), "{left:#?}");
}

#[test]
fn only_the_same_process_with_the_same_program_waits_for_its_turn() {
    let mut scene = OwnCopies::new(3);
    scene.pass();
    scene.pass();
    let mut collection = scene
        .coordinator
        .cgroup_collector(
            std::mem::take(&mut scene.walk),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            Some(1),
            scopekit_cgroup::walk::CollectionProgress::new(),
        )
        .unwrap()();
    let pid = scene.children[1].id();
    let caller = scene.coordinator.adapter.live_id(pid).unwrap();
    let of = |generation: &crate::inspect_system::MemberGeneration| {
        scene.coordinator.callers_of([(pid, generation)].into_iter())
    };
    let (_, generation) = collection.waiting().find(|(waits, _)| *waits == pid).unwrap();
    assert_eq!(of(generation), BTreeSet::from([caller]));
    let mut later = generation.clone();
    later.start_time = later.start_time.map(|start| start + 1);
    assert_eq!(of(&later), BTreeSet::new());
    let mut other = generation.clone();
    other.exe = crate::discovery::caller_registry::read_exe_identity(std::process::id());
    assert_eq!(of(&other), BTreeSet::new());
    // It ran another program while this pass was under way.
    scene.coordinator.cgroup_pass.note_exec(pid, crate::attach::monotonic_ns());
    collection.leave_out_replaced();
    assert!(collection.waiting().all(|(waits, _)| waits != pid));
}

#[test]
fn a_program_with_a_new_library_does_not_stand_as_it_was_looked_at() {
    use crate::discovery::scan_pass::MappedFiles;
    let mut scene = OwnCopies::new(3);
    let standing = |scene: &mut OwnCopies| {
        scene.pass();
        scene.coordinator.semantic_tail.unchanged.clone()
    };
    for _ in 0..3 {
        scene.pass();
    }
    let callers: Vec<CallerId> = (scene.children.iter())
        .map(|child| scene.coordinator.adapter.live_id(child.id()).unwrap())
        .collect();
    assert_eq!(standing(&mut scene), BTreeSet::from([callers[1], callers[2]]));
    let pid = scene.children[2].id();
    let task = (pid, crate::process::process_start_time(pid).ok());
    (scene.coordinator.looked_rows.looked).note([(task, Some(MappedFiles::Files(0)))]);
    assert_eq!(standing(&mut scene), BTreeSet::from([callers[0]]));
}

/// 141 processes, 128 in a pass: the two libraries are of programs of
/// different parts, and every pass after the first round shows both.
#[test]
fn every_pass_over_a_part_of_a_large_cgroup_shows_every_library() {
    let mut scene = OwnCopies::new(2);
    scene.scan_limit = 32;
    let sleepers = Sleepers::new(139);
    let (first, last) = (scene.children[0].id(), scene.children[1].id());
    let listed = format!("{first}\n{}{last}\n", sleepers.listed());
    std::fs::write(scene.dir.path().join("cgroup.procs"), listed).unwrap();
    scene.pass();
    assert!(scene.coordinator.first_round_open());
    let told = scene.coordinator.live_cgroup_parts_gap().unwrap().reason;
    assert!(told.contains("at least 128 processes"), "{told}");
    assert!(told.contains("128 of them so far"), "{told}");
    let part = |gap: &RegistryGap| gap.reason.contains("the passes take turns");
    assert!(scene.coordinator.registry.gaps().iter().any(part));
    scene.pass();
    assert!(!scene.coordinator.first_round_open());
    let told = scene.coordinator.live_cgroup_parts_gap().unwrap().reason;
    assert!(told.contains("at least 141 processes"), "{told}");
    for _ in 0..4 {
        let collection = scene.collect();
        assert!(collection.member_pids().count() <= 128);
        let with_table: BTreeSet<String> = (collection.module_tables_for_test().into_iter())
            .filter_map(|(path, tables)| (tables > 0).then_some(path))
            .collect();
        for copy in &scene.copies {
            assert!(with_table.contains(copy.to_str().unwrap()), "{with_table:?}");
        }
        scene.apply(collection);
    }
    assert_eq!(scene.hooked(), [0, 1]);
}
