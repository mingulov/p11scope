impl OwnCopies {
    /// Each program of the scene and `sleepers` in a cgroup of its own.
    fn list_apart(&self, sleepers: &Sleepers) {
        let root = self.dir.path();
        std::fs::write(root.join("cgroup.procs"), "").unwrap();
        let mut listed = sleepers.listed();
        for child in &self.children {
            listed.push_str(&format!("{}\n", child.id()));
        }
        for (index, pid) in listed.lines().enumerate() {
            let group = root.join(format!("g{index:03}"));
            std::fs::create_dir(&group).unwrap();
            std::fs::write(group.join("cgroup.procs"), format!("{pid}\n")).unwrap();
        }
    }
}

/// 141 programs, 128 in a pass. The look at the others comes to an end before
/// it has asked for all of them.
#[test]
fn a_last_look_that_runs_out_fails_the_pass_and_forgets_nobody() {
    let mut scene = OwnCopies::new(2);
    scene.scan_limit = 32;
    let sleepers = Sleepers::new(139);
    scene.list_apart(&sleepers);
    for _ in 0..3 {
        scene.pass();
    }
    let mut collection = scene.collect();
    collection.sample_end(&BTreeSet::new());
    let all = collection.elsewhere().count();
    assert!(collection.proves_its_share() && all >= 13, "{all}");
    scene.apply(collection);

    // Fewer directories than the pass has to look into.
    let enough = scene.directories;
    let mut cut = None;
    for directories in (150..enough).step_by(20) {
        scene.directories = directories;
        let mut collection = scene.collect();
        let whole_until_now = collection.proves_its_share();
        collection.sample_end(&BTreeSet::new());
        let (found, proves) = (collection.elsewhere().count(), collection.proves_its_share());
        let outside = 141 - collection.member_pids().count();
        scene.apply(collection);
        if whole_until_now && found < outside {
            assert!(!proves, "{directories} directories: {found} of {outside}");
            cut = Some(directories);
        } else if proves {
            break;
        }
    }
    assert!(cut.is_some(), "the look never ran out");

    scene.directories = enough;
    let mut collection = scene.collect();
    collection.sample_end(&BTreeSet::new());
    assert!(collection.proves_its_share());
    let known = collection.member_pids().count() + collection.elsewhere().count();
    assert_eq!(known, 141, "all are still known");
}

/// A program outside of the part runs on, but its group is gone: only it is
/// not known to be here any more.
#[test]
fn a_removed_group_outside_of_the_part_does_not_fail_the_pass() {
    let mut scene = OwnCopies::new(1);
    scene.scan_limit = 32;
    let sleepers = Sleepers::new(140);
    scene.list_apart(&sleepers);
    for _ in 0..3 {
        scene.pass();
    }
    let mut collection = scene.collect();
    let pinned: BTreeSet<u32> = collection.member_pids().collect();
    let groups = sleepers.listed();
    let (index, pid) = (groups.lines().map(|pid| pid.parse::<u32>().unwrap()).enumerate())
        .find(|(_, pid)| !pinned.contains(pid))
        .unwrap();
    std::fs::remove_dir_all(scene.dir.path().join(format!("g{index:03}"))).unwrap();
    collection.sample_end(&BTreeSet::new());
    assert!(collection.proves_its_share());
    let here: BTreeSet<u32> = collection.elsewhere().map(|(pid, _)| pid).collect();
    assert!(!here.contains(&pid));
    assert_eq!(here.len() + pinned.len(), 140);
}

#[test]
fn a_round_that_began_after_a_cut_pass_is_a_complete_walk() {
    let mut scene = OwnCopies::new(1);
    let told = |scene: &OwnCopies| scene.coordinator.live_walk_incomplete_gap().is_some();
    scene.coordinator.cgroup_pass.walked(false, false, true);
    assert!(told(&scene));
    scene.coordinator.cgroup_pass.walked(false, true, false);
    assert!(told(&scene), "this round had begun before");
    scene.coordinator.cgroup_pass.walked(false, false, false);
    assert!(told(&scene), "the next one is not at its end");
    scene.coordinator.cgroup_pass.walked(false, true, false);
    assert!(!told(&scene));

    // The same with real passes over 141 programs, two for a round.
    let sleepers = Sleepers::new(140);
    let listed = format!("{}{}\n", sleepers.listed(), scene.children[0].id());
    std::fs::write(scene.dir.path().join("cgroup.procs"), listed).unwrap();
    scene.pass();
    scene.coordinator.cgroup_pass.walked(false, false, true);
    let rows: Vec<bool> = (0..3)
        .map(|_| {
            scene.pass();
            told(&scene)
        })
        .collect();
    assert_eq!(rows, [true, true, false]);
}

/// One program for each library is part of every pass. When it ends, another
/// one that has the library takes its place.
#[test]
fn a_library_is_shown_by_every_pass_also_after_its_holder_ended() {
    let mut scene = OwnCopies::new(1);
    scene.scan_limit = 32;
    let copy = scene.copies[0].clone();
    for ready in ["second", "third"] {
        let child = spawn_cgroup_provider_child(scene.dir.path(), &copy, ready);
        scene.children.push(child);
    }
    let sleepers = Sleepers::new(260);
    let list = |scene: &OwnCopies| {
        let mut listed = sleepers.listed();
        for child in &scene.children {
            listed.push_str(&format!("{}\n", child.id()));
        }
        std::fs::write(scene.dir.path().join("cgroup.procs"), listed).unwrap();
    };
    list(&scene);
    let shown = |scene: &mut OwnCopies| {
        let collection = scene.collect();
        let tables = collection.module_tables_for_test();
        scene.apply(collection);
        (tables.iter()).any(|(path, tables)| *tables > 0 && Path::new(path) == copy)
    };
    for _ in 0..4 {
        shown(&mut scene);
    }
    assert!((0..4).all(|_| shown(&mut scene)));
    // They hold it one after the other, in the order in which they were seen.
    for _ in 0..2 {
        drop(scene.children.remove(0));
        list(&scene);
        let mut found = Vec::new();
        for _ in 0..4 {
            found.push(shown(&mut scene));
        }
        // Until its turn comes, nobody is known to have it.
        assert!((0..4).all(|_| shown(&mut scene)), "{found:?}");
    }
}

#[test]
fn programs_that_went_away_are_counted_in_a_row_for_each_way() {
    use crate::inspect_system::inventory_cgroup::LeftCounts;
    let mut scene = OwnCopies::new(1);
    scene.scan_limit = 32;
    let reasons = |scene: &OwnCopies| -> Vec<String> {
        (scene.coordinator.live_members_left_gaps().into_iter())
            .map(|gap| gap.reason)
            .collect()
    };
    assert!(reasons(&scene).is_empty());
    for (ends, rows) in [(true, 1), (true, 1), (false, 2)] {
        let sleeper = Sleepers::new(1);
        let own = format!("{}\n", scene.children[0].id());
        let list = scene.dir.path().join("cgroup.procs");
        std::fs::write(&list, format!("{own}{}", sleeper.listed())).unwrap();
        let collection = scene.collect();
        if ends {
            drop(sleeper);
        }
        std::fs::write(&list, own).unwrap();
        scene.apply(collection);
        assert_eq!(reasons(&scene).len(), rows);
    }
    for _ in 0..2 {
        (scene.coordinator.cgroup_pass).count_left(LeftCounts { groups: 2, replaced: 3, touched: 1, ..Default::default() });
    }
    let told = reasons(&scene);
    assert_eq!(told.len(), 5);
    assert!(told[0].starts_with("2 program(s) ended"), "{told:?}");
    assert!(told[1].starts_with("1 program(s) were moved"), "{told:?}");
    assert!(told[2].starts_with("6 program(s) replaced themselves"), "{told:?}");
    assert!(told[3].starts_with("2 program(s) run from a file whose time"), "{told:?}");
    assert!(told[4].starts_with("4 cgroup(s) were removed"), "{told:?}");
    let failed = |gap: &RegistryGap| gap.subject == "cgroup scope transaction incomplete";
    assert!(!scene.coordinator.registry.gaps().iter().any(failed));
}
