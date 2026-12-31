/// One file first held, then reported by a scan, is one entry before and
/// after: `reported` is a fact of the entry that turns true, not a second
/// name beside the held-only key. Two entries would split the counts (two
/// module records for one file), the membership (every endpoint in two
/// modules), the single-owner verdict (two keys name two owners) and the
/// witness (a count's endpoint resolves to two admitted modules).
#[test]
fn a_file_first_held_then_reported_has_one_entry() {
    let dir = tempfile::tempdir().unwrap();
    let lib = provider(&dir, "lib.so", "provider-bytes");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    // The first pass holds the file with no scan rendering yet.
    let held = held_pins(&lib, "sha-a");
    let hid = id_of(&held, &lib);
    assert!(!held.was_reported(hid), "the first pass holds only");
    let plan = lower(&[module(&held, &lib, &offsets(2))], &held, policy);
    let outcome = set.absorb(&plan, &held);
    assert!(outcome.gaps.is_empty(), "{:?}", outcome.gaps);
    assert_eq!(set.module_records(), 1, "one entry while held");
    assert_eq!(set.module_endpoints(&key_in(&held, &lib)), Some(2));
    // The second pass reports the same file, same bytes, same identity.
    let scan = pass_pins(&[(&lib, "sha-a")]);
    let sid = id_of(&scan, &lib);
    assert!(scan.was_reported(sid), "the second pass reports");
    assert_eq!(
        scan.summary(sid).unwrap().identity(),
        held.summary(hid).unwrap().identity(),
        "one file keeps its identity"
    );
    let plan = lower(&[module(&scan, &lib, &offsets(2))], &scan, policy);
    let outcome = set.absorb(&plan, &scan);
    assert!(outcome.gaps.is_empty(), "{:?}", outcome.gaps);
    assert_eq!(outcome.verdicts.len(), 1, "{:?}", outcome.verdicts);
    assert_eq!(set.module_records(), 1, "one entry once reported");
    assert_eq!(set.len(), 2, "the scan pass reuses the held endpoints");
    let key = key_in(&scan, &lib);
    assert_eq!(set.module_endpoints(&key), Some(2), "same counts");
    assert_eq!(
        set.module_members(&key),
        Some(ModuleMembers::Known(&[EndpointId(0), EndpointId(1)])),
        "same membership"
    );
    for id in 0..2 {
        let members: Vec<_> = set.modules_with_member(EndpointId(id)).collect();
        assert_eq!(members.len(), 1, "endpoint {id} is in {members:?}");
    }
    let object = set.endpoint(EndpointId(0)).unwrap().object;
    assert!(set.had_one_owner(object), "one file has one owner");
}

/// Two passes see one file through two containers in opposite orders, each
/// folded without the other (as passes whose earlier names did not survive):
/// the attach set still files one module entry. Two identities would split
/// the counts, the membership and the witness between two records.
#[test]
fn two_passes_with_opposite_first_sights_file_one_module() {
    use crate::discovery::identity::{ScriptedAnswer, let_kernel_say_for_test};
    use crate::discovery::identity::test_fixture::folded_two_views_in_order;
    let_kernel_say_for_test(ScriptedAnswer::OneFile);
    let dir = tempfile::tempdir().unwrap();
    let lib = provider(&dir, "lib.so", "provider-bytes");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let first = folded_two_views_in_order(&lib, [102, 104], "sha-a");
    let plan = lower(&[module(&first, &lib, &offsets(2))], &first, policy);
    let outcome = set.absorb(&plan, &first);
    assert!(outcome.gaps.is_empty(), "{:?}", outcome.gaps);
    assert_eq!(set.module_records(), 1);
    let second = folded_two_views_in_order(&lib, [104, 102], "sha-a");
    let plan = lower(&[module(&second, &lib, &offsets(2))], &second, policy);
    let outcome = set.absorb(&plan, &second);
    assert!(outcome.gaps.is_empty(), "{:?}", outcome.gaps);
    assert_eq!(set.module_records(), 1, "one file is one entry");
    assert_eq!(set.len(), 2, "the second pass reuses the endpoints");
    for id in 0..2 {
        let members: Vec<_> = set.modules_with_member(EndpointId(id)).collect();
        assert_eq!(members.len(), 1, "endpoint {id} is in {members:?}");
    }
}

/// Two containers with one library file, and a kernel that says only after both
/// views have hooks that they are one. Then the first container changes its copy.
/// In every pass each place belongs to exactly one module, and to the same one.
#[test]
fn a_late_answer_moves_no_place_to_another_module() {
    use crate::discovery::identity::{
        ScriptedAnswer, fold_newly_opened, let_files_be_on_an_overlay_for_test,
        let_kernel_say_for_test, with_seen_script,
    };
    let _clock = crate::clock::posed::pose();
    let_kernel_say_for_test(ScriptedAnswer::Unavailable("sha-a"));
    let dir = tempfile::tempdir().unwrap();
    let views = ["a.so", "b.so"].map(|name| provider(&dir, name, "provider-bytes"));
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let pass = |set: &mut InventoryAttachSet, files: &[(&Path, u64, &str)]| {
        let mut pins = PinnedObjects::empty();
        for (path, minor, sha) in files {
            assert!(pins.absorb(view_pins(path, *minor, *minor, sha)).is_empty());
        }
        let_files_be_on_an_overlay_for_test(&mut pins);
        fold_newly_opened(&mut pins);
        let modules: Vec<_> = files
            .iter()
            .filter(|(path, _, _)| pins.pinned().any(|pin| Path::new(pin.path) == *path))
            .map(|(path, _, _)| module(&pins, path, &offsets(2)))
            .collect();
        let outcome = set.absorb(&lower(&modules, &pins, policy), &pins);
        assert!(outcome.gaps.is_empty(), "{:?}", outcome.gaps);
    };
    let owners = |set: &InventoryAttachSet, at: &str| -> Vec<AttachModuleKey> {
        let places = 0..set.len() as u32;
        places
            .map(|id| {
                let members: Vec<_> = set.modules_with_member(EndpointId(id)).collect();
                assert_eq!(members.len(), 1, "{at}: place {id} is in {members:?}");
                members[0].clone()
            })
            .collect()
    };
    let both = [(&*views[0], 102, "sha-a"), (&*views[1], 104, "sha-a")];
    pass(&mut set, &both);
    let first = owners(&set, "no answer yet");
    assert_eq!(first.len(), 4, "both views have hooks of their own");
    crate::clock::posed::advance(std::time::Duration::from_secs(6));
    with_seen_script(ScriptedAnswer::OneFile);
    for _ in 0..2 {
        pass(&mut set, &both);
        assert_eq!(owners(&set, "a late answer"), first);
    }
    std::fs::write(&views[0], "a copy that was changed in one container").unwrap();
    for _ in 0..2 {
        pass(&mut set, &[(&views[0], 106, "sha-c"), (&views[1], 104, "sha-a")]);
        let now = owners(&set, "a changed copy");
        assert_eq!(now[..4], first, "no place changes its module");
        assert_eq!(now.len(), 6, "the copy has its own hooks");
        assert!((0..2).all(|at| set.had_one_owner(AttachObjectId(at))));
    }
    // A new container shows the file that was hooked first, at its places.
    let c = provider(&dir, "c.so", "provider-bytes");
    pass(&mut set, &[(&c, 108, "sha-a"), (&views[1], 104, "sha-a")]);
    assert_eq!(owners(&set, "a third container")[..4], first);
    assert_eq!(set.len(), 6, "no third place for one function");
}
