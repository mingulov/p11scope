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
        scan.summary(sid).unwrap().identity,
        held.summary(hid).unwrap().identity,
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
