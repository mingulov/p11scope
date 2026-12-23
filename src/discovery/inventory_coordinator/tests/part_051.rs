// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

/// A pass covers the starts its collection could have listed. One drained
/// between the collection's end and its apply, of a process that then ends,
/// is still named at the stop.
#[test]
fn a_start_drained_after_the_collection_is_still_owed_at_the_stop() {
    const BEFORE: u32 = 4_000_000_001;
    const AFTER: u32 = 4_000_000_002;
    let mut coordinator = coordinator();
    let collect = coordinator.collector(
        InventoryScope::Pid(std::process::id()),
        None,
        scopekit_cgroup::walk::CollectionProgress::new(),
    );
    coordinator.newcomers.started_after_pass(BEFORE, Some(1));
    let catalog = collect().unwrap();
    coordinator.newcomers.started_after_pass(AFTER, Some(2));
    coordinator.apply_catalog(
        catalog,
        &mut UnavailableImageGuard,
        &mut crate::discovery::native_binding::ScanOnlyIdentity,
        u64::MAX,
        10,
    );
    coordinator.commit_batch(false).unwrap();
    assert!(coordinator.note_post_pass_newcomers(&[], 0));
    coordinator.commit_batch(false).unwrap();
    let named: Vec<String> = coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "discovery coverage ended before stop")
        .map(|gap| gap.reason.clone())
        .collect();
    assert_eq!(named.len(), 1, "{named:?}");
    assert!(named[0].starts_with("1 process(es)"), "{named:?}");
    assert!(named[0].ends_with(&format!("(pids {AFTER})")), "{named:?}");
}
