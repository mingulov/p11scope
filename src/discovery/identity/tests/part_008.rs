
    /// Witness context never vetoes a same-file alias join: a merged
    /// object the witness marked pre-copy-up still resolves its fd
    /// note (the flag is proven context on the same open file, and
    /// pre-marked twins fail closed through ambiguity instead).
    #[test]
    fn split_note_resolves_through_a_pre_marked_merged_object() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, merged_id) = merged_split_pair(fd_key, maps_key, &file);
        pins.by_id
            .get_mut(&merged_id)
            .expect("merged entry")
            .pre_copy_up = true;
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[merged_id]),
            Some(merged_id),
            "a pre mark never vetoes a same-file alias join"
        );
    }

    /// A note key nothing files resolves to nothing (the empty-owner
    /// arm): without an identity owner there is no join target.
    #[test]
    fn split_note_with_unfiled_key_resolves_to_nothing() {
        use super::test_fixture::{backing_file, overlay};
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (pins, scan_id) = unmerged_split_pair(overlay(41), maps_key, &file, &file);
        assert_eq!(
            pins.resolve_split_note_target(overlay(99), &[scan_id]),
            None,
            "an unfiled key never resolves"
        );
    }

    /// Key-filter twin with a unique owner: same proved shape and full
    /// identity, but the proof names a maps key no planned object
    /// answers — the key filter must refuse the join.
    #[test]
    fn split_note_with_unique_owner_but_key_miss_resolves_to_nothing() {
        use super::test_fixture::{SHA, backing_file, overlay, reback, split_prearm_pin};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, scan_id) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        for entry in pins.by_id.values_mut() {
            entry.mapping.mount_id = 0;
            entry.probed_maps_key = None;
        }
        let mut stray = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut stray, &file);
        for entry in stray.by_id.values_mut() {
            entry.mapping.mount_id = 0;
            entry.probed_maps_key = Some(overlay(22));
        }
        let (_, entry) = stray.by_id.pop_first().unwrap();
        let raw = entry.raw.clone();
        let stray_id = PinnedObjectId(pins.next_id);
        pins.next_id = pins.next_id.checked_add(1).expect("test id space");
        pins.by_id.insert(stray_id, entry);
        pins.raw_to_id.insert(raw, stray_id);
        let orig_id = pins
            .pinned()
            .find(|pin| pin.key == fd_key && pin.id != stray_id)
            .expect("the original fd entry")
            .id;
        pins.by_id.remove(&orig_id);
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            None,
            "a proved rendering that misses the target key never resolves"
        );
    }

    /// A collapsed alias owner never routes a note: heuristic joins
    /// prove no physical identity, so the note keeps its own record.
    #[test]
    fn split_note_through_a_collapsed_merged_object_resolves_to_nothing() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, merged_id) = merged_split_pair(fd_key, maps_key, &file);
        pins.by_id
            .get_mut(&merged_id)
            .expect("merged entry")
            .collapsed = true;
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[merged_id]),
            None,
            "a collapsed owner never routes"
        );
    }

    /// A dangling alias filing (index corruption, impossible through
    /// paired removals) never vetoes the live owner: the join follows
    /// the live pin and ignores the dangling raw.
    #[test]
    fn split_note_ignores_a_dangling_alias_filing() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, scan_id) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        // A corrupt map entry: a distinct raw spelling (different path,
        // same key — a hardlink-shaped second sighting) cross-linked at an
        // id the entry table never minted. It keys separately from the live
        // owner, so it must neither veto nor steal the healthy owner.
        let mut other = split_prearm_pin(fd_key, fd_key, SHA, 1);
        repath_single_pin(&mut other, "/lib/x86_64-linux-gnu/relocated-provider.so");
        let stray = other
            .raw_to_id
            .keys()
            .find(|raw| raw.key == fd_key)
            .expect("the forged raw")
            .clone();
        pins.raw_to_id.insert(stray, PinnedObjectId(424242));
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            Some(scan_id),
            "a dangling filing never vetoes the live owner"
        );
    }

    /// An alias owner outside the plan never resolves: the join needs
    /// a planned target, so the note keeps its own record.
    #[test]
    fn split_note_through_an_unplanned_alias_owner_resolves_to_nothing() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (pins, _) = refiled_split_pair(fd_key, maps_key, &file);
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[PinnedObjectId(424243)]),
            None,
            "an unplanned alias owner never resolves"
        );
    }

    /// Witness-divergent twins under one note key refuse the join: the
    /// plain and pre observations prove different files share the key,
    /// so neither routes the note alone.
    #[test]
    fn split_note_with_divergent_twins_under_one_key_resolves_to_nothing() {
        use super::test_fixture::{
            backing_file, mark_pre_copy_up, overlay, reback, split_prearm_pin,
        };
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let other = backing_file(&dir, "other.so");
        let (mut pins, scan_id) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        let mut twin = split_prearm_pin(fd_key, maps_key, "deadbeef", 1);
        reback(&mut twin, &other);
        mark_pre_copy_up(&mut twin);
        assert!(pins.absorb(twin).is_empty());
        assert_eq!(
            pins.pinned().count(),
            3,
            "the divergent twin pair-files beside the plain pin"
        );
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            None,
            "divergent twins never resolve alone"
        );
    }

    /// Same-file second spelling: the merged split object plus a late
    /// same-file pin filed under a symlinked path spelling absorbs, and
    /// the note still joins the merged object — owners are one identity
    /// under two spellings, never ambiguity.
    #[test]
    fn split_note_with_same_file_second_spelling_pin_resolves_to_merged_object() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, merged_id) = merged_split_pair(fd_key, maps_key, &file);
        let mut late = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut late, &file);
        repath_single_pin(&mut late, "/lib/x86_64-linux-gnu/libsofthsm2.so");
        assert!(pins.absorb(late).is_empty());
        assert_eq!(
            pins.pinned().count(),
            2,
            "the second spelling pair-files beside the merged object"
        );
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[merged_id]),
            Some(merged_id),
            "same-file owners under two spellings still join"
        );
    }

    /// Divergent second spelling: the merged split object plus a late
    /// pin under another spelling for a DIFFERENT file never joins —
    /// two identities under one key stay refused.
    #[test]
    fn split_note_with_divergent_second_spelling_pin_resolves_to_nothing() {
        use super::test_fixture::{
            backing_file, mark_pre_copy_up, overlay, reback, repath_single_pin, split_prearm_pin,
        };
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let other = backing_file(&dir, "other.so");
        let (mut pins, merged_id) = merged_split_pair(fd_key, maps_key, &file);
        let mut late = split_prearm_pin(fd_key, maps_key, "deadbeef", 1);
        reback(&mut late, &other);
        repath_single_pin(&mut late, "/lib/x86_64-linux-gnu/libsofthsm2.so");
        mark_pre_copy_up(&mut late);
        assert!(pins.absorb(late).is_empty());
        assert_eq!(
            pins.pinned().count(),
            2,
            "the divergent spelling pair-files beside the merged object"
        );
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[merged_id]),
            None,
            "divergent identities under two spellings never resolve"
        );
    }

    /// Representation for a same-file second spelling: one identity
    /// under two spellings renders the canonical spelling's details,
    /// never ambiguity.
    #[test]
    fn note_representation_for_same_file_second_spelling_is_detailed() {
        use super::test_fixture::{SHA, backing_file, overlay, reback, repath_single_pin};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, _) = merged_split_pair(fd_key, maps_key, &file);
        let mut late = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut late, &file);
        repath_single_pin(&mut late, "/lib/x86_64-linux-gnu/libsofthsm2.so");
        assert!(pins.absorb(late).is_empty());
        match pins.note_representation(fd_key) {
            super::NoteRepresentation::Detailed(pin) => {
                assert_eq!(
                    pin.path, "/lib/x86_64-linux-gnu/libsofthsm2.so",
                    "the canonical spelling renders"
                );
                assert_eq!(pin.sha256, SHA, "the shared digest renders");
            }
            other => panic!("one identity never reports ambiguity, got {other:?}"),
        }
    }

    /// An exact-key note joins its unique planned canonical owner: the
    /// adopted key's own object, no split to cross.
    #[test]
    fn exact_note_resolves_to_unique_planned_canonical_owner() {
        use super::test_fixture::{backing_file, overlay};
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (pins, scan_id) = unmerged_split_pair(overlay(41), maps_key, &file, &file);
        assert_eq!(
            pins.resolve_exact_note_target(maps_key, &[scan_id]),
            Some(scan_id),
            "the adopted key joins its canonical owner"
        );
    }

    /// A poisoned adopted key never joins, even canonically: rejection
    /// vetoes the exact arm exactly as it vetoes the split arm.
    #[test]
    fn exact_note_with_rejected_key_resolves_to_nothing() {
        use super::test_fixture::{backing_file, overlay};
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, scan_id) = unmerged_split_pair(overlay(41), maps_key, &file, &file);
        pins.rejected_keys.insert(maps_key);
        assert_eq!(
            pins.resolve_exact_note_target(maps_key, &[scan_id]),
            None,
            "a rejected adopted key never resolves"
        );
    }

    /// Two planned canonical owners under one adopted key never join:
    /// the adoption itself is ambiguous, so no single row can take it.
    #[test]
    fn exact_note_with_two_planned_canonical_owners_resolves_to_nothing() {
        use super::test_fixture::{SHA, backing_file, overlay, reback, repath_single_pin};
        let fd_key = overlay(41);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut pins = split_prearm_pin(fd_key, fd_key, SHA, 1);
        reback(&mut pins, &file);
        let e_id = pins.pinned().next().expect("the pin").id;
        let mut twin = split_prearm_pin(fd_key, fd_key, SHA, 1);
        reback(&mut twin, &file);
        repath_single_pin(&mut twin, "/lib/x86_64-linux-gnu/libsofthsm2.so");
        let (_, entry) = twin.by_id.pop_first().expect("the twin entry");
        let raw = entry.raw.clone();
        let f_id = PinnedObjectId(pins.next_id);
        pins.next_id = pins.next_id.checked_add(1).expect("test id space");
        pins.by_id.insert(f_id, entry);
        pins.raw_to_id.insert(raw, f_id);
        assert_eq!(
            pins.resolve_exact_note_target(fd_key, &[e_id, f_id]),
            None,
            "two planned canonical owners never resolve alone"
        );
    }

    /// A collapsed canonical owner with no live claimant still joins:
    /// nothing contradicts the adoption, so the note folds onto the
    /// adopted row instead of publishing a phantom second row.
    #[test]
    fn exact_note_with_collapsed_canonical_owner_still_resolves() {
        use super::test_fixture::{backing_file, overlay};
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, scan_id) = unmerged_split_pair(overlay(41), maps_key, &file, &file);
        pins.by_id
            .get_mut(&scan_id)
            .expect("the scan entry")
            .collapsed = true;
        assert_eq!(
            pins.resolve_exact_note_target(maps_key, &[scan_id]),
            Some(scan_id),
            "an uncontradicted adoption still joins"
        );
    }

    /// A live divergent claimant vetoes the exact join: the adopted key
    /// names two identities, so neither row can take the note alone.
    #[test]
    fn exact_note_with_live_divergent_claimant_resolves_to_nothing() {
        use super::test_fixture::{
            backing_file, mark_pre_copy_up, overlay, reback, split_prearm_pin,
        };
        let fd_key = overlay(41);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let other = backing_file(&dir, "other.so");
        let mut pins = split_prearm_pin(fd_key, fd_key, SHA, 1);
        reback(&mut pins, &file);
        let e_id = pins.pinned().next().expect("the pin").id;
        let mut twin = split_prearm_pin(fd_key, fd_key, "deadbeef", 1);
        reback(&mut twin, &other);
        mark_pre_copy_up(&mut twin);
        assert!(pins.absorb(twin).is_empty());
        assert_eq!(
            pins.resolve_exact_note_target(fd_key, &[e_id]),
            None,
            "a divergent live claimant vetoes the exact join"
        );
    }

    /// A divergent live claimant against a collapsed adoption never
    /// joins: the single live group disagrees with the adopted
    /// object, so the agreement check refuses what the group count
    /// allows.
    #[test]
    fn exact_note_with_divergent_claimant_and_collapsed_adoption_resolves_to_nothing() {
        use super::test_fixture::{
            backing_file, mark_pre_copy_up, overlay, reback, split_prearm_pin,
        };
        let fd_key = overlay(41);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let other = backing_file(&dir, "other.so");
        let mut pins = split_prearm_pin(fd_key, fd_key, SHA, 1);
        reback(&mut pins, &file);
        let e_id = pins.pinned().next().expect("the pin").id;
        let mut twin = split_prearm_pin(fd_key, fd_key, "deadbeef", 1);
        reback(&mut twin, &other);
        mark_pre_copy_up(&mut twin);
        assert!(pins.absorb(twin).is_empty());
        pins.by_id
            .get_mut(&e_id)
            .expect("the adopted entry")
            .collapsed = true;
        assert_eq!(
            pins.resolve_exact_note_target(fd_key, &[e_id]),
            None,
            "a group divergent from the adoption never joins"
        );
    }

    /// A same-file live co-owner never vetoes the adopted join: one
    /// identity group agrees with the adoption, so the note folds
    /// onto the adopted row.
    #[test]
    fn exact_note_with_same_file_live_co_owner_resolves_to_planned_owner() {
        use super::test_fixture::{backing_file, overlay, reback, repath_single_pin};
        let fd_key = overlay(41);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut pins = split_prearm_pin(fd_key, fd_key, SHA, 1);
        reback(&mut pins, &file);
        let e_id = pins.pinned().next().expect("the pin").id;
        let mut twin = split_prearm_pin(fd_key, fd_key, SHA, 1);
        reback(&mut twin, &file);
        repath_single_pin(&mut twin, "/lib/x86_64-linux-gnu/libsofthsm2.so");
        let (_, entry) = twin.by_id.pop_first().expect("the twin entry");
        let raw = entry.raw.clone();
        let f_id = PinnedObjectId(pins.next_id);
        pins.next_id = pins.next_id.checked_add(1).expect("test id space");
        pins.by_id.insert(f_id, entry);
        pins.raw_to_id.insert(raw, f_id);
        assert_eq!(
            pins.resolve_exact_note_target(fd_key, &[e_id]),
            Some(e_id),
            "one identity group agreeing with the adoption joins"
        );
    }

    /// Disagreeing votes refuse the join: a planned alias votes its
    /// adoption while the same-file canonical pin's proof names a
    /// second planned object, so no single target can take the note.
    #[test]
    fn split_note_with_disagreeing_votes_resolves_to_nothing() {
        use super::test_fixture::{
            backing_file, overlay, reback, repath_single_pin, split_scan_pin,
        };
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let maps2_key = overlay(22);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, merged_id) = merged_split_pair(fd_key, maps_key, &file);
        let mut late = split_prearm_pin(fd_key, maps2_key, SHA, 1);
        reback(&mut late, &file);
        repath_single_pin(&mut late, "/lib/x86_64-linux-gnu/libsofthsm2.so");
        assert!(pins.absorb(late).is_empty());
        assert_eq!(
            pins.pinned().count(),
            2,
            "the second spelling pair-files beside the merged object"
        );
        let mut second = split_scan_pin(maps2_key, fd_key, SHA, 1);
        reback(&mut second, &file);
        let (_, entry) = second.by_id.pop_first().expect("the scan entry");
        let raw = entry.raw.clone();
        let second_id = PinnedObjectId(pins.next_id);
        pins.next_id = pins.next_id.checked_add(1).expect("test id space");
        pins.by_id.insert(second_id, entry);
        pins.raw_to_id.insert(raw, second_id);
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[merged_id, second_id]),
            None,
            "disagreeing votes never resolve"
        );
    }

    /// An unproven same-file member abstains without vetoing: the
    /// planned alias votes its adoption, the canonical pin offers no
    /// proof either way, and the note joins the voted object.
    #[test]
    fn split_note_with_unproven_same_file_member_still_joins() {
        use super::test_fixture::{backing_file, overlay, reback, repath_single_pin};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, merged_id) = merged_split_pair(fd_key, maps_key, &file);
        let mut late = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut late, &file);
        repath_single_pin(&mut late, "/lib/x86_64-linux-gnu/libsofthsm2.so");
        for entry in late.by_id.values_mut() {
            entry.probed_maps_key = None;
        }
        assert!(pins.absorb(late).is_empty());
        assert_eq!(
            pins.pinned().count(),
            2,
            "the unproven spelling pair-files beside the merged object"
        );
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[merged_id]),
            Some(merged_id),
            "an abstaining member never vetoes the voted join"
        );
    }

    /// No canonical adoption under the note key refuses: the planned
    /// object answers another key, so the exact arm has no owner to
    /// join even though the file matches.
    #[test]
    fn exact_note_with_no_canonical_adoption_resolves_to_nothing() {
        use super::test_fixture::{backing_file, overlay, reback, split_scan_pin};
        let fd_key = overlay(41);
        let maps2_key = overlay(22);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut pins = split_prearm_pin(fd_key, fd_key, SHA, 1);
        reback(&mut pins, &file);
        let mut other = split_scan_pin(maps2_key, fd_key, SHA, 1);
        reback(&mut other, &file);
        let (_, entry) = other.by_id.pop_first().expect("the scan entry");
        let raw = entry.raw.clone();
        let other_id = PinnedObjectId(pins.next_id);
        pins.next_id = pins.next_id.checked_add(1).expect("test id space");
        pins.by_id.insert(other_id, entry);
        pins.raw_to_id.insert(raw, other_id);
        assert_eq!(
            pins.resolve_exact_note_target(fd_key, &[other_id]),
            None,
            "no canonical adoption never resolves"
        );
    }

    /// Same file restaged under a second spelling merges: the exact
    /// note joins the one adopted object, and no second owner exists
    /// to force ambiguity.
    #[test]
    fn exact_note_with_same_file_group_resolves_to_planned_owner() {
        use super::test_fixture::{backing_file, overlay, reback, repath_single_pin};
        let fd_key = overlay(41);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut pins = split_prearm_pin(fd_key, fd_key, SHA, 1);
        reback(&mut pins, &file);
        let e_id = pins.pinned().next().expect("the pin").id;
        let mut late = split_prearm_pin(fd_key, fd_key, SHA, 1);
        reback(&mut late, &file);
        repath_single_pin(&mut late, "/lib/x86_64-linux-gnu/libsofthsm2.so");
        assert!(pins.absorb(late).is_empty());
        assert_eq!(
            pins.pinned().count(),
            1,
            "the same file restaged under another spelling merges"
        );
        assert_eq!(
            pins.resolve_exact_note_target(fd_key, &[e_id]),
            Some(e_id),
            "the merged adoption joins"
        );
    }

    /// Representation for a canonically filed note key: the pin's own
    /// path, digest and build id render on the unjoined row.
    #[test]
    fn note_representation_for_a_canonical_pin_shows_its_details() {
        use super::test_fixture::{PATH, SHA, backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (pins, _) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        match pins.note_representation(fd_key) {
            super::NoteRepresentation::Detailed(pin) => {
                assert_eq!(pin.path, PATH, "the pin path renders");
                assert_eq!(pin.sha256, SHA, "the pin digest renders");
            }
            other => panic!("canonical pin must render details, got {other:?}"),
        }
    }

    /// Representation follows merges and re-keys through the retained
    /// alias: a merged object with no canonical fd pin still shows its
    /// details for the fd-keyed note.
    #[test]
    fn note_representation_for_a_merged_object_shows_its_details() {
        use super::test_fixture::{PATH, SHA, backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (pins, _) = merged_split_pair(fd_key, maps_key, &file);
        match pins.note_representation(fd_key) {
            super::NoteRepresentation::Detailed(pin) => {
                assert_eq!(pin.path, PATH, "the merged path renders");
                assert_eq!(pin.sha256, SHA, "the merged digest renders");
            }
            other => panic!("merged alias must render details, got {other:?}"),
        }
    }

    /// Representation for witness-divergent twins under one note key:
    /// ambiguous, details withheld — never the first twin's digest.
    #[test]
    fn note_representation_for_divergent_twins_is_ambiguous() {
        use super::test_fixture::{
            backing_file, mark_pre_copy_up, overlay, reback, split_prearm_pin,
        };
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let other = backing_file(&dir, "other.so");
        let (mut pins, _) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        let mut twin = split_prearm_pin(fd_key, maps_key, "deadbeef", 1);
        reback(&mut twin, &other);
        mark_pre_copy_up(&mut twin);
        assert!(pins.absorb(twin).is_empty());
        assert!(
            matches!(
                pins.note_representation(fd_key),
                super::NoteRepresentation::Ambiguous
            ),
            "divergent twins stay ambiguous"
        );
    }

    /// Representation for a key nothing files: unpinned, details
    /// absent — never invented.
    #[test]
    fn note_representation_for_an_unfiled_key_is_unpinned() {
        use super::test_fixture::{backing_file, overlay};
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (pins, _) = unmerged_split_pair(overlay(41), maps_key, &file, &file);
        assert!(
            matches!(
                pins.note_representation(overlay(99)),
                super::NoteRepresentation::Unpinned
            ),
            "an unfiled key is unpinned"
        );
    }

    /// Representation for a collapsed alias owner: unpinned. Heuristic
    /// joins prove no physical identity, so no digest renders.
    #[test]
    fn note_representation_for_a_collapsed_owner_is_unpinned() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, merged_id) = merged_split_pair(fd_key, maps_key, &file);
        pins.by_id
            .get_mut(&merged_id)
            .expect("merged entry")
            .collapsed = true;
        assert!(
            matches!(
                pins.note_representation(fd_key),
                super::NoteRepresentation::Unpinned
            ),
            "a collapsed owner stays unpinned"
        );
    }

    /// Representation for a poisoned note key: ambiguous even with live
    /// entries under it — a rejection proves same-key divergence.
    #[test]
    fn note_representation_for_a_rejected_key_is_ambiguous() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, _) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        pins.rejected_keys.insert(fd_key);
        assert!(
            matches!(
                pins.note_representation(fd_key),
                super::NoteRepresentation::Ambiguous
            ),
            "a rejected key stays ambiguous"
        );
    }

    /// Representation ignores dangling alias filings: the live owner's
    /// details render, the corrupt index entry never vetoes them.
    #[test]
    fn note_representation_ignores_a_dangling_alias_filing() {
        use super::test_fixture::{PATH, SHA, backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, _) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        // A corrupt map entry: a distinct raw spelling (different path,
        // same key — a hardlink-shaped second sighting) cross-linked at an
        // id the entry table never minted. It keys separately from the live
        // owner, so it must neither veto nor steal the live details.
        let mut other = split_prearm_pin(fd_key, fd_key, SHA, 1);
        repath_single_pin(&mut other, "/lib/x86_64-linux-gnu/relocated-provider.so");
        let stray = other
            .raw_to_id
            .keys()
            .find(|raw| raw.key == fd_key)
            .expect("the forged raw")
            .clone();
        pins.raw_to_id.insert(stray, PinnedObjectId(424242));
        match pins.note_representation(fd_key) {
            super::NoteRepresentation::Detailed(pin) => {
                assert_eq!(pin.path, PATH, "the live path renders");
                assert_eq!(pin.sha256, SHA, "the live digest renders");
            }
            other => panic!("dangling filings never veto details, got {other:?}"),
        }
    }

    /// Divergence twin (B1): after the split merge, a later divergent
    /// same-maps-key scan (different digest/file) is refused without
    /// disturbing the merged pre-arm object.
    #[test]
    fn absorbing_divergent_scan_after_split_merge_keeps_merged_object() {
        use super::test_fixture::{
            INODE, PATH, SHA, backing_file, overlay, reback, split_prearm_pin, split_scan_pin,
        };
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let other = backing_file(&dir, "other.so");
        let mut kept = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut kept, &file);
        let mut scan = split_scan_pin(maps_key, fd_key, SHA, 1);
        reback(&mut scan, &file);
        assert!(kept.absorb(scan).is_empty());
        assert_eq!(kept.pinned().count(), 1, "the split merges once");
        let id = kept
            .id_for_prearm(fd_key, PATH)
            .expect("the merged object keeps its fd alias");
        let other_fd_key = p11scope_manifest::maps::ObjectKey {
            device: fd_key.device,
            inode: INODE + 1,
        };
        let mut divergent = split_scan_pin(maps_key, other_fd_key, "deadbeef", 1);
        reback(&mut divergent, &other);
        let skipped = kept.absorb(divergent);
        assert_eq!(
            kept.pinned().count(),
            1,
            "a divergent scan never nukes the merged object"
        );
        assert_eq!(
            kept.id_for_prearm(fd_key, PATH),
            Some(id),
            "the merged object keeps its fd alias after the refusal"
        );
        assert!(
            skipped
                .iter()
                .any(|skip| skip.reason.contains("already names a hashed observation")),
            "the divergent observation is refused, not merged: {skipped:?}"
        );
    }

    /// The cross-mount-namespace escape preserves no maps rendering: a maps
    /// key proved in another namespace must never ride along onto the kept
    /// entry.
    #[test]
    fn absorbing_across_mount_namespaces_preserves_no_maps_rendering() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let first_file = backing_file(&dir, "provider.so");
        let second_file = Arc::new(std::fs::File::open(dir.path().join("provider.so")).unwrap());
        let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut first, &first_file);
        let mut second = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut second, &second_file);
        let rendered = ObjectKey {
            device: Device { major: 0, minor: 9 },
            inode: INODE,
        };
        {
            let entry = second.by_id.values_mut().next().unwrap();
            entry.mapping.mount_id += 1;
            entry.probed_maps_key = Some(rendered);
        }
        let skipped = first.absorb(second);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(first.pinned().count(), 1, "{skipped:?}");
        let id = first.pinned().next().unwrap().id;
        assert!(
            !first.object_matches_key(
                id,
                rendered.device.major,
                rendered.device.minor,
                rendered.inode
            ),
            "a maps rendering from another mount namespace never rides along"
        );
    }

    #[test]
    fn absorbing_same_key_distinct_files_still_rejects_the_collision_group() {
        // The btrfs-clone shape: identical bytes, forged same key, equal
        // pin+sha — but two kernel files, so the collision group still rejects.
        // (Reject assertions moved here from the rewritten merge test above.)
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut first, &backing_file(&dir, "first.so"));
        let committed = first.clone();
        let mut second = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut second, &backing_file(&dir, "second.so"));
        second.by_id.values_mut().next().unwrap().mapping.mount_id += 1;

        let skipped = first.absorb(second);

        assert_eq!(
            first.pinned().count(),
            0,
            "receiver-wins would let one incomparable fd lend its offsets to the other view"
        );
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(skipped[0].reason.contains("physical identity is ambiguous"));

        let rejected = first.newly_rejected_keys(&committed);
        assert_eq!(rejected, [key].into_iter().collect());
        let mut replay = committed;
        let replay_skips = replay.reapply_rejected_keys(&rejected);
        assert!(replay.rejects(key));
        assert_eq!(replay.pinned().count(), 0);
        assert_eq!(ambiguity_count(&replay_skips), 1, "{replay_skips:?}");
    }

    /// A fresh scan that proved a collision internally routes it as
    /// one: two contradictory proven inputs under one key reject the
    /// fresh set, and absorbing that set still refuses the key even
    /// though a plain pin is retained — the same routing as a
    /// collision that met across the absorb. The fresh scan's own
    /// ambiguity skip reports the gap; the absorb files no second
    /// one.
    #[test]
    fn absorbing_a_fresh_internal_collision_rejects_despite_a_retained_plain_pin() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let mut retained = image_pins(&[(key, "aaaaaaaa", 1)]);
        assert_eq!(retained.pinned().count(), 1);
        let mut one = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut one, &backing_file(&dir, "one.so"));
        let mut two = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut two, &backing_file(&dir, "two.so"));
        two.by_id.values_mut().next().unwrap().mapping.mount_id += 1;
        let mut fresh = PinnedObjects::empty();
        assert!(fresh.absorb(one).is_empty());
        let fresh_skips = fresh.absorb(two);
        assert!(fresh.rejects(key), "the fresh scan proved the collision");
        assert_eq!(fresh.pinned().count(), 0);
        assert!(
            fresh_skips
                .iter()
                .any(|skip| skip.reason.contains("physical identity is ambiguous")),
            "the fresh scan reports its proven gap: {fresh_skips:?}"
        );
        let skipped = retained.absorb(fresh);
        assert_eq!(
            retained.pinned().count(),
            0,
            "a proven collision refuses the key despite the retained plain pin"
        );
        assert!(retained.rejects(key));
        assert!(
            !retained.sweep_match_keys().contains_key(&key),
            "the ambiguous group never emits as a unique raw-key match"
        );
        assert!(
            skipped
                .iter()
                .all(|skip| !skip.reason.contains("physical identity is ambiguous")),
            "no second ambiguity skip for the carried collision: {skipped:?}"
        );
    }

    #[test]
    fn reproof_accepts_fresh_pins_of_unchanged_files() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let retained = image_pins(&[(key, "aaaaaaaa", 1)]);
        let fresh = image_pins(&[(key, "aaaaaaaa", 1)]);
        assert!(
            retained.fresh_pins_reprove(&fresh, &[module(key)]),
            "identical fresh pins reprove the retained identity"
        );
    }
