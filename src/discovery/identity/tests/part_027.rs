
    /// Without a re-proof a stale pin keeps refusing: every check re-reads
    /// the held fd and refuses, on the set and on its clones, and repeated
    /// detections neither move the first bracket nor advance last-ok.
    #[test]
    fn check_unchanged_keeps_refusing_a_stale_pin_without_reproof() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let (staged, path, _file) = staged_real_pin(&dir, "provider.so", key);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        assert_eq!(acc.check_unchanged(), Ok(true));
        grow(&path);
        assert_eq!(acc.check_unchanged(), Ok(false));
        let kept = acc.pinned().next().unwrap().id;
        let first = acc
            .change_bracket(kept)
            .expect("the detection is bracketed");
        assert_eq!(
            acc.check_unchanged(),
            Ok(false),
            "a stale pin keeps refusing"
        );
        assert_eq!(
            acc.clone().check_unchanged(),
            Ok(false),
            "and so do its clones"
        );
        let again = acc.change_bracket(kept).expect("the bracket stays");
        assert_eq!(
            (again.last_ok_ns, again.detected_ns),
            (first.last_ok_ns, first.detected_ns),
            "repeated detections keep the first bracket"
        );
        assert!(acc.provider_changed());
    }

    /// Target custody follows the same gate: a stale pin refuses its
    /// retention, and once a rotation re-proves it the object retains
    /// again even though the set's history stays latched (the counter and
    /// selected attach paths need this custody to attach at all).
    #[test]
    fn retain_inventory_target_judges_the_object_as_it_is_now() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let (staged, path, file) = staged_real_pin(&dir, "provider.so", key);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let kept = acc.pinned().next().unwrap().id;
        assert!(
            acc.retain_inventory_target(kept).is_ok(),
            "a fresh pin retains"
        );
        grow(&path);
        assert_eq!(acc.check_unchanged(), Ok(false));
        assert!(
            acc.retain_inventory_target(kept).is_err(),
            "a stale pin refuses custody"
        );
        let scan = rotating_scan_for(&acc, key, &file);
        assert!(acc.absorb(scan).is_empty());
        assert!(acc.provider_changed(), "the history stays latched");
        let retained = acc
            .retain_inventory_target(kept)
            .expect("the re-proved pin retains");
        assert_eq!(retained.check_unchanged(), Ok(true));
    }

    /// A changed object that left the set (here: a rewrite under the same
    /// key fails closed and evicts it) no longer blocks the objects that
    /// stayed: the gate judges what is pinned now, while the history keeps
    /// the change for the report.
    #[test]
    fn check_unchanged_judges_only_objects_still_pinned() {
        let stale_key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let other_key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE + 1,
        };
        let dir = tempfile::tempdir().unwrap();
        let (stale, stale_path, stale_file) = staged_real_pin(&dir, "stale.so", stale_key);
        let (other, _other_path, _other_file) = staged_real_pin(&dir, "other.so", other_key);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(stale).is_empty());
        assert!(acc.absorb(other).is_empty());
        assert_eq!(acc.pinned().count(), 2);
        grow(&stale_path);
        assert_eq!(acc.check_unchanged(), Ok(false));
        let mut rewrite = image_pins(&[(stale_key, "bbbbbbbb", 2)]);
        reback(&mut rewrite, &stale_file);
        repin_to_backing_file(&mut rewrite);
        assert!(!acc.absorb(rewrite).is_empty(), "the rewrite is disclosed");
        assert!(acc.rejects(stale_key), "the rewrite fails closed");
        assert_eq!(acc.pinned().count(), 1, "only the unchanged object stays");
        assert_eq!(
            acc.check_unchanged(),
            Ok(true),
            "the object that stayed is judged on its own pin"
        );
        assert!(acc.provider_changed(), "the history keeps the change");
    }
