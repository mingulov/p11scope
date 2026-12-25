    use super::test_fixture::{
        FakeSelfMappingProbe, INODE, PATH, SHA, backing_file, manifest_pin, mark_pre_copy_up,
        module, overlay, own_all_raws, own_all_raws_under, pin_set, pins, plain_prearm_pin, reback,
        repath_single_pin, split_prearm_pin, view_pin,
    };
    use super::*;
    use crate::discovery::scan::ScannedEntry;
    use p11scope_manifest::identity::{IdentityKind, ObjectIdentity, mapping_file_key};
    use p11scope_manifest::manifest::{
        Acquisition, FunctionRecord, ObjectRecord, ProvenanceObject, SurfaceRecord, SurfaceSource,
        Version, WalkOutcome,
    };
    use std::cell::RefCell;

    /// Every production prearm detail maps to its finite pipeline
    /// stage; unknown details stay visible under `other` with their
    /// full text preserved at the call site.
    #[test]
    fn learned_pin_stage_names_every_production_detail() {
        let io_ceiling = crate::discovery::scan::IO_CEILING_REASON;
        let work_ceiling = crate::discovery::scan::WORK_CEILING_REASON;
        let mountinfo_ceiling = scopekit_procfs::mountinfo::MOUNTINFO_CEILING_REASON;
        let cases = [
            (
                "file changed while it was being identified - retry",
                "bracket",
            ),
            ("cannot identify the file now (unexpected EOF)", "identify"),
            (
                "cannot identify the file now (manifest and pre-arm objects total more than the 512-byte limit)",
                "budget",
            ),
            (
                "mapping identity unavailable: mount 42 has no row",
                "identity",
            ),
            ("object path cannot be normalized", "normalize"),
            ("the pre-arm file locator no longer resolves", "open"),
            ("no exact retained process view exists for pid 7", "open"),
            (
                "/proc/self/fd/9: cannot open the file now (os error 9)",
                "open",
            ),
            (
                "/proc/1/root/lib: proc-root manifest locators must use canonical /proc/<pid>/root/<path> spelling",
                "open",
            ),
            ("--prearm-module paths must be absolute", "open"),
            ("fstat failed: os error 9", "open"),
            ("cannot open observer mount table: os error 24", "mountinfo"),
            ("cannot read mount table: os error 5", "mountinfo"),
            ("mount table is not valid UTF-8: bad byte", "mountinfo"),
            (mountinfo_ceiling, "mountinfo"),
            ("the target mount table is unreadable: gone", "mountinfo"),
            (io_ceiling, "budget"),
            (work_ceiling, "budget"),
            (
                "manifest and pre-arm objects total more than the 512-object limit",
                "budget",
            ),
            (
                "fstatfs failed while classifying overlayfs: os error 9",
                "prove",
            ),
            ("some future refusal nobody mapped yet", "other"),
        ];
        assert_eq!(cases.len(), 21);
        for (detail, stage) in cases {
            assert_eq!(
                super::learned_pin_stage(&format!("prearm object unavailable: {detail}")),
                stage,
                "detail: {detail}"
            );
        }
        // Unprefixed input maps by the same vocabulary (defensive: the
        // call sites only pass prearm-prefixed reasons).
        assert_eq!(
            super::learned_pin_stage("file changed while it was being identified - retry"),
            "bracket"
        );
        // The family gate: the internal refusal shape passes, the bare
        // public label does not.
        assert!(super::is_prearm_unavailable_reason(
            "prearm object unavailable: file changed while it was being identified - retry"
        ));
        assert!(!super::is_prearm_unavailable_reason(
            "prearm object unavailable"
        ));
    }

    #[test]
    fn drop_view_claims_keeps_pins_resolvable_without_claims() {
        // Claims-only removal: the view's pins stay resolvable (the
        // except-carry shape), the view owns nothing afterwards, and its
        // ids read as carried coverage. Another view's claims are
        // untouched, and dropping an already claimless view is a no-op.
        let first = module(overlay(90));
        let second = module(overlay(91));
        let mut pinned = pins(&[(first.key, SHA, 1), (second.key, SHA, 1)]);
        let (bound, skipped) = bind_scanned_modules(&[first, second], &mut pinned);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(bound.len(), 2);
        let view = bound[0].scanned.view;
        let other = bound[1].scanned.view;
        let object = bound[0].object;
        let peer = bound[1].object;
        assert!(
            pinned.view_claims(view).is_some(),
            "the binder files claims before the drop"
        );
        pinned.drop_view_claims(view);
        assert!(
            pinned.view_claims(view).is_none(),
            "the drop removes the view's claims"
        );
        assert!(
            pinned.summary(object).is_some(),
            "the dropped view's pins stay resolvable"
        );
        assert!(
            pinned.carried_ids().contains(&object),
            "the dropped ids read as carried coverage"
        );
        assert!(
            pinned.view_claims(other).is_some(),
            "another view's claims are untouched"
        );
        assert!(
            !pinned.carried_ids().contains(&peer),
            "the peer's claimed ids are not carried"
        );
        pinned.drop_view_claims(view);
        assert!(
            pinned.view_claims(view).is_none() && pinned.summary(object).is_some(),
            "dropping an already claimless view is a no-op"
        );
    }

    #[test]
    fn claim_authority_derives_from_tick_events_once() {
        // Spec §3: ((live ∪ fresh) − retired) ∪ declined. Still-listed
        // retiring views lose; explicitly retained declined views win;
        // every other view owns nothing. All authorizes everything.
        let live = BTreeSet::from([ProcessViewId::for_test(1), ProcessViewId::for_test(2)]);
        let fresh = BTreeSet::from([ProcessViewId::for_test(3)]);
        let declined = BTreeSet::from([ProcessViewId::for_test(4)]);
        let retired = BTreeSet::from([ProcessViewId::for_test(2), ProcessViewId::for_test(5)]);
        let authority = ClaimAuthority::candidate(&live, &fresh, &declined, &retired);
        for view in [1, 3, 4] {
            assert!(
                authority.authorizes(ProcessViewId::for_test(view)),
                "live, fresh and declined views own claims: {view}"
            );
        }
        for view in [2, 5, 6] {
            assert!(
                !authority.authorizes(ProcessViewId::for_test(view)),
                "retired-tick and unknown views own nothing: {view}"
            );
        }
        let all = ClaimAuthority::All;
        for view in [1, 2, 5, 6] {
            assert!(
                all.authorizes(ProcessViewId::for_test(view)),
                "the fresh-scan authority authorizes every view: {view}"
            );
        }
        // The scrub set: ridden-but-unauthorized views plus views retired
        // by name this tick; nothing else is touched.
        let ridden = BTreeSet::from([ProcessViewId::for_test(1), ProcessViewId::for_test(2), ProcessViewId::for_test(6)]);
        assert_eq!(
            authority.denied(&ridden, &retired),
            vec![ProcessViewId::for_test(2), ProcessViewId::for_test(5), ProcessViewId::for_test(6)],
            "denied covers ridden-unauthorized plus retired-by-name"
        );
        assert!(
            all.denied(&ridden, &retired).is_empty(),
            "the fresh-scan authority scrubs nothing"
        );
    }

    #[test]
    fn gated_bind_files_claims_only_for_authorized_views() {
        // The one grant site: an unauthorized view's module still binds
        // (exact attached targets ride) but files no claims, while the
        // authorized co-owner on the same pin keeps its claims.
        let key = overlay(90);
        let module_r = module(key);
        let mut module_l = module(key);
        module_l.view = ProcessViewId::for_test(91);
        module_l.mount_namespace = crate::process::MountNamespaceId {
            device: 1,
            inode: 91,
        };
        let mut pins = view_pin(&module_l, 1000, SHA, 1, false);
        assert!(
            pins.absorb(view_pin(&module_r, 999, SHA, 1, false))
                .is_empty()
        );
        let authority = ClaimAuthority::candidate(
            &BTreeSet::from([ProcessViewId::for_test(91)]),
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeSet::from([ProcessViewId::for_test(90)]),
        );
        let (bound, skipped) =
            bind_scanned_modules_gated(&[module_r, module_l], &mut pins, &authority);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(bound.len(), 2, "both modules bind");
        assert_eq!(
            bound[0].object, bound[1].object,
            "both views resolve one canonical pin"
        );
        assert!(
            pins.view_claims(ProcessViewId::for_test(90)).is_none(),
            "the unauthorized view files no claims"
        );
        assert!(
            pins.view_claims(ProcessViewId::for_test(91)).is_some(),
            "the authorized co-owner keeps its claims"
        );
    }

    #[test]
    fn small_owned_object_stays_pinnable() {
        let path = test_fixture::small_owned_object();
        let len = std::fs::metadata(path).unwrap().len();
        assert!(
            len < 64 * 1024 * 1024,
            "the fixture must stay small under any profile: {len} bytes"
        );
        // Same path twice: the process shares one file, so pins merge.
        assert_eq!(path, test_fixture::small_owned_object());
        let file = scopekit_heldfile::open_object(path).unwrap();
        let inspected = p11scope_manifest::identity::inspect_file(&file).unwrap();
        assert!(
            !inspected.executable_ranges.is_empty(),
            "the fixture is a real ELF with executable ranges"
        );
        // A module over it pins through the real open/identity path under
        // the default budget.
        let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
        let module = test_fixture::small_owned_module(&view);
        let mut budget = CaptureWorkBudget::default();
        let (pins, skipped) =
            pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert!(
            pins.id_for_scanned(&module, module.key, &module.path)
                .is_some(),
            "the fixture pin resolves"
        );
    }

    /// Owner 2c: a file larger than one I/O window resumes across
    /// passes instead of restarting at offset 0 forever (L3-2). Each
    /// attempt charges only not-yet-consumed bytes; the completed
    /// digest equals the one-shot hash and every byte is charged
    /// exactly once across all passes.
    #[test]
    fn whole_file_hash_resumes_past_one_window_instead_of_restarting() {
        use crate::discovery::scan::ScanLimits;
        let path = test_fixture::small_owned_object();
        let file = std::fs::File::open(path).unwrap();
        let len = file.metadata().unwrap().len();
        let window = len / 4;
        assert!(
            window >= 1024,
            "the fixture must span several test windows: {len} bytes"
        );
        let mapping = p11scope_manifest::identity::mapping_file_key(&file).expect("a mapping key");
        let before = pin_of(&file).unwrap();
        let mut budget = CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: window,
            total_bytes: window,
        });
        let mut batch_spent = 0u64;
        let mut inspected = None;
        for _ in 0..64 {
            match inspect_count_manifest_file(&file, before, mapping, &mut budget, &mut batch_spent)
            {
                Ok(done) => {
                    inspected = Some(done);
                    break;
                }
                Err(_) => {
                    budget.pass_owner().end_pass();
                }
            }
        }
        let inspected = inspected.expect("the hash resumes past one window");
        let direct = p11scope_manifest::identity::inspect_file(&file).unwrap();
        assert_eq!(
            inspected.identity.sha256, direct.identity.sha256,
            "the resumed read hashed exactly the file bytes"
        );
        assert_eq!(
            batch_spent, len,
            "every byte charged exactly once across all passes"
        );
        assert_eq!(
            budget.attempted_io_bytes(),
            len,
            "the lifetime total counts actual reads once"
        );
        let key = crate::discovery::scan::InspectedFileKey::for_open_file(
            &file,
            object_key(mapping).device,
            object_key(mapping).inode,
            before,
        )
        .unwrap();
        assert_eq!(
            budget.pass_owner_ref().hash_resume_offset(&key),
            0,
            "completion drops the resume entry"
        );
    }

    /// One file observed through two device domains merges: on btrfs
    /// the mount-table device names the filesystem (e.g. 0:35)
    /// while fstat names the subvolume's anonymous device (e.g. 0:37).
    /// Two production scan pins of one real file through two views
    /// must merge into one object with no skip, no rejection and no
    /// ambiguity — a subvolume never collides with itself. Live: real
    /// file, real views of self, real mount table. Portable: the merge
    /// must hold on every filesystem (where the domains coincide the
    /// same assertions apply). The scripted twin below locks the same
    /// merge when the two observations disagree on device; the
    /// mount-table-vs-MAPS pair is out of scope here (the kernel
    /// probe is only required to agree with the mount-table key).
    #[test]
    fn one_file_two_domains_merges_without_ambiguity() {
        let view_a = ProcessView::open(ProcessViewId::for_test(101), std::process::id()).unwrap();
        let view_b = ProcessView::open(ProcessViewId::for_test(102), std::process::id()).unwrap();
        let module_a = test_fixture::small_owned_module(&view_a);
        let module_b = test_fixture::small_owned_module(&view_b);
        let mut budget = CaptureWorkBudget::default();
        let (pins_a, skipped_a) =
            pin_scanned_view_objects(&view_a, std::slice::from_ref(&module_a), &mut budget)
                .unwrap();
        let (pins_b, skipped_b) =
            pin_scanned_view_objects(&view_b, std::slice::from_ref(&module_b), &mut budget)
                .unwrap();
        assert!(skipped_a.is_empty(), "{skipped_a:?}");
        assert!(skipped_b.is_empty(), "{skipped_b:?}");
        let mut merged = pins_a;
        let skipped = merged.absorb(pins_b);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(merged.pinned().count(), 1);
        assert!(
            merged
                .newly_rejected_keys(&PinnedObjects::empty())
                .is_empty()
        );
        assert!(merged.ambiguous_keys.is_empty());
    }

    /// Cross-table twin of the merge above: the same file resolved
    /// through a second mount table carries a different mount id while
    /// remaining one attach target. The twin holds a second open of
    /// the file, so the kernel-file proof compares two distinct fds.
    /// Exact and retained comparisons merge on proof (same pin,
    /// digest and kernel file), and the absorb merges too. Portable:
    /// the mount id is scripted on a clone of a real pin.
    #[test]
    fn same_file_across_mount_tables_compares_equal_on_proof() {
        let view = ProcessView::open(ProcessViewId::for_test(111), std::process::id()).unwrap();
        let module = test_fixture::small_owned_module(&view);
        let mut budget = CaptureWorkBudget::default();
        let (pins, skipped) =
            pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        let id_a = pins.pinned().next().unwrap().id;
        let entry_a = pins.by_id.get(&id_a).unwrap().clone();
        let mut entry_b = entry_a.clone();
        entry_b.mapping.mount_id = entry_a.mapping.mount_id.wrapping_add(1000);
        let mut other = PinnedObjects::empty();
        let mut insert_skipped = Vec::new();
        let id_b = other
            .insert_entry(entry_b, &mut insert_skipped)
            .expect("the lone twin files");
        assert!(insert_skipped.is_empty(), "{insert_skipped:?}");
        let second = std::sync::Arc::new(
            scopekit_heldfile::open_object(Path::new(&entry_a.path)).unwrap(),
        );
        reback(&mut other, &second);
        assert!(
            !entry_a.file.ptr_eq(&other.by_id.get(&id_b).unwrap().file),
            "the twin holds a distinct open of one file"
        );
        assert!(pins.exactly_matches(id_a, &other, id_b));
        let retained = RetainedInventoryTarget {
            entry: entry_a,
            changed: std::cell::Cell::new(false),
        };
        assert!(retained.same_object_as(&other, id_b));
        let mut merged = pins;
        let skipped = merged.absorb(other);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(merged.pinned().count(), 1);
        assert!(merged.ambiguous_keys.is_empty());
    }

    /// Scripted two-domain twin of the merge above: two production
    /// scan pins of one real file through two views (two distinct
    /// opens), with the second observation carrying the other
    /// domain's device — the reported shape of one inode seen under
    /// two device numbers. Exact and retained comparisons merge on
    /// proof (same pin, digest and kernel file), and the absorb
    /// merges too. Portable: the divergent device is scripted on a
    /// real pin, so the escape is exercised on every filesystem.
    #[test]
    fn device_divergent_twin_of_one_file_merges_on_proof() {
        let view_a = ProcessView::open(ProcessViewId::for_test(121), std::process::id()).unwrap();
        let view_b = ProcessView::open(ProcessViewId::for_test(122), std::process::id()).unwrap();
        let module_a = test_fixture::small_owned_module(&view_a);
        let module_b = test_fixture::small_owned_module(&view_b);
        let mut budget = CaptureWorkBudget::default();
        let (pins_a, skipped_a) =
            pin_scanned_view_objects(&view_a, std::slice::from_ref(&module_a), &mut budget)
                .unwrap();
        let (mut pins_b, skipped_b) =
            pin_scanned_view_objects(&view_b, std::slice::from_ref(&module_b), &mut budget)
                .unwrap();
        assert!(skipped_a.is_empty(), "{skipped_a:?}");
        assert!(skipped_b.is_empty(), "{skipped_b:?}");
        let id_a = pins_a.pinned().next().unwrap().id;
        let id_b = pins_b.pinned().next().unwrap().id;
        let entry_a = pins_a.by_id.get(&id_a).unwrap().clone();
        assert!(
            !entry_a.file.ptr_eq(&pins_b.by_id.get(&id_b).unwrap().file),
            "the twin holds a distinct open of one file"
        );
        for entry in pins_b.by_id.values_mut() {
            entry.mapping.device_minor = entry.mapping.device_minor.wrapping_add(1);
        }
        let entry_b = pins_b.by_id.get(&id_b).unwrap();
        assert_ne!(
            (entry_a.mapping.device_major, entry_a.mapping.device_minor),
            (entry_b.mapping.device_major, entry_b.mapping.device_minor),
            "the twin carries the other domain's device"
        );
        assert!(pins_a.exactly_matches(id_a, &pins_b, id_b));
        let retained = RetainedInventoryTarget {
            entry: entry_a.clone(),
            changed: std::cell::Cell::new(false),
        };
        assert!(retained.same_object_as(&pins_b, id_b));
        let mut merged = pins_a;
        let skipped = merged.absorb(pins_b);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(merged.pinned().count(), 1);
        assert!(
            merged
                .newly_rejected_keys(&PinnedObjects::empty())
                .is_empty()
        );
        assert!(merged.ambiguous_keys.is_empty());
    }

    /// Negative twin of the merge above: the same device-divergent
    /// locus, but the second observation is a different real file
    /// (different digest, different kernel file) re-filed under the
    /// first file's raw — a rebound path. The escape must refuse:
    /// the newcomer is refused as version skew, the kept object
    /// still names the first file's bytes, and nothing merges.
    #[test]
    fn device_divergent_twin_of_a_different_file_is_refused_as_skew() {
        let view_a = ProcessView::open(ProcessViewId::for_test(131), std::process::id()).unwrap();
        let view_b = ProcessView::open(ProcessViewId::for_test(132), std::process::id()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let other_path = second_owned_object(&dir);
        let module_a = test_fixture::small_owned_module(&view_a);
        let module_b = module_over_path(&view_b, &other_path);
        let mut budget = CaptureWorkBudget::default();
        let (pins_a, skipped_a) =
            pin_scanned_view_objects(&view_a, std::slice::from_ref(&module_a), &mut budget)
                .unwrap();
        let (mut pins_b, skipped_b) =
            pin_scanned_view_objects(&view_b, std::slice::from_ref(&module_b), &mut budget)
                .unwrap();
        assert!(skipped_a.is_empty(), "{skipped_a:?}");
        assert!(skipped_b.is_empty(), "{skipped_b:?}");
        let id_a = pins_a.pinned().next().unwrap().id;
        let entry_a = pins_a.by_id.get(&id_a).unwrap().clone();
        let (_raw_b, id_b) = pins_b.raw_to_id.pop_first().unwrap();
        let entry_b = pins_b.by_id.get(&id_b).unwrap();
        assert_ne!(
            entry_a.sha256, entry_b.sha256,
            "the twin needs distinct bytes"
        );
        assert!(
            !same_kernel_file(&entry_a.file, &entry_b.file),
            "the twin needs a distinct file"
        );
        pins_b.raw_to_id.insert(entry_a.raw.clone(), id_b);
        let twin = pins_b.by_id.get_mut(&id_b).unwrap();
        twin.mapping.device_minor = twin.mapping.device_minor.wrapping_add(1);
        let mut merged = pins_a;
        let skipped = merged.absorb(pins_b);
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0]
                .reason
                .contains("divergent observation was not pinned"),
            "{skipped:?}"
        );
        assert_eq!(merged.pinned().count(), 1);
        assert_eq!(merged.by_id.get(&id_a).unwrap().sha256, entry_a.sha256);
        assert!(
            merged
                .newly_rejected_keys(&PinnedObjects::empty())
                .is_empty()
        );
        assert!(merged.ambiguous_keys.is_empty());
    }

    /// The kernel bridges the fstat/maps split: an fd key derived from
    /// fstat (the subvolume device) stands for the maps key (the
    /// filesystem device) exactly when the kernel renders this fd
    /// there, and the mountinfo-derived key matches directly. Live
    /// file, real probe.
    #[test]
    fn kernel_probe_bridges_fstat_key_to_maps_key() {
        use std::os::unix::fs::MetadataExt as _;
        let path = test_fixture::small_owned_object();
        let file = scopekit_heldfile::open_object(path).unwrap();
        let meta = file.metadata().unwrap();
        let mapping = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
        let mut probe_budget = scopekit_heldfile::UnboundedProbeBudget;
        let maps_key = scopekit_identity::file::probe::KernelSelfMappingProbe
            .kernel_maps_key(&file, &mut probe_budget).map(p11scope_manifest::identity::maps_object_key)
            .expect("a mapped fixture renders a maps key");
        let mut budget = CaptureWorkBudget::default();
        assert!(opened_file_matches_maps(
            &file,
            object_key(mapping),
            maps_key,
            &mut budget,
            &KernelSelfMappingProbe,
        ));
        let fd_key = ObjectKey {
            device: Device {
                major: u64::from(libc::major(meta.dev())),
                minor: u64::from(libc::minor(meta.dev())),
            },
            inode: meta.ino(),
        };
        assert!(check_unresolved_key(&file,
            fd_key,
            maps_key,
            &mut budget).is_ok());
        // The bridge branch, portably: the fd key names the fstat
        // domain while the maps key names the mount-table domain. On
        // btrfs they already differ; elsewhere the scripted device
        // stands in for the subvolume's anonymous device, so the
        // equal-keys fast path cannot accept first.
        let mut split_fd_key = fd_key;
        if split_fd_key == maps_key {
            split_fd_key.device.minor = split_fd_key.device.minor.wrapping_add(1);
            if split_fd_key == maps_key {
                split_fd_key.device.major = split_fd_key.device.major.wrapping_add(1);
            }
        }
        assert_ne!(split_fd_key, maps_key);
        /// Asks the kernel also on a file system whose rows are known to
        /// show what fstat does, so that this runs everywhere.
        struct AskAlways;
        impl SelfMappingProbe for AskAlways {
            fn fd_is_on_overlayfs(&self, _file: &std::fs::File) -> bool {
                true
            }
            fn fd_is_on_btrfs(&self, _file: &std::fs::File) -> bool {
                false
            }
            fn kernel_maps_key(
                &self,
                file: &std::fs::File,
                budget: &mut dyn scopekit_heldfile::ProbeBudget,
            ) -> Option<ObjectKey> {
                KernelSelfMappingProbe.kernel_maps_key(file, budget)
            }
        }
        assert!(
            opened_file_matches_maps(&file, split_fd_key, maps_key, &mut budget, &AskAlways),
            "the kernel rendering bridges the split identity"
        );
        // Negative: a foreign fd never stands for this maps key.
        let foreign_dir = tempfile::tempdir().unwrap();
        let foreign_path = second_owned_object(&foreign_dir);
        let foreign = scopekit_heldfile::open_object(&foreign_path).unwrap();
        assert!(
            !opened_file_matches_maps(&foreign, split_fd_key, maps_key, &mut budget, &AskAlways),
            "a foreign fd must refuse"
        );
    }

    /// Live dual-subvolume lock: one ELF on each of two btrfs
    /// subvolumes, each carrying the fstat-vs-mountinfo device split
    /// (fstat names the subvolume's anonymous device, the mount table
    /// the filesystem device), pins twice and merges per file with no
    /// ambiguity. Runs only in the privileged btrfs campaign, which
    /// stages the pair on its loop mount and exports
    /// `P11SCOPE_TEST_BTRFS_FILES=<elf>:<elf>`; unset fails closed so
    /// a wiring break never passes silently. Fail-closed: paths
    /// without the duality, or two paths on one subvolume, fail
    /// instead of passing vacuously. The mount-table-vs-MAPS pair is
    /// out of scope here (the kernel probe is only required to agree
    /// with the mount-table key).
    #[test]
    #[ignore = "privileged: btrfs two-subvolume merge lock, staged by the btrfs campaign (root, loop-mounted btrfs)"]
    fn btrfs_live_two_subvolumes_merge_per_file() {
        use std::os::unix::fs::MetadataExt as _;
        let pair = std::env::var("P11SCOPE_TEST_BTRFS_FILES")
            .expect("P11SCOPE_TEST_BTRFS_FILES is unset; the btrfs campaign stages the live pair");
        let Some((first, second)) = pair.split_once(':') else {
            panic!("P11SCOPE_TEST_BTRFS_FILES must be <elf>:<elf>, got {pair:?}");
        };
        assert!(!first.is_empty() && !second.is_empty());
        // Two subvolumes, not two files on one: the anonymous fstat
        // devices must differ.
        let first_dev = std::fs::metadata(first).unwrap().dev();
        let second_dev = std::fs::metadata(second).unwrap().dev();
        assert_ne!(
            first_dev, second_dev,
            "the live pair needs two btrfs subvolumes, got one device ({first_dev}) for {first:?} and {second:?}"
        );
        assert_two_domain_merge_for(first, ProcessViewId::for_test(301), ProcessViewId::for_test(302));
        assert_two_domain_merge_for(second, ProcessViewId::for_test(303), ProcessViewId::for_test(304));
    }

    /// Pin one ELF twice (two views) and assert the twin-domain merge.
    /// Fails unless the file exhibits btrfs device duality (fstat
    /// device distinct from the mount-table device) with the kernel
    /// rendering the mount-table key.
    fn assert_two_domain_merge_for(path: &str, first: ProcessViewId, second: ProcessViewId) {
        use std::os::unix::fs::MetadataExt as _;
        let file = scopekit_heldfile::open_object(Path::new(path)).unwrap();
        let meta = file.metadata().unwrap();
        let mapping = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
        assert_ne!(
            (
                u64::from(libc::major(meta.dev())),
                u64::from(libc::minor(meta.dev()))
            ),
            (mapping.device_major, mapping.device_minor),
            "{path}: no btrfs device duality (fstat and mount table agree)"
        );
        let mut probe_budget = scopekit_heldfile::UnboundedProbeBudget;
        let maps_key = scopekit_identity::file::probe::KernelSelfMappingProbe
            .kernel_maps_key(&file, &mut probe_budget).map(p11scope_manifest::identity::maps_object_key)
            .expect("a mapped file renders a maps key");
        assert_eq!(maps_key, object_key(mapping), "{path}: probe disagrees");
        drop(file);
        let mut budget = CaptureWorkBudget::default();
        let mut merged = PinnedObjects::empty();
        for view_id in [first, second] {
            let view = ProcessView::open(view_id, std::process::id()).unwrap();
            let module = ScannedModule {
                table_decode_attempted: false,
                key_is_identity: false,
                module_hint: None,
                mapped_identity: None,
                double_loaded: false,
                same_file_loads: 1,
                pre_copy_up: None,
                view: view.id(),
                mount_namespace: view.mount_namespace(),
                key: maps_key,
                path: path.to_string(),
                tables_scan_finished: false,
                tables_decode_stopped: false,
                decoder_abi: None,
                exports: Vec::new(),
                tables: Vec::new(),
                interfaces: Vec::new(),
            };
            let (pins, skipped) =
                pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget)
                    .unwrap();
            assert!(skipped.is_empty(), "{path}: {skipped:?}");
            let skipped = merged.absorb(pins);
            assert!(skipped.is_empty(), "{path}: {skipped:?}");
        }
        assert_eq!(merged.pinned().count(), 1, "{path}");
        assert!(merged.ambiguous_keys.is_empty(), "{path}");
        assert!(
            merged
                .newly_rejected_keys(&PinnedObjects::empty())
                .is_empty(),
            "{path}"
        );
    }

    /// A second gcc-built fixture object with distinct bytes: the
    /// negative twins' different real file. Mirrors
    /// [`test_fixture::small_owned_object`] with its own marker so
    /// the digest differs; built per call into the caller's dir.
    fn second_owned_object(dir: &tempfile::TempDir) -> std::path::PathBuf {
        let source = dir.path().join("second-owned-object.c");
        let path = dir.path().join("second-owned-object.so");
        std::fs::write(
            &source,
            "const char p11scope_second_owned_marker[] = \"SECOND-OWNED-0001\";\n\
             int p11scope_second_owned_entry(void) { return 0; }\n",
        )
        .unwrap();
        assert!(
            std::process::Command::new("gcc")
                .args(["-shared", "-fPIC", "-o"])
                .arg(&path)
                .arg(&source)
                .status()
                .unwrap()
                .success(),
            "the second owned fixture must compile"
        );
        path
    }

    /// A scan module over an explicit object path: the shape
    /// [`test_fixture::small_owned_module`] builds, keyed by the
    /// path's own mount-table key so pinning it exercises the real
    /// open/identity path.
    fn module_over_path(view: &ProcessView, path: &std::path::Path) -> ScannedModule {
        let file = scopekit_heldfile::open_object(path).unwrap();
        let mapping = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
        let key = ObjectKey {
            device: Device {
                major: mapping.device_major,
                minor: mapping.device_minor,
            },
            inode: mapping.inode,
        };
        ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: view.id(),
            mount_namespace: view.mount_namespace(),
            key,
            path: path.display().to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: Vec::new(),
            tables: Vec::new(),
            interfaces: Vec::new(),
        }
    }

    /// v0.8.0: a chrome-sized sparse object pins under a sufficient
    /// allowance (no per-object size gate), streaming its identity
    /// hash; a starved allowance degrades through the I/O ceiling's
    /// named gap instead of a size refusal.
    #[test]
    fn chrome_sized_object_pins_without_a_size_gate() {
        use crate::discovery::scan::ScanLimits;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chrome-sized.so");
        std::fs::copy(test_fixture::small_owned_object(), &path).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(300 * 1024 * 1024)
            .unwrap();
        let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
        let file = open_object(&path).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let key = ObjectKey {
            device: Device {
                major: mapping.device_major,
                minor: mapping.device_minor,
            },
            inode: mapping.inode,
        };
        let module = ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: view.id(),
            mount_namespace: view.mount_namespace(),
            key,
            path: path.display().to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: Vec::new(),
            tables: Vec::new(),
            interfaces: Vec::new(),
        };
        let mut budget = CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: u64::MAX,
            total_bytes: u64::MAX,
        });
        let (pins, skipped) =
            pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert!(
            pins.id_for_scanned(&module, module.key, &module.path)
                .is_some(),
            "the large pin resolves"
        );

        let mut starved = CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: 1024 * 1024,
            total_bytes: 1024 * 1024,
        });
        let (_, skipped) =
            pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut starved).unwrap();
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0].reason.contains("attempted-I/O ceiling"),
            "a starved allowance keeps the named gap, got {:?}",
            skipped[0].reason
        );
        assert!(
            !skipped[0].reason.contains("too_large") && !skipped[0].reason.contains("limit is"),
            "no size wording may remain, got {:?}",
            skipped[0].reason
        );
    }

    #[test]
    fn forwarded_bootstrap_verifies_only_the_named_definition_at_its_offset() {
        let entry = ScannedEntry {
            name: "C_GetFunctionList",
            object: ObjectKey {
                device: Device { major: 8, minor: 1 },
                inode: 43,
            },
            object_path: "/opt/dep.so".into(),
            file_offset: 0xebe0,
        };
        // Exact definition: genuine interposition.
        assert!(forwarded_bootstrap_verified(
            &entry,
            &[("C_GetFunctionList".to_string(), 0xebe0)]
        ));
        // Right name, wrong offset: a stale mapping or hostile craft.
        assert!(!forwarded_bootstrap_verified(
            &entry,
            &[("C_GetFunctionList".to_string(), 0x20)]
        ));
        // Right offset, wrong name: another export sits there.
        assert!(!forwarded_bootstrap_verified(
            &entry,
            &[("C_Initialize".to_string(), 0xebe0)]
        ));
        // Non-provider target: no standard exports at all.
        assert!(!forwarded_bootstrap_verified(&entry, &[]));
        // An alias beside the definition still verifies.
        assert!(forwarded_bootstrap_verified(
            &entry,
            &[
                ("C_Initialize".to_string(), 0xebe0),
                ("C_GetFunctionList".to_string(), 0xebe0),
            ]
        ));
    }

    #[test]
    fn forwarded_bootstrap_check_never_verifies_another_name() {
        let entry = ScannedEntry {
            name: "C_Login",
            object: ObjectKey {
                device: Device { major: 8, minor: 1 },
                inode: 43,
            },
            object_path: "/opt/dep.so".into(),
            file_offset: 0x30,
        };
        assert!(!forwarded_bootstrap_verified(
            &entry,
            &[("C_Login".to_string(), 0x30)]
        ));
    }
