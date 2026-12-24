
    /// Owner 1 (admission refactor), classification table: every pin
    /// failure site names its closed cause. Each row feeds a site's
    /// classifier the exact production input and pins the cause plus
    /// the preserved reason text. Behavior preservation is proved by
    /// the unchanged suite staying green: every existing pin-failure
    /// test exercises its site through the new typed path and
    /// asserts identical skips and verdicts.
    #[test]
    fn admission_owner1_every_pin_failure_site_names_its_closed_cause() {
        use crate::discovery::scan::{
            COLLECTION_STOP_REASON, INTERFACE_WINDOW_CEILING_REASON, IO_CEILING_REASON,
            SCAN_CLOCK_REASON, SCAN_DEADLINE_REASON, TABLE_WINDOW_CEILING_REASON,
            WORK_CEILING_REASON,
        };

        // Inspect boundary: the closed stop vocabulary classifies
        // exactly; the reason text is preserved byte for byte.
        for (stop, cause) in [
            (IO_CEILING_REASON, WaitCause::IoCeiling),
            (WORK_CEILING_REASON, WaitCause::WorkCeiling),
            (SCAN_DEADLINE_REASON, WaitCause::Deadline),
            (SCAN_CLOCK_REASON, WaitCause::ClockUnavailable),
            (TABLE_WINDOW_CEILING_REASON, WaitCause::TableWindowCeiling),
            (
                INTERFACE_WINDOW_CEILING_REASON,
                WaitCause::InterfaceWindowCeiling,
            ),
        ] {
            let error = format!("read failed: {stop}");
            assert_eq!(
                PinOutcome::for_inspect_error(&error),
                PinOutcome::Wait {
                    cause,
                    retry: RetryOwner::ViewRescan,
                    reason: error.clone(),
                },
                "inspect [{stop}] waits for a fresh pass"
            );
        }
        // A collection stop is never retried: missing evidence, not
        // a wait.
        let stopped = format!("read failed: {COLLECTION_STOP_REASON}");
        assert_eq!(
            PinOutcome::for_inspect_error(&stopped),
            PinOutcome::Unproven {
                cause: UnprovenCause::CollectionStopped,
                reason: stopped.clone(),
            },
            "inspect [collection stop] is unproven, never a wait"
        );
        // Any other read or parse failure is missing evidence with
        // its exact text preserved.
        for error in [
            "read failed: Input/output error (os error 5)",
            "read failed: synthetic stop nobody latches",
            "metadata failed: stale handle",
            "not a regular file",
            "short read: 3 of 9 bytes",
            "ELF parse: corrupt segment ranges",
        ] {
            assert_eq!(
                PinOutcome::for_inspect_error(error),
                PinOutcome::Unproven {
                    cause: UnprovenCause::InspectFailed,
                    reason: error.to_string(),
                },
                "inspect [{error}] is missing evidence"
            );
        }

        // Opens: handle exhaustion waits whatever the view's
        // liveness; any other open failure on a dead view is Gone,
        // on a live view Unproven — with identical reason text.
        let live = ProcessView::open(ProcessViewId::for_test(240), std::process::id()).unwrap();
        assert!(live.still_the_same());
        let dead =
            crate::process::reused_process_view_for_test(ProcessViewId::for_test(241), std::process::id())
                .unwrap();
        assert!(!dead.still_the_same());
        let mapped = |errno: Option<i32>| MappedOpenError {
            reason: "opening object: probe".into(),
            foreign_target_root: None,
            errno,
        };
        for errno in [libc::EMFILE, libc::ENFILE] {
            for view in [&live, &dead] {
                let failure = mapped(Some(errno));
                assert_eq!(
                    PinOutcome::for_mapped_open_error(view, &failure),
                    PinOutcome::Wait {
                        cause: WaitCause::HandleExhaustion,
                        retry: RetryOwner::ViewRescan,
                        reason: failure.gap_reason(),
                    },
                    "mapped open [errno {errno}] waits"
                );
            }
        }
        let ordinary = mapped(Some(libc::ENOENT));
        assert_eq!(
            PinOutcome::for_mapped_open_error(&live, &ordinary),
            PinOutcome::Unproven {
                cause: UnprovenCause::OpenFailed,
                reason: ordinary.gap_reason(),
            },
            "mapped open [live] is missing evidence"
        );
        assert_eq!(
            PinOutcome::for_mapped_open_error(&dead, &ordinary),
            PinOutcome::Gone {
                evidence: ExitEvidence::ProcessGenerationExited,
                reason: ordinary.gap_reason(),
            },
            "mapped open [dead] is gone"
        );
        let object = |errno: Option<i32>| {
            PinOutcome::for_open_object_error(&live, "open failed: probe".into(), errno)
        };
        assert_eq!(
            object(Some(libc::EMFILE)),
            PinOutcome::Wait {
                cause: WaitCause::HandleExhaustion,
                retry: RetryOwner::ViewRescan,
                reason: "open failed: probe".into(),
            },
            "object open [exhausted] waits"
        );
        assert_eq!(
            object(Some(libc::EACCES)),
            PinOutcome::Unproven {
                cause: UnprovenCause::OpenFailed,
                reason: "open failed: probe".into(),
            },
            "object open [live] is missing evidence"
        );
        assert_eq!(
            PinOutcome::for_open_object_error(&dead, "open failed: probe".into(), None),
            PinOutcome::Gone {
                evidence: ExitEvidence::ProcessGenerationExited,
                reason: "open failed: probe".into(),
            },
            "object open [dead] is gone"
        );

        // View-level read failures pair with the liveness proof.
        assert_eq!(
            PinOutcome::for_view_error(&live, "mount table unreadable".into()),
            PinOutcome::Unproven {
                cause: UnprovenCause::IdentityUnreadable,
                reason: "mount table unreadable".into(),
            },
            "view error [live] is missing evidence"
        );
        assert_eq!(
            PinOutcome::for_view_error(&dead, "mount table unreadable".into()),
            PinOutcome::Gone {
                evidence: ExitEvidence::ProcessGenerationExited,
                reason: "mount table unreadable".into(),
            },
            "view error [dead] is gone"
        );

        // Map-files fallback arms keep their typed meaning.
        assert_eq!(
            PinOutcome::for_map_files_refusal(
                "gap".into(),
                MapFilesRefusal::Wait("handles out".into())
            ),
            PinOutcome::Wait {
                cause: WaitCause::HandleExhaustion,
                retry: RetryOwner::ViewRescan,
                reason: "gap (map_files fallback: handles out)".into(),
            },
            "fallback [wait] waits"
        );
        assert_eq!(
            PinOutcome::for_map_files_refusal(
                "gap".into(),
                MapFilesRefusal::Unproven("no range".into())
            ),
            PinOutcome::Unproven {
                cause: UnprovenCause::FallbackUnproven,
                reason: "gap (map_files fallback: no range)".into(),
            },
            "fallback [unproven] is missing evidence"
        );
        assert_eq!(
            PinOutcome::for_map_files_refusal(
                "gap".into(),
                MapFilesRefusal::Refused("two files".into())
            ),
            PinOutcome::Unproven {
                cause: UnprovenCause::FallbackRefused,
                reason: "two files".into(),
            },
            "fallback [refused] is missing evidence"
        );

        // Single-cause sites own their exact production text.
        let key = ObjectKey {
            device: Device {
                major: 8,
                minor: 210,
            },
            inode: INODE,
        };
        assert_eq!(
            PinOutcome::for_pre_proof_missing(
                "a pre-copy-up pin without a proven candidate index was refused"
            ),
            PinOutcome::Unproven {
                cause: UnprovenCause::ProofMissing,
                reason: "a pre-copy-up pin without a proven candidate index was refused".into(),
            },
            "pre-copy-up without a candidate has no proof"
        );
        assert_eq!(
            PinOutcome::for_mountinfo_unreadable(),
            PinOutcome::Unproven {
                cause: UnprovenCause::IdentityUnreadable,
                reason: "the target mount table is unreadable; the pre-copy-up pin was refused"
                    .into(),
            },
            "unreadable mount table is missing evidence"
        );
        assert_eq!(
            PinOutcome::for_pre_candidate_diverged(),
            PinOutcome::Unproven {
                cause: UnprovenCause::ProofMissing,
                reason: "the proven lower candidate is not in the target's mount table; the pin was refused"
                    .into(),
            },
            "diverged lower candidate has no proof"
        );
        assert_eq!(
            PinOutcome::for_mapping_unavailable("fstat failed".into()),
            PinOutcome::Unproven {
                cause: UnprovenCause::IdentityUnreadable,
                reason: "mapping identity unavailable: fstat failed".into(),
            },
            "unavailable mapping identity is missing evidence"
        );
        assert_eq!(
            PinOutcome::for_identity_mismatch(key, PATH, key),
            PinOutcome::Unproven {
                cause: UnprovenCause::IdentityMismatch,
                reason: format!(
                    "identity_mismatch: the mapping is {key:?} but {PATH} now opens as {key:?} \
                     (compared via mountinfo)"
                ),
            },
            "mismatching reopen is missing evidence"
        );
        assert_eq!(
            PinOutcome::for_fstat_error("fstat failed: bad fd".into()),
            PinOutcome::Unproven {
                cause: UnprovenCause::IdentityUnreadable,
                reason: "fstat failed: bad fd".into(),
            },
            "fstat failure is missing evidence"
        );
        assert_eq!(
            PinOutcome::for_scanned_check("identity_mismatch: probe".into()),
            PinOutcome::Unproven {
                cause: UnprovenCause::IdentityMismatch,
                reason: "identity_mismatch: probe".into(),
            },
            "scanned-check mismatch is missing evidence"
        );
        assert_eq!(
            PinOutcome::for_prove_error("fstatfs failed: probe".into()),
            PinOutcome::Unproven {
                cause: UnprovenCause::IdentityUnreadable,
                reason: "fstatfs failed: probe".into(),
            },
            "proof error is missing evidence"
        );
        assert_eq!(
            PinOutcome::for_changed_mid_read(),
            PinOutcome::Unproven {
                cause: UnprovenCause::ChangedMidRead,
                reason: "file changed while it was being identified - retry".into(),
            },
            "mid-read change is missing evidence"
        );
    }

    // ---- Scan-custody generation class: every custody mutation and copy
    // site decides from the typed `CustodyGeneration` tag, never from
    // ownership-claim presence. One killing test per site (see the site
    // table in the lane report).

    fn custody_key(minor: u64) -> ObjectKey {
        ObjectKey {
            device: Device { major: 8, minor },
            inode: INODE,
        }
    }

    fn custody_module(key: ObjectKey, view: ProcessViewId) -> ScannedModule {
        let mut m = module(key);
        m.view = view;
        m
    }

    /// Files `view`'s own proven pin for `key` through the production
    /// filing arm; returns the raw it filed.
    fn custody_file(
        pins: &mut PinnedObjects,
        view: ProcessViewId,
        key: ObjectKey,
    ) -> RawObjectInstance {
        let filed = view_pin(&custody_module(key, view), 1, SHA, 1, false);
        let entry = filed.by_id.values().next().unwrap().clone();
        let raw = entry.raw.clone();
        let mut skipped = Vec::new();
        record_scanned_candidate(pins, view, raw.clone(), Ok(entry), &mut skipped, true);
        assert!(skipped.is_empty(), "{skipped:?}");
        raw
    }

    /// The typed custody record for one view: its generation tag plus rows.
    fn custody_of(
        pins: &PinnedObjects,
        view: ProcessViewId,
    ) -> Option<(CustodyGeneration, Vec<RawObjectInstance>)> {
        pins.raw_ownership
            .get(&view)
            .map(|custody| (custody.generation(), custody.iter().cloned().collect()))
    }

    fn strict(pins: &PinnedObjects, key: ObjectKey, view: ProcessViewId) -> Option<PinnedObjectId> {
        pins.id_for_scanned(&custody_module(key, view), key, PATH)
    }

    fn carried(
        pins: &PinnedObjects,
        key: ObjectKey,
        view: ProcessViewId,
    ) -> Option<PinnedObjectId> {
        pins.id_for_scanned_with_carry(&custody_module(key, view), key, PATH, true)
    }

    const RETIRED_EXITED: CustodyGeneration =
        CustodyGeneration::Carried(CarryCause::Retired(RetirementProof::Exited));

    /// Sites: `retire_view_custody` (claims path) + strict/carry resolution.
    /// A retiring view's kept rows become typed carry by its proof; the
    /// strict resolver refuses them while a live peer's fresh custody holds
    /// the raw, and only a carried bind resolves through them.
    #[test]
    fn custody_retirement_tags_kept_rows_as_carry_by_their_proof() {
        let key = custody_key(31);
        let (r, l) = (ProcessViewId::for_test(31), ProcessViewId::for_test(32));
        let mut pins = PinnedObjects::empty();
        let raw = custody_file(&mut pins, r, key);
        custody_file(&mut pins, l, key);
        let id = strict(&pins, key, r).expect("R resolves through its fresh custody");
        assert_eq!(
            custody_of(&pins, r),
            Some((CustodyGeneration::Fresh, vec![raw.clone()]))
        );
        pins.retire_view_except_proven(r, RetirementProof::Exited, &BTreeSet::from([id]));
        assert_eq!(
            custody_of(&pins, r),
            Some((RETIRED_EXITED, vec![raw.clone()]))
        );
        assert_eq!(strict(&pins, key, r), None, "carry is never fresh proof");
        assert_eq!(
            carried(&pins, key, r),
            Some(id),
            "a carried bind rides its own carry"
        );
        assert_eq!(
            strict(&pins, key, l),
            Some(id),
            "the live peer keeps its proof"
        );

        // IdentityChanged never carries: no custody survives.
        let mut pins = PinnedObjects::empty();
        custody_file(&mut pins, r, key);
        custody_file(&mut pins, l, key);
        let id = strict(&pins, key, r).unwrap();
        pins.retire_view_except_proven(r, RetirementProof::IdentityChanged, &BTreeSet::from([id]));
        assert_eq!(custody_of(&pins, r), None);
    }

    /// Site: `drop_view_claims` retag (N1 class). Dropping a view's
    /// claims retags its fresh custody as carry, and the retag moves
    /// the revision exactly once; dropping an already-claimless
    /// carried view changes nothing.
    #[test]
    fn drop_view_claims_retag_moves_the_revision_once() {
        let key = custody_key(41);
        let (v, w) = (ProcessViewId::for_test(41), ProcessViewId::for_test(42));
        let mut pins = PinnedObjects::empty();
        let raw = custody_file(&mut pins, v, key);
        custody_file(&mut pins, w, key);
        let revision_before = pins.revision();
        pins.drop_view_claims(v);
        assert_eq!(
            custody_of(&pins, v),
            Some((
                CustodyGeneration::Carried(CarryCause::ClaimsDenied),
                vec![raw.clone()]
            )),
            "the drop retags fresh custody as carry"
        );
        assert_eq!(
            pins.revision(),
            revision_before + 1,
            "the retag bumps the revision exactly once"
        );
        pins.drop_view_claims(v);
        assert_eq!(
            custody_of(&pins, v),
            Some((
                CustodyGeneration::Carried(CarryCause::ClaimsDenied),
                vec![raw]
            )),
            "a second drop changes nothing"
        );
        assert_eq!(pins.revision(), revision_before + 1, "no change, no bump");
    }

    /// Site: `retire_view_custody` (claimless path). Synthetic or
    /// replace-preserved custody without claims is fresh proof while its
    /// view lives, and retiring that view ends it exactly like a view
    /// with claims: kept rows carry, the rest go.
    #[test]
    fn claimless_custody_is_fresh_until_its_view_retires() {
        let key = custody_key(33);
        let (v, w) = (ProcessViewId::for_test(33), ProcessViewId::for_test(34));
        let filed = view_pin(&custody_module(key, v), 1, SHA, 1, false);
        let mut pins = filed.clone();
        own_all_raws_under(&mut pins, v);
        assert!(pins.view_claims(v).is_none(), "the fixture files no claims");
        let raw = pins.raw_to_id.keys().next().unwrap().clone();
        let id = strict(&pins, key, v).expect("claimless fresh custody is proof");
        assert_eq!(
            strict(&pins, key, w),
            None,
            "claimless fresh custody fences a peer"
        );

        let mut gone = pins.clone();
        gone.retire_view_only_if_proven_gone(v, RetirementProof::Exited);
        assert_eq!(custody_of(&gone, v), None, "no carry: every row retires");

        let revision_before = pins.revision();
        pins.retire_view_except_proven(v, RetirementProof::Exited, &BTreeSet::from([id]));
        assert_eq!(
            custody_of(&pins, v),
            Some((RETIRED_EXITED, vec![raw.clone()]))
        );
        assert_eq!(
            strict(&pins, key, w),
            Some(id),
            "carry does not fence: the claimless carried pin stays resolvable"
        );
        // The tag is content: a retag that removes no row still moves
        // the revision, so an in-flight copy of the fresh tag is fenced.
        assert_eq!(
            pins.revision(),
            revision_before + 1,
            "a claimless retag bumps the revision exactly once"
        );
        // An already-carried set retires again without a retag: no bump.
        let revision_carried = pins.revision();
        pins.retire_view_except_proven(v, RetirementProof::Exited, &BTreeSet::from([id]));
        assert_eq!(custody_of(&pins, v), Some((RETIRED_EXITED, vec![raw])));
        assert_eq!(
            pins.revision(),
            revision_carried,
            "re-retiring carried custody changes nothing"
        );
    }

    /// Site: `drop_view_claims`. A denied view's custody rides as typed
    /// carry; a first cause is never overwritten.
    #[test]
    fn denied_view_custody_rides_as_typed_carry() {
        let key = custody_key(35);
        let (v, w) = (ProcessViewId::for_test(35), ProcessViewId::for_test(36));
        let mut pins = PinnedObjects::empty();
        let raw = custody_file(&mut pins, v, key);
        custody_file(&mut pins, w, key);
        let id = strict(&pins, key, v).unwrap();
        pins.drop_view_claims(v);
        assert_eq!(
            custody_of(&pins, v),
            Some((
                CustodyGeneration::Carried(CarryCause::ClaimsDenied),
                vec![raw.clone()]
            ))
        );
        assert_eq!(strict(&pins, key, v), None, "W's fresh custody fences V");
        assert_eq!(carried(&pins, key, v), Some(id));

        let mut retired = PinnedObjects::empty();
        custody_file(&mut retired, v, key);
        custody_file(&mut retired, w, key);
        let id = strict(&retired, key, v).unwrap();
        retired.retire_view_except_proven(v, RetirementProof::Exited, &BTreeSet::from([id]));
        retired.drop_view_claims(v);
        assert_eq!(custody_of(&retired, v), Some((RETIRED_EXITED, vec![raw])));
    }

    /// Site: the per-view proof fence. Only fresh custody fences: a peer
    /// rides the alias once its only custodian is carried, and is fenced
    /// while any fresh custodian holds the raw.
    #[test]
    fn only_fresh_custody_fences_a_peer() {
        let key = custody_key(37);
        let (v, w, x) = (ProcessViewId::for_test(37), ProcessViewId::for_test(38), ProcessViewId::for_test(39));
        let mut pins = PinnedObjects::empty();
        custody_file(&mut pins, v, key);
        let id = strict(&pins, key, v).unwrap();
        assert_eq!(strict(&pins, key, w), None, "fresh V fences W");
        pins.drop_view_claims(v);
        assert_eq!(
            strict(&pins, key, w),
            Some(id),
            "carried V does not fence W"
        );
        custody_file(&mut pins, x, key);
        assert_eq!(strict(&pins, key, w), None, "fresh X fences W again");
    }

    /// Sites: `ScanCustody::file_fresh` via the filing arm and
    /// `alias_scanned_module_under`. Fresh proof filed into a carried set
    /// starts a new generation: the old carry rows are discarded, never
    /// promoted.
    #[test]
    fn fresh_filing_into_carried_custody_starts_a_new_generation() {
        let (k1, k2) = (custody_key(41), custody_key(42));
        let (v, l) = (ProcessViewId::for_test(41), ProcessViewId::for_test(43));
        let mut pins = PinnedObjects::empty();
        custody_file(&mut pins, v, k1);
        custody_file(&mut pins, l, k1);
        let id = strict(&pins, k1, v).unwrap();
        pins.retire_view_except_proven(v, RetirementProof::Exited, &BTreeSet::from([id]));
        assert_eq!(custody_of(&pins, v).map(|(g, _)| g), Some(RETIRED_EXITED));
        let raw2 = custody_file(&mut pins, v, k2);
        assert_eq!(
            custody_of(&pins, v),
            Some((CustodyGeneration::Fresh, vec![raw2]))
        );
        assert_eq!(
            carried(&pins, k1, v),
            None,
            "the discarded carry resolves nothing"
        );

        let mut learned = PinnedObjects::empty();
        custody_file(&mut learned, l, k1);
        let raw1 = custody_file(&mut learned, v, k1);
        learned.drop_view_claims(v);
        // No budget pressure in this generation unit: the alias budget
        // is pinned by the reserved-alias twins, not here.
        let refused =
            learned.alias_scanned_module_under_capped(&custody_module(k1, v), v, usize::MAX);
        assert_eq!(refused, 0);
        assert_eq!(
            custody_of(&learned, v),
            Some((CustodyGeneration::Fresh, vec![raw1]))
        );
    }

    /// Sites: `absorb` and `ScanCustody::merge`. Incoming custody keeps its
    /// tag; mixed generations keep only the fresh rows.
    #[test]
    fn absorb_merges_custody_under_its_generation_tag() {
        let (k1, k2) = (custody_key(44), custody_key(45));
        let (v, l) = (ProcessViewId::for_test(44), ProcessViewId::for_test(46));
        let carried_set = |key: ObjectKey| {
            let mut pins = PinnedObjects::empty();
            custody_file(&mut pins, v, key);
            custody_file(&mut pins, l, key);
            let id = strict(&pins, key, v).unwrap();
            pins.retire_view_except_proven(v, RetirementProof::Exited, &BTreeSet::from([id]));
            pins
        };
        // Into a set without V: the carry arrives as carry.
        let mut empty = PinnedObjects::empty();
        assert!(empty.absorb(carried_set(k1)).is_empty());
        assert_eq!(custody_of(&empty, v).map(|(g, _)| g), Some(RETIRED_EXITED));
        // Fresh ours, carried theirs: the fresh rows win.
        let mut fresh = PinnedObjects::empty();
        let raw2 = custody_file(&mut fresh, v, k2);
        assert!(fresh.absorb(carried_set(k1)).is_empty());
        assert_eq!(
            custody_of(&fresh, v),
            Some((CustodyGeneration::Fresh, vec![raw2.clone()]))
        );
        // Carried ours, fresh theirs: the fresh rows win.
        let mut ours = carried_set(k1);
        let mut theirs = PinnedObjects::empty();
        custody_file(&mut theirs, v, k2);
        assert!(ours.absorb(theirs).is_empty());
        assert_eq!(
            custody_of(&ours, v),
            Some((CustodyGeneration::Fresh, vec![raw2]))
        );
    }

    /// Site: `replace_view_pins_inner`. Preserved rows rejoin under the
    /// generation that proved them; a rescan's fresh rows win over carry.
    #[test]
    fn replace_restores_preserved_rows_under_their_generation() {
        let key = custody_key(47);
        let (v, l) = (ProcessViewId::for_test(47), ProcessViewId::for_test(48));
        let mut pins = PinnedObjects::empty();
        let raw = custody_file(&mut pins, v, key);
        custody_file(&mut pins, l, key);
        let id = strict(&pins, key, v).unwrap();
        pins.drop_view_claims(v);
        let mut replaced = pins.clone();
        replaced.replace_view_pins_with_claims_for(v, PinnedObjects::empty(), &[id], &[]);
        assert_eq!(
            custody_of(&replaced, v),
            Some((
                CustodyGeneration::Carried(CarryCause::ClaimsDenied),
                vec![raw.clone()]
            )),
            "a preserved carried row stays carry"
        );
        assert!(replaced.view_claims(v).is_none(), "no claim was restored");
        // Claims imply fresh custody (controller ruling N7, 02:24): when
        // the replace restores the view's claims, the preserved rows
        // rejoin as fresh proof, never as carry beside a claim.
        let mut reclaimed = pins.clone();
        reclaimed.replace_view_pins(v, PinnedObjects::empty(), &[id]);
        assert_eq!(
            reclaimed.view_claims(v).map(|claims| claims.pins.clone()),
            Some(vec![id]),
            "the replace restores the claim"
        );
        assert_eq!(
            custody_of(&reclaimed, v),
            Some((CustodyGeneration::Fresh, vec![raw.clone()])),
            "restored claims restore fresh custody"
        );
        assert!(reclaimed.claimed_views_with_carried_custody().is_empty());
        let mut rescanned = pins.clone();
        let mut incoming = PinnedObjects::empty();
        let fresh_raw = custody_file(&mut incoming, v, key);
        rescanned.replace_view_pins(v, incoming, &[id]);
        assert_eq!(
            custody_of(&rescanned, v),
            Some((CustodyGeneration::Fresh, vec![fresh_raw])),
            "the rescan's fresh proof wins"
        );
    }

    /// Site: the refusal arm's `view_filed`. A carried row from a previous
    /// generation does not make the view's refusal contradict a filing.
    #[test]
    fn carried_custody_does_not_count_as_this_generations_filing() {
        let key = custody_key(49);
        let (v, l) = (ProcessViewId::for_test(49), ProcessViewId::for_test(50));
        let mut pins = PinnedObjects::empty();
        custody_file(&mut pins, v, key);
        custody_file(&mut pins, l, key);
        let mut fresh = pins.clone();
        super::test_fixture::record_refusal(
            &mut fresh,
            v,
            &custody_module(key, v),
            key,
            PATH,
            "TEST refused",
        );
        assert!(
            fresh.ambiguous_keys.contains(&key),
            "control: a fresh filing contradicts"
        );
        pins.drop_view_claims(v);
        super::test_fixture::record_refusal(
            &mut pins,
            v,
            &custody_module(key, v),
            key,
            PATH,
            "TEST refused",
        );
        assert!(
            !pins.ambiguous_keys.contains(&key),
            "a carried row proves nothing about this generation"
        );
    }

    /// Sites: content equality and the loader fast path. The tag is
    /// content: a fresh-to-carry change is never "nothing moved".
    #[test]
    fn custody_generation_is_content() {
        let key = custody_key(51);
        let (v, l) = (ProcessViewId::for_test(51), ProcessViewId::for_test(52));
        let mut pins = PinnedObjects::empty();
        custody_file(&mut pins, v, key);
        custody_file(&mut pins, l, key);
        let mut denied = pins.clone();
        denied.drop_view_claims(v);
        denied.ownership = pins.ownership.clone();
        assert!(!pins.same_pin_content(&denied), "the tag is pin content");
        assert!(!pins.ownership_matches(&denied), "the tag is ownership");
        let loader = strict(&pins, key, v).unwrap();
        assert!(
            pins.preserves_provider_inputs_for_loader(&pins.clone(), loader),
            "control: an identical candidate preserves the inputs"
        );
        assert!(
            !pins.preserves_provider_inputs_for_loader(&denied, loader),
            "a retagged custody is not the same provider input"
        );
        assert!(
            !denied.preserves_provider_inputs_for_loader(&pins, loader),
            "nor in reverse"
        );
    }

    /// Sites: the conservative copy's custody output. The copy keeps a
    /// surviving view's tag and ends every retired view's custody, claims
    /// or not.
    #[test]
    fn conservative_copy_keeps_custody_tags_and_ends_retired_claimless_custody() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (k1, k2) = (custody_key(53), custody_key(54));
        let (v, l, c) = (ProcessViewId::for_test(53), ProcessViewId::for_test(55), ProcessViewId::for_test(56));
        let mut pins = PinnedObjects::empty();
        let raw = custody_file(&mut pins, v, k1);
        custody_file(&mut pins, l, k1);
        pins.drop_view_claims(v);
        let mut claimless = view_pin(&custody_module(k2, c), 1, SHA, 1, false);
        own_all_raws_under(&mut claimless, c);
        assert!(pins.absorb(claimless).is_empty());
        assert!(pins.view_claims(c).is_none() && custody_of(&pins, c).is_some());
        let pool = SemanticResourcePool::default();
        let selection = conservative_selection(&pool, BTreeSet::from([c]), BTreeSet::new());
        let reserve = pool.reserver();
        let mut cursor = PinnedConservativeCursor::new();
        finish_conservative_copy(&pins, &mut cursor, &selection, &reserve);
        let copy = cursor.pinned().expect("the copy reaches Ready");
        assert_eq!(
            custody_of(copy, v),
            Some((
                CustodyGeneration::Carried(CarryCause::ClaimsDenied),
                vec![raw]
            ))
        );
        assert_eq!(
            custody_of(copy, c),
            None,
            "the retired claimless view's custody ends"
        );
    }

    /// Shared-raw scrub class: a REFUSED observation fails only its own
    /// view's observation. A proven peer view that filed the same raw (same
    /// namespace, key and path) keeps its pin in either order, through
    /// absorb, and the key stays admitted; the refusing view's own custody
    /// row is dropped.
    #[test]
    fn a_refused_observation_keeps_a_peer_views_proven_pin_on_the_shared_raw() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let refused = || {
            Err(PinOutcome::Unproven {
                cause: UnprovenCause::FallbackRefused,
                reason: "map_files range refused".to_string(),
            })
        };
        for refused_first in [false, true] {
            let mut source = image_pins(&[(key, "aaaaaaaa", 1)]);
            let entry = source.by_id.pop_first().unwrap().1;
            let raw = entry.raw.clone();
            let mut pinned = PinnedObjects::empty();
            let mut skipped = Vec::new();
            let (peer, refuser) = (ProcessViewId::for_test(0), ProcessViewId::for_test(1));
            if refused_first {
                record_scanned_candidate(
                    &mut pinned,
                    refuser,
                    raw.clone(),
                    refused(),
                    &mut skipped,
                    true,
                );
            }
            record_scanned_candidate(
                &mut pinned,
                peer,
                raw.clone(),
                Ok(entry),
                &mut skipped,
                true,
            );
            if !refused_first {
                record_scanned_candidate(
                    &mut pinned,
                    refuser,
                    raw.clone(),
                    refused(),
                    &mut skipped,
                    true,
                );
            }
            assert_eq!(
                pinned.pinned().count(),
                1,
                "[refused_first={refused_first}] the proven peer survives the refusal"
            );
            assert!(pinned.raw_to_id.contains_key(&raw));
            assert!(
                pinned
                    .raw_ownership
                    .get(&peer)
                    .is_some_and(|custody| custody.contains(&raw)),
                "[refused_first={refused_first}] the peer keeps its custody row"
            );
            assert!(
                !pinned
                    .raw_ownership
                    .get(&refuser)
                    .is_some_and(|custody| custody.contains(&raw)),
                "[refused_first={refused_first}] the refusing view files nothing"
            );
            assert!(!pinned.rejects(key));
            assert!(pinned.refused_keys.contains(&(refuser, key)));
            assert!(
                skipped
                    .iter()
                    .any(|skip| skip.reason == "map_files range refused"),
                "the refusal keeps its named skip: {skipped:?}"
            );
            let mut aggregate = PinnedObjects::empty();
            skipped.extend(aggregate.absorb(pinned));
            assert_eq!(aggregate.pinned().count(), 1);
            assert!(!aggregate.rejects(key));
        }
    }

    /// Healthy twin of the shared-raw scrub: a refusal with no peer custody
    /// still scrubs the raw it alone filed (the self-contradiction path).
    #[test]
    fn a_refused_observation_without_a_peer_scrubs_its_own_filing() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let mut source = image_pins(&[(key, "aaaaaaaa", 1)]);
        let entry = source.by_id.pop_first().unwrap().1;
        let raw = entry.raw.clone();
        let mut pinned = PinnedObjects::empty();
        let mut skipped = Vec::new();
        let view = ProcessViewId::for_test(0);
        record_scanned_candidate(
            &mut pinned,
            view,
            raw.clone(),
            Ok(entry),
            &mut skipped,
            true,
        );
        record_scanned_candidate(
            &mut pinned,
            view,
            raw.clone(),
            Err(PinOutcome::Unproven {
                cause: UnprovenCause::FallbackRefused,
                reason: "map_files range refused".to_string(),
            }),
            &mut skipped,
            true,
        );
        assert!(
            !pinned.raw_to_id.contains_key(&raw),
            "the lone filing is scrubbed"
        );
        assert_eq!(pinned.pinned().count(), 0);
    }
