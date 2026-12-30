
    /// Review fix (Minor 5): an object refused for non-unique inodes is
    /// a gap only when a process past the cap maps it.
    #[test]
    fn a_refused_nonunique_inode_object_is_a_gap_only_where_unselected_processes_map_it() {
        let fuse = Checks {
            changed: false,
            nonunique: Some("fuse"),
        };
        let refused_gap = |catalog: &Catalog| {
            catalog
                .skipped
                .iter()
                .any(|gap| gap.reason.starts_with("on a fuse filesystem"))
        };
        let mapped = catalog_with(over_cap(&[]), &fuse);
        assert!(refused_gap(&mapped), "{:?}", mapped.skipped);
        assert_eq!(
            mapped.attribution_losses[&AttributionLoss::InodeNotUnique],
            299
        );

        let mut alone = over_cap(&[]);
        alone
            .sweep
            .retain(|(pid, _)| !(10_001..10_300).contains(pid));
        alone
            .enumerated
            .retain(|pid| !(10_001..10_300).contains(pid));
        let alone = catalog_with(alone, &fuse);
        assert!(!refused_gap(&alone), "{:?}", alone.skipped);
        assert_eq!(alone.scan_status, "complete", "{:?}", alone.skipped);
    }

    /// A6 (exec-only proof ranges), end to end over the catalog: a
    /// process past the cap that maps the provider and an unknown
    /// library only without `x` (a scanner reading files) is neither
    /// maps-matched nor a loss nor a coverage gap — the pass stays
    /// complete with the same 299 callers.
    #[test]
    fn a_data_only_mapper_past_the_cap_is_neither_a_caller_nor_a_gap() {
        let data_only = vec![
            entry(0x6000_0000, b"r--p", PROVIDER.inode, PATH),
            entry(0x6000_1000, b"rw-p", PROVIDER.inode, PATH),
            entry(0x7000_0000, b"r--p", 77, "/opt/vendor/libunknown.so"),
        ];
        let mut collection = over_cap(&[]);
        collection.sweep.push((30_000, data_only));
        collection.enumerated.push(30_000);
        let catalog = catalog_of(collection, HashMap::new(), false);
        assert_eq!(
            statuses(&catalog),
            BTreeMap::from([("maps_matched", 299), ("not_selected", 148), ("scanned", 2)])
        );
        let scanner = catalog
            .processes
            .iter()
            .find(|process| process.pid == 30_000)
            .unwrap();
        assert_eq!(scanner.status.label(), "not_selected");
        assert_eq!(scanner.status.reason(), None);
        assert!(scanner.objects.is_empty());
        assert_eq!((catalog.unexamined, catalog.unexamined_objects), (0, 0));
        assert!(
            catalog.attribution_losses.values().all(|count| *count == 0),
            "{:?}",
            catalog.attribution_losses
        );
        assert_eq!(catalog.scan_status, "complete", "{:?}", catalog.skipped);
        assert!(attribution_complete(&catalog));
    }

    /// A6: an object refused for non-unique inodes is a gap only where
    /// a process past the cap maps it executable — the same rule as the
    /// `inode_not_unique` loss it stands for.
    #[test]
    fn a_refused_object_mapped_only_data_only_past_the_cap_is_not_a_gap() {
        let fuse = Checks {
            changed: false,
            nonunique: Some("fuse"),
        };
        let mut alone = over_cap(&[]);
        alone
            .sweep
            .retain(|(pid, _)| !(10_001..10_300).contains(pid));
        alone
            .enumerated
            .retain(|pid| !(10_001..10_300).contains(pid));
        alone.sweep.push((
            30_000,
            vec![entry(0x6000_0000, b"r--p", PROVIDER.inode, PATH)],
        ));
        alone.enumerated.push(30_000);
        let catalog = catalog_with(alone, &fuse);
        assert!(
            !catalog
                .skipped
                .iter()
                .any(|gap| gap.reason.starts_with("on a fuse filesystem")),
            "{:?}",
            catalog.skipped
        );
        assert!(
            catalog.attribution_losses.values().all(|count| *count == 0),
            "{:?}",
            catalog.attribution_losses
        );
        assert_eq!(catalog.scan_status, "complete", "{:?}", catalog.skipped);
    }

    fn statuses(catalog: &Catalog) -> BTreeMap<&'static str, usize> {
        let mut counts = BTreeMap::new();
        for process in &catalog.processes {
            *counts.entry(process.status.label()).or_default() += 1;
        }
        counts
    }

    #[test]
    fn over_the_cap_every_identical_caller_is_mapped_and_attribution_is_complete() {
        let catalog = catalog_of(over_cap(&[]), HashMap::new(), false);
        assert_eq!(
            statuses(&catalog),
            BTreeMap::from([("maps_matched", 299), ("not_selected", 147), ("scanned", 2)])
        );
        assert_eq!(catalog.objects.len(), 1);
        let object = &catalog.objects[0];
        let pids: BTreeSet<u32> = object.mappings.iter().map(|(pid, _)| *pid).collect();
        assert_eq!(pids, (10_000..10_300).collect());
        assert_eq!(
            object.observations.len(),
            300,
            "one observation per caller, no duplicate"
        );
        let matched: Vec<&Observation> = object
            .observations
            .iter()
            .filter(|observation| observation.evidence == ObservationEvidence::MapsMatch)
            .collect();
        assert_eq!(matched.len(), 299);
        assert!(
            matched
                .iter()
                .all(|observation| observation.exports.is_empty()
                    && observation.tables.is_empty()
                    && observation.interfaces.is_empty())
        );
        let process = catalog
            .processes
            .iter()
            .find(|process| process.pid == 10_007)
            .unwrap();
        assert_eq!(process.objects, vec![0]);
        assert_eq!(
            process.generation,
            Some(MemberGeneration {
                start_time: Some(19_007),
                exe: Some(exe()),
            })
        );
        assert_eq!(catalog.scan_status, "complete", "{:?}", catalog.skipped);
        assert!(catalog.skipped.is_empty(), "{:?}", catalog.skipped);
        assert!(
            catalog
                .notes
                .iter()
                .any(|note| note.subject == "discovery capped"
                    && note.reason.starts_with(
                        "attribution complete: 448 processes in scope; 2 \
                 deep-scanned by provider rarity (limit 256); 299 attributed"
                    )),
            "{:?}",
            catalog.notes
        );
        let document = render_json(&catalog);
        assert_eq!(document["scan"]["maps_matched"], 299);
        assert_eq!(document["scan"]["deep_scanned"], 2);
        assert_eq!(document["scan"]["limit"], 256);
        assert_eq!(document["scan"]["unexamined"], 0);
        assert_eq!(document["scan"]["attribution_losses"]["deleted_mapping"], 0);
        let observation = document["objects"][0]["observations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|observation| observation["pid"] == 10_007)
            .unwrap()
            .clone();
        assert_eq!(observation["evidence"], "maps_match");
        let mapping = document["objects"][0]["mappings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|mapping| mapping["pid"] == 10_007)
            .unwrap()
            .clone();
        assert_eq!(mapping["view"], serde_json::Value::Null);
        let text = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Verbose);
        assert!(
            text.contains("2 checked in detail, 299 matched from maps, of 448 found"),
            "{text}"
        );
        assert!(
            text.contains("299 matched from maps (maps_matched)"),
            "{text}"
        );
    }

    #[test]
    fn unexamined_shared_objects_make_discovery_capped_never_complete() {
        let other = vec![
            entry(0x5000_0000, b"r--p", 77, "/opt/vendor/libunknown.so"),
            entry(0x5000_1000, b"r-xp", 77, "/opt/vendor/libunknown.so"),
        ];
        let catalog = catalog_of(
            over_cap(&[(10_001, other.clone()), (20_005, other)]),
            HashMap::new(),
            false,
        );
        assert_eq!(catalog.scan_status, "partial");
        assert_eq!((catalog.unexamined, catalog.unexamined_objects), (2, 1));
        let capped: Vec<&PidGap> = catalog
            .skipped
            .iter()
            .filter(|gap| gap.subject == "discovery capped")
            .collect();
        assert_eq!(capped.len(), 1, "{:?}", catalog.skipped);
        assert_eq!(
            capped[0].reason,
            "448 processes in scope; 2 deep-scanned by provider rarity (limit 256); 299 \
             attributed to pinned provider objects by exact maps identity; 2 processes map 1 \
             shared objects no deep scan examined and may use undiscovered providers"
        );
        assert!(
            catalog
                .skipped
                .iter()
                .any(|gap| gap.pid == Some(10_001) && gap.subject == "maps attribution"),
            "the matched member names its unexamined object: {:?}",
            catalog.skipped
        );
        assert!(
            !catalog
                .notes
                .iter()
                .any(|note| note.reason.starts_with("attribution complete"))
        );
        assert_eq!(statuses(&catalog)["maps_matched"], 299);
    }

    /// An unmatched process past the cap that maps a shared object no
    /// deep scan examined keeps its own per-pid gap and stays listed:
    /// folding it into "N other processes" would claim it maps no
    /// PKCS#11 object when none examined what it maps.
    #[test]
    fn unexamined_unmatched_process_stays_listed_with_its_own_gap() {
        let other = vec![
            entry(0x5000_0000, b"r--p", 77, "/opt/vendor/libunknown.so"),
            entry(0x5000_1000, b"r-xp", 77, "/opt/vendor/libunknown.so"),
        ];
        let catalog = catalog_of(
            over_cap(&[(10_001, other.clone()), (20_005, other)]),
            HashMap::new(),
            false,
        );
        assert!(
            catalog
                .skipped
                .iter()
                .any(|gap| gap.pid == Some(10_001) && gap.subject == "maps attribution"),
            "the matched member keeps its per-pid gap: {:?}",
            catalog.skipped
        );
        let gap = catalog
            .skipped
            .iter()
            .find(|gap| gap.pid == Some(20_005))
            .expect("the unmatched unexamined pid keeps its own gap");
        assert_eq!(gap.subject, "maps attribution");
        assert!(
            gap.reason.contains("no deep scan examined"),
            "unexpected gap reason: {gap:?}"
        );
        let process = catalog
            .processes
            .iter()
            .find(|process| process.pid == 20_005)
            .unwrap();
        assert_eq!(process.status, MemberStatus::NotSelected { loss: None });
        let text = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Verbose);
        assert!(
            text.contains("(PID 20005) - not_selected"),
            "unexamined unmatched pid must stay listed: {text}"
        );
    }

    /// An unselected pid whose phase-1 maps snapshot was unavailable
    /// keeps its own per-pid gap and stays listed: nothing examined
    /// its mappings, so the fold must not claim it maps no object.
    #[test]
    fn unavailable_snapshot_past_the_cap_stays_listed_with_its_own_gap() {
        let mut collection = over_cap(&[]);
        let found = collection
            .sweep
            .iter_mut()
            .find(|(pid, _)| *pid == 20_006)
            .map(|(_, entries)| entries.clear());
        assert!(found.is_some(), "fixture must contain pid 20006");
        collection.sweep_unavailable.insert(20_006);
        let catalog = catalog_with(
            collection,
            &Checks {
                changed: false,
                nonunique: None,
            },
        );
        assert_eq!(catalog.snapshots_unavailable, 1);
        let gap = catalog
            .skipped
            .iter()
            .find(|gap| gap.pid == Some(20_006))
            .expect("the unavailable pid keeps its own gap");
        assert_eq!(gap.subject, "maps attribution");
        assert!(
            gap.reason.contains("no maps snapshot"),
            "unexpected gap reason: {gap:?}"
        );
        let text = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Verbose);
        assert!(
            text.contains("(PID 20006) - not_selected"),
            "unavailable pid must stay listed: {text}"
        );
    }

    #[test]
    fn losses_are_counted_by_category_and_named_per_process() {
        let overrides = HashMap::from([
            (
                10_003,
                Confirmation::Lost(
                    crate::discovery::sweep_attribution::AttributionLoss::ExecChanged,
                    "exec".into(),
                ),
            ),
            (10_004, Confirmation::Exited),
        ]);
        let catalog = catalog_of(over_cap(&[]), overrides, false);
        assert_eq!(catalog.scan_status, "partial");
        let gap = catalog
            .skipped
            .iter()
            .find(|gap| gap.subject == "maps attribution" && gap.pid.is_none())
            .unwrap();
        assert!(gap.reason.contains("1 exec_changed"), "{gap:?}");
        let lost = catalog
            .processes
            .iter()
            .find(|process| process.pid == 10_003)
            .unwrap();
        assert_eq!(lost.status.label(), "not_selected");
        assert_eq!(lost.status.reason(), Some("exec_changed: exec"));
        let gone = catalog
            .processes
            .iter()
            .find(|process| process.pid == 10_004)
            .unwrap();
        assert_eq!(gone.status, MemberStatus::Exited);
        assert!(
            !catalog
                .notes
                .iter()
                .any(|note| note.reason.starts_with("attribution complete"))
        );
        assert_eq!(statuses(&catalog)["maps_matched"], 297);
    }

    /// A pass whose collection-work budget runs out partway through
    /// the sweep must count every unreached caller as a named budget
    /// loss: the tail may never vanish into the same implicit
    /// "examined, nothing found" bucket as a reached pid, and the
    /// catalog may never read complete (or carry an
    /// "attribution complete" note) over it.
    #[test]
    fn budget_cut_sweep_tail_is_a_counted_loss_never_complete() {
        let mut collection = over_cap(&[]);
        let polls = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let seen = polls.clone();
        collection
            .budget
            .set_collection_work(crate::discovery::scan::CollectionWork::new(move |_| {
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < 8
            }));
        let catalog = catalog_of(collection, HashMap::new(), false);
        assert_eq!(catalog.scan_status, "partial", "{:?}", catalog.skipped);
        assert!(
            !catalog
                .notes
                .iter()
                .any(|note| note.reason.starts_with("attribution complete")),
            "no completeness claim over an unreached tail: {:?}",
            catalog.notes
        );
        let budget_losses = catalog
            .attribution_losses
            .get(&crate::discovery::sweep_attribution::AttributionLoss::Budget)
            .copied()
            .unwrap_or(0);
        assert!(
            budget_losses > 0,
            "the unreached tail is counted as budget loss: {:?}",
            catalog.attribution_losses
        );
        let tail = catalog
            .processes
            .iter()
            .find(|process| process.pid == 10_299)
            .unwrap();
        assert_eq!(tail.status.label(), "not_selected");
        assert!(
            tail.status
                .reason()
                .is_some_and(|reason| reason.starts_with("budget")),
            "the last caller names its budget loss: {:?}",
            tail.status
        );
        assert!(
            catalog.maps_matched < 299,
            "the cut really happened: {} matched",
            catalog.maps_matched
        );
    }

    /// A pass whose sweep refused joins (losses counted) but left
    /// nothing unexamined must still file a capped-loss coverage
    /// record: otherwise an earlier pass's "attribution complete"
    /// note stands stale and false (run75: one complete claim over
    /// two uncertain callers; sm1-254: same shape). Silence here
    /// turns every assertion below RED.
    #[test]
    fn losses_only_pass_files_a_capped_loss_gap() {
        let mut collection = over_cap(&[]);
        let bound = bind_collection(&mut collection);
        assert!(collection.cap_hit, "the fixture is over the cap");
        let mut attribution = crate::discovery::sweep_attribution::SweepAttribution::default();
        attribution.losses.insert(
            crate::discovery::sweep_attribution::AttributionLoss::OverlayKernelUnavailable,
            1,
        );
        attribution.member_losses.insert(
            254,
            (
                crate::discovery::sweep_attribution::AttributionLoss::OverlayKernelUnavailable,
                "the range 7f000000-7f001000 needs the kernel proof (overlayfs or an unproven filesystem) and no kernel proof covered it".into(),
            ),
        );
        assert!(
            attribution.unexamined.is_empty(),
            "keys examined, join refused: the 254 shape"
        );
        let attributed = Attributed {
            attribution,
            refused: Vec::new(),
            changed: Vec::new(),
        };
        let catalog = assemble(
            collection,
            bound,
            Some(attributed),
            AdmissionPolicy::detailed(),
            crate::plan::AdmissionScope::Shared,
        );
        let capped: Vec<_> = catalog
            .skipped
            .iter()
            .filter(|gap| gap.subject == "discovery capped")
            .collect();
        assert_eq!(
            capped.len(),
            1,
            "a losses-only pass files exactly one capped record: {:?}",
            catalog.skipped
        );
        assert!(
            !capped[0].reason.starts_with("attribution complete"),
            "the record reads loss, never complete: {:?}",
            capped[0].reason
        );
        assert!(
            capped[0].reason.contains("overlay_kernel_unavailable"),
            "the record names the refusing loss: {:?}",
            capped[0].reason
        );
        assert!(
            !catalog
                .notes
                .iter()
                .any(|note| note.reason.starts_with("attribution complete")),
            "no completeness claim over refused joins: {:?}",
            catalog.notes
        );
    }

    /// The capped-loss count is unique pids, not the per-category
    /// sum: one pid carrying two loss categories counts once (hy4f
    /// F1). A sum-based count turns the exact assertion RED.
    #[test]
    fn lost_count_is_unique_pids_not_categories() {
        let mut collection = over_cap(&[]);
        let bound = bind_collection(&mut collection);
        let mut attribution = crate::discovery::sweep_attribution::SweepAttribution::default();
        attribution.losses.insert(
            crate::discovery::sweep_attribution::AttributionLoss::OverlayKernelUnavailable,
            1,
        );
        attribution.losses.insert(
            crate::discovery::sweep_attribution::AttributionLoss::MapFilesUnavailable,
            1,
        );
        attribution.member_losses.insert(
            254,
            (
                crate::discovery::sweep_attribution::AttributionLoss::OverlayKernelUnavailable,
                "the range needs the kernel proof".into(),
            ),
        );
        let attributed = Attributed {
            attribution,
            refused: Vec::new(),
            changed: Vec::new(),
        };
        let catalog = assemble(
            collection,
            bound,
            Some(attributed),
            AdmissionPolicy::detailed(),
            crate::plan::AdmissionScope::Shared,
        );
        let capped: Vec<_> = catalog
            .skipped
            .iter()
            .filter(|gap| gap.subject == "discovery capped")
            .collect();
        assert_eq!(capped.len(), 1, "{:?}", catalog.skipped);
        let summary: String = capped[0]
            .reason
            .split(';')
            .map(str::trim)
            .find(|segment| segment.contains("were not attributed"))
            .unwrap_or_default()
            .into();
        assert!(
            summary.starts_with("1 processes were not attributed ("),
            "one pid counted once: {summary:?}",
        );
        assert!(
            summary.contains("overlay_kernel_unavailable")
                && summary.contains("map_files_unavailable"),
            "both categories named: {summary:?}",
        );
    }

    /// A row that counts only missing proofs of files on an overlay goes once
    /// all were looked at; one that counts another loss too stays.
    #[test]
    fn a_row_about_missing_proofs_is_known_as_one() {
        use crate::discovery::sweep_attribution::AttributionLoss::{
            self, AnotherFile, MapFilesUnavailable, OverlayKernelUnavailable,
        };
        let row = |losses: &[AttributionLoss]| {
            let mut collection = over_cap(&[]);
            let bound = bind_collection(&mut collection);
            let attribution = crate::discovery::sweep_attribution::SweepAttribution {
                losses: losses.iter().map(|loss| (*loss, 63)).collect(),
                member_losses: BTreeMap::from([(254, (losses[0], "why".into()))]),
                ..Default::default()
            };
            let attributed = Attributed {
                attribution,
                refused: Vec::new(),
                changed: Vec::new(),
            };
            let policy = AdmissionPolicy::detailed();
            let scope = crate::plan::AdmissionScope::Shared;
            let catalog = assemble(collection, bound, Some(attributed), policy, scope);
            let mut rows = (catalog.skipped.iter()).filter(|gap| gap.subject == "maps attribution");
            coverage_row(rows.next().expect("the row is there"))
        };
        for losses in [
            &[OverlayKernelUnavailable][..],
            &[AnotherFile],
            &[OverlayKernelUnavailable, AnotherFile],
        ] {
            assert_eq!(row(losses), Some(CoverageRow::Unproven), "{losses:?}");
        }
        for losses in [
            &[MapFilesUnavailable][..],
            &[OverlayKernelUnavailable, MapFilesUnavailable],
        ] {
            assert_eq!(row(losses), None, "{losses:?}");
        }
    }

    /// Scripted shard IO over the sweep snapshots: every pid's
    /// confirmation re-read shows the same mappings, and every
    /// map_files read answers the fixture identity.
    struct ShardIo<'s> {
        snapshots: &'s HashMap<u32, Vec<MapEntry>>,
        pid: Cell<u32>,
    }

    fn maps_text(entries: &[MapEntry]) -> Vec<u8> {
        let mut text = String::new();
        for entry in entries {
            text.push_str(&format!(
                "{:x}-{:x} {} {:08x} {:02x}:{:02x} {} {}\n",
                entry.start,
                entry.end,
                std::str::from_utf8(&entry.permissions).unwrap_or("----"),
                entry.file_offset,
                entry.device.major,
                entry.device.minor,
                entry.inode,
                String::from_utf8_lossy(entry.raw_path.as_deref().unwrap_or(b"")),
            ));
        }
        text.into_bytes()
    }

    impl ConfirmIo for ShardIo<'_> {
        type Pin = u32;

        fn mapped_file(
            &mut self,
            pid: u32,
            start: u64,
            _end: u64,
        ) -> Result<StatFileId, String> {
            self.pid.set(pid);
            self.snapshots
                .get(&pid)
                .and_then(|entries| entries.iter().find(|entry| entry.start == start))
                .map(vm_file)
                .ok_or_else(|| "range not mapped".to_string())
        }

        fn open(&mut self, pid: u32) -> Result<u32, String> {
            self.pid.set(pid);
            Ok(pid)
        }

        fn start_time(&self, pin: &u32) -> Option<u64> {
            Some(9_000 + u64::from(*pin))
        }

        fn still_the_same(&self, _pin: &u32) -> bool {
            true
        }

        fn exe(&self, _pid: u32) -> Option<ExeIdentity> {
            Some(exe())
        }

        fn maps(
            &mut self,
            pid: u32,
            budget: &mut CaptureWorkBudget,
        ) -> Result<Vec<MapEntry>, String> {
            read_maps_or_refuse(self.open_maps(pid).unwrap(), budget, || self.maps_now())
                .map_err(|error| error.to_string())
        }

        fn gone(&self, _pid: u32) -> bool {
            false
        }
    }

    impl ShardableIo for ShardIo<'_> {
        type Maps = std::io::Cursor<Vec<u8>>;

        fn open_maps(&mut self, pid: u32) -> std::io::Result<Self::Maps> {
            self.pid.set(pid);
            Ok(std::io::Cursor::new(maps_text(
                self.snapshots.get(&pid).map_or(&[], Vec::as_slice),
            )))
        }

        fn maps_now(&self) -> Option<u64> {
            Some(1_000_000 + 10 * u64::from(self.pid.get()))
        }
    }

    /// The production sharded executor under a collection stop: the
    /// same over-cap collection attributed through the sharded
    /// driver (single worker: fully ordered) instead of the serial
    /// loop. The stop bites mid-sweep: every unreached caller is a
    /// counted Budget loss, finished callers stay matched, and the
    /// catalog reads partial with no completeness claim.
    #[test]
    fn sharded_executor_collection_stop_counts_the_tail_and_stays_partial() {
        let mut collection = over_cap(&[]);
        // Stop mid-sweep at admission granularity (see the driver
        // twin): units<=1 consults never refuse, so only ordered
        // per-pid admission polls can latch.
        let polls = AtomicU64::new(0);
        collection
            .budget
            .set_collection_work(CollectionWork::new(move |units| {
                units <= 1 || polls.fetch_add(1, Ordering::SeqCst) < 40
            }));
        let snapshots: HashMap<u32, Vec<MapEntry>> = collection.sweep.iter().cloned().collect();
        let bound = bind_collection(&mut collection);
        let checks = Checks {
            changed: false,
            nonunique: None,
        };
        let attributed = attribute_sweep_with(
            &mut collection,
            &bound,
            &checks,
            |sweep, unavailable, selected, index, budget| {
                let policy = SegmentPolicy::from_headroom(12, 2, sweep.len());
                let owner = ReservationOwner::new(policy);
                attribute_unselected_with_policy(
                    sweep,
                    unavailable,
                    selected,
                    index,
                    budget,
                    policy,
                    &owner,
                    1,
                    &|| ShardIo {
                        snapshots: &snapshots,
                        pid: Cell::new(0),
                    },
                )
            },
        );
        let catalog = assemble(
            collection,
            bound,
            attributed,
            AdmissionPolicy::detailed(),
            crate::plan::AdmissionScope::Shared,
        );
        assert_eq!(catalog.scan_status, "partial", "{:?}", catalog.skipped);
        assert!(
            !catalog
                .notes
                .iter()
                .any(|note| note.reason.starts_with("attribution complete")),
            "no completeness claim over an unreached tail: {:?}",
            catalog.notes
        );
        let budget_pids: Vec<u32> = catalog
            .processes
            .iter()
            .filter(|process| {
                process.status.label() == "not_selected"
                    && process
                        .status
                        .reason()
                        .is_some_and(|reason| reason.starts_with("budget"))
            })
            .map(|process| process.pid)
            .collect();
        assert!(
            !budget_pids.is_empty(),
            "the stop bites: {:?}",
            catalog.attribution_losses
        );
        assert_eq!(
            catalog
                .attribution_losses
                .get(&crate::discovery::sweep_attribution::AttributionLoss::Budget)
                .copied()
                .unwrap_or(0),
            budget_pids.len(),
            "Budget counted once per unreached caller: {:?}",
            catalog.attribution_losses
        );
        // The clean fixture files nothing else: no divergence or
        // stray loss may hide beside the stop.
        assert!(
            catalog.attribution_losses.keys().all(|loss| matches!(
                loss,
                crate::discovery::sweep_attribution::AttributionLoss::Budget
            )),
            "only Budget losses: {:?}",
            catalog.attribution_losses
        );
        // Failed replays keep their unexamined disclosure end to
        // end: every stopped caller names its unexamined keys.
        for pid in &budget_pids {
            assert!(
                catalog
                    .skipped
                    .iter()
                    .any(|gap| gap.pid == Some(*pid) && gap.subject == "maps attribution"),
                "stopped caller {pid} keeps its unexamined gap: {:?}",
                catalog.skipped
            );
        }
        let early = catalog
            .processes
            .iter()
            .find(|process| process.pid == 10_001)
            .unwrap();
        assert_eq!(
            early.status.label(),
            "maps_matched",
            "the early caller stays matched: {:?}",
            early.status
        );
        let tail = catalog
            .processes
            .iter()
            .find(|process| process.pid == 10_299)
            .unwrap();
        assert_eq!(tail.status.label(), "not_selected");
        assert!(
            tail.status
                .reason()
                .is_some_and(|reason| reason.starts_with("budget")),
            "the last caller names its budget loss: {:?}",
            tail.status
        );
        assert!(
            catalog.maps_matched > 0,
            "finished work kept: {} matched",
            catalog.maps_matched
        );
    }

    #[test]
    fn a_changed_object_drops_every_maps_attribution_with_a_gap() {
        let catalog = catalog_of(over_cap(&[]), HashMap::new(), true);
        assert_eq!(catalog.maps_matched, 0);
        assert_eq!(
            catalog.objects[0].observations.len(),
            1,
            "the deep scan stays"
        );
        assert!(
            catalog.skipped.iter().any(|gap| gap.subject == PATH
                && gap.reason.contains("maps attributions were dropped")),
            "{:?}",
            catalog.skipped
        );
        assert_eq!(catalog.scan_status, "partial");
    }

    #[test]
    fn under_the_cap_nothing_is_attributed_by_maps() {
        let mut collection = over_cap(&[]);
        collection.cap_hit = false;
        let catalog = catalog_of(collection, HashMap::new(), false);
        assert_eq!(catalog.maps_matched, 0);
        assert!(
            !catalog
                .notes
                .iter()
                .any(|note| note.subject == "discovery capped")
        );
    }

    fn unreadable(pid: u32, view: u32, detail: &str) -> MemberResult {
        let mut noise = DiscoveryNoiseAggregator::default();
        let skip = unreadable_member_skip(pid, false, detail, &mut noise)
            .expect("a live pid earns a gap");
        MemberResult {
            read_ns: None,
            libraries: None,
            mapping_scan_completed: false,
            application: InspectApplicationResult::Unknown(InspectIdentityUnknown::NotExamined),
            complete_scan: None,
            hints_examined: false,
            pid,
            view: ProcessViewId::for_test(view),
            status: MemberStatus::Unreadable {
                reason: detail.to_string(),
            },
            work_disposition: MemberWorkDisposition::NoBudgetStop,
            own_work: 0,
            generation: None,
            modules: Vec::new(),
            examined: Vec::new(),
            pins: PinnedObjects::empty(),
            gaps: vec![PidGap::generic_member(pid, skip)],
            scan_ms: 0,
        }
    }

    #[test]
    fn fully_unreadable_collection_assembles_zero_objects_with_sudo_hint() {
        let denied =
            "the process generation could not be pinned: Permission denied (os error 13)";
        let collection = Collection {
            enumerated: vec![7, 9],
            selected: vec![7, 9],
            cap: MAX_SCAN_PIDS,
            cap_hit: false,
            members: vec![unreadable(7, 0, denied), unreadable(9, 1, denied)],
            scope_gaps: Vec::new(),
            proc_list_failed: false,
            sweep: Vec::new(),
            sweep_unavailable: BTreeSet::new(),
            budget: CaptureWorkBudget::default(),
            digests: BTreeMap::new(),
            generations: BTreeMap::new(),
            unchanged: Default::default(),
            stopped: false,
        };
        let catalog = catalog_of(collection, HashMap::new(), false);
        assert!(catalog.objects.is_empty(), "no object was proven");
        assert_eq!(catalog.scan_status, "partial");
        assert!(
            !catalog.skipped.is_empty(),
            "the unreadable loss is a skipped gap"
        );
        assert!(
            catalog
                .processes
                .iter()
                .all(|process| process.status.label() == "unreadable"
                    && process.status.reason().is_some()),
            "every process keeps its own reason"
        );
        let fix = crate::caps::Rights::current()
            .read_fix(&crate::caps::current_binary(), "inspect --system");
        let explanation = catalog
            .explanation
            .as_deref()
            .expect("the empty catalog explains itself");
        assert!(
            explanation.contains(&fix),
            "the reader is told what would open them: {explanation}"
        );
        let document = render_json(&catalog);
        assert_eq!(document["scan"]["status"], "partial");
        assert_eq!(document["objects"].as_array().map(Vec::len), Some(0));
        assert!(
            document["explanation"]
                .as_str()
                .is_some_and(|text| text.contains(&fix)),
            "the JSON carries the same hint: {document}"
        );
    }
