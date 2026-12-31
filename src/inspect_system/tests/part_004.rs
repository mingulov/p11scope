    use super::super::*;
    use crate::discovery::confirm_shards::{ShardableIo, attribute_unselected_with_policy};
    use crate::discovery::identity::test_fixture::{
        PATH, SHA, large_owned_object, module, view_pin,
    };
    use scopekit_identity::file::keys::StatFileId;
    use scopekit_identity::file::mapped::MappedFile;
    use crate::discovery::scan::CollectionWork;
    use scopekit_procfs::maps_read::read_maps_or_refuse;
    use crate::discovery::sweep_attribution::{ConfirmIo, Confirmation, ConfirmedRead, MappedIdentities, RangeProof, SegmentPolicy};
    use scopekit_hostenv::lease::{ReservationOwner};
    use scopekit_procfs::maps::{Device, ObjectKey};
    use std::cell::Cell;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    const PROVIDER: ObjectKey = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 4_242,
    };
    /// The `vm_file` identities the scripted `map_files` reads return:
    /// one file per inode (a subvolume-style device, never the maps one).
    const PROVIDER_FILE: StatFileId = StatFileId::from_word(37, 4_242, None);
    const LIBC_FILE: StatFileId = StatFileId::from_word(37, 11, None);

    fn vm_file(entry: &MapEntry) -> StatFileId {
        StatFileId::from_word(37, entry.inode, None)
    }

    fn entry(start: u64, perms: &[u8; 4], inode: u64, path: &str) -> MapEntry {
        MapEntry {
            start,
            end: start + 0x1000,
            file_offset: if perms[2] == b'x' { 0x1000 } else { 0 },
            permissions: *perms,
            device: Device { major: 8, minor: 1 },
            inode,
            raw_path: Some(path.as_bytes().to_vec()),
        }
    }

    fn libc() -> Vec<MapEntry> {
        vec![
            entry(0x2000_0000, b"r--p", 11, "/usr/lib/libc.so.6"),
            entry(0x2000_1000, b"r-xp", 11, "/usr/lib/libc.so.6"),
        ]
    }

    fn caller() -> Vec<MapEntry> {
        let mut entries = vec![
            entry(0x1000_0000, b"r--p", PROVIDER.inode, PATH),
            entry(0x1000_1000, b"r-xp", PROVIDER.inode, PATH),
        ];
        entries.extend(libc());
        entries
    }

    fn exe() -> ExeIdentity {
        ExeIdentity {
            dev: 1,
            ino: 100,
            mtime_secs: 10,
            mtime_nanos: 0,
            path: Some("/usr/bin/caller".into()),
        }
    }

    struct Probe(HashMap<u32, Vec<MapEntry>>, HashMap<u32, Confirmation>);

    impl MemberProbe for Probe {
        fn confirm(
            &mut self,
            pid: u32,
            _: &BTreeSet<ObjectKey>,
            _: &mut CaptureWorkBudget,
        ) -> Confirmation {
            if let Some(scripted) = self.1.get(&pid) {
                return scripted.clone();
            }
            let entries = self.0.get(&pid).cloned().unwrap_or_default();
            let mapped = entries
                .iter()
                .map(|entry| {
                    (
                        (entry.start, entry.end),
                        RangeProof::MapFiles(vm_file(entry)),
                    )
                })
                .collect();
            Confirmation::Confirmed(ConfirmedRead {
                start_time: 9_000 + u64::from(pid),
                exe: exe(),
                entries,
                mapped,
            })
        }

        fn stat_ranges(
            &mut self,
            pid: u32,
            ranges: &[(u64, u64)],
            _: &mut CaptureWorkBudget,
        ) -> MappedIdentities {
            let entries = self.0.get(&pid).cloned().unwrap_or_default();
            ranges
                .iter()
                .filter_map(|range| {
                    entries
                        .iter()
                        .find(|entry| (entry.start, entry.end) == *range)
                        .map(|entry| (*range, RangeProof::MapFiles(vm_file(entry))))
                })
                .collect()
        }
    }

    /// Scripted object checks: the fixture pins are backed by /dev/null,
    /// whose real metadata never matches the forged pin.
    struct Checks {
        changed: bool,
        /// Scripts every object onto a filesystem without unique inodes.
        nonunique: Option<&'static str>,
    }

    impl ObjectChecks for Checks {
        fn nonunique_inodes(&self, _: PinnedObjectId) -> Result<Option<&'static str>, String> {
            Ok(self.nonunique)
        }
        fn unchanged(&self, _: PinnedObjectId) -> Result<bool, String> {
            Ok(!self.changed)
        }
        fn mapped_identity(&self, _: PinnedObjectId) -> Result<MappedFile, String> {
            Ok(MappedFile {
                identity: PROVIDER_FILE,
                fs_magic: Some(0x01021994),
            })
        }
    }

    fn scanned(
        pid: u32,
        view: u32,
        modules: Vec<ScannedModule>,
        pins: PinnedObjects,
    ) -> MemberResult {
        MemberResult {
            read_ns: None,
            libraries: None,
            mapping_scan_completed: true,
            application: InspectApplicationResult::Unknown(InspectIdentityUnknown::NotExamined),
            complete_scan: None,
            hints_examined: true,
            pid,
            view: ProcessViewId::for_test(view),
            status: MemberStatus::Scanned,
            work_disposition: MemberWorkDisposition::NoBudgetStop,
            own_work: 0,
            generation: Some(MemberGeneration {
                start_time: Some(1),
                exe: Some(exe()),
            }),
            modules,
            // Each deep scan examined libc and found no provider.
            examined: vec![ExaminedObject {
                key: ObjectKey::of(&libc()[0]),
                identity: LIBC_FILE,
                key_is_identity: false,
            }],
            pins,
            gaps: Vec::new(),
            scan_ms: 1,
        }
    }

    /// 448 processes over a 256 cap: 300 identical callers of one
    /// provider (one deep-scanned) plus 148 idle processes (one
    /// deep-scanned). `extra` adds per-pid mappings past phase 1.
    fn over_cap(extra: &[(u32, Vec<MapEntry>)]) -> Collection {
        let mut sweep: Vec<(u32, Vec<MapEntry>)> =
            (10_000..10_300).map(|pid| (pid, caller())).collect();
        sweep.extend((20_000..20_148).map(|pid| (pid, libc())));
        for (pid, entries) in extra {
            if let Some((_, known)) = sweep.iter_mut().find(|(known, _)| known == pid) {
                known.extend(entries.iter().cloned());
            }
        }
        let mut provider = module(PROVIDER);
        provider.view = ProcessViewId::for_test(0);
        // These twins exercise admission/attribution over a bound
        // provider, not bind refusal: the entry offset is a genuine
        // STT_FUNC/FDE start from the large owned ELF (in a PF_X
        // segment), and the pin carries that ELF's full proof list,
        // so the strict inventory bind admits it.
        provider.tables[0].entries[0].file_offset = real_proof_starts()[0];
        let mut pins = view_pin(&provider, 21, SHA, 1, false);
        // This cell's contract is the claimless-carry shape: the member
        // pins resolve without a scan-ownership layer.
        pins.prove_elf_function_starts_for_test(large_owned_object());
        Collection {
            enumerated: sweep.iter().map(|(pid, _)| *pid).collect(),
            selected: vec![10_000, 20_000],
            cap: 256,
            cap_hit: true,
            members: vec![
                scanned(10_000, 0, vec![provider], pins),
                scanned(20_000, 1, Vec::new(), PinnedObjects::empty()),
            ],
            scope_gaps: Vec::new(),
            proc_list_failed: false,
            sweep,
            sweep_unavailable: BTreeSet::new(),
            budget: CaptureWorkBudget::default(),
            digests: BTreeMap::new(),
            generations: BTreeMap::new(),
            unchanged: Default::default(),
            stopped: false,
        }
    }

    fn catalog_of(
        mut collection: Collection,
        overrides: HashMap<u32, Confirmation>,
        changed: bool,
    ) -> Catalog {
        let snapshots: HashMap<u32, Vec<MapEntry>> = collection.sweep.iter().cloned().collect();
        let bound = bind_collection(&mut collection);
        let mut probe = Probe(snapshots, overrides);
        let checks = Checks {
            changed,
            nonunique: None,
        };
        let attributed = attribute_sweep(&mut collection, &bound, &mut probe, &checks);
        assemble(
            collection,
            bound,
            attributed,
            AdmissionPolicy::detailed(),
            crate::plan::AdmissionScope::Shared,
        )
    }

    fn catalog_with(mut collection: Collection, checks: &Checks) -> Catalog {
        let snapshots: HashMap<u32, Vec<MapEntry>> = collection.sweep.iter().cloned().collect();
        let bound = bind_collection(&mut collection);
        let mut probe = Probe(snapshots, HashMap::new());
        let attributed = attribute_sweep(&mut collection, &bound, &mut probe, checks);
        assemble(
            collection,
            bound,
            attributed,
            AdmissionPolicy::detailed(),
            crate::plan::AdmissionScope::Shared,
        )
    }

    /// Genuine function-start proofs for c1b tables: the large owned
    /// ELF's actual proof list (every `STT_FUNC`/FDE start in a `PF_X`
    /// segment), cached per process. Table offsets derived from this
    /// list are real proofs, never fabricated `0x1000 + i * 8`.
    fn real_proof_starts() -> &'static [u64] {
        static STARTS: std::sync::OnceLock<Vec<u64>> = std::sync::OnceLock::new();
        STARTS.get_or_init(|| {
            use crate::discovery::identity::test_fixture::large_owned_object;
            let path = large_owned_object();
            let file = scopekit_heldfile::open_object(path)
                .expect("the large owned fixture opens");
            let inspected = p11scope_manifest::identity::inspect_file(&file)
                .expect("the large owned fixture inspects");
            assert!(
                inspected.function_starts.len() >= 2500,
                "the large owned fixture must cover wide builds: {}",
                inspected.function_starts.len()
            );
            for offset in &inspected.function_starts {
                assert!(
                    inspected
                        .executable_ranges
                        .iter()
                        .any(|(start, end)| *start <= *offset && *offset < *end),
                    "proof {offset:#x} outside every executable segment"
                );
            }
            let mut sorted = inspected.function_starts.clone();
            sorted.sort_unstable();
            sorted.dedup();
            assert_eq!(
                sorted.len(),
                inspected.function_starts.len(),
                "proof starts must be distinct for endpoint counts"
            );
            sorted
        })
    }

    /// A provider with `tables` bare heuristic tables of
    /// `entries_per_table` endpoints each, for admission-wiring twins.
    /// Entry offsets are genuine `STT_FUNC`/FDE starts from the large
    /// owned ELF's proof list (distinct, in a `PF_X` segment), so the
    /// strict bind admits them without weakening the heuristic class
    /// or endpoint counts.
    fn heuristic_provider(tables: usize, entries_per_table: usize) -> ScannedModule {
        use crate::discovery::scan::{ScannedEntry, ScannedTable};
        let starts = real_proof_starts();
        let total = tables * entries_per_table;
        assert!(
            starts.len() >= total,
            "the large owned fixture must cover {total} endpoints, has {}",
            starts.len()
        );
        let mut provider = module(PROVIDER);
        provider.view = ProcessViewId::for_test(0);
        provider.tables = (0..tables)
            .map(|table| ScannedTable {
                version: (2, 40),
                walk: "full",
                entries: (0..entries_per_table)
                    .map(|entry| {
                        let index = table * entries_per_table + entry;
                        ScannedEntry {
                            name: "C_Initialize",
                            object: PROVIDER,
                            object_path: PATH.into(),
                            file_offset: starts[index],
                        }
                    })
                    .collect(),
                null_entries: vec![],
                unpinned: vec![],
                address: 0x7000 + table as u64 * 0x1000,
                file_offset: Some(table as u64 * 0x1000),
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            })
            .collect();
        provider
    }

    /// Lower `provider` over the standard over-cap collection under a
    /// 32-endpoint Inventory budget, with the scope the collector
    /// derives from `hints`.
    /// Lower `provider` over the standard over-cap collection under
    /// `policy`, with the scope the collector derives from `hints`.
    fn scoped_catalog(
        provider: ScannedModule,
        policy: AdmissionPolicy,
        hints: &[PathBuf],
    ) -> Catalog {
        let mut collection = over_cap(&[]);
        // The over-cap pins already carry the large owned ELF's full
        // genuine proof list, which covers the lowered provider's own
        // real offsets (a subset of the same list) — no per-table
        // backfill.
        collection.members[0].modules = vec![provider];
        let snapshots: HashMap<u32, Vec<MapEntry>> = collection.sweep.iter().cloned().collect();
        let bound = bind_collection(&mut collection);
        let mut probe = Probe(snapshots, HashMap::new());
        let checks = Checks {
            changed: false,
            nonunique: None,
        };
        let attributed = attribute_sweep(&mut collection, &bound, &mut probe, &checks);
        assemble(
            collection,
            bound,
            attributed,
            policy,
            collector_admission_scope(hints, false),
        )
    }

    fn inventory_catalog(provider: ScannedModule, hints: &[PathBuf]) -> Catalog {
        scoped_catalog(
            provider,
            AdmissionPolicy::Inventory(crate::capacity::InventoryBudget::new(32, 256).unwrap()),
            hints,
        )
    }

    fn catalog_admission(catalog: &Catalog) -> &AdmissionRecord {
        &catalog
            .objects
            .iter()
            .find(|object| object.path == PATH)
            .expect("the provider object")
            .admission
    }

    #[test]
    fn c1b_fixture_offsets_are_genuine_executable_function_starts() {
        // Admitted fixtures need real proofs: every offset must be an
        // STT_FUNC/FDE start in a PF_X segment, from the large owned
        // ELF's actual proof list — never fabricated 0x1000 + i * 8.
        // Distinctness is load-bearing: aliased offsets share attach
        // slots and collapse endpoint counts.
        let genuine: BTreeSet<u64> = real_proof_starts().iter().copied().collect();
        let collection = over_cap(&[]);
        let provider = &collection.members[0].modules[0];
        assert!(
            provider.tables.iter().any(|table| !table.entries.is_empty()),
            "the over-cap provider has no table entries to check"
        );
        for table in &provider.tables {
            for entry in &table.entries {
                assert!(
                    genuine.contains(&entry.file_offset),
                    "over_cap offset {:#x} is not a genuine proof",
                    entry.file_offset
                );
            }
        }
        for (tables, per) in [
            (1, 32),
            (4, p11scope_ebpf_common::MAX_SLOTS as usize / 4 + 10),
        ] {
            let provider = heuristic_provider(tables, per);
            let mut seen = BTreeSet::new();
            for table in &provider.tables {
                for entry in &table.entries {
                    assert!(
                        genuine.contains(&entry.file_offset),
                        "heuristic offset {:#x} is not a genuine proof",
                        entry.file_offset
                    );
                    assert!(
                        seen.insert(entry.file_offset),
                        "heuristic offsets must be distinct"
                    );
                }
            }
        }
    }

    #[test]
    fn unaimed_inventory_capture_refuses_heuristic_module_at_the_reserve() {
        // No hints: Shared scope, so a 32 budget reserves all 32 and
        // the 32-endpoint heuristic module is refused whole.
        let catalog = inventory_catalog(heuristic_provider(1, 32), &[]);
        match catalog_admission(&catalog) {
            AdmissionRecord::Refused { class, reason, .. } => {
                assert_eq!(*class, "heuristic");
                assert!(reason.contains("reserved"), "{reason}");
            }
            other => panic!("the reserve must refuse the module, got {other:?}"),
        }
    }

    #[test]
    fn aimed_inventory_capture_admits_heuristic_module_first_come() {
        // One hint: Named scope, first-come with no reserve, so the
        // same 32 endpoints admit.
        let hints = [PathBuf::from(PATH)];
        let catalog = inventory_catalog(heuristic_provider(1, 32), &hints);
        match catalog_admission(&catalog) {
            AdmissionRecord::Admitted { class, endpoints } => {
                assert_eq!(*class, "heuristic");
                assert_eq!(*endpoints, 32);
            }
            other => panic!("an aimed module must admit first-come, got {other:?}"),
        }
    }

    #[test]
    fn bind_collection_populated_member_files_exact_derived_claims() {
        // E12 × authority-all, member-bearing: the populated
        // collection binds its provider row through the real
        // `bind_collection` entry and files the row's exact derived
        // claims — its table object, its (object, offset) targets
        // and its pins. The member pins carry no recorded
        // ownership, so the grant stands alone with no scan layer.
        // A deny-all mutation at the collection binder still
        // reconciles the row while filing none of this.
        let mut collection = over_cap(&[]);
        collection.members[0].modules = vec![heuristic_provider(1, 32)];
        let bound = bind_collection(&mut collection);
        assert_eq!(
            bound.reconciled.len(),
            1,
            "the member row reaches the module binder"
        );
        assert_eq!(
            bound.unresolved.len(),
            0,
            "the member row binds without loss"
        );
        let (pid, view, module) = &bound.reconciled[0];
        assert_eq!((*pid, *view), (10_000, ProcessViewId::for_test(0)));
        let claims = bound
            .aggregate
            .view_claims(*view)
            .unwrap_or_else(|| panic!("the member view owns its derived claims: {view:?}"));
        assert_eq!(
            claims.tables,
            vec![module.object; module.scanned.tables.len()],
            "the grant names its object once per table"
        );
        let expected_targets: Vec<(PinnedObjectId, u64)> = module
            .scanned
            .tables
            .iter()
            .zip(&module.entry_objects)
            .flat_map(|(table, ids)| {
                table
                    .entries
                    .iter()
                    .zip(ids)
                    .map(|(entry, id)| (*id, entry.file_offset))
            })
            .collect();
        assert_eq!(
            claims.targets, expected_targets,
            "the grant pairs each kept entry with its offset"
        );
        let mut expected_pins = vec![module.object];
        expected_pins.extend(module.entry_objects.iter().flatten().copied());
        assert_eq!(
            claims.pins, expected_pins,
            "the grant files its pins with no scan layer"
        );
    }

    #[test]
    fn inspect_aimed_system_capture_admits_heuristic_prefix_first_come() {
        // `inspect --system` lowers under the Detailed policy with the
        // same aim rule the capture engine keeps: an aimed capture
        // admits first-come with no reserve, so a four-table heuristic
        // provider over budget admits its strongest three-table prefix
        // and discloses the spilled table. JK-22a: the unaimed capture
        // admits the reserve-capped two-table prefix with a named
        // provider-prefix gap instead of refusing the module whole; the
        // catalog files that gapped prefix as partial with its
        // attached count, carrying the prefix reason.
        let entries = p11scope_ebpf_common::MAX_SLOTS as usize / 4 + 10;
        let aimed = scoped_catalog(
            heuristic_provider(4, entries),
            AdmissionPolicy::detailed(),
            &[PathBuf::from(PATH)],
        );
        match catalog_admission(&aimed) {
            AdmissionRecord::Admitted { class, endpoints } => {
                assert_eq!(*class, "heuristic");
                assert_eq!(*endpoints, 3 * entries);
            }
            other => panic!("an aimed inspect must admit the prefix, got {other:?}"),
        }
        assert_eq!(
            aimed.admission.uncorroborated_candidates, 1,
            "the spilled table stays disclosed"
        );
        let unaimed = scoped_catalog(
            heuristic_provider(4, entries),
            AdmissionPolicy::detailed(),
            &[],
        );
        match catalog_admission(&unaimed) {
            AdmissionRecord::Partial {
                class,
                endpoints,
                reason,
            } => {
                assert_eq!(*class, "heuristic");
                assert_eq!(*endpoints, 2 * entries);
                assert!(reason.contains("reserved"), "{reason}");
                assert!(
                    reason.contains(&format!(
                        "{} of {} endpoints attached",
                        2 * entries,
                        4 * entries
                    )) && reason.contains("(provider_prefix)"),
                    "the unaimed inspect carries the prefix gap: {reason}"
                );
            }
            other => panic!("the unaimed inspect must file the gapped prefix, got {other:?}"),
        }
    }

    #[test]
    fn prefix_admitted_provider_reports_partial_state_with_counts() {
        // The level is shared by all tests: another one may have set it.
        let _level =
            crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
        // A prefix-admitted object is partially covered, never
        // refused: JSON and text must agree on the partial state
        // and carry the attached-vs-needed counts.
        let entries = p11scope_ebpf_common::MAX_SLOTS as usize / 4 + 10;
        let unaimed = scoped_catalog(
            heuristic_provider(4, entries),
            AdmissionPolicy::detailed(),
            &[],
        );
        let json = render_json(&unaimed);
        let admission = json["objects"]
            .as_array()
            .unwrap()
            .iter()
            .find(|object| object["path"] == PATH)
            .unwrap()["admission"]
            .clone();
        assert_eq!(admission["state"], "partial");
        assert_eq!(admission["class"], "heuristic");
        assert_eq!(admission["endpoints"], 2 * entries);
        let reason = admission["reason"].as_str().unwrap();
        assert!(
            reason.contains(&format!(
                "{} of {} endpoints attached",
                2 * entries,
                4 * entries
            )) && reason.contains("(provider_prefix)"),
            "the partial record keeps the prefix counts: {reason}"
        );
        let text = render_text(&unaimed);
        let line = text
            .lines()
            .find(|line| line.contains("admission") && line.contains("(provider_prefix)"))
            .expect("the text catalog names the prefix gap");
        assert!(
            line.contains("partial:"),
            "the text verdict must read partial, got: {line}"
        );
        let verbose = render_text_with_verbosity(&unaimed, crate::cli::TextVerbosity::Verbose);
        let vline = verbose
            .lines()
            .find(|line| line.contains("admission") && line.contains("(provider_prefix)"))
            .expect("verbose names the prefix gap");
        assert!(
            vline.contains("partial (heuristic)"),
            "verbose pairs the machine class, got: {vline}"
        );
    }

    #[test]
    fn inspect_system_json_reports_the_scope_the_catalog_was_scoped_with() {
        // The admission rule is a collection fact, not a render
        // default: the catalog carries the scope `assemble` ran
        // under, and JSON reports it verbatim.
        let aimed = scoped_catalog(
            heuristic_provider(1, 32),
            AdmissionPolicy::detailed(),
            &[PathBuf::from(PATH)],
        );
        assert_eq!(aimed.admission_scope, crate::plan::AdmissionScope::Named);
        assert_eq!(render_json(&aimed)["admission"]["scope"], "named");
        let unaimed =
            scoped_catalog(heuristic_provider(1, 32), AdmissionPolicy::detailed(), &[]);
        assert_eq!(unaimed.admission_scope, crate::plan::AdmissionScope::Shared);
        assert_eq!(render_json(&unaimed)["admission"]["scope"], "shared");
    }

    fn capped_gaps(catalog: &Catalog) -> Vec<&PidGap> {
        catalog
            .skipped
            .iter()
            .filter(|gap| gap.subject == "discovery capped")
            .collect()
    }

    fn attribution_complete(catalog: &Catalog) -> bool {
        catalog
            .notes
            .iter()
            .any(|note| note.reason.starts_with("attribution complete"))
    }

    #[test]
    fn assemble_discloses_kernel_thread_absences_once() {
        let mut collection = over_cap(&[]);
        collection.budget.note_kernel_thread_absence();
        collection.budget.note_kernel_thread_absence();
        let catalog = catalog_with(
            collection,
            &Checks {
                changed: false,
                nonunique: None,
            },
        );
        let notes: Vec<&PidGap> = catalog
            .notes
            .iter()
            .filter(|note| note.subject == "kernel threads")
            .collect();
        assert_eq!(notes.len(), 1, "{:?}", catalog.notes);
        assert_eq!(notes[0].pid, None);
        assert_eq!(
            notes[0].reason,
            "2 processes examined are kernel threads with no user memory to scan"
        );
        assert!(
            catalog
                .skipped
                .iter()
                .all(|gap| gap.subject != "kernel threads"),
            "verified absence is a note, never a loss: {:?}",
            catalog.skipped
        );
    }

    /// A stopped scan looked at almost nothing: one row gives the number of
    /// processes, not one row for each.
    #[test]
    fn a_stopped_scan_counts_the_unexamined_processes_in_one_row() {
        let checks = Checks {
            changed: false,
            nonunique: None,
        };
        for stopped in [false, true] {
            let mut collection = over_cap(&[]);
            // Nobody read any library but the provider itself.
            for member in &mut collection.members {
                member.examined.clear();
            }
            collection.stopped = stopped;
            let catalog = catalog_with(collection, &checks);
            let rows = |member: bool| {
                (catalog.skipped.iter())
                    .filter(|gap| gap.pid.is_some() == member)
                    .collect::<Vec<_>>()
            };
            let unexamined = catalog.unexamined;
            assert!(unexamined > 100, "{unexamined}");
            assert_eq!(rows(true).len(), if stopped { 0 } else { unexamined });
            let counted = format!("; {unexamined} processes map ");
            assert!(
                rows(false)
                    .iter()
                    .any(|gap| gap.reason.contains(&counted)),
                "{:?}",
                catalog.skipped
            );
        }
    }

    #[test]
    fn assemble_omits_kernel_thread_note_without_absences() {
        let catalog = catalog_with(
            over_cap(&[]),
            &Checks {
                changed: false,
                nonunique: None,
            },
        );
        assert!(
            catalog
                .notes
                .iter()
                .all(|note| note.subject != "kernel threads"),
            "{:?}",
            catalog.notes
        );
        assert!(
            catalog
                .skipped
                .iter()
                .all(|gap| gap.subject != "kernel threads"),
            "{:?}",
            catalog.skipped
        );
    }

    /// Capped with zero charged ranges (an unexamined-only snapshot,
    /// an empty snapshot, and an unavailable caller): the old cap-hit
    /// proxy claims proof, but the proof-plan gate must refuse it —
    /// while the unmodified over-cap cell keeps its plan. The computed
    /// zero-proof gate feeds the pass decision with must-not-load checks
    /// (`session: None` panics if called): no session attempt, no
    /// capability consultation, no fallback recorded.
    #[test]
    fn no_proof_gate_refuses_capped_zero_proof_plan() {
        let mut collection = over_cap(&[]);
        let unknown = vec![
            entry(0x3000_0000, b"r--p", 0x9999, "/usr/lib/libunknown.so"),
            entry(0x3000_1000, b"r-xp", 0x9999, "/usr/lib/libunknown.so"),
        ];
        collection.sweep = vec![(30_001, unknown), (30_002, Vec::new()), (30_003, caller())];
        collection.sweep_unavailable = BTreeSet::from([30_003]);
        let bound = bind_collection(&mut collection);
        assert!(
            collection.cap_hit && !collection.sweep.is_empty(),
            "fixture must trip the old cap-hit proxy"
        );
        let gate = sweep_has_proof_plan(&collection, &bound);
        assert!(!gate, "capped-but-zero-proof must hold no proof plan");
        for selection in [
            crate::cli::IdentityBackendSelection::Auto,
            crate::cli::IdentityBackendSelection::Kernel,
        ] {
            let (shared, ptr) =
                super::shared_with(selection, ScriptedIdentityChecks::must_not_load());
            assert!(
                matches!(decide_pass_attempt(&shared, gate), PassAttempt::Userspace),
                "{selection:?} zero-proof must stay userspace"
            );
            let checks = unsafe { &*ptr };
            assert_eq!(
                checks
                    .numbering_calls
                    .load(std::sync::atomic::Ordering::SeqCst),
                0,
                "{selection:?} zero-proof consults no numbering"
            );
            assert_eq!(
                checks.btf_calls.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "{selection:?} zero-proof consults no BTF"
            );
            assert_eq!(
                checks
                    .session_calls
                    .load(std::sync::atomic::Ordering::SeqCst),
                0,
                "{selection:?} zero-proof attempts no session"
            );
            let shared = shared.lock().unwrap();
            assert_eq!(shared.summary().fallback, None);
            assert!(!shared.loaded());
        }
        let mut full = over_cap(&[]);
        let full_bound = bind_collection(&mut full);
        assert!(
            sweep_has_proof_plan(&full, &full_bound),
            "the charged over-cap cell keeps its proof plan"
        );
    }

    #[test]
    fn system_inspect_confirmed_maps_match_identity() {
        // The level is shared by all tests: another one may have set it.
        let _level =
            crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
        let catalog = catalog_of(over_cap(&[]), HashMap::new(), false);
        let matched = catalog
            .processes
            .iter()
            .find(|row| row.pid == 10_001)
            .unwrap();
        assert_eq!(matched.status, MemberStatus::MapsMatched);
        let json = render_json(&catalog);
        let row = json["processes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["pid"] == 10_001)
            .unwrap();
        assert_eq!(row["application_status"], "observed");
        assert_eq!(row["application"]["path"], exe().path.unwrap());
        assert_eq!(row["application"]["start_time"], 19_001);
        assert!(!matched.objects.is_empty());
        assert!(render_text(&catalog).contains("(PID 10001) (maps match)"));

        let refused = catalog_of(
            over_cap(&[]),
            HashMap::from([(
                10_001,
                Confirmation::Lost(AttributionLoss::ExecChanged, "exec changed".into()),
            )]),
            false,
        );
        let row = refused
            .processes
            .iter()
            .find(|row| row.pid == 10_001)
            .unwrap();
        assert!(matches!(row.status, MemberStatus::NotSelected { .. }));
        assert!(
            crate::inspect_identity::application_json(&row.application)["application"]
                .is_null()
        );
    }

    /// Review fix (Important 2): "examined" comes from the deep scan's
    /// own read. The representative's phase-1 snapshot still showed
    /// `libunknown.so`, but its deep scan did not examine it (unloaded
    /// in between): another process mapping it is unexamined, so the
    /// pass is capped, never complete.
    #[test]
    fn a_key_only_the_representatives_sweep_snapshot_showed_stays_unexamined() {
        let other = vec![
            entry(0x5000_0000, b"r--p", 77, "/opt/vendor/libunknown.so"),
            entry(0x5000_1000, b"r-xp", 77, "/opt/vendor/libunknown.so"),
        ];
        let catalog = catalog_of(
            over_cap(&[(20_000, other.clone()), (20_005, other)]),
            HashMap::new(),
            false,
        );
        assert_eq!(catalog.scan_status, "partial");
        assert_eq!((catalog.unexamined, catalog.unexamined_objects), (1, 1));
        assert_eq!(capped_gaps(&catalog).len(), 1, "{:?}", catalog.skipped);
        assert!(!attribution_complete(&catalog));
    }

    /// Review fix (Minor 3): a process past the cap with no maps
    /// snapshot leaves the pass capped even when nothing is unexamined.
    #[test]
    fn an_unavailable_snapshot_alone_keeps_discovery_capped() {
        let mut collection = over_cap(&[]);
        if let Some((_, entries)) = collection.sweep.iter_mut().find(|(pid, _)| *pid == 20_100)
        {
            entries.clear();
        }
        collection.sweep_unavailable.insert(20_100);
        let catalog = catalog_of(collection, HashMap::new(), false);
        assert_eq!(catalog.unexamined, 0);
        assert_eq!(catalog.scan_status, "partial");
        let capped = capped_gaps(&catalog);
        assert_eq!(capped.len(), 1, "{:?}", catalog.skipped);
        assert!(
            capped[0]
                .reason
                .ends_with("; 1 processes past the cap had no maps snapshot"),
            "{}",
            capped[0].reason
        );
        assert!(!attribution_complete(&catalog));
    }
