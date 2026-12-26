
    #[test]
    fn fully_scanned_empty_machine_stays_complete_without_sudo_hint() {
        let collection = Collection {
            enumerated: vec![7],
            selected: vec![7],
            cap: MAX_SCAN_PIDS,
            cap_hit: false,
            members: vec![scanned(7, 0, Vec::new(), PinnedObjects::empty())],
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
        assert!(catalog.objects.is_empty(), "no provider was mapped");
        assert_eq!(catalog.scan_status, "complete");
        assert!(catalog.skipped.is_empty(), "{:?}", catalog.skipped);
        let explanation = catalog
            .explanation
            .as_deref()
            .expect("the empty catalog explains itself");
        assert!(
            !explanation.contains("sudo"),
            "full coverage needs no sudo hint: {explanation}"
        );
    }
