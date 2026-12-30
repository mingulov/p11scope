
    #[test]
    fn forwarded_interface_getter_verifies_only_the_named_definition_at_its_offset() {
        // Amendment 22:45 2026-11-11: the verified-forward check
        // generalizes past `C_GetFunctionList` to the two 3.x interface
        // getters, which interpose the same way under p11-kit-proxy.
        for name in ["C_GetInterface", "C_GetInterfaceList"] {
            let entry = ScannedEntry {
                name,
                object: ObjectKey {
                    device: Device { major: 8, minor: 1 },
                    inode: 43,
                },
                object_path: "/opt/dep.so".into(),
                file_offset: 0xebe0,
            };
            // Exact definition: genuine interposition.
            assert!(
                forwarded_bootstrap_verified(&entry, &[(name.to_string(), 0xebe0)]),
                "{name} verifies at its own definition"
            );
            // Right name, wrong offset: a stale mapping or hostile craft.
            assert!(
                !forwarded_bootstrap_verified(&entry, &[(name.to_string(), 0x20)]),
                "{name} refuses a wrong offset"
            );
            // Right offset, another getter's name: a decoy export sits there.
            let other = if name == "C_GetInterface" {
                "C_GetInterfaceList"
            } else {
                "C_GetInterface"
            };
            assert!(
                !forwarded_bootstrap_verified(&entry, &[(other.to_string(), 0xebe0)]),
                "{name} refuses another getter's definition"
            );
            // Non-provider target: no standard exports at all.
            assert!(
                !forwarded_bootstrap_verified(&entry, &[]),
                "{name} refuses an export-less target"
            );
        }
    }

    #[test]
    fn bind_verifies_cross_object_interface_getter_forwards() {
        // The REQUIRED companion: bind refuses a cross-object
        // `C_GetInterface`/`C_GetInterfaceList` forward the pinned
        // target's own `.dynsym` does not define at the forwarded
        // offset, and keeps a verified one — exactly like the
        // `C_GetFunctionList` bootstrap. Without this, the layout
        // exemption would trust decoy interface getters.
        const VERIFIED_OFFSET: u64 = 0xebe0;
        const MISDIRECTED_OFFSET: u64 = 0x20;
        let provider = overlay(220);
        let dependency = ObjectKey {
            inode: provider.inode + 1,
            ..provider
        };
        let mut scanned = module(provider);
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_GetInterface",
            object: dependency,
            object_path: PATH.into(),
            file_offset: VERIFIED_OFFSET,
        });
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_GetInterfaceList",
            object: dependency,
            object_path: PATH.into(),
            file_offset: MISDIRECTED_OFFSET,
        });
        let mut pinned = view_pin(&scanned, 1, SHA, 1, false);
        let mut dependency_module = scanned.clone();
        dependency_module.key = dependency;
        let dependency_pins = view_pin(&dependency_module, 2, SHA, 1, false);
        assert!(pinned.absorb(dependency_pins).is_empty());
        own_all_raws(&mut pinned);
        // The pinned target defines the interface getter at the
        // verified offset only; the misdirected offset is unproven.
        let target = pinned
            .id_for_scanned(&dependency_module, dependency, &dependency_module.path)
            .expect("the dependency is pinned");
        pinned.by_id.get_mut(&target).unwrap().exports =
            Arc::from(vec![("C_GetInterface".to_string(), VERIFIED_OFFSET)]);

        let (bound, skipped) = bind_scanned_modules(&[scanned], &mut pinned);

        assert_eq!(bound.len(), 1);
        let entries = &bound[0].scanned.tables[0].entries;
        assert!(
            entries.iter().any(|entry| {
                entry.name == "C_GetInterface" && entry.file_offset == VERIFIED_OFFSET
            }),
            "the verified interface forward binds: {entries:?}"
        );
        assert!(
            !entries
                .iter()
                .any(|entry| entry.name == "C_GetInterfaceList"),
            "the misdirected interface-list forward never binds: {entries:?}"
        );
        assert_eq!(skipped.len(), 1, "exactly the misdirected forward refuses");
        assert_eq!(skipped[0].subject, "C_GetInterfaceList");
        assert!(
            skipped[0].reason.contains("C_GetInterfaceList")
                && skipped[0].reason.contains("not attached"),
            "the refusal names the check and the outcome: {}",
            skipped[0].reason
        );
    }

    #[test]
    fn bind_refuses_run_learned_cross_object_entries_without_export_agreement() {
        // A run-learned table is an uncorroborated heuristic decode:
        // no live return, no manifest and no frame agreement stand
        // behind it yet. A cross-object entry it carries must prove it
        // is a function entry — export agreement or a proven function
        // start — or the bind refuses it. Without this, a provider
        // whose data mimics a table (haskoki's GHC static data) plants
        // uprobes at garbage offsets in whatever file the decode
        // resolved into (there: mid-instruction inside the python
        // executable), and the target dies executing them. The view
        // routes the lost row (the learned view names the learned
        // input; strictness comes from the caller's bool); the engine
        // test pins the wiring.
        const VERIFIED_OFFSET: u64 = 0xebe0;
        const DANGLING_OFFSET: u64 = 0x20;
        let provider = overlay(220);
        let dependency = ObjectKey {
            inode: provider.inode + 1,
            ..provider
        };
        let mut scanned = module(provider);
        scanned.view = crate::discovery::engine::Engine::RUN_LEARNED_VIEW_ID;
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Login",
            object: dependency,
            object_path: PATH.into(),
            file_offset: VERIFIED_OFFSET,
        });
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Sign",
            object: dependency,
            object_path: PATH.into(),
            file_offset: DANGLING_OFFSET,
        });
        let mut pinned = view_pin(&scanned, 1, SHA, 1, false);
        let mut dependency_module = scanned.clone();
        dependency_module.key = dependency;
        let dependency_pins = view_pin(&dependency_module, 2, SHA, 1, false);
        assert!(pinned.absorb(dependency_pins).is_empty());
        own_all_raws_under(
            &mut pinned,
            crate::discovery::engine::Engine::RUN_LEARNED_VIEW_ID,
        );
        // The pinned target defines the login forward at the verified
        // offset only; the sign offset is unproven.
        let target = pinned
            .id_for_scanned(&dependency_module, dependency, &dependency_module.path)
            .expect("the dependency is pinned");
        pinned.by_id.get_mut(&target).unwrap().exports =
            Arc::from(vec![("C_Login".to_string(), VERIFIED_OFFSET)]);
        // The provider proves its same-file entry as a function start,
        // so this twin stays focused on the cross-object rule.
        let provider_id = pinned
            .id_for_scanned(&scanned, provider, &scanned.path)
            .expect("the provider is pinned");
        pinned.by_id.get_mut(&provider_id).unwrap().function_starts = Arc::from(vec![0x1000]);

        let (bound, skipped) = bind_scanned_modules_strict(&[scanned], &mut pinned);

        assert_eq!(bound.len(), 1);
        let entries = &bound[0].scanned.tables[0].entries;
        assert!(
            entries.iter().any(|entry| entry.name == "C_Initialize"),
            "the proven same-file entry binds: {entries:?}"
        );
        assert!(
            entries
                .iter()
                .any(|entry| { entry.name == "C_Login" && entry.file_offset == VERIFIED_OFFSET }),
            "the export-verified run-learned forward binds: {entries:?}"
        );
        assert!(
            !entries.iter().any(|entry| entry.name == "C_Sign"),
            "the unverified run-learned forward never binds: {entries:?}"
        );
        assert_eq!(skipped.len(), 1, "exactly the unverified forward refuses");
        assert_eq!(
            skipped[0].subject,
            crate::render::LEARNED_SKIP_SUBJECT,
            "the lost stream names the learned input"
        );
        assert_eq!(
            skipped[0].reason,
            crate::report_reasons::LEARNED_TABLE_UNBOUND_REASON,
            "the lost stream names the learned outcome"
        );
        let unpinned = &bound[0].scanned.tables[0].unpinned;
        assert_eq!(unpinned.len(), 1, "the table keeps the entry detail");
        assert_eq!(unpinned[0].subject, "C_Sign");
        assert!(
            unpinned[0].reason.contains("not attached"),
            "the entry row names the outcome: {}",
            unpinned[0].reason
        );
    }

    #[test]
    fn bind_refuses_uncorroborated_cross_object_entries_in_ordinary_views() {
        // The same rule outside the run-learned fast path: a
        // transient proving scan carries the same uncorroborated
        // decode under its ordinary view, and binding it wins the
        // same fatal race whenever the candidate lands before the
        // prover exits. Corroboration, never the owning view, draws
        // the line. The view field is inert at this helper level; the
        // engine test pins the wiring.
        const VERIFIED_OFFSET: u64 = 0xebe0;
        const DANGLING_OFFSET: u64 = 0x20;
        let provider = overlay(220);
        let dependency = ObjectKey {
            inode: provider.inode + 1,
            ..provider
        };
        let mut scanned = module(provider);
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Login",
            object: dependency,
            object_path: PATH.into(),
            file_offset: VERIFIED_OFFSET,
        });
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Sign",
            object: dependency,
            object_path: PATH.into(),
            file_offset: DANGLING_OFFSET,
        });
        let mut pinned = view_pin(&scanned, 1, SHA, 1, false);
        let mut dependency_module = scanned.clone();
        dependency_module.key = dependency;
        let dependency_pins = view_pin(&dependency_module, 2, SHA, 1, false);
        assert!(pinned.absorb(dependency_pins).is_empty());
        own_all_raws(&mut pinned);
        let target = pinned
            .id_for_scanned(&dependency_module, dependency, &dependency_module.path)
            .expect("the dependency is pinned");
        pinned.by_id.get_mut(&target).unwrap().exports =
            Arc::from(vec![("C_Login".to_string(), VERIFIED_OFFSET)]);
        // The provider proves its same-file entry as a function start,
        // so this twin stays focused on the cross-object rule.
        let provider_id = pinned
            .id_for_scanned(&scanned, provider, &scanned.path)
            .expect("the provider is pinned");
        pinned.by_id.get_mut(&provider_id).unwrap().function_starts = Arc::from(vec![0x1000]);

        let (bound, skipped) = bind_scanned_modules_strict(&[scanned], &mut pinned);

        assert_eq!(bound.len(), 1);
        let entries = &bound[0].scanned.tables[0].entries;
        assert!(
            entries
                .iter()
                .any(|entry| { entry.name == "C_Login" && entry.file_offset == VERIFIED_OFFSET }),
            "the export-verified forward binds in an ordinary view: {entries:?}"
        );
        assert!(
            !entries.iter().any(|entry| entry.name == "C_Sign"),
            "the unverified forward never binds in an ordinary view: {entries:?}"
        );
        assert_eq!(skipped.len(), 1, "exactly the unverified forward refuses");
        assert_eq!(skipped[0].subject, "C_Sign");
        assert!(
            skipped[0].reason.contains("not attached"),
            "the refusal names the outcome: {}",
            skipped[0].reason
        );
    }

    #[test]
    fn bind_keeps_cross_object_entries_of_corroborated_tables() {
        // The twin guard: a table a live provider return produced
        // (or a manifest structurally agreed with) vouches for its
        // slots, so its cross-object entries keep the documented
        // behavior and bind without export proof — forwarding
        // providers reach their dependencies that way. Only
        // uncorroborated heuristic decodes refuse.
        const VERIFIED_OFFSET: u64 = 0xebe0;
        const DANGLING_OFFSET: u64 = 0x20;
        let provider = overlay(220);
        let dependency = ObjectKey {
            inode: provider.inode + 1,
            ..provider
        };
        let mut scanned = module(provider);
        scanned.tables[0].live_return = true;
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Login",
            object: dependency,
            object_path: PATH.into(),
            file_offset: VERIFIED_OFFSET,
        });
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Sign",
            object: dependency,
            object_path: PATH.into(),
            file_offset: DANGLING_OFFSET,
        });
        let mut pinned = view_pin(&scanned, 1, SHA, 1, false);
        let mut dependency_module = scanned.clone();
        dependency_module.key = dependency;
        let dependency_pins = view_pin(&dependency_module, 2, SHA, 1, false);
        assert!(pinned.absorb(dependency_pins).is_empty());
        own_all_raws(&mut pinned);
        let target = pinned
            .id_for_scanned(&dependency_module, dependency, &dependency_module.path)
            .expect("the dependency is pinned");
        pinned.by_id.get_mut(&target).unwrap().exports =
            Arc::from(vec![("C_Login".to_string(), VERIFIED_OFFSET)]);

        let (bound, skipped) = bind_scanned_modules_strict(&[scanned], &mut pinned);

        assert_eq!(bound.len(), 1);
        let entries = &bound[0].scanned.tables[0].entries;
        assert!(
            entries.iter().any(|entry| entry.name == "C_Sign"),
            "the corroborated forward binds without export proof: {entries:?}"
        );
        assert!(
            skipped.is_empty(),
            "no refusal for a corroborated table: {skipped:?}"
        );
    }

    #[test]
    fn bind_without_strict_scope_keeps_uncorroborated_cross_object_entries() {
        // The twin guard for the documented default bind helper (kept
        // for the semantics snapshot, which attaches nothing): a
        // non-getter cross-object entry binds without proof there
        // (only the bootstrap getters refuse unverified forwards).
        // Every engine candidate bind uses the strict variant above;
        // the strict rule must not leak into this default helper.
        const VERIFIED_OFFSET: u64 = 0xebe0;
        const DANGLING_OFFSET: u64 = 0x20;
        let provider = overlay(220);
        let dependency = ObjectKey {
            inode: provider.inode + 1,
            ..provider
        };
        let mut scanned = module(provider);
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Login",
            object: dependency,
            object_path: PATH.into(),
            file_offset: VERIFIED_OFFSET,
        });
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Sign",
            object: dependency,
            object_path: PATH.into(),
            file_offset: DANGLING_OFFSET,
        });
        let mut pinned = view_pin(&scanned, 1, SHA, 1, false);
        let mut dependency_module = scanned.clone();
        dependency_module.key = dependency;
        let dependency_pins = view_pin(&dependency_module, 2, SHA, 1, false);
        assert!(pinned.absorb(dependency_pins).is_empty());
        own_all_raws(&mut pinned);
        let target = pinned
            .id_for_scanned(&dependency_module, dependency, &dependency_module.path)
            .expect("the dependency is pinned");
        pinned.by_id.get_mut(&target).unwrap().exports =
            Arc::from(vec![("C_Login".to_string(), VERIFIED_OFFSET)]);

        let (bound, skipped) = bind_scanned_modules(&[scanned], &mut pinned);

        assert_eq!(bound.len(), 1);
        let entries = &bound[0].scanned.tables[0].entries;
        assert!(
            entries.iter().any(|entry| entry.name == "C_Sign"),
            "the unverified non-getter forward still binds by default: {entries:?}"
        );
        assert!(skipped.is_empty(), "no refusal by default: {skipped:?}");
    }

    #[test]
    fn bind_refuses_uncorroborated_same_file_entries_without_function_proof() {
        // F1: a same-file heuristic entry is as unproven as a cross-object
        // one — garbage "pointers" landing inside the provider's own file
        // still plant uprobes at unproven offsets. Strict bind must refuse
        // same-file uncorroborated entries without a function-entry proof
        // (export agreement or a proven function start), not bind them.
        const DANGLING_OFFSET: u64 = 0x20;
        let provider = overlay(220);
        let mut scanned = module(provider);
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Sign",
            object: provider,
            object_path: PATH.into(),
            file_offset: DANGLING_OFFSET,
        });
        let mut pinned = view_pin(&scanned, 1, SHA, 1, false);
        own_all_raws(&mut pinned);

        let (bound, skipped) = bind_scanned_modules_strict(&[scanned], &mut pinned);

        assert_eq!(bound.len(), 1);
        let entries = &bound[0].scanned.tables[0].entries;
        assert!(
            entries.is_empty(),
            "unproven same-file entries never bind: {entries:?}"
        );
        assert_eq!(skipped.len(), 2, "both unproven same-file entries refuse");
        for skip in &skipped {
            assert!(
                skip.reason.contains("not attached"),
                "the refusal names the outcome: {}",
                skip.reason
            );
        }
    }

    #[test]
    fn bind_keeps_uncorroborated_same_file_entries_with_function_start_proof() {
        // The positive twin: a same-file uncorroborated entry whose
        // offset is a proven function start (an `STT_FUNC` definition
        // or `.eh_frame_hdr` FDE start — the NSS/Rust internal-slot
        // shape, where no standard-name export matches) binds. Only
        // unproven offsets refuse.
        const PROVEN_OFFSET: u64 = 0x1000;
        const DANGLING_OFFSET: u64 = 0x20;
        let provider = overlay(220);
        let mut scanned = module(provider);
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Sign",
            object: provider,
            object_path: PATH.into(),
            file_offset: DANGLING_OFFSET,
        });
        let mut pinned = view_pin(&scanned, 1, SHA, 1, false);
        own_all_raws(&mut pinned);
        let provider_id = pinned
            .id_for_scanned(&scanned, provider, &scanned.path)
            .expect("the provider is pinned");
        pinned.by_id.get_mut(&provider_id).unwrap().function_starts =
            Arc::from(vec![PROVEN_OFFSET]);

        let (bound, skipped) = bind_scanned_modules_strict(&[scanned], &mut pinned);

        assert_eq!(bound.len(), 1);
        let entries = &bound[0].scanned.tables[0].entries;
        assert!(
            entries.iter().any(|entry| entry.name == "C_Initialize"),
            "the proven same-file entry binds: {entries:?}"
        );
        assert!(
            !entries.iter().any(|entry| entry.name == "C_Sign"),
            "the unproven same-file entry never binds: {entries:?}"
        );
        assert_eq!(skipped.len(), 1, "exactly the unproven entry refuses");
        assert_eq!(skipped[0].subject, "C_Sign");
    }

    #[test]
    fn bind_keeps_uncorroborated_cross_object_entries_with_function_start_proof() {
        // The cross-object positive twin: an uncorroborated entry whose
        // offset is a proven function start in its target — but whose
        // provisional name matches no export there (an internal-slot
        // forward) — binds. Target safety needs a proven function
        // entry, not a name match; the name stays provisional.
        const PROVEN_OFFSET: u64 = 0xebe0;
        const DANGLING_OFFSET: u64 = 0x20;
        let provider = overlay(220);
        let dependency = ObjectKey {
            inode: provider.inode + 1,
            ..provider
        };
        let mut scanned = module(provider);
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Login",
            object: dependency,
            object_path: PATH.into(),
            file_offset: PROVEN_OFFSET,
        });
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Sign",
            object: dependency,
            object_path: PATH.into(),
            file_offset: DANGLING_OFFSET,
        });
        let mut pinned = view_pin(&scanned, 1, SHA, 1, false);
        let mut dependency_module = scanned.clone();
        dependency_module.key = dependency;
        let dependency_pins = view_pin(&dependency_module, 2, SHA, 1, false);
        assert!(pinned.absorb(dependency_pins).is_empty());
        own_all_raws(&mut pinned);
        // No export matches either name; only the login offset is a
        // proven function start.
        let target = pinned
            .id_for_scanned(&dependency_module, dependency, &dependency_module.path)
            .expect("the dependency is pinned");
        pinned.by_id.get_mut(&target).unwrap().function_starts = Arc::from(vec![PROVEN_OFFSET]);
        let provider_id = pinned
            .id_for_scanned(&scanned, provider, &scanned.path)
            .expect("the provider is pinned");
        pinned.by_id.get_mut(&provider_id).unwrap().function_starts = Arc::from(vec![0x1000]);

        let (bound, skipped) = bind_scanned_modules_strict(&[scanned], &mut pinned);

        assert_eq!(bound.len(), 1);
        let entries = &bound[0].scanned.tables[0].entries;
        assert!(
            entries
                .iter()
                .any(|entry| { entry.name == "C_Login" && entry.file_offset == PROVEN_OFFSET }),
            "the function-proven forward binds without export agreement: {entries:?}"
        );
        assert!(
            !entries.iter().any(|entry| entry.name == "C_Sign"),
            "the unproven forward never binds: {entries:?}"
        );
        assert_eq!(skipped.len(), 1, "exactly the unproven forward refuses");
        assert_eq!(skipped[0].subject, "C_Sign");
    }

    #[test]
    fn a_guessed_entry_in_a_program_needs_an_export_of_its_name() {
        // A table that only looks like one can hold a number that is a
        // function of the main program. A function start alone is enough in
        // a library; in a program the name must match too.
        const OFFSET: u64 = 0xebe0;
        let provider = overlay(220);
        let dependency = ObjectKey {
            inode: provider.inode + 1,
            ..provider
        };
        let mut scanned = module(provider);
        scanned.tables[0].entries = vec![ScannedEntry {
            name: "C_Login",
            object: dependency,
            object_path: PATH.into(),
            file_offset: OFFSET,
        }];
        let bound_as = |scanned: &ScannedModule, file: &std::path::Path, export: &str| {
            let mut pinned = view_pin(scanned, 1, SHA, 1, false);
            let mut dependency_module = scanned.clone();
            dependency_module.key = dependency;
            assert!(
                pinned
                    .absorb(view_pin(&dependency_module, 2, SHA, 1, false))
                    .is_empty()
            );
            own_all_raws(&mut pinned);
            let holder = if scanned.tables[0].entries[0].object == dependency {
                &dependency_module
            } else {
                scanned
            };
            let target = pinned
                .id_for_scanned(holder, holder.key, &holder.path)
                .expect("the entry's file is pinned");
            let entry = pinned.by_id.get_mut(&target).unwrap();
            entry.file = TableHandle::for_test(Arc::new(std::fs::File::open(file).unwrap()));
            entry.function_starts = Arc::from(vec![OFFSET]);
            entry.exports = Arc::from(vec![(export.to_string(), OFFSET)]);
            let (bound, _) = bind_scanned_modules_strict(std::slice::from_ref(scanned), &mut pinned);
            bound[0].scanned.tables[0].entries.len()
        };
        let binds = |file: &std::path::Path, export: &str| bound_as(&scanned, file, export);
        let program = std::env::current_exe().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let library = dir.path().join("lib.so");
        let built = std::process::Command::new("cc")
            .args(["-shared", "-nostdlib", "-xc", "/dev/null", "-o"])
            .arg(&library)
            .status()
            .unwrap();
        assert!(built.success());
        assert_eq!(binds(&library, "C_Logout"), 1);
        // glibc's libc.so.6 and libcap.so.2 can also be started like programs
        // and name a loader for that. They are still libraries.
        let source = dir.path().join("startable.c");
        std::fs::write(
            &source,
            "const char loader[] __attribute__((section(\".interp\"))) = \"/lib64/ld-linux-x86-64.so.2\";",
        )
        .unwrap();
        let startable = dir.path().join("libstartable.so.1");
        let built = std::process::Command::new("cc")
            .args(["-shared", "-nostdlib", "-Wl,-soname,libstartable.so.1", "-o"])
            .arg(&startable)
            .arg(&source)
            .status()
            .unwrap();
        assert!(built.success());
        let file = std::fs::File::open(&startable).unwrap();
        let size = file.metadata().unwrap().len();
        let (loader, _) = scopekit_elf::read_bounded_interpreter(&file, size).unwrap();
        assert!(loader.is_some(), "the library names a loader");
        assert_eq!(binds(&startable, "C_Logout"), 1);
        assert_eq!(binds(&program, "C_Logout"), 0);
        assert_eq!(binds(&program, "C_Login"), 1);
        // A program that hands out its own table through a getter need not
        // export its functions: the getter's return proves the table.
        let mut returned = scanned.clone();
        returned.tables[0].live_return = true;
        assert_eq!(bound_as(&returned, &program, "C_Logout"), 1);
        // Nor need one with the provider linked into it: the table and its
        // functions are then in the same file.
        let mut linked = scanned.clone();
        linked.tables[0].entries[0].object = provider;
        assert_eq!(bound_as(&linked, &program, "C_Logout"), 1);
    }

    #[test]
    fn bind_carries_proven_offsets_through_retention_and_refuses_never_proven() {
        // Retention re-binds retained modules through the strict path: an
        // offset the pin set proved when first bound carries that proof
        // without re-proof (no re-verification against possibly
        // disproved current evidence, no drop), while an offset that was
        // never proven is refused with the named counted gap and the
        // rest of the capture keeps its data (partial, never stop).
        const PROVEN_OFFSET: u64 = 0xebe0;
        const DANGLING_OFFSET: u64 = 0x20;
        let provider = overlay(220);
        let dependency = ObjectKey {
            inode: provider.inode + 1,
            ..provider
        };
        let mut scanned = module(provider);
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Login",
            object: dependency,
            object_path: PATH.into(),
            file_offset: PROVEN_OFFSET,
        });
        let mut pinned = view_pin(&scanned, 1, SHA, 1, false);
        let mut dependency_module = scanned.clone();
        dependency_module.key = dependency;
        let dependency_pins = view_pin(&dependency_module, 2, SHA, 1, false);
        assert!(pinned.absorb(dependency_pins).is_empty());
        own_all_raws(&mut pinned);
        let target = pinned
            .id_for_scanned(&dependency_module, dependency, &dependency_module.path)
            .expect("the dependency is pinned");
        pinned.by_id.get_mut(&target).unwrap().function_starts = Arc::from(vec![PROVEN_OFFSET]);
        let provider_id = pinned
            .id_for_scanned(&scanned, provider, &scanned.path)
            .expect("the provider is pinned");
        pinned.by_id.get_mut(&provider_id).unwrap().function_starts = Arc::from(vec![0x1000]);

        // First bind proves both entries (no export matches either
        // name; the starts carry the proof).
        let (bound, skipped) = bind_scanned_modules_strict(&[scanned], &mut pinned);
        assert_eq!(bound.len(), 1);
        assert!(
            skipped.is_empty(),
            "the first bind proves every entry: {skipped:?}"
        );

        // Retention against disproved current evidence (the E07 splice
        // effect at bind level): the pins can no longer prove the
        // retained offsets, so a re-proof would refuse them. The pin
        // set travels through the retention clone first, proving the
        // carried proof moves with the pins.
        pinned.by_id.get_mut(&target).unwrap().function_starts = Arc::from(vec![]);
        pinned.by_id.get_mut(&target).unwrap().exports = Arc::from(vec![]);
        pinned.by_id.get_mut(&provider_id).unwrap().function_starts = Arc::from(vec![]);
        let mut retained = pinned.clone();
        // A fresh never-proven entry joins the retained module at the
        // retention re-bind (the merge appends a table; bind-level the
        // entry is the same input).
        let mut rebound = bound[0].scanned.clone();
        rebound.tables[0].entries.push(ScannedEntry {
            name: "C_Sign",
            object: dependency,
            object_path: PATH.into(),
            file_offset: DANGLING_OFFSET,
        });

        let (rebound, skipped) = bind_scanned_modules_strict(&[rebound], &mut retained);

        assert_eq!(
            rebound.len(),
            1,
            "the capture continues: partial, never stop"
        );
        let entries = &rebound[0].scanned.tables[0].entries;
        assert!(
            entries.iter().any(|entry| entry.name == "C_Initialize"),
            "the carried same-file entry keeps its data: {entries:?}"
        );
        assert!(
            entries
                .iter()
                .any(|entry| { entry.name == "C_Login" && entry.file_offset == PROVEN_OFFSET }),
            "the carried cross-object entry binds without re-proof: {entries:?}"
        );
        assert!(
            !entries.iter().any(|entry| entry.name == "C_Sign"),
            "the never-proven entry never binds: {entries:?}"
        );
        assert_eq!(skipped.len(), 1, "exactly the never-proven entry refuses");
        assert_eq!(skipped[0].subject, "C_Sign");
        assert!(
            skipped[0].reason.contains("not a proven function entry")
                && skipped[0].reason.contains("not attached"),
            "the refusal is the named counted gap: {}",
            skipped[0].reason
        );
    }

    #[test]
    fn bind_refuses_learned_entries_outside_executable_segments() {
        // Attach authority requires PF_X: proving a pin keeps only
        // executable offsets in its proof lists (exports and function
        // starts), so a learned entry at a data-segment offset can
        // never prove — not even when its name matches a data-segment
        // export — and the strict bind refuses it with the named gap.
        // Without this, a decode resolving into non-executable bytes
        // plants a uprobe there. The .text sibling binds in the same
        // candidate, proving the harness (not a broken pin) refuses.
        const TEXT_OFFSET: u64 = 0x1000;
        const DATA_OFFSET: u64 = 0x20;
        let provider = overlay(220);
        let scanned = module(provider);
        let dir = tempfile::tempdir().unwrap();
        let backing = dir.path().join("libdataentry.so");
        std::fs::write(&backing, "p11scope-fixture:data-entry-bytes").unwrap();
        let file = std::fs::File::open(&backing).unwrap();
        let metadata = file.metadata().unwrap();
        let inspected = InspectedObject {
            identity: ObjectIdentity {
                kind: IdentityKind::Sha256,
                value: Some("ab".repeat(32)),
                sha256: Some("ab".repeat(32)),
                reusable: true,
                note: None,
            },
            executable_ranges: vec![(0x1000, 0x2000)],
            abi: ElfAbi::Lp64,
            exports: vec![
                ("C_Initialize".to_string(), TEXT_OFFSET),
                ("C_Login".to_string(), DATA_OFFSET),
            ],
            definition_exports: vec![
                ("C_Initialize".to_string(), TEXT_OFFSET),
                ("C_Login".to_string(), DATA_OFFSET),
            ],
            getter_present: false,
            witness_fault: false,
            function_starts: vec![DATA_OFFSET, TEXT_OFFSET],
        };
        let raw = RawObjectInstance::scanned(&scanned, provider, &scanned.path).unwrap();
        let mapping = MappingFileKey {
            mount_id: 1,
            device_major: u64::from(libc::major(metadata.dev())),
            device_minor: u64::from(libc::minor(metadata.dev())),
            inode: metadata.ino(),
        };
        let pin = pin_of(&file).unwrap();
        let proved = ProvedEntry::prove(
            file,
            pin,
            scanned.path.clone(),
            &inspected,
            raw,
            mapping,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            proved.meta.exports.as_ref(),
            &[("C_Initialize".to_string(), TEXT_OFFSET)],
            "the pin keeps only executable exports: {:?}",
            proved.meta.exports
        );
        assert_eq!(
            proved.meta.function_starts.as_ref(),
            &[TEXT_OFFSET],
            "the pin keeps only executable function starts: {:?}",
            proved.meta.function_starts
        );
        let entry = file_proved_pin(proved, &mut Filing::Untracked).unwrap();
        let mut pins = PinnedObjects::empty();
        let mut filing_skipped = Vec::new();
        let id = pins
            .insert_entry(entry, &mut filing_skipped)
            .expect("the proved entry files");
        own_all_raws(&mut pins);
        assert!(filing_skipped.is_empty(), "{filing_skipped:?}");
        assert_eq!(
            pins.id_for_scanned(&scanned, provider, &scanned.path),
            Some(id),
            "the filed pin routes the module"
        );
        let mut strict_scanned = scanned.clone();
        strict_scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Login",
            object: provider,
            object_path: PATH.into(),
            file_offset: DATA_OFFSET,
        });
        let (bound, skipped) = bind_scanned_modules_strict(&[strict_scanned], &mut pins);
        assert_eq!(bound.len(), 1);
        let entries = &bound[0].scanned.tables[0].entries;
        assert!(
            entries.iter().any(|entry| entry.name == "C_Initialize"),
            "the proven .text entry binds: {entries:?}"
        );
        assert!(
            !entries.iter().any(|entry| entry.name == "C_Login"),
            "the data-offset entry never binds despite its name match: {entries:?}"
        );
        assert_eq!(skipped.len(), 1, "exactly the data-offset entry refuses");
        assert_eq!(skipped[0].subject, "C_Login");
        assert!(
            skipped[0].reason.contains("not a proven function entry")
                && skipped[0].reason.contains("not attached"),
            "the refusal is the named counted gap: {}",
            skipped[0].reason
        );
    }

    #[test]
    fn carried_proofs_follow_replace_absorb_remove() {
        // Carried proofs are keyed by capture-local ID lineage (the
        // strict bind above is their only producer): replacing a view's
        // pins scrubs the replaced IDs' pairs (the rescan may name
        // different files — fail closed, re-prove), absorbed incoming
        // proofs never transfer (the overlay heuristic can join
        // different files under one ID), and retiring a view scrubs
        // its unowned IDs' pairs. Survivors keep theirs throughout.
        let k1 = overlay(1);
        let k2 = overlay(2);
        let m1 = module(k1);
        let m2 = module(k2);
        let mut pins = image_pins(&[(k1, "aa", 1)]);
        own_all_raws(&mut pins);
        reconcile_scanned_modules(std::slice::from_ref(&m1), &mut pins);
        let mut second = image_pins(&[(k2, "bb", 2)]);
        own_all_raws(&mut second);
        reconcile_scanned_modules(std::slice::from_ref(&m2), &mut second);
        assert!(pins.absorb(second).is_empty());
        let id1 = pins
            .id_for_scanned(&m1, k1, &m1.path)
            .expect("view 1 resolves");
        let id2 = pins
            .id_for_scanned(&m2, k2, &m2.path)
            .expect("view 2 resolves");
        pins.proven_targets.insert((id1, 0x100));
        pins.proven_targets.insert((id2, 0x200));

        pins.replace_view_pins_proven(
            m1.view,
            PinnedObjects::empty(),
            &[],
            RetirementProof::IdentityChanged,
        );
        assert!(
            !pins.by_id.contains_key(&id1),
            "the replaced view loses its pin"
        );
        assert!(
            pins.proven_targets.iter().all(|(id, _)| *id != id1),
            "the replaced ID's proof scrubs with it: {:?}",
            pins.proven_targets
        );
        assert!(
            pins.proven_targets.contains(&(id2, 0x200)),
            "the survivor keeps its proof: {:?}",
            pins.proven_targets
        );

        let k3 = overlay(3);
        let mut incoming = image_pins(&[(k3, "cc", 3)]);
        own_all_raws(&mut incoming);
        let incoming_id = incoming
            .id_for_scanned(&module(k3), k3, PATH)
            .expect("the incoming pin resolves");
        incoming.proven_targets.insert((incoming_id, 0x300));
        assert!(pins.absorb(incoming).is_empty());
        assert!(
            pins.proven_targets.iter().all(|(_, off)| *off != 0x300),
            "an absorbed incoming proof never transfers: {:?}",
            pins.proven_targets
        );
        assert!(
            pins.proven_targets.contains(&(id2, 0x200)),
            "the absorb keeps this set's own proofs: {:?}",
            pins.proven_targets
        );

        pins.retire_view_only_if_proven_gone(m2.view, RetirementProof::Exited);
        assert!(
            !pins.by_id.contains_key(&id2),
            "the retired view loses its pin"
        );
        assert!(
            pins.proven_targets.is_empty(),
            "the retired ID's proof scrubs with it: {:?}",
            pins.proven_targets
        );
    }

    #[test]
    fn carried_proofs_survive_an_excepted_keep() {
        // The except path scrubs only its dropped set: a kept id's pin
        // stays resolvable and its proof survives the call, while the
        // view's own claims still drop. (Over-scrubbing the keep would
        // only force fail-closed re-proof, but the scrub set must stay
        // exactly the removed set.)
        let k1 = overlay(1);
        let k2 = overlay(2);
        let m1 = module(k1);
        let m2 = module(k2);
        let mut pins = image_pins(&[(k1, "aa", 1)]);
        reconcile_scanned_modules(std::slice::from_ref(&m1), &mut pins);
        let mut second = image_pins(&[(k2, "bb", 2)]);
        reconcile_scanned_modules(std::slice::from_ref(&m2), &mut second);
        assert!(pins.absorb(second).is_empty());
        own_all_raws(&mut pins);
        let id1 = pins
            .id_for_scanned(&m1, k1, &m1.path)
            .expect("view 1 resolves");
        let id2 = pins
            .id_for_scanned(&m2, k2, &m2.path)
            .expect("view 2 resolves");
        pins.proven_targets.insert((id1, 0x100));
        pins.proven_targets.insert((id2, 0x200));
        assert!(
            pins.view_claims(m1.view).is_some(),
            "the fixture files claims under view 1"
        );

        let removed = pins.retire_view_except_proven(
            m1.view,
            RetirementProof::Exited,
            &BTreeSet::from([id1]),
        );
        assert!(
            removed.is_some(),
            "the except call retires view 1 (not the empty early return)"
        );
        assert!(
            pins.view_claims(m1.view).is_none(),
            "the retired view files no claims"
        );
        assert!(
            pins.by_id.contains_key(&id1),
            "the kept pin stays resolvable"
        );
        assert!(
            pins.proven_targets.contains(&(id1, 0x100)),
            "the kept ID's proof survives the except call: {:?}",
            pins.proven_targets
        );
        assert!(
            pins.proven_targets.contains(&(id2, 0x200)),
            "the untouched pin's proof survives: {:?}",
            pins.proven_targets
        );
    }
