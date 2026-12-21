
    #[test]
    fn corroboration_must_be_unique_direct_code_in_the_top_level_function() {
        let mut total = 0;
        for chunk in split_sources::module_chunks(&JOURNAL_MODULE_FILES) {
            let count = chunk.text.matches(CORROBORATION).count();
            let expected = usize::from(chunk.file == CORROBORATION_HOME);
            assert_eq!(count, expected, "{} holds the guard shape", chunk.file);
            total += count;
        }
        assert_eq!(total, 1);
        let source = ingest();
        for (case, changed) in [
            (
                "duplicate guards",
                source.replace(GUARDS, &format!("{GUARDS}\n{GUARDS}")),
            ),
            (
                "nested guards",
                source.replace(GUARDS, &format!("    if false {{\n{GUARDS}\n    }}")),
            ),
            ("wrapped home", format!("fn wrapper() {{\n{source}\n}}")),
            (
                "commented guards",
                source.replace(GUARDS, &format!("/*\n{GUARDS}\n*/")),
            ),
        ] {
            assert!(
                uses_private_record_fields(CORROBORATION_HOME, &changed, NO_FACADE),
                "{case}"
            );
        }
    }

    #[test]
    fn borrowed_parameters_must_be_unique_direct_code_in_the_registry_impl() {
        let source = input();
        for changed in [
            source.replace("impl CallerRegistry {", "impl Renderer {"),
            format!("mod renderer {{\n{source}\n}}"),
            format!("/* {source} */"),
            format!("const HIDDEN: &str = r###\"{source}\"###;"),
            source.replace(
                "model: &crate::semantics_objects::ObjectSemantics,",
                "callback: fn(model: &crate::semantics_objects::ObjectSemantics,),",
            ),
            format!("{source}\nfn  deliver_joint_seal () {{}}"),
        ] {
            assert!(model_marker(INPUT, &changed).is_some());
        }
    }

    #[test]
    fn algorithm_failure_borrow_requires_the_real_test_only_helper() {
        const NAME: &str = "deliver_joint_algorithm_failure_for_test";
        const HEADER: &str =
            "#[cfg(test)]\n    pub(crate) fn deliver_joint_algorithm_failure_for_test(";
        let source = input();
        assert_eq!(source.matches(HEADER).count(), 1);
        assert_eq!(model_marker(INPUT, &source), None);

        for changed in [
            source.replace(HEADER, "pub(crate) fn deliver_joint_algorithm_failure_for_test("),
            source.replace("#[cfg(test)]\n    pub(crate) fn deliver_joint_algorithm", "#[cfg(not(test))]\n    pub(crate) fn deliver_joint_algorithm"),
            source.replace(HEADER, "/* #[cfg(test)] */\n    pub(crate) fn deliver_joint_algorithm_failure_for_test("),
            source.replace(HEADER, "#[doc = \"#[cfg(test)]\"]\n    pub(crate) fn deliver_joint_algorithm_failure_for_test("),
            source.replace(NAME, "other_algorithm_failure"),
            source.replace("impl CallerRegistry {", "impl Renderer {"),
            format!("{source}\nimpl CallerRegistry {{\n    #[cfg(test)]\n    fn {NAME}() {{}}\n}}"),
        ] {
            assert!(model_marker(INPUT, &changed).is_some());
        }

        let (signature, body) = function(&source, NAME, Some("impl CallerRegistry {")).unwrap();
        for parameter in [
            "model: crate::semantics_objects::ObjectSemantics,",
            "model: &mut crate::semantics_objects::ObjectSemantics,",
            "callback: fn(model: &crate::semantics_objects::ObjectSemantics,),",
        ] {
            let mut changed = source.clone();
            changed.replace_range(
                signature.clone(),
                &source[signature.clone()].replace(MODEL_PARAMETER, parameter),
            );
            assert!(model_marker(INPUT, &changed).is_some());
        }
        for declaration in [
            "let _owned = crate::semantics_objects::ObjectSemantics::new();",
            "let _owned: crate::semantics_objects::ObjectSemantics;",
        ] {
            let mut changed = source.clone();
            changed.insert_str(body.start, declaration);
            assert!(model_marker(INPUT, &changed).is_some());
        }
        let mut changed = source.clone();
        changed.replace_range(
            signature.end + 1..body.start - 1,
            " -> &crate::semantics_objects::ObjectSemantics ",
        );
        assert!(model_marker(INPUT, &changed).is_some());
    }

    #[test]
    fn test_only_helper_cannot_be_input_to_an_attribute_stripping_macro() {
        let source = input();
        let header = "#[cfg(test)]\n    pub(crate) fn deliver_joint_algorithm_failure_for_test(";
        let begin = source.find(header).unwrap();
        let (_, body) = function(
            &source,
            "deliver_joint_algorithm_failure_for_test",
            Some("impl CallerRegistry {"),
        )
        .unwrap();
        let item = &source[begin..body.end + 1];
        let rejected: Vec<_> = [('(', ')'), ('[', ']')]
            .into_iter()
            .map(|(open, close)| {
                let mut changed = source.clone();
                changed.replace_range(
                    begin..body.end + 1,
                    &format!("strip_test_gate!{open}\n    {item}\n    {close};"),
                );
                model_marker(INPUT, &changed).is_some()
            })
            .collect();
        assert_eq!(rejected, [true, true]);
    }

    #[test]
    fn algorithm_seal_borrow_requires_the_real_test_only_helper() {
        const NAME: &str = "deliver_joint_algorithm_seal_for_test";
        const HEADER: &str =
            "#[cfg(test)]\n    pub(crate) fn deliver_joint_algorithm_seal_for_test(";
        let source = input();
        assert_eq!(source.matches(HEADER).count(), 1);
        assert_eq!(model_marker(INPUT, &source), None);

        for changed in [
            source.replace(HEADER, "pub(crate) fn deliver_joint_algorithm_seal_for_test("),
            source.replace(HEADER, "#[cfg(not(test))]\n    pub(crate) fn deliver_joint_algorithm_seal_for_test("),
            source.replace(HEADER, "/* #[cfg(test)] */\n    pub(crate) fn deliver_joint_algorithm_seal_for_test("),
            source.replace(HEADER, "#[doc = \"#[cfg(test)]\"]\n    pub(crate) fn deliver_joint_algorithm_seal_for_test("),
            source.replace(NAME, "other_algorithm_seal"),
            source.replace("impl CallerRegistry {", "impl Renderer {"),
            format!("{source}\nimpl CallerRegistry {{\n    #[cfg(test)]\n    fn {NAME}() {{}}\n}}"),
        ] {
            assert!(model_marker(INPUT, &changed).is_some());
        }

        let (signature, body) = function(&source, NAME, Some("impl CallerRegistry {")).unwrap();
        for parameter in [
            "model: crate::semantics_objects::ObjectSemantics,",
            "model: &mut crate::semantics_objects::ObjectSemantics,",
            "callback: fn(model: &crate::semantics_objects::ObjectSemantics,),",
        ] {
            let mut changed = source.clone();
            changed.replace_range(
                signature.clone(),
                &source[signature.clone()].replace(MODEL_PARAMETER, parameter),
            );
            assert!(model_marker(INPUT, &changed).is_some());
        }
        for declaration in [
            "let _owned = crate::semantics_objects::ObjectSemantics::new();",
            "let _owned: crate::semantics_objects::ObjectSemantics;",
        ] {
            let mut changed = source.clone();
            changed.insert_str(body.start, declaration);
            assert!(model_marker(INPUT, &changed).is_some());
        }
        let mut changed = source.clone();
        changed.replace_range(
            signature.end + 1..body.start - 1,
            " -> &crate::semantics_objects::ObjectSemantics ",
        );
        assert!(model_marker(INPUT, &changed).is_some());
    }

    #[test]
    fn algorithm_seal_helper_cannot_be_input_to_an_attribute_stripping_macro() {
        let source = input();
        let header = "#[cfg(test)]\n    pub(crate) fn deliver_joint_algorithm_seal_for_test(";
        let begin = source.find(header).unwrap();
        let (_, body) = function(
            &source,
            "deliver_joint_algorithm_seal_for_test",
            Some("impl CallerRegistry {"),
        )
        .unwrap();
        let item = &source[begin..body.end + 1];
        let rejected: Vec<_> = [('(', ')'), ('[', ']'), ('{', '}')]
            .into_iter()
            .map(|(open, close)| {
                let mut changed = source.clone();
                changed.replace_range(
                    begin..body.end + 1,
                    &format!("strip_test_gate!{open}\n    {item}\n    {close};"),
                );
                model_marker(INPUT, &changed).is_some()
            })
            .collect();
        assert_eq!(rejected, [true, true, true]);
    }

    #[test]
    fn counts_and_same_consumer_drain_keep_their_existing_exemptions() {
        for source in [
            "let rounds = outcome.continuity_rounds;",
            "if engine.continuity_deferred {}",
            "let cuts = report.continuity_cuts;",
            "let events = poll_records_to_position();",
        ] {
            assert!(!uses_private_record_fields(
                "src/render.rs",
                source,
                NO_FACADE
            ));
        }
        assert_eq!(model_marker(INPUT, "fn route() { deliver(tail); }"), None);
    }

    /// The test oracles still pin the production shape-to-home
    /// authorization: literal drift on either side fails here.
    #[test]
    fn shape_home_pins_match_production() {
        assert_eq!(JOURNAL, super::JOURNAL);
        assert_eq!(CORROBORATION_HOME, super::CORROBORATION_HOME);
        assert_eq!(FIXTURE_HOME, super::JOURNAL_TESTS);
        assert_eq!(TESTS_DECLARATION, super::TESTS_CHILD_DECLARATION);
        assert_eq!(GUARDS, CORROBORATION);
        assert_eq!(FIXTURE_INITIALIZERS, PRODUCER_INITIALIZERS);
        assert_eq!(JOURNAL_MODULE_FILES.len(), 21);
        assert_eq!(JOURNAL_MODULE_FILES[0], JOURNAL);
        for member in NON_USERSPACE_MEMBERS {
            assert!(
                JOURNAL_MODULE_FILES.contains(&member),
                "{member} stays a golden member"
            );
        }
        for home in [CORROBORATION_HOME, FIXTURE_HOME] {
            assert!(
                JOURNAL_MODULE_FILES.contains(&home),
                "{home} is a canonical member"
            );
        }
    }

    fn canonical_list() -> Vec<String> {
        JOURNAL_MODULE_FILES
            .iter()
            .map(|file| file.to_string())
            .collect()
    }

    /// Repo-relative `.rs` files anywhere under the journal module
    /// directory (recursive): the disk leg of the closure self-check.
    /// A sibling file joins the module only through a facade
    /// declaration, which the declaration leg pins.
    fn disk_module_files(root: &std::path::Path) -> Vec<String> {
        let mut out = Vec::new();
        let mut stack = vec![root.join("src/semantics_objects/journal")];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).expect("read module dir") {
                let path = entry.expect("dir entry").path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                if path.extension().is_some_and(|extension| extension == "rs") {
                    out.push(
                        path.strip_prefix(root)
                            .expect("root prefix")
                            .to_string_lossy()
                            .into_owned(),
                    );
                }
            }
        }
        out
    }

    /// The existence leg as a predicate: the first canonical member
    /// missing from disk, if any. The kill test below removes one
    /// member from a faithful copy and asserts this names it.
    fn existence_leg_missing(root: &std::path::Path) -> Option<String> {
        canonical_list()
            .into_iter()
            .find(|file| !root.join(file).is_file())
    }

    /// The disk leg as a predicate, so the kill test below exercises
    /// the same comparison that guards the real tree.
    fn disk_leg_matches(root: &std::path::Path) -> bool {
        let mut on_disk = disk_module_files(root);
        on_disk.sort();
        let mut listed: Vec<String> = canonical_list()
            .into_iter()
            .filter(|file| file.starts_with("src/semantics_objects/journal/"))
            .collect();
        listed.sort();
        on_disk == listed
    }

    /// Three-way self-check: the mod-driven declaration enumeration
    /// equals the canonical list equals the files on disk. Any drift
    /// fails here instead of silently changing gate coverage.
    #[test]
    fn canonical_journal_closure_matches_declarations_and_disk() {
        let root = std::path::Path::new(".");
        let canonical = canonical_list();
        // Declaration leg: every facade `mod` resolves to exactly the
        // canonical file, in canonical order.
        let enumerated = split_sources::module_closure_files_at(root, JOURNAL)
            .expect("facade declarations resolve");
        assert_eq!(enumerated, canonical);
        // Disk leg: every file under the module directory is listed.
        assert!(disk_leg_matches(root));
        // Existence leg: every listed file is on disk.
        assert_eq!(existence_leg_missing(root), None);
        // Header compatibility: the old header-driven reader sees a
        // strict subset (facade, split children, fixture child) —
        // never more than the canonical list, never a different set.
        let header_files =
            split_sources::validate_child_graph(JOURNAL).expect("header graph validates");
        let header_set: std::collections::HashSet<&str> =
            header_files.iter().map(String::as_str).collect();
        let expected_header: std::collections::HashSet<&str> = [
            JOURNAL,
            "src/semantics_objects/journal/adapter.rs",
            "src/semantics_objects/journal/audit.rs",
            "src/semantics_objects/journal/births.rs",
            "src/semantics_objects/journal/ingest.rs",
            "src/semantics_objects/journal/seal.rs",
            "src/semantics_objects/journal/settle.rs",
            "src/semantics_objects/journal/taint.rs",
            FIXTURE_HOME,
        ]
        .into_iter()
        .collect();
        assert_eq!(header_set, expected_header);
        for file in &header_files {
            assert!(canonical.contains(file), "{file} is canonical");
        }
        // Descendant inclusion: both existing file-backed
        // descendants are closure members — the `#[path]`-loaded
        // test-only grandchild behind `joint_driver` and the
        // cross-crate descendant behind `root_proof_tests`.
        // The declaration leg above already proves the reader
        // resolves them; these asserts pin the intent.
        for descendant in [
            "src/semantics_objects/tests/raw_disposition_tests.rs",
            "crates/ebpf/src/journal_roots.rs",
        ] {
            assert!(
                canonical.contains(&descendant.to_string()),
                "{descendant} is a closure member"
            );
            assert!(root.join(descendant).is_file(), "{descendant} still exists");
        }
    }

    /// Mechanical redaction: blank every occurrence of each token
    /// substring the predicate scans for. The baseline this produces
    /// must read clean (asserted per file below), which pins the
    /// redactor complete against the predicate's exact token set;
    /// structure (`fn` items, braces) is untouched.
    fn redact_private_tokens(text: &str) -> String {
        let mut redacted = text.to_string();
        for token in [
            "entry_ip",
            "entry_stamp",
            "return_stamp",
            "poll_records",
            "decode_record",
            ".continuity",
        ] {
            redacted = redacted.replace(token, &" ".repeat(token.len()));
        }
        redacted
    }

    /// The redactor blanks every token the predicate scans for —
    /// including tokens no golden file contains today
    /// (`poll_records`, `decode_record`), which the per-file
    /// restore asserts cannot pin. Dropping any token from the
    /// redactor list fails here. Structure is untouched.
    #[test]
    fn redactor_blanks_every_scanned_token() {
        let probe = "entry_ip entry_stamp return_stamp poll_records decode_record .continuity";
        let redacted = redact_private_tokens(probe);
        for token in [
            "entry_ip",
            "entry_stamp",
            "return_stamp",
            "poll_records",
            "decode_record",
            ".continuity",
        ] {
            assert!(!redacted.contains(token), "{token} is blanked");
        }
        assert_eq!(redacted.len(), probe.len());
    }

    /// Plants for the predicate, non-vacuous per file: each golden
    /// member is mechanically redacted to a baseline the predicate
    /// must read clean (restore/green, asserted — this pins the
    /// redactor complete), then the forbidden leak and an
    /// exact-shape duplicate each must trip (plant/red). A new
    /// unlisted child gets the full gate under any facade. Each row
    /// prints for the report matrix (visible with --nocapture).
    #[test]
    fn forbidden_plants_trip_in_every_canonical_file_and_new_children() {
        let facade = journal();
        let leak = "fn leak() { render(record.entry_ip); }";
        for file in JOURNAL_MODULE_FILES {
            let text = std::fs::read_to_string(file).expect("read real module file");
            let baseline = redact_private_tokens(&text);
            assert!(
                !uses_private_record_fields(file, &baseline, &facade),
                "{file} redacted baseline reads clean"
            );
            assert!(
                uses_private_record_fields(file, &format!("{baseline}\n{leak}\n"), &facade),
                "{file} plant trips"
            );
            // An exact-shape duplicate trips too, even in a home file:
            // the redacted home holds no shape, and the appended copy
            // sits outside the exempted position.
            assert!(
                uses_private_record_fields(file, &format!("{baseline}\n{GUARDS}\n"), &facade),
                "{file} guard duplicate trips"
            );
            println!("PLANT-MATRIX file={file} restore=green leak=red guards=red");
        }
        // A new unlisted child gets the full gate under any facade.
        for plant in [leak, GUARDS, FIXTURE_INITIALIZERS] {
            for path in [
                "src/semantics_objects/journal/unlisted_child.rs",
                "src/semantics_objects/journal/deep/nested.rs",
            ] {
                assert!(
                    uses_private_record_fields(path, plant, &facade),
                    "{path} plant trips"
                );
                assert!(
                    uses_private_record_fields(path, plant, NO_FACADE),
                    "{path} plant trips without facade"
                );
            }
        }
    }

    /// The declaration-derived reader sees every golden file: a
    /// planted needle in any canonical member is visible through
    /// `read_enumerated_at`. The self-check legs kill drift: an
    /// unlisted file trips the disk leg, a new declared child or
    /// grandchild trips the declaration leg, and an unresolvable
    /// `#[path]` errors typed.
    #[test]
    fn module_reader_covers_every_canonical_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let mut originals = Vec::new();
        for file in JOURNAL_MODULE_FILES {
            let text = std::fs::read_to_string(file).expect("read real module file");
            let dest = root.join(file);
            std::fs::create_dir_all(dest.parent().expect("parent")).expect("mkdir");
            std::fs::write(&dest, &text).expect("write");
            originals.push((file, text));
        }
        // Controls: the faithful copy matches both legs.
        assert!(disk_leg_matches(root));
        let enumerated = split_sources::module_closure_files_at(root, JOURNAL)
            .expect("fake declarations resolve");
        assert_eq!(enumerated, canonical_list());
        let needle = ["SemanticCallerBinding", "scripted"].join("::");
        for (file, text) in &originals {
            let dest = root.join(file);
            std::fs::write(&dest, format!("{text}\n// {needle}\n")).expect("plant");
            let seen = split_sources::read_enumerated_at(root, JOURNAL);
            assert!(seen.contains(&needle), "{file} plant is visible");
            std::fs::write(&dest, text).expect("restore");
        }
        // Declaration leg: a new declared child is not the canonical set.
        let facade_path = root.join(JOURNAL);
        let facade = std::fs::read_to_string(&facade_path).expect("read fake facade");
        std::fs::write(&facade_path, format!("{facade}\nmod evil;\n")).expect("write");
        std::fs::write(
            root.join("src/semantics_objects/journal/evil.rs"),
            "fn evil() {}\n",
        )
        .expect("write");
        let enumerated = split_sources::module_closure_files_at(root, JOURNAL)
            .expect("fake declarations resolve");
        assert_eq!(enumerated.len(), canonical_list().len() + 1);
        assert_ne!(enumerated, canonical_list());
        // Disk leg: an unlisted file is not the canonical set either.
        std::fs::write(&facade_path, &facade).expect("restore");
        std::fs::remove_file(root.join("src/semantics_objects/journal/evil.rs")).expect("remove");
        std::fs::write(
            root.join("src/semantics_objects/journal/evil2.rs"),
            "fn evil() {}\n",
        )
        .expect("write");
        assert!(!disk_leg_matches(root));
        // Transitive leg: a new grandchild behind a child
        // declaration is not the canonical set either.
        std::fs::remove_file(root.join("src/semantics_objects/journal/evil2.rs")).expect("remove");
        let driver_path = root.join("src/semantics_objects/joint_driver.rs");
        let driver = std::fs::read_to_string(&driver_path).expect("read fake child");
        std::fs::write(
            &driver_path,
            format!("{driver}\n#[path = \"tests/evil3.rs\"]\nmod evil3;\n"),
        )
        .expect("write");
        std::fs::write(
            root.join("src/semantics_objects/tests/evil3.rs"),
            "fn evil() {}\n",
        )
        .expect("write");
        let enumerated = split_sources::module_closure_files_at(root, JOURNAL)
            .expect("fake declarations resolve");
        assert_eq!(enumerated.len(), canonical_list().len() + 1);
        assert_ne!(enumerated, canonical_list());
        // Unresolvable `#[path]`: the reader errors typed instead of
        // silently dropping the edge.
        std::fs::write(
            &driver_path,
            format!("{driver}\n#[path = \"tests/nowhere.rs\"]\nmod evil4;\n"),
        )
        .expect("write");
        assert!(split_sources::module_closure_files_at(root, JOURNAL).is_err());
    }

    /// The existence leg fires: a faithful copy passes, and removing
    /// the collected-origin child outside the journal directory names exactly that file.
    #[test]
    fn existence_leg_fires_on_a_missing_member() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        for file in JOURNAL_MODULE_FILES {
            let text = std::fs::read_to_string(file).expect("read real module file");
            let dest = root.join(file);
            std::fs::create_dir_all(dest.parent().expect("parent")).expect("mkdir");
            std::fs::write(&dest, &text).expect("write");
        }
        assert_eq!(existence_leg_missing(root), None);
        let removed = "src/semantics_objects/joint_driver/collected_call_origin.rs";
        std::fs::remove_file(root.join(removed)).expect("remove");
        assert_eq!(existence_leg_missing(root), Some(removed.to_string()));
    }

    /// Fail-closed matrix: every pathological module shape the
    /// recursive reader refuses — cycles, an over-deep chain, an
    /// ambiguous child, missing children, an unparseable facade, and
    /// the exotic forms (`#[cfg_attr]`, `#[path]` on an inline
    /// module, file-backed modules inside inline modules). Each case
    /// plants one shape in a scratch tree and asserts the exact
    /// refusal: a typed error code or a panic naming the site.
    #[test]
    fn module_closure_refuses_pathological_shapes() {
        enum Refusal {
            Panic(&'static str),
            Error(&'static str),
        }
        fn files_for(shape: &str) -> Vec<(String, String)> {
            const FACADE: &str = "facade.rs";
            match shape {
                "cycle" => vec![
                    (
                        FACADE.to_string(),
                        "#[path = \"a.rs\"]\nmod a;\n".to_string(),
                    ),
                    (
                        "a.rs".to_string(),
                        "#[path = \"facade.rs\"]\nmod back;\n".to_string(),
                    ),
                ],
                "self-cycle" => vec![(
                    FACADE.to_string(),
                    "#[path = \"facade.rs\"]\nmod myself;\n".to_string(),
                )],
                "depth" => {
                    let mut files = vec![(FACADE.to_string(), "mod c00;\n".to_string())];
                    let mut dir = "facade".to_string();
                    for depth in 0..34 {
                        files.push((
                            format!("{dir}/c{depth:02}.rs"),
                            format!("mod c{:02};\n", depth + 1),
                        ));
                        dir = format!("{dir}/c{depth:02}");
                    }
                    files
                }
                "cfg_attr" => vec![(
                    FACADE.to_string(),
                    "#[cfg_attr(test, path = \"x.rs\")]\nmod evil;\n".to_string(),
                )],
                "path-on-inline" => vec![(
                    FACADE.to_string(),
                    "#[path = \"x.rs\"]\nmod inl {}\n".to_string(),
                )],
                "nested-in-inline" => {
                    vec![(
                        FACADE.to_string(),
                        "mod outer {\nmod inner;\n}\n".to_string(),
                    )]
                }
                "ambiguous" => vec![
                    (FACADE.to_string(), "mod amb;\n".to_string()),
                    ("facade/amb.rs".to_string(), "fn amb() {}\n".to_string()),
                    ("facade/amb/mod.rs".to_string(), "fn amb() {}\n".to_string()),
                ],
                "missing-child" => vec![(FACADE.to_string(), "mod missing;\n".to_string())],
                "missing-path" => vec![(
                    FACADE.to_string(),
                    "#[path = \"nowhere.rs\"]\nmod evil;\n".to_string(),
                )],
                "missing-facade" => Vec::new(),
                "unparseable" => vec![(FACADE.to_string(), "fn broken( {\n".to_string())],
                unknown => panic!("unknown refusal shape {unknown}"),
            }
        }
        for (shape, refusal) in [
            ("cycle", Refusal::Panic("cycle re-enters")),
            ("self-cycle", Refusal::Panic("cycle re-enters")),
            ("depth", Refusal::Panic("deeper than")),
            ("cfg_attr", Refusal::Panic("#[cfg_attr]")),
            ("path-on-inline", Refusal::Panic("#[path] on inline")),
            (
                "nested-in-inline",
                Refusal::Panic("nested in an inline module"),
            ),
            ("ambiguous", Refusal::Panic("ambiguous")),
            ("missing-child", Refusal::Error("missing_child")),
            ("missing-path", Refusal::Error("unresolvable_path")),
            ("missing-facade", Refusal::Error("missing_file")),
            ("unparseable", Refusal::Panic("cannot parse")),
        ] {
            let dir = tempfile::tempdir().expect("tempdir");
            let root = dir.path();
            for (path, content) in files_for(shape) {
                let dest = root.join(path);
                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent).expect("mkdir");
                }
                std::fs::write(&dest, content).expect("write");
            }
            match refusal {
                Refusal::Error(code) => {
                    let err = split_sources::module_closure_members_at(root, "facade.rs")
                        .err()
                        .unwrap_or_else(|| panic!("{shape} refuses typed"));
                    assert_eq!(err.code(), code, "{shape} refusal kind");
                }
                Refusal::Panic(needle) => {
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let _ = split_sources::module_closure_members_at(root, "facade.rs");
                    }));
                    let message = match result {
                        Ok(_) => panic!("{shape} refuses"),
                        Err(payload) => payload
                            .downcast_ref::<String>()
                            .cloned()
                            .or_else(|| payload.downcast_ref::<&str>().map(|text| text.to_string()))
                            .unwrap_or_default(),
                    };
                    assert!(
                        message.contains(needle),
                        "{shape} names its site: {message}"
                    );
                }
            }
            println!("REFUSAL-MATRIX shape={shape} refused");
        }
    }
