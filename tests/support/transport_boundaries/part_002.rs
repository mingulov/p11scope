    use super::*;

    const JOURNAL: &str = "src/semantics_objects/journal.rs";
    const INPUT: &str = "src/discovery/caller_registry/instance_input.rs";
    const GUARDS: &str = "    if base.continuity.entry_ip != begin.entry_ip() {\n        return false;\n    }\n    if !stamp_agrees(&base.continuity.entry_stamp, &begin.entry_stamp()) {\n        return false;\n    }";
    const FIXTURE_INITIALIZERS: &str = "    base.continuity.entry_ip = ENTRY_IP;\n    base.continuity.entry_stamp = InstanceStamp {\n        epoch: 7,\n        global: 8,\n        fault: 9,\n        file_slot_plus1: 3,\n        flags: STAMP_VALID,\n    };\n    base.continuity.return_stamp = base.continuity.entry_stamp;";
    // Literal oracles for the production shape-to-home pins: the pin
    // test below asserts these still name the production homes.
    const CORROBORATION_HOME: &str = "src/semantics_objects/journal/ingest.rs";
    const FIXTURE_HOME: &str = "src/semantics_objects/journal/tests.rs";
    const TESTS_DECLARATION: &str = "#[cfg(test)]\npub(crate) mod tests;";
    // The facade text is consulted only for the fixture home. Tests
    // pass this for every other path to pin that no facade content
    // can authorize (or excuse) anything outside that one file.
    const NO_FACADE: &str = "";
    /// Golden member list: the full recursive file-backed module
    /// tree of the journal facade in pre-order declaration order
    /// (facade first, each subtree right after its parent).
    /// `#[path]` reaches `joint_driver.rs` and its origin/raw-disposition children;
    /// `root_proof_tests.rs` reaches cross-crate `journal_roots.rs`.
    /// Lives here (not in `src/`) because the `src` walk forbids
    /// the isolated test-child names outside their canonical sites;
    /// the self-check pins the declaration enumeration and the
    /// files on disk equal to this list.
    const JOURNAL_MODULE_FILES: [&str; 21] = [
        "src/semantics_objects/journal.rs",
        "src/semantics_objects/journal/joint_audit.rs",
        "src/semantics_objects/joint_driver.rs",
        "src/semantics_objects/joint_driver/collected_call_origin.rs",
        "src/semantics_objects/tests/raw_disposition_tests.rs",
        "src/semantics_objects/journal/leaves.rs",
        "src/semantics_objects/journal/native_producer_tests.rs",
        "src/semantics_objects/journal/reservations.rs",
        "src/semantics_objects/journal/root_proof_tests.rs",
        "crates/ebpf/src/journal_roots.rs",
        "src/semantics_objects/journal/seal_inputs.rs",
        "src/semantics_objects/journal/seal_replay.rs",
        "src/semantics_objects/journal/adapter.rs",
        "src/semantics_objects/journal/audit.rs",
        "src/semantics_objects/journal/births.rs",
        "src/semantics_objects/journal/ingest.rs",
        "src/semantics_objects/journal/seal.rs",
        "src/semantics_objects/journal/settle.rs",
        "src/semantics_objects/journal/taint.rs",
        "src/semantics_objects/journal/ledger.rs",
        "src/semantics_objects/journal/tests.rs",
    ];
    /// Golden members outside userspace jurisdiction: the userspace
    /// privacy predicate still trips on plants there (mechanical),
    /// but its verdict on their real tokens is not pinned (the
    /// scripted-binding guard scans them; the src walker never
    /// visits crates/). Exactly this set skips the truth table.
    const NON_USERSPACE_MEMBERS: [&str; 1] = ["crates/ebpf/src/journal_roots.rs"];

    fn journal() -> String {
        std::fs::read_to_string(JOURNAL).expect("read real journal")
    }

    fn ingest() -> String {
        std::fs::read_to_string(CORROBORATION_HOME).expect("read real ingest child")
    }

    fn fixture_child() -> String {
        std::fs::read_to_string(FIXTURE_HOME).expect("read real fixture child")
    }

    fn input() -> String {
        split_sources::read(INPUT).to_owned()
    }

    /// Routing pin: the evidence-adapter input covers moved code, not
    /// just the residual root. `apply_instance` lives in a split child;
    /// if the read ever reverts to the root alone, this fails instead
    /// of the absence scans below passing on a partial scan.
    #[test]
    fn input_reads_split_children() {
        assert!(input().contains("fn apply_instance"));
    }

    /// Killing test (F1): an H9-model violation physically located in
    /// a split child file must be detected through the closure read.
    #[test]
    fn model_marker_catches_violation_in_split_child_fixture() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("root.rs"), "// ROOT\nmod child;\n").expect("write");
        std::fs::create_dir_all(dir.path().join("root")).expect("mkdir");
        std::fs::write(
            dir.path().join("root/child.rs"),
            "//! split-from: root.rs\nfn evil() {\n    let _ = crate::semantics_objects::ObjectSemantics::default();\n}\n",
        )
        .expect("write");
        let chunks =
            split_sources::read_chunks_at(dir.path(), "root.rs").expect("fixture validates");
        let closure = split_sources::join_chunk_texts(&chunks);
        assert!(model_marker(INPUT, &closure).is_some());
    }

    /// Killing test (F1): a `Serialize` mention in a split child file
    /// must fail the transport redaction predicate through the closure.
    #[test]
    fn transport_serialize_check_catches_child_fixture() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("root.rs"), "// ROOT\nmod child;\n").expect("write");
        std::fs::create_dir_all(dir.path().join("root")).expect("mkdir");
        std::fs::write(
            dir.path().join("root/child.rs"),
            "//! split-from: root.rs\nfn evil() {}\n#[derive(Serialize)]\nstruct Leaky;\n",
        )
        .expect("write");
        let chunks =
            split_sources::read_chunks_at(dir.path(), "root.rs").expect("fixture validates");
        let closure = split_sources::join_chunk_texts(&chunks);
        assert!(!transport_has_no_serialize(&closure));
    }

    const NATIVE_CHILD_DECLARATION: &str = "#[cfg(test)]\nmod native_producer_tests;";

    #[test]
    fn root_proof_child_requires_both_real_direct_gates() {
        let source = journal();
        assert!(root_proof_test_child_is_isolated(&source));
        assert!(root_proof_test_child_references_are_canonical(
            JOURNAL, &source
        ));
        let child = std::fs::read_to_string(ROOT_PROOF_TEST_CHILD).unwrap();
        assert!(root_proof_test_child_references_are_canonical(
            ROOT_PROOF_TEST_CHILD,
            &child
        ));
        assert!(uses_private_record_fields(
            ROOT_PROOF_TEST_CHILD,
            &child,
            NO_FACADE
        ));
        for mutant in [
            ROOT_PROOF_MODULE.replace("all(test, p11scope_journal_roots)", "test"),
            ROOT_PROOF_MODULE.replace(
                "all(test, p11scope_journal_roots)",
                "p11scope_journal_roots",
            ),
            format!("{ROOT_PROOF_MODULE}\n{ROOT_PROOF_MODULE}"),
            format!("// {}", ROOT_PROOF_MODULE.replace('\n', "\n// ")),
            format!("const DECOY: &str = r#\"{ROOT_PROOF_MODULE}\"#;"),
            format!("mod nested {{\n{ROOT_PROOF_MODULE}\n}}"),
            format!("macro_rules! hidden {{ () => {{\n{ROOT_PROOF_MODULE}\n}} }}"),
            format!("#[path = \"journal/root_proof_tests.rs\"]\n{ROOT_PROOF_MODULE}"),
            format!("#[cfg(any())]\n{ROOT_PROOF_MODULE}"),
            format!("fn wrapper() {{\n{ROOT_PROOF_MODULE}\n}}"),
        ] {
            let changed = source.replace(ROOT_PROOF_MODULE, &mutant);
            assert!(!root_proof_test_child_is_isolated(&changed));
            assert!(!root_proof_test_child_references_are_canonical(
                JOURNAL, &changed
            ));
        }
    }

    #[test]
    fn root_proof_child_has_no_other_source_reference_or_path_exemption() {
        for path in [
            JOURNAL,
            ROOT_PROOF_TEST_CHILD,
            "src/lib.rs",
            "src/semantics_objects/journal/production.rs",
            "src/semantics_objects/journal/root_proof_tests_helpers.rs",
            "src/semantics_objects/journal/root_proof_tests/other.rs",
        ] {
            for reference in [
                "mod root_proof_tests;",
                "#[path = \"journal/root_proof_tests.rs\"] mod alias;",
                "include!(\"root_proof_tests.rs\");",
                "include!(concat!(\"journal/\", \"root_proof_tests.rs\"));",
            ] {
                let source = if path == JOURNAL {
                    format!("{}\n{reference}", journal())
                } else {
                    reference.to_owned()
                };
                assert!(!root_proof_test_child_references_are_canonical(
                    path, &source
                ));
            }
            if path != JOURNAL {
                assert!(root_proof_test_child_references_are_canonical(
                    path,
                    "mod ordinary;"
                ));
            }
        }
    }

    #[test]
    fn native_producer_child_has_exact_real_test_ancestry() {
        assert_eq!(
            NATIVE_PRODUCER_TEST_CHILD,
            "src/semantics_objects/journal/native_producer_tests.rs"
        );
        assert!(native_producer_test_child_is_isolated(&journal()));
        assert!(native_producer_test_child_references_are_canonical(
            JOURNAL,
            &journal()
        ));
        let child = std::fs::read_to_string(NATIVE_PRODUCER_TEST_CHILD).unwrap();
        assert!(uses_private_record_fields(
            NATIVE_PRODUCER_TEST_CHILD,
            &child,
            NO_FACADE
        ));
        assert!(native_producer_test_child_references_are_canonical(
            NATIVE_PRODUCER_TEST_CHILD,
            &child
        ));
    }

    #[test]
    fn joint_d4_births_reach_child_has_exact_real_test_ancestry() {
        assert_eq!(
            JOINT_D4_BIRTHS_REACH_TEST_CHILD,
            "src/inventory/semantics/joint/d4_births_reach_tests.rs"
        );
        let parent = std::fs::read_to_string(JOINT_D4_BIRTHS_REACH_PARENT).unwrap();
        assert!(joint_d4_births_reach_test_child_is_isolated(&parent));
        assert!(joint_d4_births_reach_test_child_references_are_canonical(
            JOINT_D4_BIRTHS_REACH_PARENT,
            &parent
        ));
        let child = std::fs::read_to_string(JOINT_D4_BIRTHS_REACH_TEST_CHILD).unwrap();
        assert!(uses_private_record_fields(
            JOINT_D4_BIRTHS_REACH_TEST_CHILD,
            &child,
            NO_FACADE
        ));
        assert!(joint_d4_births_reach_test_child_references_are_canonical(
            JOINT_D4_BIRTHS_REACH_TEST_CHILD,
            &child
        ));
        for (case, changed) in [
            (
                "missing gate",
                parent.replace("#[cfg(test)]\n#[path", "#[path"),
            ),
            (
                "production gate",
                parent.replace("cfg(test)", "cfg(not(test))"),
            ),
            (
                "wrong path",
                parent.replace(
                    "joint/d4_births_reach_tests.rs",
                    "joint/d4_births_reach_other.rs",
                ),
            ),
            (
                "duplicate declaration",
                format!("{parent}\n{JOINT_D4_BIRTHS_REACH_MODULE}"),
            ),
            (
                "nested declaration",
                format!("fn wrapper() {{\n{JOINT_D4_BIRTHS_REACH_MODULE}\n}}"),
            ),
            (
                "second reference",
                format!("{parent}\nmod d4_births_reach {{}}"),
            ),
        ] {
            assert!(
                !joint_d4_births_reach_test_child_is_isolated(&changed),
                "{case}"
            );
            assert!(
                !joint_d4_births_reach_test_child_references_are_canonical(
                    JOINT_D4_BIRTHS_REACH_PARENT,
                    &changed
                ),
                "{case}"
            );
        }
        for path in [
            "src/lib.rs",
            "src/inventory/semantics/joint.rs",
            "src/inventory/semantics/joint/other.rs",
            JOINT_D4_BIRTHS_REACH_TEST_CHILD,
        ] {
            assert!(
                !joint_d4_births_reach_test_child_references_are_canonical(
                    path,
                    "include!(\"d4_births_reach_tests.rs\");"
                ),
                "{path}"
            );
        }
    }

    #[test]
    fn native_producer_child_refuses_decoy_duplicate_and_nested_gates() {
        let source = format!("mod previous;\n{NATIVE_CHILD_DECLARATION}\nmod next;\n");
        assert!(native_producer_test_child_is_isolated(&source));
        for (case, changed) in [
            ("missing gate", source.replace("#[cfg(test)]\n", "")),
            (
                "production gate",
                source.replace("cfg(test)", "cfg(not(test))"),
            ),
            (
                "comment gate",
                source.replace("#[cfg(test)]", "/* #[cfg(test)] */"),
            ),
            (
                "literal gate",
                source.replace("#[cfg(test)]", "#[doc = \"#[cfg(test)]\"]"),
            ),
            ("comment declaration", format!("/* {source} */")),
            (
                "literal declaration",
                format!("const DECOY: &str = r####\"{source}\"####;"),
            ),
            (
                "duplicate declaration",
                format!("{source}\n{NATIVE_CHILD_DECLARATION}"),
            ),
            (
                "duplicate production declaration",
                format!("{source}\nmod native_producer_tests;"),
            ),
            (
                "duplicate commented declaration",
                format!("{source}\n/* {NATIVE_CHILD_DECLARATION} */"),
            ),
            ("nested module", format!("mod nested {{\n{source}\n}}")),
            ("nested function", format!("fn nested() {{\n{source}\n}}")),
            (
                "path override",
                source.replace(
                    NATIVE_CHILD_DECLARATION,
                    &format!("#[path = \"other.rs\"]\n{NATIVE_CHILD_DECLARATION}"),
                ),
            ),
        ] {
            assert!(!native_producer_test_child_is_isolated(&changed), "{case}");
            assert!(
                !native_producer_test_child_references_are_canonical(JOURNAL, &changed),
                "{case}"
            );
        }
        for (open, close) in [('(', ')'), ('[', ']'), ('{', '}')] {
            let changed = format!("strip_gate!{open}\n{source}\n{close};");
            assert!(
                !native_producer_test_child_is_isolated(&changed),
                "macro {open}"
            );
            assert!(
                !native_producer_test_child_references_are_canonical(JOURNAL, &changed),
                "macro {open}"
            );
        }
    }

    #[test]
    fn native_producer_child_rejects_every_other_reference_site() {
        for path in [
            JOURNAL,
            NATIVE_PRODUCER_TEST_CHILD,
            "src/lib.rs",
            "src/render.rs",
            "src/semantics_objects/journal/other.rs",
        ] {
            for reference in [
                "mod native_producer_tests;",
                NATIVE_CHILD_DECLARATION,
                "#[path = \"journal/native_producer_tests.rs\"]\nmod alias;",
                "#[path = \"./journal/../journal/native_producer_tests.rs\"]\nmod alias;",
                "include!(\"native_producer_tests.rs\");",
                "include!(concat!(\"journal/\", \"native_producer_tests.rs\"));",
                "// unmatched quote: \"\ninclude!(\"native_producer_tests.rs\");",
            ] {
                if path == JOURNAL && reference == NATIVE_CHILD_DECLARATION {
                    continue;
                }
                let source = if path == JOURNAL {
                    format!("{NATIVE_CHILD_DECLARATION}\n{reference}")
                } else {
                    reference.to_owned()
                };
                assert!(
                    !native_producer_test_child_references_are_canonical(path, &source),
                    "{path}: {reference}"
                );
            }
        }
        for path in [
            "src/semantics_objects/journal/native_producer_tests_helpers.rs",
            "src/semantics_objects/journal/native_producer_tests/other.rs",
            "src/semantics_objects/journal/producer.rs",
            "src/render.rs",
        ] {
            assert!(
                uses_private_record_fields(path, "record.entry_ip", NO_FACADE),
                "{path}"
            );
            assert!(
                !native_producer_test_child_references_are_canonical(
                    path,
                    NATIVE_CHILD_DECLARATION
                ),
                "{path}"
            );
            assert!(
                native_producer_test_child_references_are_canonical(path, "mod ordinary;"),
                "{path}"
            );
        }
    }

    /// Backstop: the fixture initializer shape occurs exactly once
    /// in the whole canonical module closure, in the fixture home and
    /// nowhere else. Per-file counts pin the location, so an exact
    /// duplicate in any other child trips here as well as in the walk.
    #[test]
    fn fixture_initializers_are_unique_to_the_canonical_fixture_home() {
        let mut total = 0;
        for chunk in split_sources::module_chunks(&JOURNAL_MODULE_FILES) {
            let count = chunk.text.matches(FIXTURE_INITIALIZERS).count();
            let expected = usize::from(chunk.file == FIXTURE_HOME);
            assert_eq!(count, expected, "{} holds the fixture shape", chunk.file);
            total += count;
        }
        assert_eq!(total, 1);
    }

    /// The file-shaped fixture masks only under the facade's exact
    /// test-only ancestry: the real facade authorizes the real
    /// fixture child, and every gate removal, weakening, redirect,
    /// duplication or alias revokes the exemption. Each old wrapped
    /// ancestry mutant has its split-file replacement here.
    #[test]
    fn fixture_home_requires_facade_test_only_ancestry() {
        let facade = journal();
        let child = fixture_child();
        assert!(fixture_home_ancestry_ok(&facade));
        assert!(!uses_private_record_fields(FIXTURE_HOME, &child, &facade));
        // The facade authorizes nothing outside the fixture home, and
        // an empty facade authorizes nothing at all.
        for path in [
            "src/render.rs",
            "src/output.rs",
            "src/semantics_objects/other.rs",
            JOURNAL,
            CORROBORATION_HOME,
        ] {
            assert!(uses_private_record_fields(path, &child, &facade), "{path}");
            assert!(
                uses_private_record_fields(path, &child, NO_FACADE),
                "{path} without facade"
            );
        }
        assert!(uses_private_record_fields(FIXTURE_HOME, &child, NO_FACADE));
        // A comment merely mentioning the file proves nothing either
        // way, while any literal mention trips fail-closed (a literal
        // can hide an include path).
        let noted = format!("{facade}\n// the fixture lives in journal/tests.rs\n");
        assert!(fixture_home_ancestry_ok(&noted));
        let quoted = format!("{facade}\nconst NOTE: &str = \"see journal/tests.rs\";\n");
        assert!(!fixture_home_ancestry_ok(&quoted));
        for (case, changed) in [
            ("missing gate", facade.replace("#[cfg(test)]\n", "")),
            (
                "production gate",
                facade.replace("#[cfg(test)]", "#[cfg(not(test))]"),
            ),
            (
                "weakened gate",
                facade.replace(TESTS_DECLARATION, "#[cfg(any())]\npub(crate) mod tests;"),
            ),
            (
                "comment gate",
                facade.replace("#[cfg(test)]", "/* #[cfg(test)] */"),
            ),
            (
                "literal gate",
                facade.replace("#[cfg(test)]", "#[doc = \"#[cfg(test)]\"]"),
            ),
            (
                "redirected with path",
                facade.replace(
                    TESTS_DECLARATION,
                    "#[path = \"journal/tests.rs\"]\n#[cfg(test)]\npub(crate) mod tests;",
                ),
            ),
            (
                "duplicate declaration",
                format!("{facade}\n{TESTS_DECLARATION}"),
            ),
            ("production twin", format!("{facade}\nmod tests;")),
            (
                "production alias",
                format!("{facade}\n#[path = \"journal/tests.rs\"]\nmod tests_alias;"),
            ),
            (
                "include alias",
                format!("{facade}\ninclude!(\"journal/tests.rs\");"),
            ),
            (
                "nested declaration",
                format!("fn wrapper() {{\n{TESTS_DECLARATION}\n}}"),
            ),
            ("comment facade", format!("/* {facade} */")),
            (
                "literal facade",
                format!("const HIDDEN: &str = r####\"{facade}\"####;"),
            ),
        ] {
            assert!(!fixture_home_ancestry_ok(&changed), "{case}");
            assert!(
                uses_private_record_fields(FIXTURE_HOME, &child, &changed),
                "{case}"
            );
        }
        for (open, close) in [('(', ')'), ('[', ']'), ('{', '}')] {
            let changed = format!("strip_test_gate!{open}\n{facade}\n{close};");
            assert!(!fixture_home_ancestry_ok(&changed), "facade macro {open}");
            assert!(
                uses_private_record_fields(FIXTURE_HOME, &child, &changed),
                "facade macro {open}"
            );
        }
    }

    #[test]
    fn producer_fixture_exception_cannot_authorize_other_or_nested_private_uses() {
        let source = fixture_child();
        let facade = journal();
        for (case, replacement) in [
            (
                "nested branch",
                format!("        if ready {{\n{FIXTURE_INITIALIZERS}\n        }}"),
            ),
            (
                "nested callback",
                format!("        let callback = || {{\n{FIXTURE_INITIALIZERS}\n        }};"),
            ),
            (
                "unbraced callback",
                format!("        let callback = ||\n{FIXTURE_INITIALIZERS}"),
            ),
            (
                "nested helper",
                format!("        fn nested() {{\n{FIXTURE_INITIALIZERS}\n        }}"),
            ),
            (
                "duplicate initializers",
                format!("{FIXTURE_INITIALIZERS}\n{FIXTURE_INITIALIZERS}"),
            ),
            (
                "other initializer",
                FIXTURE_INITIALIZERS.replace("= ENTRY_IP;", "= other_ip;"),
            ),
            (
                "render",
                format!("{FIXTURE_INITIALIZERS}\n        render(base.continuity.entry_ip);"),
            ),
            (
                "private record read",
                format!("{FIXTURE_INITIALIZERS}\n        let value = record.return_stamp;"),
            ),
            (
                "whole continuity read",
                format!("{FIXTURE_INITIALIZERS}\n        let value = base.continuity;"),
            ),
            (
                "comment initializers",
                format!("/*\n{FIXTURE_INITIALIZERS}\n*/"),
            ),
            (
                "literal initializers",
                format!("        let text = r####\"{FIXTURE_INITIALIZERS}\"####;"),
            ),
        ] {
            let changed = source.replace(FIXTURE_INITIALIZERS, &replacement);
            assert!(
                uses_private_record_fields(FIXTURE_HOME, &changed, &facade),
                "{case}"
            );
        }
        for (open, close) in [('(', ')'), ('[', ']'), ('{', '}')] {
            let replacement =
                format!("        initializer!{open}\n{FIXTURE_INITIALIZERS}\n{close};");
            let changed = source.replace(FIXTURE_INITIALIZERS, &replacement);
            assert!(
                uses_private_record_fields(FIXTURE_HOME, &changed, &facade),
                "initializer macro {open}"
            );
        }
        for added in [
            "fn render(record: Record) { render(record.entry_ip); }",
            "fn other(record: Record) { let raw = record.continuity; }",
        ] {
            assert!(uses_private_record_fields(
                FIXTURE_HOME,
                &format!("{source}\n{added}"),
                &facade
            ));
        }
    }

    /// The split-out test module file authorizes only its exact
    /// fixture shape: a unique top-level helper with the known
    /// return and the unique direct initializers.
    #[test]
    fn test_file_fixture_exception_rejects_broken_shapes() {
        let real = fixture_child();
        let facade = journal();
        assert!(
            !uses_private_record_fields(FIXTURE_HOME, &real, &facade),
            "the real test file masks exactly"
        );
        for (case, changed) in [
            (
                "different return",
                real.replace("-> ([u8; 224], [u8; 632])", "-> ([u8; 225], [u8; 632])"),
            ),
            (
                "duplicate initializers",
                real.replace(
                    FIXTURE_INITIALIZERS,
                    &format!("{FIXTURE_INITIALIZERS}\n{FIXTURE_INITIALIZERS}"),
                ),
            ),
            (
                "renamed helper",
                real.replace("fn producer_agreement_pair(", "fn other_fixture("),
            ),
            (
                "other initializer",
                real.replace("= ENTRY_IP;", "= other_ip;"),
            ),
        ] {
            assert!(
                uses_private_record_fields(FIXTURE_HOME, &changed, &facade),
                "{case}"
            );
        }
        // The exact real shape authorizes only its home: a foreign
        // path and a new unlisted journal child both get the full
        // gate, with or without the real facade.
        for path in [
            "src/semantics_objects/other.rs",
            "src/semantics_objects/journal/unlisted_child.rs",
        ] {
            assert!(uses_private_record_fields(path, &real, &facade), "{path}");
            assert!(
                uses_private_record_fields(path, &real, NO_FACADE),
                "{path} without facade"
            );
        }
    }

    #[test]
    fn function_locator_handles_the_actual_array_return_without_accepting_declarations() {
        let child = fixture_child();
        let (_, body) = function(&child, "producer_agreement_pair", None)
            .expect("the real array-return helper has a body");
        assert!(child[body].contains(FIXTURE_INITIALIZERS));
        let home = ingest();
        let (_, body) = function(&home, "end_agrees_with_begin", None)
            .expect("the real corroboration helper has a body");
        assert!(home[body].contains(GUARDS));
        assert!(
            function(
                "fn declaration() -> ([u8; 224], [u8; 632]);",
                "declaration",
                None
            )
            .is_none()
        );
        for (open, close) in [('(', ')'), ('[', ']'), ('{', '}')] {
            let source = format!("item!{open}fn direct() -> bool {{ true }}{close}");
            assert!(function(&source, "direct", None).is_none());
        }
    }

    /// The real userspace module set, scanned per physical file
    /// with its correct path: every golden file is clean except the
    /// two allowlisted test children, which the gate-level allowlist
    /// (not an exemption) authorizes. Members outside userspace
    /// jurisdiction skip this table (their real tokens are another
    /// domain's business) but stay covered by plants. This is the
    /// executable site table: one row per userspace file, each row's
    /// expectation pinned here.
    #[test]
    fn real_journal_has_only_internal_corroboration_reads() {
        let facade = journal();
        for file in JOURNAL_MODULE_FILES {
            if NON_USERSPACE_MEMBERS.contains(&file) {
                continue;
            }
            let text = std::fs::read_to_string(file).expect("read real module file");
            let uses = uses_private_record_fields(file, &text, &facade);
            let expected = file == NATIVE_PRODUCER_TEST_CHILD || file == ROOT_PROOF_TEST_CHILD;
            assert_eq!(uses, expected, "{file}");
        }
    }

    /// Source text for one guard path: the split closure for INPUT (a
    /// split root since C2), the file itself otherwise. INPUT must stay
    /// routed: a root-only read would miss violations hiding in split
    /// children while the absence scan stays green.
    fn transport_source(path: &str) -> String {
        if path == INPUT {
            split_sources::read(INPUT).to_owned()
        } else {
            std::fs::read_to_string(path).expect("read real transport source")
        }
    }

    #[test]
    fn real_transport_has_only_borrowed_joint_callback_parameters() {
        for path in [
            "src/events.rs",
            "src/semantic_capture.rs",
            INPUT,
            "src/discovery/inventory_coordinator/semantics.rs",
        ] {
            let source = transport_source(path);
            assert_eq!(model_marker(path, &source), None, "{path}");
        }
    }

    /// Routing pin: the guard's INPUT text covers moved code, not just
    /// the residual root. `apply_instance` lives in a split child; if
    /// the read ever reverts to the root alone, this fails instead of
    /// the absence scan passing on a partial scan.
    #[test]
    fn joint_callback_guard_reads_split_children() {
        assert!(transport_source(INPUT).contains("fn apply_instance"));
    }

    /// Killing test (F2): a model marker planted in a split child file
    /// must be detected through the closure read the guard uses.
    #[test]
    fn joint_callback_guard_catches_marker_in_split_child_fixture() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("root.rs"), "// ROOT\nmod joint_delivery;\n")
            .expect("write");
        std::fs::create_dir_all(dir.path().join("root")).expect("mkdir");
        std::fs::write(
            dir.path().join("root/joint_delivery.rs"),
            "//! split-from: root.rs\nfn deliver() {}\n\nenum ObjectDomain { InjectedInChild }\n",
        )
        .expect("write");
        let chunks =
            split_sources::read_chunks_at(dir.path(), "root.rs").expect("fixture validates");
        let closure = split_sources::join_chunk_texts(&chunks);
        assert!(
            closure.contains("InjectedInChild"),
            "closure carries the child bytes"
        );
        assert_eq!(model_marker(INPUT, &closure), Some("ObjectDomain"));
    }

    #[test]
    fn private_guard_exception_cannot_authorize_other_consumers() {
        let source = ingest();
        let facade = journal();
        assert!(!uses_private_record_fields(
            CORROBORATION_HOME,
            &source,
            NO_FACADE
        ));
        for path in [
            "src/render.rs",
            "src/output.rs",
            "src/semantics_objects/other.rs",
            JOURNAL,
            FIXTURE_HOME,
            "src/semantics_objects/journal/leaves.rs",
            "src/semantics_objects/journal/unlisted_child.rs",
        ] {
            assert!(uses_private_record_fields(path, &source, &facade), "{path}");
        }
        for (case, changed) in [
            (
                "renamed consumer",
                source.replace("fn end_agrees_with_begin(", "fn other_consumer("),
            ),
            (
                "extra render",
                source.replace(
                    GUARDS,
                    &format!("{GUARDS}\n    render(base.continuity.entry_ip);"),
                ),
            ),
            (
                "return true",
                source.replace(
                    "return false;\n    }\n    if !stamp_agrees",
                    "return true;\n    }\n    if !stamp_agrees",
                ),
            ),
            (
                "equality guard",
                source.replace("entry_ip != begin", "entry_ip == begin"),
            ),
            (
                "leaked entry stamp",
                format!("{source}\nfn leak() {{ render(record.entry_stamp); }}"),
            ),
            (
                "leaked return stamp",
                format!("{source}\nfn leak() {{ render(record.return_stamp); }}"),
            ),
            (
                "leaked continuity",
                format!("{source}\nfn leak() {{ render(record.continuity); }}"),
            ),
            (
                "decoding consumer",
                format!("{source}\nfn leak() {{ let _ = decode_record(bytes); }}"),
            ),
            (
                "duplicate helper",
                format!("{source}\nfn end_agrees_with_begin() {{}}"),
            ),
        ] {
            assert!(
                uses_private_record_fields(CORROBORATION_HOME, &changed, NO_FACADE),
                "{case}"
            );
        }
    }

    #[test]
    fn borrowed_model_exception_cannot_authorize_bodies_or_other_callbacks() {
        let source = input();
        for path in [
            "src/events.rs",
            "src/semantic_capture.rs",
            "src/discovery/inventory_coordinator/semantics.rs",
        ] {
            assert!(model_marker(path, &source).is_some(), "{path}");
        }
        for changed in [
            source.replace("fn deliver_joint_seal(", "fn another_callback("),
            source.replace("model: &crate::semantics_objects::ObjectSemantics,", "model: crate::semantics_objects::ObjectSemantics,"),
            source.replace("model: &crate::semantics_objects::ObjectSemantics,", "model: &mut crate::semantics_objects::ObjectSemantics,"),
            source.replace("let was_joint =", "let _ = crate::semantics_objects::ObjectSemantics::default();\n        let was_joint ="),
            source.replace("let was_joint =", "let _: Option<crate::semantics_objects::ObjectSemantics> = None;\n        let was_joint ="),
            source.replace("let now_joint = self", "let _: Option<crate::semantics_objects::ObjectSemantics> = None;\n        let now_joint = self"),
            source.replace(
                ") -> crate::semantics_key_use::SealApplyOutcome {",
                ") -> crate::semantics_objects::ObjectSemantics {",
            ),
            format!("{source}\nfn deliver_joint_seal() {{}}"),
            format!("{source}\nfn transport(model: &crate::semantics_objects::ObjectSemantics) {{}}"),
        ] {
            assert!(model_marker(INPUT, &changed).is_some());
        }
        for marker in [
            "ObjectDomain",
            "OriginFact",
            "RefCut",
            "CallToken",
            "CompleteInputPrefix",
        ] {
            let changed = source.replace(
                "let was_joint =",
                &format!("let _ = {marker}::new();\n        let was_joint ="),
            );
            assert_eq!(model_marker(INPUT, &changed), Some(marker));
        }
    }
