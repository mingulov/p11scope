
    #[test]
    #[cfg(not(feature = "stub-object-attributes"))]
    fn inventory_key_sizes_parses_with_key_operations_full() {
        // FULL builds accept the flag beside --key-operations, on every
        // scope, whichever order the flags arrive in.
        for scope in [
            vec!["--pid", "7"],
            vec!["--cgroup", "/sys/fs/cgroup/p11scope.slice"],
            vec!["--system"],
        ] {
            for extra in [
                vec!["--key-operations", "--key-sizes"],
                vec!["--key-sizes", "--key-operations"],
            ] {
                let mut argv = vec!["inventory"];
                argv.extend(scope.clone());
                argv.extend(extra);
                let Command::Inventory(parsed) = parse(args(&argv)).unwrap() else {
                    panic!("{argv:?} should parse as inventory");
                };
                assert!(parsed.key_operations, "{argv:?} should opt into operations");
                assert!(parsed.key_sizes, "{argv:?} should opt into sizes");
            }
        }
    }

    #[test]
    #[cfg(not(feature = "stub-object-attributes"))]
    fn inventory_key_sizes_without_key_operations_refused_full() {
        // FULL builds refuse the exact shape: sizes need operations.
        for argv in [
            vec!["inventory", "--pid", "7", "--key-sizes"],
            vec![
                "inventory",
                "--pid",
                "7",
                "--key-sizes",
                "--capture",
                "native",
            ],
        ] {
            assert!(
                matches!(parse(args(&argv)), Err(CliError::Usage { message, topic: HelpTopic::Inventory })
                    if message.contains("--key-sizes requires --key-operations")),
                "{argv:?} should refuse --key-sizes without --key-operations"
            );
        }
    }

    /// The `--version` flavor names exactly what a limited build
    /// cannot do, matching the `--key-sizes`/`--provider-info`
    /// refusals: `full`, or the limited capability note.
    #[test]
    fn build_flavor_names_exactly_what_a_limited_build_lacks() {
        let flavor = crate::build_flavor();
        if cfg!(feature = "stub-object-attributes") {
            assert_eq!(flavor, "limited: no key-size or provider-info capture");
        } else {
            assert_eq!(flavor, "full");
        }
    }

    #[test]
    #[cfg(feature = "stub-object-attributes")]
    fn inventory_key_sizes_refused_under_p0() {
        // P0 builds omit the length programs, so the flag refuses with
        // the named plain-words reason — alone (precedence over the
        // requires-key-operations refusal) and beside --key-operations.
        for argv in [
            vec!["inventory", "--pid", "7", "--key-sizes"],
            vec!["inventory", "--pid", "7", "--key-operations", "--key-sizes"],
        ] {
            assert!(
                matches!(parse(args(&argv)), Err(CliError::Usage { message, topic: HelpTopic::Inventory })
                    if message.contains("--key-sizes requires key-size capture (this build was made without it)")),
                "{argv:?} should refuse --key-sizes under P0"
            );
        }
    }

    #[test]
    fn inventory_help_names_key_sizes_flag() {
        // The flag, its usage slot beside --key-operations, and the
        // §10.5 sentence are pinned where the inventory flag surface
        // is pinned. The sentence renders the spec's em-dash as a
        // hyphen-minus: human output stays ASCII-only (render twin).
        let help = HelpTopic::Inventory.text();
        assert!(help.contains("[--key-sizes]"), "{help}");
        assert!(
            help.contains(
                "--key-sizes also infers key sizes from operation lengths \
                 (needs --key-operations; off by default - token-reported and \
                 creation-template sizes and inferred families are still shown \
                 without it)."
            ),
            "{help}"
        );
    }

    // ------------------------------------------------------------------
    // --provider-info opt-in (v0.8.0 keymeta Task 7, spec §17).
    // ------------------------------------------------------------------

    #[test]
    fn inventory_provider_info_defaults_off() {
        // Absent means off, on every scope and in every build flavor.
        for scope in [
            vec!["--pid", "7"],
            vec!["--cgroup", "/sys/fs/cgroup/p11scope.slice"],
            vec!["--system"],
        ] {
            let mut argv = vec!["inventory"];
            argv.extend(scope);
            let Command::Inventory(parsed) = parse(args(&argv)).unwrap() else {
                panic!("{argv:?} should parse as inventory");
            };
            assert!(!parsed.provider_info, "{argv:?} should default off");
        }
        // --key-operations alone never implies --provider-info.
        let Command::Inventory(parsed) =
            parse(args(&["inventory", "--pid", "7", "--key-operations"])).unwrap()
        else {
            panic!("expected inventory");
        };
        assert!(
            !parsed.provider_info,
            "key-operations alone leaves info off"
        );
    }

    #[test]
    #[cfg(not(feature = "stub-object-attributes"))]
    fn inventory_provider_info_parses_standalone_full() {
        // FULL builds accept the flag alone (it needs no other
        // flag) and beside --key-operations, on every scope,
        // whichever order the flags arrive in.
        for scope in [
            vec!["--pid", "7"],
            vec!["--cgroup", "/sys/fs/cgroup/p11scope.slice"],
            vec!["--system"],
        ] {
            for extra in [
                vec!["--provider-info"],
                vec!["--key-operations", "--provider-info"],
                vec!["--provider-info", "--key-operations"],
            ] {
                let mut argv = vec!["inventory"];
                argv.extend(scope.clone());
                argv.extend(extra);
                let Command::Inventory(parsed) = parse(args(&argv)).unwrap() else {
                    panic!("{argv:?} should parse as inventory");
                };
                assert!(parsed.provider_info, "{argv:?} should opt into info");
            }
        }
    }

    #[test]
    fn inventory_provider_info_refused_under_scan() {
        // Info needs native attach: scan pairings refuse by name,
        // whichever order the flags arrive in.
        for argv in [
            vec![
                "inventory",
                "--pid",
                "7",
                "--capture",
                "scan",
                "--provider-info",
            ],
            vec![
                "inventory",
                "--pid",
                "7",
                "--provider-info",
                "--capture",
                "scan",
            ],
        ] {
            assert!(
                matches!(parse(args(&argv)), Err(CliError::Usage { message, topic: HelpTopic::Inventory })
                    if message.contains("--provider-info requires --capture auto or native")),
                "{argv:?} should refuse --provider-info under scan"
            );
        }
    }

    #[test]
    #[cfg(feature = "stub-object-attributes")]
    fn inventory_provider_info_refused_under_p0() {
        // P0 builds omit the info programs, so the flag refuses with
        // the named plain-words reason — alone (precedence over the
        // scan refusal) and beside --key-operations.
        for argv in [
            vec!["inventory", "--pid", "7", "--provider-info"],
            vec![
                "inventory",
                "--pid",
                "7",
                "--key-operations",
                "--provider-info",
            ],
        ] {
            assert!(
                matches!(parse(args(&argv)), Err(CliError::Usage { message, topic: HelpTopic::Inventory })
                    if message.contains("--provider-info requires provider-info capture (this build was made without it)")),
                "{argv:?} should refuse --provider-info under P0"
            );
        }
    }

    /// The programmatic `--key-sizes` mirror refuses with the same
    /// plain-words P0 message as the parse site, before anything
    /// loads — alone (precedence over the key-operations
    /// requirement) and beside --key-operations.
    #[test]
    #[cfg(feature = "stub-object-attributes")]
    fn inventory_programmatic_key_sizes_refused_under_p0() {
        for key_operations in [false, true] {
            let error = crate::inventory::run(
                ScopeArg::Pid(7),
                &[],
                &[],
                &[],
                &[],
                &[],
                &crate::discovery::hooks::HookRegistry::builtin(),
                false,
                None,
                None,
                None,
                None,
                None,
                false,
                None,
                None,
                None,
                None,
                CaptureMode::Native,
                crate::attach::BackendSelection::default(),
                None,
                None,
                IdentityBackendSelection::default(),
                false,
                CallerMetadataMode::default(),
                key_operations,
                true,
                false,
                false,
            )
            .unwrap_err();
            assert!(
                format!("{error:#}").contains(
                    "--key-sizes requires key-size capture (this build was made without it)"
                ),
                "key_operations={key_operations}: {error:#}"
            );
        }
    }

    /// The programmatic `--provider-info` mirror refuses with the
    /// same plain-words P0 message as the parse site, before anything
    /// loads — alone and beside --key-operations.
    #[test]
    #[cfg(feature = "stub-object-attributes")]
    fn inventory_programmatic_provider_info_refused_under_p0() {
        for key_operations in [false, true] {
            let error = crate::inventory::run(
                ScopeArg::Pid(7),
                &[],
                &[],
                &[],
                &[],
                &[],
                &crate::discovery::hooks::HookRegistry::builtin(),
                false,
                None,
                None,
                None,
                None,
                None,
                false,
                None,
                None,
                None,
                None,
                CaptureMode::Native,
                crate::attach::BackendSelection::default(),
                None,
                None,
                IdentityBackendSelection::default(),
                false,
                CallerMetadataMode::default(),
                key_operations,
                false,
                true,
                false,
            )
            .unwrap_err();
            assert!(
                format!("{error:#}").contains(
                    "--provider-info requires provider-info capture (this build was made without it)"
                ),
                "key_operations={key_operations}: {error:#}"
            );
        }
    }

    #[test]
    fn inventory_help_names_provider_info_flag() {
        // The flag, its usage slot beside --key-sizes, and the §17
        // sentence are pinned where the inventory flag surface is
        // pinned. Human output stays ASCII-only (render twin).
        let help = HelpTopic::Inventory.text();
        assert!(help.contains("[--provider-info]"), "{help}");
        assert!(
            help.contains(
                "--provider-info also captures provider, token and mechanism info \
                 (needs --capture auto or native; off by default - without it \
                 provider_observations stays absent)."
            ),
            "{help}"
        );
    }
