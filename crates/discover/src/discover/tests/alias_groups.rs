//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Discover alias and selection-bound twins.
use super::*;

    #[test]
    fn selector_zero_retains_a_selected_count_only_observation() {
        let evidence = selection_records(
            (
                SelectionAcquisition::Queried,
                vec![RawSelectionQuery {
                    selector: 0,
                    request: selection_request(0, 0),
                    rv: 0,
                    result: Some(RawSelectionResult {
                        name: SelectionNameClass::ExactStandard,
                        version: SelectionVersionClass::V3_0,
                        flags: 0,
                        table: Some((
                            SelectionTable {
                                id: 0,
                                version: Version { major: 3, minor: 0 },
                                walk: WalkOutcome::Full,
                                functions: vec![],
                                semantic_authorized: false,
                            },
                            TableOrigin::File {
                                object: ObjectKey {
                                    device: Device { major: 1, minor: 1 },
                                    inode: 1,
                                },
                                file_offset: 0,
                            },
                        )),
                        inventory_matches: vec![],
                    }),
                    helper_failure: None,
                }],
            ),
            &[],
        );
        assert_eq!(
            evidence.queries[0].authority,
            SelectionAuthority::SelectionCountOnly
        );
        assert_eq!(evidence.queries[0].selection_table, Some(0));
        assert_eq!(evidence.tables.len(), 1);
    }

    #[test]
    fn selection_inventory_matches_are_bounded_at_sixteen() {
        let surfaces = (0..17)
            .map(|_| surface_with(Vec::new()))
            .collect::<Vec<_>>();
        let evidence_for = |count| {
            selection_records(
                (
                    SelectionAcquisition::Queried,
                    vec![RawSelectionQuery {
                        selector: 0,
                        request: selection_request(0, 0),
                        rv: 0,
                        result: Some(RawSelectionResult {
                            name: SelectionNameClass::ExactStandard,
                            version: SelectionVersionClass::V3_0,
                            flags: 0,
                            table: None,
                            inventory_matches: (0..count).collect(),
                        }),
                        helper_failure: None,
                    }],
                ),
                &surfaces,
            )
        };

        let boundary = evidence_for(16);
        assert_eq!(boundary.queries[0].inventory_matches.len(), 16);
        assert!(!boundary.selection_truncated);

        let evidence = evidence_for(17);

        assert_eq!(
            evidence.queries[0]
                .inventory_matches
                .iter()
                .map(|matched| matched.surface)
                .collect::<Vec<_>>(),
            (0..16).collect::<Vec<_>>()
        );
        assert!(evidence.selection_truncated);
    }

    #[test]
    fn only_bare_names_resolve_inside_the_provider_directory() {
        for name in ["libmozsqlite3.so", "libnspr4.so", "a", "x.y"] {
            assert!(is_bare_library_name(name), "{name}");
        }
        for name in [
            "",
            ".",
            "..",
            "sub/dir.so",
            "/lib/x86_64-linux-gnu/libc.so.6",
            "a\0b",
        ] {
            assert!(!is_bare_library_name(name), "{name:?}");
        }
    }

    #[test]
    fn alias_groups_require_two_distinct_names() {
        let surfaces = vec![
            surface_with(vec![resolved("C_Sign", 0x10)]),
            surface_with(vec![resolved("C_Sign", 0x10)]),
        ];
        assert!(alias_groups(&surfaces).is_empty());

        let surfaces = vec![surface_with(vec![
            resolved("C_GetFunctionStatus", 0x20),
            resolved("C_CancelFunction", 0x20),
        ])];
        let groups = alias_groups(&surfaces);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].entries.len(), 2);
    }
