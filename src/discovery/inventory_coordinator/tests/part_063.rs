// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov

/// What the capture saw of a program that the kernel never confirmed.
#[derive(Clone, Copy, Debug)]
enum Matched {
    /// Every call is in the program's own row.
    All,
    /// Three calls of the library were matched to no program.
    Some,
    /// A second library of the program has no counted call.
    OneLibraryQuiet,
}

/// The missing confirmation is a note only when no call can have been lost by
/// it. Otherwise it stays a gap.
#[test]
fn a_refusal_that_lost_no_call_is_a_note_at_the_end() {
    use crate::discovery::caller_registry::GapClass;
    for matched in [Matched::All, Matched::Some, Matched::OneLibraryQuiet] {
        let mut coordinator = coordinator();
        let pid = std::process::id();
        let caller = coordinator
            .adapter
            .admit(pid, ImageAuthority::ScanPinned, 40)
            .unwrap();
        let library = |inode: u64, path: &str| {
            let key = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, inode), Some(format!("sha{inode}")));
            let info = ModuleInfo {
                path: path.into(),
                key: key.clone(),
                double_loaded: false,
                build_id: None,
                identity_source: Some("mountinfo".into()),
                admission: AdmissionState::Admitted,
                admission_class: Some("exact".into()),
                admission_endpoints: Some(2),
                admission_reasons: Vec::new(),
            };
            (key, info)
        };
        let (key, info) = library(11, "/lib/a.so");
        let registry = coordinator.registry_mut();
        registry.note_mapping(caller, pid, info, 100);
        registry.note_counted_use(None, caller, &key, 5, 110, 110, 0);
        let row = ActivationDelay::Unsettled.row(caller, pid);
        registry.record_gap(row.clone());
        match matched {
            Matched::All => {}
            Matched::Some => registry.note_unbound_witness_with_image(
                vec![key],
                120,
                crate::discovery::native_binding::UnboundReason::EvidenceIncomplete,
                3,
                None,
            ),
            Matched::OneLibraryQuiet => {
                registry.note_mapping(caller, pid, library(12, "/lib/quiet.so").1, 100);
            }
        }
        coordinator.note_counted_delays();
        coordinator.commit_batch(false).unwrap();

        let registry = coordinator.registry();
        let class = (registry.gaps().iter().zip(registry.gap_classes()))
            .find_map(|(gap, class)| (*gap == row).then_some(*class));
        let told = crate::inventory_present::Presentation::capture(&coordinator, "test", 0, 1, 1);
        let text = crate::inventory_present::render_snapshot_with_verbosity(
            &told,
            crate::cli::TextVerbosity::Concise,
        );
        match matched {
            Matched::All => {
                assert_eq!(
                    class,
                    Some(GapClass::Note(ActivationDelay::Unsettled.note())),
                    "{text}"
                );
                assert!(text.contains("coverage: complete"), "{text}");
            }
            Matched::Some => {
                assert_eq!(class, Some(GapClass::Loss), "{text}");
                assert!(text.contains("coverage: partial"), "{text}");
                assert!(text.contains("at least 3"), "{text}");
            }
            Matched::OneLibraryQuiet => {
                assert_eq!(class, Some(GapClass::Loss), "{text}");
                assert!(text.contains("coverage: partial"), "{text}");
            }
        }
    }
}
