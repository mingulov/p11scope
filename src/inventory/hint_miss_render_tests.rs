//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The `--module` miss line says what the scans saw, stands once however
//! many passes missed, and goes away when the capture has seen the library after all.
use super::*;
use crate::discovery::caller_registry::{AdmissionState, ImageAuthority, ModuleInfo, RegistryGap};
use crate::discovery::scan::HINT_NOT_MAPPED_REASON;
use crate::inventory_present::{Presentation, render_snapshot_with_verbosity};

#[test]
fn module_miss_line_stands_once_and_leaves_once_the_library_is_seen() {
    let mut coordinator = InventoryCoordinator::new(
        Scope::Pid(std::process::id()),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    let softhsm = "/usr/lib/softhsm/libsofthsm2.so";
    for _ in 0..26 {
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: softhsm.into(),
            reason: HINT_NOT_MAPPED_REASON.into(),
            budget: None,
            units: None,
        });
    }
    coordinator.commit_batch(false).unwrap();
    let text = |coordinator: &InventoryCoordinator<OsProcessSource>| {
        let presentation = Presentation::capture(coordinator, "pid:7", 90, 120, 1);
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise)
    };
    let missed = text(&coordinator);
    let shown: Vec<&str> = missed
        .lines()
        .filter(|line| line.contains("libsofthsm2.so"))
        .collect();
    assert_eq!(
        shown,
        vec![
            "  1 x /usr/lib/softhsm/libsofthsm2.so - no scan saw it mapped; short programs may \
             have used it"
        ],
        "{missed}"
    );

    let pid = std::process::id();
    let caller = coordinator
        .adapter_mut()
        .admit(pid, ImageAuthority::ScanPinned, 100)
        .unwrap();
    coordinator.registry_mut().note_mapping(
        caller,
        pid,
        ModuleInfo {
            path: softhsm.into(),
            key: ModuleKey::known(
                crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 11),
                Some("sha0011".into()),
            ),
            double_loaded: false,
            build_id: None,
            identity_source: Some("mountinfo".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(2),
            admission_reasons: Vec::new(),
        },
        100,
    );
    coordinator.commit_batch(false).unwrap();
    let seen = text(&coordinator);
    assert!(!seen.contains("saw it mapped"), "{seen}");
}
