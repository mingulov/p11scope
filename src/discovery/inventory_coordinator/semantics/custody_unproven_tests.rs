//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The `caller_custody_unproven` gap names the caller's pid when known.

use super::*;
use crate::discovery::caller_registry::{ExeIdentity, ImageAuthority, RegistryLimits};
use crate::discovery::hooks::HookRegistry;
use std::process::{Child, Command, Stdio};

/// A source whose custody reference is always refused.
struct NoCustodySource;

impl ProcessSource for NoCustodySource {
    type Pin = PidPin;
    fn open(&mut self, pid: u32) -> Result<PidPin, String> {
        OsProcessSource.open(pid)
    }
    fn still_the_same(&self, pin: &PidPin) -> bool {
        OsProcessSource.still_the_same(pin)
    }
    fn start_time(&self, pid: u32) -> Option<u64> {
        OsProcessSource.start_time(pid)
    }
    fn exe_identity(&self, pid: u32) -> Option<ExeIdentity> {
        OsProcessSource.exe_identity(pid)
    }
    fn gone(&self, pid: u32) -> bool {
        OsProcessSource.gone(pid)
    }
    fn proven_exited(&self, pid: u32) -> bool {
        OsProcessSource.proven_exited(pid)
    }
    fn leader_proven_live(&self, pid: u32, pin: &PidPin) -> bool {
        OsProcessSource.leader_proven_live(pid, pin)
    }
    fn shared_semantic_custody(&self, pin: &Arc<PidPin>) -> Option<Arc<PidPin>> {
        Some(pin.clone())
    }
    fn semantic_custody_ref<'pin>(&self, _pin: &'pin PidPin) -> Option<&'pin PidPin> {
        None
    }
}

fn refuse(
    coordinator: &mut InventoryCoordinator<NoCustodySource>,
    caller: CallerId,
    domain: NativeDomainId,
) {
    assert!(
        coordinator
            .prepare_legacy_semantic_candidate(caller, domain)
            .is_none()
    );
    #[cfg(feature = "custody-diag")]
    let diag = coordinator.diagnose_legacy_custody(caller, domain);
    coordinator.semantic_custody_unproven(
        caller,
        #[cfg(feature = "custody-diag")]
        diag,
    );
}

fn custody_gaps(
    coordinator: &InventoryCoordinator<NoCustodySource>,
) -> Vec<crate::discovery::caller_registry::RegistryGap> {
    coordinator
        .registry
        .staged_gaps_for_test()
        .into_iter()
        .filter(|gap| gap.subject == "semantic admission refused")
        .collect()
}

fn coordinator_with_sleeper() -> (InventoryCoordinator<NoCustodySource>, Child, CallerId) {
    let child = Command::new("sleep")
        .arg("120")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sleep");
    let mut coordinator = InventoryCoordinator::new(
        Scope::System,
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        NoCustodySource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    let caller = coordinator
        .adapter
        .admit(child.id(), ImageAuthority::ScanPinned, 1)
        .expect("admit the sleeper");
    (coordinator, child, caller)
}

#[test]
fn custody_unproven_gap_names_caller_and_pid() {
    let (mut coordinator, mut child, caller) = coordinator_with_sleeper();
    refuse(&mut coordinator, caller, NativeDomainId::mint());
    let gaps = custody_gaps(&coordinator);
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].reason, "caller_custody_unproven");
    assert_eq!(gaps[0].caller, Some(caller));
    assert_eq!(gaps[0].pid, Some(child.id()));
    assert_eq!((gaps[0].module, gaps[0].budget.is_none()), (None, true));
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn custody_unproven_gap_keeps_pid_null_for_an_unknown_caller() {
    let (mut coordinator, mut child, _) = coordinator_with_sleeper();
    let unknown = CallerId(u32::MAX);
    coordinator.semantic_custody_unproven(
        unknown,
        #[cfg(feature = "custody-diag")]
        coordinator.diagnose_legacy_custody(unknown, NativeDomainId::mint()),
    );
    let gaps = custody_gaps(&coordinator);
    assert_eq!(gaps.len(), 1);
    assert_eq!((gaps[0].caller, gaps[0].pid), (Some(unknown), None));
    let _ = child.kill();
    let _ = child.wait();
}

/// Contract: the diagnostic feature is not on by default and its module,
/// its stderr line and its call arguments all sit behind the feature gate,
/// so a build without it carries none of them.
#[test]
fn custody_diag_is_off_by_default_and_gated_everywhere() {
    let manifest = include_str!("../../../../Cargo.toml");
    let features: toml::Table = toml::from_str(manifest).unwrap();
    let features = features["features"].as_table().unwrap();
    assert_eq!(
        features["custody-diag"].as_array().map(Vec::len),
        Some(0),
        "custody-diag enables nothing else"
    );
    for (name, enables) in features {
        if name == "default" {
            assert!(
                !enables.to_string().contains("custody-diag"),
                "custody-diag must never be a default feature"
            );
        } else {
            assert!(
                !enables.to_string().contains("custody-diag"),
                "no feature may pull custody-diag in: {name}"
            );
        }
    }
    // Every mention of the diagnostic in production sources is under a
    // `cfg(feature = "custody-diag")` attribute within the three lines
    // before it (module decl, call args, let, mark_ready).
    for (path, text) in [
        ("semantics.rs", include_str!("../semantics.rs")),
        ("publication.rs", include_str!("../publication.rs")),
        (
            "joint.rs",
            include_str!("../../../inventory/semantics/joint.rs"),
        ),
        ("seal.rs", include_str!("../../../inventory/seal.rs")),
    ] {
        let lines: Vec<&str> = text.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            let uses = line.contains("diagnose_legacy_custody")
                || line.contains("diagnose_scoped_custody")
                || line.contains("custody_diag::")
                || line.contains("emit_custody_diag");
            // Doc comments, this test's own needles and test code are exempt.
            if !uses || line.trim_start().starts_with("//") || path.ends_with("tests.rs") {
                continue;
            }
            let gated = (index.saturating_sub(6)..=index)
                .any(|at| lines[at].contains("feature = \"custody-diag\""));
            assert!(
                gated,
                "{path}:{} is not behind the custody-diag gate",
                index + 1
            );
        }
    }
}
