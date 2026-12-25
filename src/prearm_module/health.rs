//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Terminal health gate for a pre-arm watch: which evidence voids a quiet
//! claim, and which end cause a voided claim takes.

use crate::discovery::identity::FileAnswer;
use crate::render::PrearmWatchEnd;

/// Terminal health for a quiet claim. An unread count or health cell
/// voids the claim. Attach failures, object changes and an unproven
/// held-fd identity are per module.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PrearmHealth {
    pub discovery_ring_loss: u64,
    pub discovery_state_failures: u64,
    pub discovery_read_failures: u64,
    pub discovery_truncated: u64,
    pub malformed_discovery: u64,
    pub discovery_abi_refusals: u64,
    pub kernel: crate::metrics::KernelEvidence,
    pub use_counts_known: bool,
    pub malformed_records: u64,
    pub link_gap: bool,
    pub own_attach_failures: bool,
    /// The watched object's terminal held-fd recheck did not prove it
    /// unchanged (a failed `fstat`, or the object is no longer pinned).
    pub identity_unproven: bool,
}

/// Outcome of one held-fd `(ino, size, ctime)` recheck of a watched
/// object. Only `Unchanged` proves identity: a failed check is never
/// success, and never a proven change either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdentityRecheck {
    Unchanged,
    Changed,
    Unproven,
}

impl IdentityRecheck {
    pub(crate) fn of(check: Result<FileAnswer, String>) -> Self {
        match check {
            Ok(FileAnswer::Proven) => Self::Unchanged,
            Ok(FileAnswer::Changed) => Self::Changed,
            Ok(FileAnswer::Reading | FileAnswer::Unreadable) | Err(_) => Self::Unproven,
        }
    }

    /// Whether this recheck proves the object unchanged. An object with
    /// no recheck at all is unproven.
    pub(crate) fn proven(check: Option<&Self>) -> bool {
        check == Some(&Self::Unchanged)
    }
}

/// Unread kernel cells whose loss is scope or identity uncertainty: cgroup
/// scope admission, ABI refusals and the owner/cookie/root control cells.
pub(crate) const SCOPE_IDENTITY_UNKNOWN_CELLS: u64 = crate::metrics::LEGACY_UNKNOWN_CGROUP_SCOPE
    | crate::metrics::LEGACY_UNKNOWN_ABI_REFUSALS
    | crate::metrics::LEGACY_UNKNOWN_OWNER
    | crate::metrics::LEGACY_UNKNOWN_COOKIE
    | crate::metrics::LEGACY_UNKNOWN_ROOT;

/// Final links can advance a watch only with complete counts and clean
/// discovery, call, scope, identity and link evidence.
pub(crate) fn idle_health_clean(health: &PrearmHealth) -> bool {
    health.use_counts_known
        && health.kernel.unknown_cells == 0
        && health.discovery_ring_loss == 0
        && health.discovery_state_failures == 0
        && health.discovery_read_failures == 0
        && health.discovery_truncated == 0
        && health.malformed_discovery == 0
        && health.discovery_abi_refusals == 0
        && health.kernel.ring_loss == 0
        && health.kernel.start_insert_failures == 0
        && health.kernel.unmatched_returns == 0
        && health.kernel.rv_update_failures == 0
        && health.kernel.cgroup_scope_failures == 0
        && health.kernel.semantic_capture_failures == 0
        && health.kernel.template_tail_failures == 0
        && health.kernel.unregistered_mechanisms == 0
        && health.kernel.abi_refusals == 0
        && health.kernel.control.evidence().complete()
        && health.malformed_records == 0
        && !health.link_gap
        && !health.own_attach_failures
        && !health.identity_unproven
}

/// Loss cause for a health-dirty armed watch: scope/identity uncertainty
/// (a known scope refusal, an unread scope/identity cell, or an unproven
/// held-fd identity) truncates as `scope_uncertain`, other loss as
/// `health_loss`. Both close at the last proven-clean bound, never at the
/// detection instant.
pub(crate) fn prearm_loss_cause(health: &PrearmHealth) -> PrearmWatchEnd {
    if health.identity_unproven
        || health.kernel.unknown_cells & SCOPE_IDENTITY_UNKNOWN_CELLS != 0
        || health.kernel.cgroup_scope_failures > 0
        || health.kernel.abi_refusals > 0
        || health.discovery_abi_refusals > 0
        || !health.kernel.control.evidence().complete()
    {
        PrearmWatchEnd::ScopeUncertain
    } else {
        PrearmWatchEnd::HealthLoss
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quiet() -> PrearmHealth {
        PrearmHealth {
            discovery_ring_loss: 0,
            discovery_state_failures: 0,
            discovery_read_failures: 0,
            discovery_truncated: 0,
            malformed_discovery: 0,
            discovery_abi_refusals: 0,
            kernel: crate::metrics::KernelEvidence::default(),
            use_counts_known: true,
            malformed_records: 0,
            link_gap: false,
            own_attach_failures: false,
            identity_unproven: false,
        }
    }

    /// An unproven held-fd identity voids the quiet claim and closes as
    /// scope uncertainty, never as plain health loss.
    #[test]
    fn unproven_identity_refuses_idle_as_scope_uncertainty() {
        assert!(idle_health_clean(&quiet()));
        let mut unproven = quiet();
        unproven.identity_unproven = true;
        assert!(!idle_health_clean(&unproven));
        assert_eq!(prearm_loss_cause(&unproven), PrearmWatchEnd::ScopeUncertain);
        // Identity precedence holds beside an ordinary loss.
        unproven.kernel.ring_loss = 1;
        assert_eq!(prearm_loss_cause(&unproven), PrearmWatchEnd::ScopeUncertain);
    }

    /// The recheck mapping: only `Ok(true)` proves identity; a failed
    /// check and a missing recheck stay unproven.
    #[test]
    fn identity_recheck_proves_only_an_unchanged_object() {
        let table = [
            (Ok(FileAnswer::Proven), IdentityRecheck::Unchanged, true),
            (Ok(FileAnswer::Changed), IdentityRecheck::Changed, false),
            (Ok(FileAnswer::Reading), IdentityRecheck::Unproven, false),
            (Ok(FileAnswer::Unreadable), IdentityRecheck::Unproven, false),
            (Err("fstat".to_string()), IdentityRecheck::Unproven, false),
        ];
        for (check, want, proven) in table {
            let got = IdentityRecheck::of(check);
            assert_eq!(got, want);
            assert_eq!(IdentityRecheck::proven(Some(&got)), proven, "{want:?}");
        }
        assert!(!IdentityRecheck::proven(None));
    }

    /// Unread cells: each scope/identity cell closes as scope uncertainty,
    /// every other unread cell (including future bits) as health loss.
    #[test]
    fn unread_scope_identity_cells_close_scope_uncertain() {
        use crate::metrics::LEGACY_UNKNOWN_CELLS;
        let scope = [
            "cgroup_scope_failures",
            "abi_refusals",
            "owner",
            "cookie",
            "root",
        ];
        let mut seen = 0;
        for (name, bit) in LEGACY_UNKNOWN_CELLS {
            let mut health = quiet();
            health.kernel.unknown_cells = *bit;
            assert!(!idle_health_clean(&health), "{name}");
            let want = if scope.contains(name) {
                seen += 1;
                PrearmWatchEnd::ScopeUncertain
            } else {
                PrearmWatchEnd::HealthLoss
            };
            assert_eq!(prearm_loss_cause(&health), want, "{name}");
        }
        assert_eq!(seen, scope.len(), "every scope cell is named");
        let mut future = quiet();
        future.kernel.unknown_cells = 1 << 63;
        assert_eq!(prearm_loss_cause(&future), PrearmWatchEnd::HealthLoss);
    }
}
