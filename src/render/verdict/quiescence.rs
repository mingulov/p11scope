//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Terminal stop-gate evidence.
use super::*;

/// How the terminal stop gate ended (owner ruling B, 2026-09-25).
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QuiescenceState {
    /// No terminal stop gate ran: a live snapshot, or a path that never
    /// reached the terminal drain.
    #[default]
    NotReached,
    /// The stop gate observed quiescence (Q): no admitted BPF body was
    /// still running, and both terminal drains ran to the positions read
    /// at Q.
    Proven,
    /// The owner budget expired without Q (`QuiescenceUnproven`).
    Unproven,
}

/// Terminal stop-gate evidence: the quiescence outcome and the two post-Q
/// invariant flags (a record past the Q position on either ring means an
/// ungated writer). Published so the reason a drain stayed unproven is in
/// the document, not only on stderr.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct StopQuiescence {
    pub state: QuiescenceState,
    pub post_q_events: bool,
    pub post_q_discovery: bool,
}

impl StopQuiescence {
    /// Owner ruling B: a proven Q plus a drain to the Q positions proves
    /// the terminal drain, on x86_64 only. Either post-Q flag, an unproven
    /// or missing Q, or another architecture keeps it unproven.
    pub fn proves_drain(&self) -> bool {
        self.proves_drain_on(DRAIN_PROOF_ARCH)
    }

    /// The ruling with the architecture decision injected, so the arm64
    /// cell is testable on an x86_64 host.
    pub(crate) fn proves_drain_on(&self, arch_proves: bool) -> bool {
        arch_proves
            && self.state == QuiescenceState::Proven
            && !self.post_q_events
            && !self.post_q_discovery
    }
}
