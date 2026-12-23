//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The driver's one outstanding commit request, from request to receipt.

use super::*;

pub(super) enum Demand {
    Requested {
        engine_changed: bool,
    },
    Bound {
        original: RawQuantumIdentity,
        base_revision: u64,
    },
    Published(BatchReceipt),
}

owned_state! {
    #[derive(Default)]
    pub(super) struct CommitDemand {
        demand: Option<Demand>,
        /// The registry revision the current transaction was prepared on.
        prepared_base: u64,
    }
}

impl CommitDemand {
    /// Whether a request is not yet answered to the driver.
    pub(super) fn outstanding(&self) -> bool {
        self.demand.is_some()
    }

    pub(super) fn request(&mut self, engine_changed: bool) {
        self.demand = Some(Demand::Requested { engine_changed });
    }

    /// Whether a request waits for a transaction to bind it.
    pub(super) fn requested(&self) -> bool {
        matches!(self.demand, Some(Demand::Requested { .. }))
    }

    pub(super) fn published(&self) -> bool {
        matches!(self.demand, Some(Demand::Published(_)))
    }

    /// Hand a published receipt to the driver and close the request.
    pub(super) fn take_published(&mut self) -> JointCommitProgress {
        if !self.published() {
            return JointCommitProgress::Pending;
        }
        let Some(Demand::Published(receipt)) = self.demand.take() else {
            unreachable!()
        };
        JointCommitProgress::Published(receipt)
    }

    /// A transaction is prepared on `base_revision`: a waiting request is
    /// bound to it. Returns the request's engine-changed flag, or `false`
    /// when no request waited.
    pub(super) fn bind(&mut self, original: RawQuantumIdentity, base_revision: u64) -> bool {
        self.prepared_base = base_revision;
        match self.demand {
            Some(Demand::Requested { engine_changed }) => {
                // Attempt recorded before the engine/cgroup callback.
                self.demand = Some(Demand::Bound {
                    original,
                    base_revision,
                });
                engine_changed
            }
            _ => false,
        }
    }

    pub(super) fn prepared_base(&self) -> u64 {
        self.prepared_base
    }

    /// The transaction published. A bound request takes the receipt;
    /// `false` when it was bound to another transaction.
    pub(super) fn publish(
        &mut self,
        identity: RawQuantumIdentity,
        base: u64,
        receipt: BatchReceipt,
    ) -> bool {
        if let Some(Demand::Bound {
            original,
            base_revision,
        }) = self.demand
        {
            if original != identity || base_revision != base {
                return false;
            }
            self.demand = Some(Demand::Published(receipt));
        }
        true
    }

    /// A re-arm ended the bound transaction: close its request. Returns
    /// whether one was bound.
    pub(super) fn drop_bound(&mut self) -> bool {
        let bound = matches!(self.demand, Some(Demand::Bound { .. }));
        if bound {
            self.demand = None;
        }
        bound
    }

    #[cfg(test)]
    pub(super) fn label_for_test(&self) -> &'static str {
        match self.demand {
            None => "None",
            Some(Demand::Requested { .. }) => "Requested",
            Some(Demand::Bound { .. }) => "Bound",
            Some(Demand::Published(_)) => "Published",
        }
    }
}
