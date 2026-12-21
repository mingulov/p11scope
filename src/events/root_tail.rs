//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/events.rs

use super::*;

pub(crate) const ROOT_TAIL_FENCE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

/// Decode budget the root tail adds per KiB of its snapshot, on top of
/// [`ROOT_TAIL_FENCE_TIMEOUT`]: about 47 us per 376 B record, about 9-10x
/// the cost measured live (about 5 us a record for a full 32 MiB ring), so a full 32 MiB ring gets about 4.2 s more and
/// a full 64 MiB ring about 8.4 s. The fixed timeout alone did not scale
/// with the ring: a full ring at the child's exit could miss it.
pub(crate) const ROOT_TAIL_DECODE_BUDGET_PER_KIB: std::time::Duration =
    std::time::Duration::from_micros(128);

/// The extra root-tail deadline a snapshot of `distance` bytes earns.
pub(crate) fn root_tail_decode_budget(distance: usize) -> std::time::Duration {
    ROOT_TAIL_DECODE_BUDGET_PER_KIB
        .saturating_mul(u32::try_from(distance.div_ceil(1024)).unwrap_or(u32::MAX))
}

/// Why an optional root retirement was abandoned while the report is still
/// finalized and published: a signal, or the root-tail deadline. Neither
/// loses a record; the ordinary terminal drain reduces the remaining ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RootTailAbandon {
    Cancelled,
    Deadline,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RootTailProgress {
    Pending,
    Yielded,
    Reached,
}

/// Owns the original child and retained map independently of borrowed drains.
pub(crate) struct OwnedRootTail {
    pub(super) exit: crate::run::OriginalRootExit,
    pub(super) positions: Option<aya::maps::ring_buf::RingBufPositions>,
    pub(super) remaining: usize,
    pub(super) deadline: std::time::Instant,
    pub(super) reached: bool,
    pub(super) failed: bool,
}

pub(crate) struct ConsumedOriginalRootTail {
    pub(super) exit: crate::run::OriginalRootExit,
}

impl ConsumedOriginalRootTail {
    pub(crate) fn domain(&self) -> u64 {
        self.exit.domain().id()
    }
}

impl OwnedRootTail {
    /// Copies only the saved boundary and progress; never samples the producer.
    #[cfg(test)]
    pub(crate) fn observed_boundary(
        &self,
    ) -> (Option<aya::maps::ring_buf::RingBufPositions>, usize, bool) {
        (self.positions, self.remaining, self.reached)
    }

    pub(crate) fn new(exit: crate::run::OriginalRootExit, deadline: std::time::Instant) -> Self {
        Self {
            exit,
            positions: None,
            remaining: 0,
            deadline,
            reached: false,
            failed: false,
        }
    }
    /// Test probe of every refusal reason, the deadline included.
    #[cfg(test)]
    pub(crate) fn check(&mut self, cancelled: bool, now: std::time::Instant) -> Result<()> {
        let reason = if self.failed {
            Some("previous failure")
        } else if cancelled {
            Some("cancelled")
        } else if now >= self.deadline {
            Some("deadline")
        } else {
            None
        };
        if let Some(reason) = reason {
            self.failed = true;
            anyhow::bail!(
                "root_tail_incomplete: {reason}; remaining={}",
                self.remaining
            );
        }
        Ok(())
    }
    /// A recorded failure stays a genuine error; the deadline is not checked
    /// here (the drain loop turns it into [`RootTailAbandon::Deadline`]).
    pub(super) fn check_failed(&mut self) -> Result<()> {
        if self.failed {
            anyhow::bail!(
                "root_tail_incomplete: previous failure; remaining={}",
                self.remaining
            );
        }
        Ok(())
    }
    /// A signal or the deadline abandons only this optional retirement, and
    /// the report is still published; a recorded failure remains a genuine
    /// error. The deadline wins over a signal so it is never relabeled as a
    /// cancellation. `now: None` skips the deadline: once the prefix is
    /// reached, completing it is never worse than abandoning it.
    pub(crate) fn abandonment(
        &mut self,
        cancelled: bool,
        now: Option<std::time::Instant>,
    ) -> Result<Option<(RootTailAbandon, usize)>> {
        self.check_failed()?;
        let reason = if now.is_some_and(|now| now >= self.deadline) {
            Some(RootTailAbandon::Deadline)
        } else if cancelled {
            Some(RootTailAbandon::Cancelled)
        } else {
            None
        };
        if reason.is_some() {
            self.failed = true;
        }
        Ok(reason.map(|reason| (reason, self.remaining)))
    }
    pub(crate) fn complete(self) -> Result<ConsumedOriginalRootTail> {
        anyhow::ensure!(
            self.reached && !self.failed,
            "root_tail_incomplete: prefix not reduced"
        );
        Ok(ConsumedOriginalRootTail { exit: self.exit })
    }
}
