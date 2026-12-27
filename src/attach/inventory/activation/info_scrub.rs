//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/inventory/activation.rs

#[cfg(not(feature = "stub-object-attributes"))]
use super::*;

/// Rows cleared per INFO_START scrub step (spec §17.4): each
/// retirement poll does at most this many zero-verify-remove rows,
/// then yields. The poll loop owns the stop deadline; steps resume
/// from carried progress.
#[cfg(not(feature = "stub-object-attributes"))]
pub(super) const INFO_SCRUB_BATCH: usize = scopekit_credit::STRIDE as usize;

/// Native map operations per INFO_START scrub poll (spec §17.4,
/// INV-2): one map-shape validation plus the 64-row table batch —
/// one enumeration plus zero, read-back and remove per row
/// (1 + 64×4). A full batch spends the allowance and defers its
/// terminal emptiness observation to the next poll. No native call
/// starts once the allowance is spent or the stop deadline passes.
#[cfg(not(feature = "stub-object-attributes"))]
pub(super) const INFO_SCRUB_OPS_PER_POLL: u64 = 257;

/// One retirement poll's native-operation allowance for the
/// INFO_START scrub (spec §17.4, INV-2): at most
/// `INFO_SCRUB_OPS_PER_POLL` map operations, and none at or past
/// the stop `deadline`. The clock injects so tests script expiry
/// without racing the wall clock.
#[cfg(not(feature = "stub-object-attributes"))]
pub(super) struct ScrubBudget<F: FnMut() -> Instant> {
    pub(super) ops_remaining: u64,
    pub(super) deadline: Instant,
    pub(super) now: F,
}

#[cfg(not(feature = "stub-object-attributes"))]
impl<F: FnMut() -> Instant> ScrubBudget<F> {
    pub(super) fn per_poll(deadline: Instant, now: F) -> Self {
        Self {
            ops_remaining: INFO_SCRUB_OPS_PER_POLL,
            deadline,
            now,
        }
    }

    pub(super) fn expired(&mut self) -> bool {
        (self.now)() >= self.deadline
    }
}

/// One INFO_START row source for the stop scrub (spec §17.4). The
/// real impl drives the kernel map; tests drive an in-memory fake.
/// The row lifecycle splits into its three native substeps so a
/// step that yields mid-row resumes at the pending substep instead
/// of redoing finished work.
#[cfg(not(feature = "stub-object-attributes"))]
pub(super) trait InfoScrubTable {
    /// The map's capacity: clearing this many rows without emptying
    /// saturates (concurrent inserts or an unremovable row).
    fn capacity(&self) -> u32;
    /// Any remaining row's key, or `None` when empty.
    fn first_key(&mut self) -> Result<Option<[u8; 16]>>;
    /// Zero one row's value (BPF_EXIST forbids manufacturing an
    /// owner: a failed delete leaves no private pointer bytes).
    fn zero_row(&mut self, key: &[u8; 16]) -> Result<(), ScrubRowError>;
    /// Verify one row reads back zero.
    fn verify_row_zero(&mut self, key: &[u8; 16]) -> Result<(), ScrubRowError>;
    /// Remove one zeroed row.
    fn remove_row(&mut self, key: &[u8; 16]) -> Result<(), ScrubRowError>;
}

/// What one scrub row operation found: the row gone (an in-flight
/// return removed it between polls — the stale cursor clears and
/// the step re-enumerates) or a concrete failure (retryable and
/// reportable, the cursor kept).
#[cfg(not(feature = "stub-object-attributes"))]
#[derive(Debug)]
pub(super) enum ScrubRowError {
    Missing,
    Failed(anyhow::Error),
}

/// A scrub row interrupted between native substeps: its key plus
/// the next substep to run. Carried in the scrub phase across
/// polls, so a resume never redoes finished work.
#[cfg(not(feature = "stub-object-attributes"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PendingScrubRow {
    pub(super) key: [u8; 16],
    pub(super) next: ScrubSubstep,
}

/// The next native substep for a [`PendingScrubRow`].
#[cfg(not(feature = "stub-object-attributes"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ScrubSubstep {
    Zero,
    Verify,
    Remove,
}

/// What one bounded scrub step found.
#[cfg(not(feature = "stub-object-attributes"))]
#[derive(Debug, PartialEq, Eq)]
pub(super) enum InfoScrubOutcome {
    /// The table observed empty: teardown proven for the rows.
    Complete,
    /// The batch spent with rows remaining: re-poll and resume.
    Pending,
    /// A full capacity cleared without emptying: concurrent inserts
    /// or an unremovable row. The caller resets progress and retries,
    /// bounded by the poll loop's stop budget.
    Saturated,
}

/// One bounded INFO_START scrub step (spec §17.4, INV-2):
/// zero-verify-remove up to `INFO_SCRUB_BATCH` rows, carrying the
/// cleared count in `progress` and the interrupted row in `pending`,
/// and charging every native call to the poll's `budget`. No native
/// call starts without allowance left or at or past the stop
/// deadline — an expired budget yields `Pending` with zero
/// operations, and a short allowance yields mid-row with the
/// pending key and substep kept, so the resume never redoes
/// finished work. Observes emptiness after a full batch before
/// yielding, so a complete table reports `Complete` without a
/// spurious extra poll.
#[cfg(not(feature = "stub-object-attributes"))]
pub(super) fn scrub_info_start_step<F: FnMut() -> Instant>(
    table: &mut impl InfoScrubTable,
    progress: &mut u64,
    pending: &mut Option<PendingScrubRow>,
    budget: &mut ScrubBudget<F>,
) -> Result<InfoScrubOutcome> {
    if budget.expired() {
        return Ok(InfoScrubOutcome::Pending);
    }
    // Finish a row the last step interrupted, one charged substep
    // at a time. Concrete failures return with the pending row
    // untouched, so the retry resumes at the failed substep; a
    // disappeared row clears the stale cursor and counts resolved,
    // and the step re-enumerates. A resumed removal consumes its row
    // slot in this step's batch.
    let mut rows_this_step = 0usize;
    while let Some(PendingScrubRow { key, next }) = *pending {
        if budget.ops_remaining == 0 || budget.expired() {
            return Ok(InfoScrubOutcome::Pending);
        }
        let outcome = match next {
            ScrubSubstep::Zero => table.zero_row(&key),
            ScrubSubstep::Verify => table.verify_row_zero(&key),
            ScrubSubstep::Remove => table.remove_row(&key),
        };
        match outcome {
            Err(ScrubRowError::Missing) => {
                budget.ops_remaining -= 1;
                *pending = None;
                *progress = progress.saturating_add(1);
                rows_this_step += 1;
            }
            Err(ScrubRowError::Failed(error)) => return Err(error),
            Ok(()) => {
                budget.ops_remaining -= 1;
                match next {
                    ScrubSubstep::Zero => {
                        *pending = Some(PendingScrubRow {
                            key,
                            next: ScrubSubstep::Verify,
                        });
                    }
                    ScrubSubstep::Verify => {
                        *pending = Some(PendingScrubRow {
                            key,
                            next: ScrubSubstep::Remove,
                        });
                    }
                    ScrubSubstep::Remove => {
                        *pending = None;
                        *progress = progress.saturating_add(1);
                        rows_this_step += 1;
                    }
                }
            }
        }
    }
    'rows: for _ in rows_this_step..INFO_SCRUB_BATCH {
        if budget.ops_remaining == 0 || budget.expired() {
            return Ok(InfoScrubOutcome::Pending);
        }
        let Some(key) = table
            .first_key()
            .context("enumerating stopped INFO_START")?
        else {
            return Ok(InfoScrubOutcome::Complete);
        };
        budget.ops_remaining -= 1;
        if *progress >= u64::from(table.capacity()) {
            return Ok(InfoScrubOutcome::Saturated);
        }
        // The pending row records each substep before it runs: a
        // yield or an error resumes (or retries) exactly there. A
        // row disappearing mid-step resolves like a cleared row and
        // the step takes a fresh enumeration.
        for next in [
            ScrubSubstep::Zero,
            ScrubSubstep::Verify,
            ScrubSubstep::Remove,
        ] {
            if budget.ops_remaining == 0 || budget.expired() {
                *pending = Some(PendingScrubRow { key, next });
                return Ok(InfoScrubOutcome::Pending);
            }
            *pending = Some(PendingScrubRow { key, next });
            let outcome = match next {
                ScrubSubstep::Zero => table.zero_row(&key),
                ScrubSubstep::Verify => table.verify_row_zero(&key),
                ScrubSubstep::Remove => table.remove_row(&key),
            };
            match outcome {
                Err(ScrubRowError::Missing) => {
                    budget.ops_remaining -= 1;
                    *pending = None;
                    *progress = progress.saturating_add(1);
                    continue 'rows;
                }
                Err(ScrubRowError::Failed(error)) => return Err(error),
                Ok(()) => {
                    budget.ops_remaining -= 1;
                }
            }
        }
        *pending = None;
        *progress = progress.saturating_add(1);
    }
    if budget.ops_remaining == 0 || budget.expired() {
        return Ok(InfoScrubOutcome::Pending);
    }
    budget.ops_remaining -= 1;
    match table.first_key().context("checking stopped INFO_START")? {
        None => Ok(InfoScrubOutcome::Complete),
        Some(_) => Ok(InfoScrubOutcome::Pending),
    }
}

/// The real scrub table: the kernel INFO_START map, validated like
/// every other inventory map (exact type, key/value sizes and the
/// map's own capacity).
#[cfg(not(feature = "stub-object-attributes"))]
pub(super) struct KernelScrubTable<'m> {
    pub(super) table: aya::maps::HashMap<&'m mut aya::maps::MapData, [u8; 16], [u8; 32]>,
    pub(super) capacity: u32,
}

/// True when a kernel map error means the row is gone: a lookup
/// miss, or an update/delete refused with ENOENT (BPF_EXIST never
/// manufactures the row, deletes never resurrect it).
#[cfg(not(feature = "stub-object-attributes"))]
pub(super) fn scrub_row_is_missing(error: &aya::maps::MapError) -> bool {
    matches!(error, aya::maps::MapError::KeyNotFound)
        || matches!(
            error,
            aya::maps::MapError::SyscallError(error)
                if error.io_error.raw_os_error() == Some(libc::ENOENT)
        )
}

#[cfg(not(feature = "stub-object-attributes"))]
impl InfoScrubTable for KernelScrubTable<'_> {
    fn capacity(&self) -> u32 {
        self.capacity
    }

    fn first_key(&mut self) -> Result<Option<[u8; 16]>> {
        Ok(self.table.keys().next().transpose()?)
    }

    fn zero_row(&mut self, key: &[u8; 16]) -> Result<(), ScrubRowError> {
        self.table.insert(*key, [0; 32], 2).map_err(|error| {
            if scrub_row_is_missing(&error) {
                ScrubRowError::Missing
            } else {
                ScrubRowError::Failed(
                    anyhow::Error::from(error).context("zeroing stopped INFO_START"),
                )
            }
        })
    }

    fn verify_row_zero(&mut self, key: &[u8; 16]) -> Result<(), ScrubRowError> {
        let value = self.table.get(key, 0).map_err(|error| {
            if scrub_row_is_missing(&error) {
                ScrubRowError::Missing
            } else {
                ScrubRowError::Failed(
                    anyhow::Error::from(error).context("reading stopped INFO_START zero"),
                )
            }
        })?;
        if value != [0; 32] {
            return Err(ScrubRowError::Failed(anyhow::anyhow!(
                "stopped INFO_START zero readback differs"
            )));
        }
        Ok(())
    }

    fn remove_row(&mut self, key: &[u8; 16]) -> Result<(), ScrubRowError> {
        self.table.remove(key).map_err(|error| {
            if scrub_row_is_missing(&error) {
                ScrubRowError::Missing
            } else {
                ScrubRowError::Failed(
                    anyhow::Error::from(error).context("removing stopped INFO_START"),
                )
            }
        })
    }
}

/// Bounded INFO_START scrub phase (spec §17.4): explicit retirement
/// work with progress and concrete failures. Refuses while links are
/// retained (probes still mutating); otherwise runs one bounded step
/// per poll.
#[cfg(not(feature = "stub-object-attributes"))]
#[derive(Debug, Default)]
pub(super) struct InfoScrubPhase {
    pub(super) cleared: u64,
    pub(super) pending: Option<PendingScrubRow>,
    pub(super) error: Option<String>,
}

/// What the scrub phase tells try_finish after one poll.
#[cfg(not(feature = "stub-object-attributes"))]
#[derive(Debug, PartialEq, Eq)]
pub(super) enum InfoScrubDirective {
    /// Transfer the state: teardown proven (`unproven` false) or
    /// explicitly unproven (retained links refused the scrub).
    Transfer { unproven: bool },
    /// Scrub more on the next poll.
    Retry,
}

#[cfg(not(feature = "stub-object-attributes"))]
impl InfoScrubPhase {
    /// One poll: refuse when links are retained (transfer with
    /// teardown explicitly unproven), else run one bounded step. A
    /// complete table transfers clean (clearing transient errors);
    /// pending work and concrete failures retry with progress and
    /// the failure carried; saturation resets progress and retries,
    /// bounded by the poll loop's stop budget.
    pub(super) fn poll(
        &mut self,
        retained_links: bool,
        step: impl FnOnce(&mut u64, &mut Option<PendingScrubRow>) -> Result<InfoScrubOutcome, String>,
    ) -> InfoScrubDirective {
        if retained_links {
            self.error = Some("scrub refused: links retained".into());
            return InfoScrubDirective::Transfer { unproven: true };
        }
        match step(&mut self.cleared, &mut self.pending) {
            Ok(InfoScrubOutcome::Complete) => {
                self.error = None;
                InfoScrubDirective::Transfer { unproven: false }
            }
            Ok(InfoScrubOutcome::Pending) => InfoScrubDirective::Retry,
            Ok(InfoScrubOutcome::Saturated) => {
                self.cleared = 0;
                InfoScrubDirective::Retry
            }
            Err(error) => {
                self.error = Some(error);
                InfoScrubDirective::Retry
            }
        }
    }

    /// The teardown outcome for the operator right now: a carried
    /// concrete failure (even while retries continue), else the
    /// running progress.
    #[cfg(test)]
    pub(super) fn status(&self) -> InfoTeardown {
        match &self.error {
            Some(error) => InfoTeardown::Failed {
                error: error.clone(),
            },
            None => InfoTeardown::Pending {
                cleared: self.cleared,
            },
        }
    }
}

/// The INFO stash teardown outcome for the operator (spec §17.4):
/// proven (P0 carries no map; FULL proved an empty stash), still
/// running with progress, or failing with its concrete carried
/// error. A transferred-but-unproven teardown (retained links
/// refused the scrub) rides the typed [`InventoryCleanupReceipt`]
/// fields instead — the stop line reads both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InfoTeardown {
    Proven,
    #[cfg_attr(
        all(not(test), feature = "stub-object-attributes"),
        expect(dead_code, reason = "the P0 build has no info lane")
    )]
    Pending {
        cleared: u64,
    },
    #[cfg_attr(
        all(not(test), feature = "stub-object-attributes"),
        expect(dead_code, reason = "the P0 build has no info lane")
    )]
    Failed {
        error: String,
    },
}
