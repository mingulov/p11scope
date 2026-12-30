//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/sweep_attribution.rs
//!
//! Descriptor census and segment policy.

use scopekit_hostenv::fd::read_nofile_limits;

/// Conservative FD allowance for one collection's attribution stage. The
/// boundaries depend on this policy, never on actual executor concurrency.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SegmentPolicy {
    pub headroom: usize,
    pub workers: usize,
    pub retained: usize,
    pub max_ranges: usize,
}

/// Descriptors the identity-confirmation census leaves free under the soft
/// limit: they are not spent on confirmation pins and workers.
pub(super) const CONFIRM_CENSUS_FD_RESERVE: usize = 64;

pub(super) const IMMEDIATE_FDS: usize = 3;

pub(crate) const FD_RESOURCE_REASON: &str = "confirmation file-descriptor headroom is unavailable";

pub(crate) const FD_CENSUS_REASON: &str = "identity file-descriptor census is unavailable";

pub(super) const FD_CENSUS_ENTRIES: usize = 65_536;

/// Why one strict FD census failed. A spent enclosing budget is
/// retryable; every other failure fails closed. Both render as
/// [`FD_CENSUS_REASON`] through the legacy `String` API, so existing
/// refusal text is unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CensusError {
    /// The enclosing budget ran out while the walk was still counting
    /// (host scheduling stall, not FD exhaustion): refuse one query,
    /// retry next pass.
    Timeout,
    /// Entry, cap or syscall failure: fail closed.
    Unavailable(String),
}

impl std::fmt::Display for CensusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => f.write_str(FD_CENSUS_REASON),
            Self::Unavailable(reason) => f.write_str(reason),
        }
    }
}

#[cfg(test)]
thread_local! {
    static CENSUS_CALLS: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn count_censuses_for_test<R>(body: impl FnOnce() -> R) -> (R, usize) {
    struct Restore(Option<usize>);
    impl Drop for Restore {
        fn drop(&mut self) {
            CENSUS_CALLS.set(self.0);
        }
    }
    let restore = Restore(CENSUS_CALLS.replace(Some(0)));
    let result = body();
    let count = CENSUS_CALLS.get().expect("census counter is scoped");
    drop(restore);
    (result, count)
}

#[cfg(test)]
pub(super) fn record_census_for_test() {
    CENSUS_CALLS.set(CENSUS_CALLS.get().map(|count| count + 1));
}

/// A partial count never becomes an allowance. The walk has the time of the
/// look it belongs to (`enclosing`) and no limit of its own, so waiting for a
/// processor does not end it. An `enclosing` failure is a
/// [`CensusError::Timeout`]; every other failure is
/// [`CensusError::Unavailable`].
pub(super) fn census_allowance_typed<E>(
    soft: usize,
    mut entries: impl Iterator<Item = Result<(), E>>,
    max_entries: usize,
    mut enclosing: impl FnMut() -> bool,
) -> Result<usize, CensusError> {
    let mut count = 0usize;
    loop {
        if !enclosing() {
            return Err(CensusError::Timeout);
        }
        if count >= max_entries {
            return Err(CensusError::Unavailable(FD_CENSUS_REASON.into()));
        }
        match entries.next() {
            None => {
                drop(entries);
                let open = count
                    .checked_sub(1)
                    .ok_or_else(|| CensusError::Unavailable(FD_CENSUS_REASON.into()))?;
                return Ok(soft
                    .saturating_sub(open)
                    .saturating_sub(CONFIRM_CENSUS_FD_RESERVE));
            }
            Some(Err(_)) => return Err(CensusError::Unavailable(FD_CENSUS_REASON.into())),
            Some(Ok(())) => count += 1,
        }
    }
}

/// A partial count never becomes an allowance.
/// Legacy `String` rendering of [`census_allowance_typed`], kept for
/// the refusal-text compatibility test.
#[cfg(test)]
pub(super) fn census_allowance<E>(
    soft: usize,
    entries: impl Iterator<Item = Result<(), E>>,
    max_entries: usize,
    enclosing: impl FnMut() -> bool,
) -> Result<usize, String> {
    census_allowance_typed(soft, entries, max_entries, enclosing).map_err(|err| err.to_string())
}

impl SegmentPolicy {
    /// Strict opt-in census, bounded cooperatively by time and entry count.
    /// All current FDs, including an offered File, count here. The directory
    /// closes before returning; only its own one descriptor is removed.
    /// The walk goes on while `enclosing`, the budget of the witness or of
    /// the scan above it, allows. A spent one is [`CensusError::Timeout`]
    /// (retryable); every other failure is [`CensusError::Unavailable`]
    /// (fail closed).
    pub(crate) fn try_snapshot_typed(
        max_workers: usize,
        candidates: usize,
        enclosing: impl FnMut() -> bool,
    ) -> Result<Self, CensusError> {
        #[cfg(test)]
        record_census_for_test();
        let (soft, _) =
            read_nofile_limits().map_err(|_| CensusError::Unavailable(FD_CENSUS_REASON.into()))?;
        let soft =
            usize::try_from(soft).map_err(|_| CensusError::Unavailable(FD_CENSUS_REASON.into()))?;
        let census = std::fs::read_dir("/proc/self/fd")
            .map_err(|_| CensusError::Unavailable(FD_CENSUS_REASON.into()))?;
        let headroom = census_allowance_typed(
            soft,
            census.map(|entry| entry.map(|_| ())),
            FD_CENSUS_ENTRIES,
            enclosing,
        )?;
        Ok(Self::from_headroom(headroom, max_workers, candidates))
    }

    /// Legacy `String` rendering of [`Self::try_snapshot_typed`]: every
    /// failure reads [`FD_CENSUS_REASON`]. Callers that retry timeouts
    /// use the typed form. Without an enclosing budget the walk counts
    /// to the end; only entry, cap or syscall failures stop it.
    pub(crate) fn try_snapshot(max_workers: usize, candidates: usize) -> Result<Self, String> {
        Self::try_snapshot_typed(max_workers, candidates, || true).map_err(|err| err.to_string())
    }

    pub(crate) fn from_headroom(headroom: usize, max_workers: usize, candidates: usize) -> Self {
        let workers = (headroom.saturating_sub(IMMEDIATE_FDS) / 3)
            .min(max_workers.min(crate::discovery::sweep_shards::MAX_SHARD_THREADS))
            .min(candidates);
        let retained = if workers == 0 {
            0
        } else {
            headroom
                .saturating_sub(IMMEDIATE_FDS + 2 * workers)
                .min(candidates)
        };
        Self {
            headroom,
            workers,
            retained,
            max_ranges: scopekit_procfs::maps_read::MapsReadLimits::LIVE.max_entries,
        }
    }

    /// The confirmation policy when the fd census fails is the bounded
    /// immediate `(3, 0, 0)` shape (see the `identity_confirmation_policy`
    /// fallback arm and `snapshot`'s failure arm): unknown headroom
    /// forbids parallelism, and the witness is consulted per pid inside
    /// the immediate path itself, so proof never depends on segments.
    pub(crate) fn fallback_proving() -> Self {
        Self::from_headroom(3, 0, 0)
    }

    /// Census is taken at the quiescent attribution boundary. The census
    /// directory counts itself; it is closed before that one FD is removed.
    pub(crate) fn snapshot(max_workers: usize, candidates: usize) -> Self {
        #[cfg(test)]
        record_census_for_test();
        fn allowance() -> Option<usize> {
            let soft = usize::try_from(read_nofile_limits().ok()?.0).ok()?;
            let open = scopekit_hostenv::fd::count_open().ok()?;
            Some(
                soft.checked_sub(open)
                    .and_then(|left| left.checked_sub(CONFIRM_CENSUS_FD_RESERVE))
                    .unwrap_or(0),
            )
        }
        match allowance() {
            Some(headroom) => Self::from_headroom(headroom, max_workers, candidates),
            // An unknown census authorizes one bounded immediate operation,
            // whose real open failures remain fail-closed. Never a batch.
            None => Self::from_headroom(IMMEDIATE_FDS, 0, candidates),
        }
    }
}
