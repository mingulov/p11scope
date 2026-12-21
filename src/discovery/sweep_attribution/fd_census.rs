//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/sweep_attribution.rs
//!
//! Descriptor census and segment policy.

/// Conservative FD allowance for one collection's attribution stage. The
/// boundaries depend on this policy, never on actual executor concurrency.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SegmentPolicy {
    pub headroom: usize,
    pub workers: usize,
    pub retained: usize,
    pub max_ranges: usize,
}

pub(super) const FD_RESERVE: usize = 64;

pub(super) const IMMEDIATE_FDS: usize = 3;

pub(crate) const FD_RESOURCE_REASON: &str = "confirmation file-descriptor headroom is unavailable";

pub(crate) const FD_CENSUS_REASON: &str = "identity file-descriptor census is unavailable";

pub(super) const FD_CENSUS_ENTRIES: usize = 65_536;

/// Per-census wall budget in milliseconds, kept per pass and never
/// raised: a host scheduling stall past it reports
/// [`CensusError::Timeout`] (retryable next pass), never pressure.
/// Pinned by `d3b_census_budget_stays_ten_milliseconds`.
pub(crate) const FD_CENSUS_BUDGET_MS: u64 = 10;

/// Why one strict FD census failed. A scheduling stall past the
/// per-pass budget is retryable; every other failure fails closed.
/// Both render as [`FD_CENSUS_REASON`] through the legacy `String`
/// API, so existing refusal text is unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CensusError {
    /// The census overran [`FD_CENSUS_BUDGET_MS`] (host scheduling
    /// stall, not FD exhaustion): refuse one query, retry next pass.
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

/// A partial count never becomes an allowance. `within` also represents a
/// unavailable clock or expired enclosing budget in injected callers.
/// A `within` failure is a [`CensusError::Timeout`]; every other failure
/// is [`CensusError::Unavailable`].
pub(super) fn census_allowance_typed<E>(
    soft: usize,
    mut entries: impl Iterator<Item = Result<(), E>>,
    max_entries: usize,
    mut within: impl FnMut() -> bool,
) -> Result<usize, CensusError> {
    let mut count = 0usize;
    while count < max_entries {
        if !within() {
            return Err(CensusError::Timeout);
        }
        let entry = entries.next();
        if !within() {
            return Err(CensusError::Timeout);
        }
        match entry {
            None => {
                drop(entries);
                let open = count
                    .checked_sub(1)
                    .ok_or_else(|| CensusError::Unavailable(FD_CENSUS_REASON.into()))?;
                return Ok(soft.saturating_sub(open).saturating_sub(FD_RESERVE));
            }
            Some(Err(_)) => return Err(CensusError::Unavailable(FD_CENSUS_REASON.into())),
            Some(Ok(())) => count += 1,
        }
    }
    Err(CensusError::Unavailable(FD_CENSUS_REASON.into()))
}

/// A partial count never becomes an allowance. `within` also represents a
/// unavailable clock or expired enclosing budget in injected callers.
/// Legacy `String` rendering of [`census_allowance_typed`], kept for
/// the refusal-text compatibility test.
#[cfg(test)]
pub(super) fn census_allowance<E>(
    soft: usize,
    entries: impl Iterator<Item = Result<(), E>>,
    max_entries: usize,
    within: impl FnMut() -> bool,
) -> Result<usize, String> {
    census_allowance_typed(soft, entries, max_entries, within).map_err(|err| err.to_string())
}

impl SegmentPolicy {
    /// Strict opt-in census, bounded cooperatively by time and entry count.
    /// All current FDs, including an offered File, count here. The directory
    /// closes before returning; only its own one descriptor is removed.
    /// A budget overrun is [`CensusError::Timeout`] (retryable); every
    /// other failure is [`CensusError::Unavailable`] (fail closed).
    pub(crate) fn try_snapshot_typed(
        max_workers: usize,
        candidates: usize,
    ) -> Result<Self, CensusError> {
        #[cfg(test)]
        record_census_for_test();
        let started = std::time::Instant::now();
        let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
        // SAFETY: getrlimit initializes the writable limit on success.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 {
            return Err(CensusError::Unavailable(FD_CENSUS_REASON.into()));
        }
        // SAFETY: the successful getrlimit initialized limit.
        let soft = usize::try_from(unsafe { limit.assume_init() }.rlim_cur)
            .map_err(|_| CensusError::Unavailable(FD_CENSUS_REASON.into()))?;
        let census = std::fs::read_dir("/proc/self/fd")
            .map_err(|_| CensusError::Unavailable(FD_CENSUS_REASON.into()))?;
        let headroom = census_allowance_typed(
            soft,
            census.map(|entry| entry.map(|_| ())),
            FD_CENSUS_ENTRIES,
            || {
                std::time::Instant::now()
                    .checked_duration_since(started)
                    .is_some_and(|elapsed| {
                        elapsed <= std::time::Duration::from_millis(FD_CENSUS_BUDGET_MS)
                    })
            },
        )?;
        Ok(Self::from_headroom(headroom, max_workers, candidates))
    }

    /// Legacy `String` rendering of [`Self::try_snapshot_typed`]: every
    /// failure reads [`FD_CENSUS_REASON`]. Callers that retry timeouts
    /// use the typed form.
    pub(crate) fn try_snapshot(max_workers: usize, candidates: usize) -> Result<Self, String> {
        Self::try_snapshot_typed(max_workers, candidates).map_err(|err| err.to_string())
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
            max_ranges: crate::discovery::scan::MapsReadLimits::LIVE.max_entries,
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
            let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
            // SAFETY: getrlimit initializes the writable limit on success.
            if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 {
                return None;
            }
            // SAFETY: the successful getrlimit above initialized limit.
            let soft = usize::try_from(unsafe { limit.assume_init() }.rlim_cur).ok()?;
            let mut census = std::fs::read_dir("/proc/self/fd").ok()?;
            let mut count = 0usize;
            for entry in census.by_ref() {
                entry.ok()?;
                count = count.checked_add(1)?;
            }
            drop(census);
            let open = count.checked_sub(1)?;
            Some(
                soft.checked_sub(open)
                    .and_then(|left| left.checked_sub(FD_RESERVE))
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

    pub(super) fn reserved(self) -> usize {
        usize::from(self.headroom >= IMMEDIATE_FDS) * IMMEDIATE_FDS
            + self.retained
            + 2 * self.workers
    }
}
