//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/inventory/capture.rs

use super::*;

/// The health read's own budget, separate from the row window: a row
/// quantum that spends its deadline never makes health unreadable.
pub(super) const HEALTH_READ_BUDGET: Duration = Duration::from_millis(50);

/// Held object pins rechecked per witness read (round-robin).
pub(crate) const PIN_RECHECK_PER_READ: usize = 64;

/// Descriptors kept free beyond the link bound + 3 (pidfds, the caller's
/// own files).
pub(crate) const ATTACH_PREFLIGHT_FD_RESERVE: u64 = 64;

/// Multi's link bound for the descriptor preflight. Each (object, entry
/// program) group of one extend attaches in links of
/// [`MULTI_LINK_MIN_SITES`]..=[`MULTI_LINK_MAX_SITES`] sites (sized by
/// `multi_link_sites`), so a capture holds at most about N/8 full links
/// plus one partial remainder per group per extend, plus a leaf per
/// kernel-isolated refused site (bisect); usually far fewer (96-site links
/// for providers few processes map). A capture that outgrows this bound
/// meets EMFILE, which defers the rest explicitly (`fd_exhausted`), as for
/// Singles.
pub(crate) const MULTI_LINK_BOUND: u64 = 1024;

/// Multi link sizing (review M1, controller ruling: adaptive). A group
/// attach is one uninterruptible `BPF_LINK_CREATE` whose cost is about
/// sites x processes mapping the object (each registration walks every
/// mm), and the extend deadline is checked only between links. Each link's
/// site count is chosen so one attach stays near [`MULTI_LINK_TARGET`]:
/// cheap objects keep whole function tables in one link (96 covers a
/// v2.40 or v3.0 table), and an object mapped by hundreds of processes
/// attaches in small links the deadline can stop between. An (object,
/// program) group larger than one link attaches as several immutable
/// groups.
pub(crate) const MULTI_LINK_TARGET: Duration = Duration::from_millis(200);

/// The fewest sites a link carries (a floor on link count and fds).
pub(crate) const MULTI_LINK_MIN_SITES: usize = 8;

/// The most sites a link carries.
pub(crate) const MULTI_LINK_MAX_SITES: usize = 96;

/// Cost model for a link's first estimate, per site: a base plus a share
/// per mapping process. Derived conservatively from host 7.0 (C5.11 M1):
/// 3,264 sites with one mapper each cost <= 0.16 ms/site (10.4 ms for a
/// 68-site link); 64-68 sites with 500 mappers cost 5.2-9.9 ms/site, i.e.
/// 10-20 us per site per mapper; the upper end is used.
pub(crate) const MULTI_LINK_SITE_BASE_NS: u64 = 150_000;

pub(crate) const MULTI_LINK_SITE_PER_MAPPER_NS: u64 = 20_000;

/// The first link of an object whose mapper count discovery cannot know
/// (a scope-limited view, review R4): 16 sites stay near the target even
/// at 500 mappers (<= 10 ms per site there), and the measured cost grows
/// the next links up to the max.
pub(crate) const MULTI_LINK_SCOPE_LIMITED_SITES: usize = 16;

/// What discovery knows of the processes mapping one object: the first
/// estimate of a uprobe-multi link's cost (review M1, R4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MapperEstimate {
    /// A whole-system pass saw this many processes mapping it (deep-scanned
    /// or attributed by maps identity).
    System(usize),
    /// Discovery saw a limited scope (`--pid`): the kernel's registration
    /// still walks every process mapping the object, which this view does
    /// not count, so the first link starts at
    /// [`MULTI_LINK_SCOPE_LIMITED_SITES`].
    ScopeLimited,
    /// No pass has reported (tests and pre-pass callers): as one mapper.
    Unknown,
}

/// The sites of the next link of one object: from the per-site cost the
/// previous link of that object measured when there is one, else from
/// what discovery knows of its mappers (the cost model over a system
/// count, unknown counting as one; a conservative fixed start for a
/// scope-limited view). Always within the min and max.
pub(crate) fn multi_link_sites(
    mappers: MapperEstimate,
    measured_ns_per_site: Option<u64>,
) -> usize {
    let per_site = match (measured_ns_per_site, mappers) {
        (Some(measured), _) => measured,
        (None, MapperEstimate::ScopeLimited) => return MULTI_LINK_SCOPE_LIMITED_SITES,
        (None, MapperEstimate::System(count)) => link_site_estimate(count),
        (None, MapperEstimate::Unknown) => link_site_estimate(1),
    };
    let target = u64::try_from(MULTI_LINK_TARGET.as_nanos()).unwrap_or(u64::MAX);
    let sites = usize::try_from(target / per_site.max(1)).unwrap_or(usize::MAX);
    sites.clamp(MULTI_LINK_MIN_SITES, MULTI_LINK_MAX_SITES)
}

/// The cost model's per-site estimate for `mappers` mapping processes.
pub(super) fn link_site_estimate(mappers: usize) -> u64 {
    let mappers = u64::try_from(mappers).unwrap_or(u64::MAX);
    MULTI_LINK_SITE_BASE_NS.saturating_add(MULTI_LINK_SITE_PER_MAPPER_NS.saturating_mul(mappers))
}

/// The named resource of a descriptor refusal (`CapacityLimited("fds")`).
pub(crate) const FD_RESOURCE: &str = "fds";

/// A named capacity refusal: the capture cannot hold what it would need.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CaptureCapacityLimited {
    pub resource: &'static str,
    pub detail: String,
}

impl fmt::Display for CaptureCapacityLimited {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "capacity limited ({}): {}", self.resource, self.detail)
    }
}

impl std::error::Error for CaptureCapacityLimited {}

/// The entry links a capture may hold: one per endpoint under Singles, at
/// most [`MULTI_LINK_BOUND`] (and never more than N) under Multi.
pub(crate) fn entry_link_bound(backend: AttachBackend, endpoint_limit: u64) -> u64 {
    match backend {
        AttachBackend::Singles => endpoint_limit,
        AttachBackend::Multi => endpoint_limit.min(MULTI_LINK_BOUND),
    }
}

/// The descriptor preflight: the backend's entry-link bound + 2 roots +
/// the DISCOVERY ring + `ATTACH_PREFLIGHT_FD_RESERVE` must fit what the soft limit
/// leaves free. The usage shape alone is hard-preflighted; the
/// optional INFO ring is never part of it (even with
/// `--provider-info`): opening the ring at activation is the soft
/// capability probe, and an `EMFILE` there degrades the INFO lane
/// alone instead of refusing usage rows that fit. Info returns
/// stay excluded the same way (keymeta Task 7, spec §17.4 N4):
/// they attach opportunistically and defer on EMFILE, never
/// stopping the capture.
pub(super) fn fd_preflight(
    backend: AttachBackend,
    endpoint_limit: u64,
    soft_limit: u64,
    in_use: u64,
) -> std::result::Result<(), CaptureCapacityLimited> {
    let links = entry_link_bound(backend, endpoint_limit);
    let needed = links
        .saturating_add(3)
        .saturating_add(ATTACH_PREFLIGHT_FD_RESERVE);
    let free = soft_limit.saturating_sub(in_use);
    if needed > free {
        let what = match backend {
            AttachBackend::Singles => format!(
                "N={endpoint_limit} entries need {needed} descriptors (N + 3 + {ATTACH_PREFLIGHT_FD_RESERVE} reserve)"
            ),
            AttachBackend::Multi => format!(
                "N={endpoint_limit} entries in up to {links} attach-group links need {needed} descriptors ({links} + 3 + {ATTACH_PREFLIGHT_FD_RESERVE} reserve)"
            ),
        };
        return Err(CaptureCapacityLimited {
            resource: FD_RESOURCE,
            detail: format!(
                "{what} but RLIMIT_NOFILE {soft_limit} leaves {free} free ({in_use} in use)"
            ),
        });
    }
    Ok(())
}

/// Open descriptors of this process (the `/proc/self/fd` listing, minus
/// the listing's own descriptor).
pub(super) fn fds_in_use() -> Result<u64> {
    let count = std::fs::read_dir("/proc/self/fd")
        .context("listing /proc/self/fd")?
        .count();
    Ok((count as u64).saturating_sub(1))
}

/// Initial caller-pair limit P (plan §10 ruling D6): 65,536 pairs, 4 MiB
/// of map payload. Re-tuned from C5 measurements (DR-07).
pub(crate) const DEFAULT_CALLER_PAIRS: u64 = 65_536;

/// The caller budget for `endpoints` with the default pair limit.
pub(crate) fn default_caller_budget(endpoints: InventoryBudget) -> Result<CallerBudget> {
    caller_budget(endpoints, DEFAULT_CALLER_PAIRS)
}

/// The caller budget for `endpoints` and `pairs`, with the exact payload.
pub(crate) fn caller_budget(endpoints: InventoryBudget, pairs: u64) -> Result<CallerBudget> {
    let payload = endpoints
        .endpoint_limit()
        .checked_mul(8)
        .zip(pairs.checked_mul(crate::capacity::CALLER_PAIR_BYTES))
        .and_then(|(endpoints, pairs)| endpoints.checked_add(pairs))
        .context("caller payload budget overflowed")?;
    CallerBudget::new(endpoints, pairs, payload).map_err(anyhow::Error::msg)
}
